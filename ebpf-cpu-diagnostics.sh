#!/usr/bin/env bash
#
# ebpf-cpu-diagnostics.sh — 一键 CPU 性能诊断工具
#
# 按需部署到问题 EC2/K8s 节点，采集全面 CPU 性能诊断数据：
#   1. /proc/stat per-CPU 每秒时序 (零开销)
#   2. PMU 硬件性能计数器 (IPC, cache-misses, context-switches, migrations)
#   3. eBPF 堆栈采样 + CPU 核间迁移追踪
#   4. Per-CPU mpstat 分解 (%usr/%sys/%irq/%soft/%steal)
#   5. 目标进程 CPU 亲和性、上下文切换增量、cgroup/cpuset + CPU 限流
#   6. softirq 增量分析
#   7. PSI (Pressure Stall Information) 压力指标
#   8. 系统基线 (CPU/内存/NUMA/ENA/内核)
#
# 用法:
#   sudo ./ebpf-cpu-diagnostics.sh                          # 默认30秒，自动检测进程
#   sudo ./ebpf-cpu-diagnostics.sh -d 60                    # 采集60秒
#   sudo ./ebpf-cpu-diagnostics.sh -p "valkey-server predixy"  # 指定目标进程
#   sudo ./ebpf-cpu-diagnostics.sh -d 60 -p "java nginx"   # 组合使用
#
# 输出:
#   /tmp/cpu_diag_work_XXXXXX/ 目录下的原始采集数据文件
#
# 依赖:
#   必需: bash 4+, perf, bpftrace, mpstat(sysstat)
#   可选: atop, ethtool, numactl, taskset
#
set -uo pipefail

# ============================================================================
# 配置
# ============================================================================
DIAG_DURATION=30                # 采集时长 (秒)
TARGET_PROCS=""                 # 目标进程列表 (空格分隔), 空=自动检测 top CPU 进程
SAMPLE_FREQ=99                  # bpftrace 采样频率 (Hz)

# ============================================================================
# 参数解析
# ============================================================================
usage() {
    cat <<'USAGE'
用法: sudo ./ebpf-cpu-diagnostics.sh [选项]

选项:
  -d <秒>       采集时长 (默认: 30)
  -p <进程列表>  目标进程名，空格分隔 (默认: 自动检测 top CPU)
  -f <Hz>       bpftrace 采样频率 (默认: 99)
  -h            显示帮助

示例:
  sudo ./ebpf-cpu-diagnostics.sh -d 60 -p "valkey-server predixy"
  sudo ./ebpf-cpu-diagnostics.sh -d 30
USAGE
    exit 0
}

while getopts "d:p:f:h" opt; do
    case "$opt" in
        d) DIAG_DURATION="$OPTARG" ;;
        p) TARGET_PROCS="$OPTARG" ;;
        f) SAMPLE_FREQ="$OPTARG" ;;
        h) usage ;;
        *) usage ;;
    esac
done

# ============================================================================
# 全局变量
# ============================================================================
TIMESTAMP=$(date '+%Y%m%d_%H%M%S')
WORK_DIR=$(mktemp -d /tmp/cpu_diag_${TIMESTAMP}_XXXXXX)
NUM_CPUS=$(nproc)
BPFTRACE_PID=""
PERF_PID=""
PERF_IPC_PID=""
MPSTAT_PID=""
ATOP_PID=""
PROCSTAT_PID=""

# 清理函数 (仅停止后台进程，保留采集数据目录)
cleanup() {
    local pids=("$BPFTRACE_PID" "$PERF_PID" "$PERF_IPC_PID" "$MPSTAT_PID" "$ATOP_PID" "$PROCSTAT_PID")
    for pid in "${pids[@]}"; do
        if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
            kill "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
        fi
    done
}
trap cleanup EXIT

log() { echo "[$(date '+%H:%M:%S')] $*"; }

# ============================================================================
# 前置检查
# ============================================================================
preflight_check() {
    if [[ $EUID -ne 0 ]]; then
        echo "错误: 需要 root 权限运行" >&2
        exit 1
    fi

    local missing=()
    command -v perf      &>/dev/null || missing+=("perf (linux-tools)")
    command -v bpftrace  &>/dev/null || missing+=("bpftrace")
    command -v mpstat    &>/dev/null || missing+=("mpstat (sysstat)")

    if [[ ${#missing[@]} -gt 0 ]]; then
        echo "错误: 缺少必需依赖:" >&2
        printf "  - %s\n" "${missing[@]}" >&2
        echo "" >&2
        echo "安装命令:" >&2
        echo "  # Amazon Linux / RHEL" >&2
        echo "  yum install -y perf bpftrace sysstat" >&2
        echo "  # Ubuntu / Debian" >&2
        echo "  apt install -y linux-tools-common bpftrace sysstat" >&2
        exit 1
    fi

    mkdir -p "$WORK_DIR"
}

# ============================================================================
# 自动检测 top CPU 进程
# ============================================================================
auto_detect_procs() {
    if [[ -n "$TARGET_PROCS" ]]; then
        return
    fi
    log "自动检测 CPU 使用率 top 进程..."
    # 取 top 5 非内核、非自身的进程
    TARGET_PROCS=$(ps -eo comm= --sort=-%cpu 2>/dev/null \
        | grep -vE '^\[|^ps$|^grep$|^cpu_diag|^bash$|^sort$|^head$' \
        | head -5 \
        | sort -u \
        | tr '\n' ' ')
    TARGET_PROCS="${TARGET_PROCS% }"
    log "自动检测到目标进程: ${TARGET_PROCS:-<无>}"
}

# ============================================================================
# 模块 1: /proc/stat per-CPU 每秒采样 (零开销)
# ============================================================================

# /proc/stat per-CPU 每秒采样 (零开销)
# 后台运行，每秒读 /proc/stat 计算各核 %usr/%sys/%idle/%steal
PROCSTAT_PID=""

start_procstat_sampler() {
    log "[CPU采样] 启动 /proc/stat 每秒采样 (零开销)..."
    local output="${WORK_DIR}/procstat_timeseries.txt"

    {
        # 读取初始值
        local -a prev_user prev_nice prev_system prev_idle prev_iowait prev_irq prev_softirq prev_steal
        local cpu_idx=0
        while IFS=' ' read -r label user nice system idle iowait irq softirq steal _rest; do
            [[ "$label" =~ ^cpu[0-9]+$ ]] || continue
            prev_user[$cpu_idx]=$user
            prev_nice[$cpu_idx]=$nice
            prev_system[$cpu_idx]=$system
            prev_idle[$cpu_idx]=$idle
            prev_iowait[$cpu_idx]=$iowait
            prev_irq[$cpu_idx]=$irq
            prev_softirq[$cpu_idx]=$softirq
            prev_steal[$cpu_idx]=$steal
            (( cpu_idx++ ))
        done < /proc/stat

        printf "%-8s %-5s %6s %6s %6s %6s %6s %6s\n" "时间" "CPU" "%usr" "%sys" "%soft" "%steal" "%idle" "%iowait"

        local elapsed=0
        while [[ $elapsed -lt $DIAG_DURATION ]]; do
            sleep 1
            (( elapsed++ ))

            local ts
            ts=$(date '+%H:%M:%S')
            cpu_idx=0
            while IFS=' ' read -r label user nice system idle iowait irq softirq steal _rest; do
                [[ "$label" =~ ^cpu[0-9]+$ ]] || continue

                local d_user=$(( user - prev_user[cpu_idx] + nice - prev_nice[cpu_idx] ))
                local d_sys=$(( system - prev_system[cpu_idx] ))
                local d_idle=$(( idle - prev_idle[cpu_idx] ))
                local d_iowait=$(( iowait - prev_iowait[cpu_idx] ))
                local d_irq=$(( irq - prev_irq[cpu_idx] ))
                local d_soft=$(( softirq - prev_softirq[cpu_idx] ))
                local d_steal=$(( steal - prev_steal[cpu_idx] ))
                local d_total=$(( d_user + d_sys + d_idle + d_iowait + d_irq + d_soft + d_steal ))

                if [[ $d_total -gt 0 ]]; then
                    printf "%-8s cpu%-3d %5.1f%% %5.1f%% %5.1f%% %5.1f%% %5.1f%% %5.1f%%\n" \
                        "$ts" "$cpu_idx" \
                        "$(awk "BEGIN{printf \"%.1f\",$d_user*100/$d_total}")" \
                        "$(awk "BEGIN{printf \"%.1f\",$d_sys*100/$d_total}")" \
                        "$(awk "BEGIN{printf \"%.1f\",$d_soft*100/$d_total}")" \
                        "$(awk "BEGIN{printf \"%.1f\",$d_steal*100/$d_total}")" \
                        "$(awk "BEGIN{printf \"%.1f\",$d_idle*100/$d_total}")" \
                        "$(awk "BEGIN{printf \"%.1f\",$d_iowait*100/$d_total}")"
                fi

                prev_user[$cpu_idx]=$user
                prev_nice[$cpu_idx]=$nice
                prev_system[$cpu_idx]=$system
                prev_idle[$cpu_idx]=$idle
                prev_iowait[$cpu_idx]=$iowait
                prev_irq[$cpu_idx]=$irq
                prev_softirq[$cpu_idx]=$softirq
                prev_steal[$cpu_idx]=$steal
                (( cpu_idx++ ))
            done < /proc/stat
        done
    } > "$output" &
    PROCSTAT_PID=$!
}

stop_procstat_sampler() {
    if [[ -n "${PROCSTAT_PID:-}" ]] && kill -0 "$PROCSTAT_PID" 2>/dev/null; then
        kill "$PROCSTAT_PID" 2>/dev/null || true
        wait "$PROCSTAT_PID" 2>/dev/null || true
        PROCSTAT_PID=""
    fi
}

# ============================================================================
# 模块 2: PMU 硬件性能计数器 (perf stat)
# ============================================================================
start_perf_stat() {
    log "[PMU] 启动 perf stat (${DIAG_DURATION}s)..."
    # 先不带 -A 跑全局聚合 (cycles/instructions 在 ARM+per-cpu 模式可能不可用)
    perf stat -a -e context-switches,cpu-migrations \
        -o "${WORK_DIR}/perf_stat.txt" \
        -- sleep "$DIAG_DURATION" &
    PERF_PID=$!

    # 另外单独跑一次全局 IPC (不按核拆分，更可靠)
    perf stat -a -e cycles,instructions,cache-references,cache-misses \
        -o "${WORK_DIR}/perf_stat_ipc.txt" \
        -- sleep "$DIAG_DURATION" &
    local perf_ipc_pid=$!

    # 保存额外的 perf pid 用于等待
    PERF_IPC_PID=$perf_ipc_pid
}

# ============================================================================
# 模块 3: eBPF 堆栈采样 + 核间迁移追踪
# ============================================================================
start_bpftrace() {
    if [[ -z "$TARGET_PROCS" ]]; then
        log "[eBPF] 无目标进程，跳过 bpftrace"
        return
    fi

    # 构建 profile 过滤条件
    local profile_filter=""
    local migrate_filter=""
    for proc in $TARGET_PROCS; do
        [[ -n "$profile_filter" ]] && profile_filter+=" || "
        profile_filter+="comm == \"${proc}\""
        [[ -n "$migrate_filter" ]] && migrate_filter+=" || "
        migrate_filter+="args->comm == \"${proc}\""
    done

    local bt_script="${WORK_DIR}/diag.bt"
    cat > "$bt_script" <<BTEOF
profile:hz:${SAMPLE_FREQ} /${profile_filter}/ {
    @cpu_stack[comm, kstack, ustack] = count();
}
tracepoint:sched:sched_migrate_task /${migrate_filter}/ {
    @cpu_migrations[args->comm, args->orig_cpu, args->dest_cpu] = count();
    @migrate_total[args->comm] = count();
}
END {
    print(@cpu_stack);
    print(@cpu_migrations);
    print(@migrate_total);
    clear(@cpu_stack);
    clear(@cpu_migrations);
    clear(@migrate_total);
}
BTEOF

    log "[eBPF] 启动 bpftrace (profile ${SAMPLE_FREQ}Hz + sched_migrate_task)..."
    bpftrace "$bt_script" > "${WORK_DIR}/bpftrace_output.txt" 2>"${WORK_DIR}/bpftrace_err.txt" &
    BPFTRACE_PID=$!
}

stop_bpftrace() {
    if [[ -n "$BPFTRACE_PID" ]] && kill -0 "$BPFTRACE_PID" 2>/dev/null; then
        log "[eBPF] 终止 bpftrace (SIGINT 触发 END 块输出)..."
        kill -SIGINT "$BPFTRACE_PID" 2>/dev/null || true
        # 等待 bpftrace 输出聚合数据，最多等 120 秒
        local waited=0
        while kill -0 "$BPFTRACE_PID" 2>/dev/null && [[ $waited -lt 120 ]]; do
            sleep 1
            waited=$(( waited + 1 ))
        done
        if kill -0 "$BPFTRACE_PID" 2>/dev/null; then
            log "[eBPF] bpftrace 输出超时，强制终止"
            kill -9 "$BPFTRACE_PID" 2>/dev/null || true
        fi
        wait "$BPFTRACE_PID" 2>/dev/null || true
        BPFTRACE_PID=""
    fi
}

# ============================================================================
# 模块 4: mpstat Per-CPU 采集
# ============================================================================
start_mpstat() {
    log "[mpstat] 启动 per-CPU 采集 (间隔1秒, ${DIAG_DURATION}s)..."
    mpstat -P ALL 1 "$DIAG_DURATION" > "${WORK_DIR}/mpstat.txt" 2>/dev/null &
    MPSTAT_PID=$!
}

# ============================================================================
# 模块 5: atop 系统性能采集
# ============================================================================
start_atop() {
    if ! command -v atop &>/dev/null; then
        log "[atop] 未安装，跳过"
        return
    fi
    log "[atop] 启动 (间隔1秒, ${DIAG_DURATION}s)..."
    atop -a 1 "$DIAG_DURATION" > "${WORK_DIR}/atop.txt" 2>/dev/null &
    ATOP_PID=$!
}

# ============================================================================
# 模块 6: 目标进程 CPU 亲和性 / 上下文切换 / cgroup
# ============================================================================
collect_proc_info() {
    local phase="$1"  # "before" or "after"
    local output="${WORK_DIR}/proc_info_${phase}.txt"

    {
        echo "=== 目标进程信息 (${phase}) ==="
        echo "采集时间: $(date '+%Y-%m-%d %H:%M:%S')"
        echo ""

        for proc in $TARGET_PROCS; do
            local pid_list
            pid_list=$(pgrep -x "$proc" 2>/dev/null || true)
            if [[ -z "$pid_list" ]]; then
                echo "--- ${proc}: 未找到 ---"
                echo ""
                continue
            fi

            while read -r pid; do
                [[ -z "$pid" ]] && continue
                echo "--- ${proc} (PID: ${pid}) ---"

                # CPU 亲和性
                if command -v taskset &>/dev/null; then
                    taskset -p "$pid" 2>/dev/null || echo "taskset: 不可用"
                fi

                # /proc/<pid>/status: 上下文切换 + CPU 亲和性
                if [[ -r "/proc/${pid}/status" ]]; then
                    grep -E '(Cpus_allowed|voluntary_ctxt_switches|nonvoluntary_ctxt_switches)' \
                        "/proc/${pid}/status" 2>/dev/null || true
                fi

                # 当前运行的 CPU
                if [[ -r "/proc/${pid}/stat" ]]; then
                    local curr_cpu
                    curr_cpu=$(awk '{print $39}' "/proc/${pid}/stat" 2>/dev/null)
                    echo "当前运行CPU: ${curr_cpu:-?}"
                fi

                # 线程级 CPU 分布
                if [[ -d "/proc/${pid}/task" ]]; then
                    echo "线程CPU分布:"
                    for tid_dir in /proc/${pid}/task/*/; do
                        local tid="${tid_dir%/}"; tid="${tid##*/}"
                        if [[ -r "/proc/${pid}/task/${tid}/stat" ]]; then
                            local tname tcpu tvol tinvol
                            tname=$(awk '{print $2}' "/proc/${pid}/task/${tid}/stat" 2>/dev/null)
                            tcpu=$(awk '{print $39}' "/proc/${pid}/task/${tid}/stat" 2>/dev/null)
                            tvol=$(grep 'voluntary_ctxt_switches' "/proc/${pid}/task/${tid}/status" 2>/dev/null | tail -1 | awk '{print $2}')
                            tinvol=$(grep 'nonvoluntary_ctxt_switches' "/proc/${pid}/task/${tid}/status" 2>/dev/null | awk '{print $2}')
                            echo "  TID=${tid} ${tname} CPU=${tcpu} vol_csw=${tvol:-?} nonvol_csw=${tinvol:-?}"
                        fi
                    done
                fi

                # Cgroup (K8s cpuset / CPU 限额)
                if [[ -r "/proc/${pid}/cgroup" ]]; then
                    echo "Cgroup:"
                    cat "/proc/${pid}/cgroup" 2>/dev/null
                fi

                # cgroup v2: cpu.max + cpuset.cpus.effective
                local cgroup_path
                cgroup_path=$(grep '^0::' "/proc/${pid}/cgroup" 2>/dev/null | cut -d: -f3)
                if [[ -n "$cgroup_path" && -d "/sys/fs/cgroup${cgroup_path}" ]]; then
                    local cg_dir="/sys/fs/cgroup${cgroup_path}"
                    [[ -r "${cg_dir}/cpu.max" ]] && \
                        echo "CPU配额(cpu.max): $(cat "${cg_dir}/cpu.max" 2>/dev/null)"
                    if [[ -r "${cg_dir}/cpuset.cpus.effective" ]]; then
                        echo "有效CPU集合: $(cat "${cg_dir}/cpuset.cpus.effective" 2>/dev/null)"
                    elif [[ -r "${cg_dir}/cpuset.cpus" ]]; then
                        echo "CPU集合: $(cat "${cg_dir}/cpuset.cpus" 2>/dev/null)"
                    fi
                    # CPU 限流统计 (K8s 关键指标)
                    if [[ -r "${cg_dir}/cpu.stat" ]]; then
                        echo "CPU限流(cpu.stat):"
                        grep -E '(usage_usec|throttled|nr_periods|nr_bursts|burst_usec)' "${cg_dir}/cpu.stat" 2>/dev/null \
                            | sed 's/^/  /'
                    fi
                fi

                echo ""
            done <<< "$pid_list"
        done
    } > "$output"
}

compute_proc_delta() {
    local before="${WORK_DIR}/proc_info_before.txt"
    local after="${WORK_DIR}/proc_info_after.txt"
    local output="${WORK_DIR}/proc_delta.txt"

    if [[ ! -r "$before" || ! -r "$after" ]]; then
        echo "上下文切换增量: 不可用" > "$output"
        return
    fi

    {
        echo "=== 采集期间上下文切换增量 (${DIAG_DURATION}s) ==="
        for proc in $TARGET_PROCS; do
            local pid_list
            pid_list=$(pgrep -x "$proc" 2>/dev/null || true)
            [[ -z "$pid_list" ]] && continue

            while read -r pid; do
                [[ -z "$pid" ]] && continue
                local bv av bnv anv
                bv=$(grep -A20 "PID: ${pid}" "$before" 2>/dev/null | grep '^voluntary_ctxt_switches' | head -1 | awk '{print $2}')
                av=$(grep -A20 "PID: ${pid}" "$after" 2>/dev/null | grep '^voluntary_ctxt_switches' | head -1 | awk '{print $2}')
                bnv=$(grep -A20 "PID: ${pid}" "$before" 2>/dev/null | grep '^nonvoluntary_ctxt_switches' | head -1 | awk '{print $2}')
                anv=$(grep -A20 "PID: ${pid}" "$after" 2>/dev/null | grep '^nonvoluntary_ctxt_switches' | head -1 | awk '{print $2}')

                if [[ -n "$bv" && -n "$av" && -n "$bnv" && -n "$anv" ]]; then
                    local dv=$(( av - bv ))
                    local dnv=$(( anv - bnv ))
                    local rate_v=$(( dv / DIAG_DURATION ))
                    local rate_nv=$(( dnv / DIAG_DURATION ))
                    echo "${proc} (PID ${pid}): vol_csw +${dv} (${rate_v}/s), nonvol_csw +${dnv} (${rate_nv}/s)"
                fi
            done <<< "$pid_list"
        done
    } > "$output"
}

# ============================================================================
# 模块 7: softirq 增量分析
# ============================================================================
collect_softirq() {
    local phase="$1"
    cp /proc/softirqs "${WORK_DIR}/softirqs_${phase}.txt" 2>/dev/null || true
}

compute_softirq_delta() {
    local output="${WORK_DIR}/softirq_delta.txt"
    local before="${WORK_DIR}/softirqs_before.txt"
    local after="${WORK_DIR}/softirqs_after.txt"

    if [[ ! -r "$before" || ! -r "$after" ]]; then
        echo "softirq 增量: 不可用" > "$output"
        return
    fi

    {
        echo "=== softirq 增量 (${DIAG_DURATION}s) ==="
        # 逐行对比 before/after，计算增量
        paste "$before" "$after" | while IFS= read -r line; do
            local left right
            left=$(echo "$line" | cut -f1)
            right=$(echo "$line" | cut -f2)

            # 跳过标题行
            if echo "$left" | grep -q '^\s*CPU'; then
                echo "$left"
                continue
            fi

            local irq_name
            irq_name=$(echo "$left" | awk '{print $1}')
            if [[ -z "$irq_name" || "$irq_name" == *"CPU"* ]]; then
                continue
            fi

            # 计算每列的增量
            local left_nums right_nums
            left_nums=$(echo "$left" | awk '{$1=""; print}')
            right_nums=$(echo "$right" | awk '{$1=""; print}')

            local delta_line="${irq_name}"
            local i=1
            while true; do
                local lv rv
                lv=$(echo "$left_nums" | awk -v n=$i '{print $n}')
                rv=$(echo "$right_nums" | awk -v n=$i '{print $n}')
                [[ -z "$lv" || -z "$rv" ]] && break
                local dv=$(( rv - lv ))
                delta_line+=$(printf "\t%d" "$dv")
                i=$(( i + 1 ))
            done
            echo "$delta_line"
        done
    } > "$output"
}

# ============================================================================
# 模块 7b: PSI (Pressure Stall Information)
# ============================================================================
collect_psi() {
    local phase="$1"
    local output="${WORK_DIR}/psi_${phase}.txt"
    {
        echo "=== PSI 压力指标 (${phase}) ==="
        for res in cpu memory io; do
            if [[ -r "/proc/pressure/${res}" ]]; then
                echo "--- ${res} ---"
                cat "/proc/pressure/${res}" 2>/dev/null
            fi
        done
    } > "$output"
}

compute_psi_delta() {
    local output="${WORK_DIR}/psi_delta.txt"
    local before="${WORK_DIR}/psi_before.txt"
    local after="${WORK_DIR}/psi_after.txt"

    if [[ ! -r "$before" || ! -r "$after" ]]; then
        echo "PSI 增量: 不可用 (内核可能不支持 PSI)" > "$output"
        return
    fi

    {
        echo "=== PSI 压力增量 (${DIAG_DURATION}s) ==="
        echo ""
        for res in cpu memory io; do
            echo "--- ${res} ---"
            # total 字段表示累计微秒数，计算增量
            local before_some after_some before_full after_full
            before_some=$(grep '^some' "${before}" 2>/dev/null | grep -A0 "^--- ${res}" "${before}" 2>/dev/null | grep '^some' | head -1 | sed 's/.*total=//; s/ .*//')
            after_some=$(grep '^some' "${after}" 2>/dev/null | grep -A0 "^--- ${res}" "${after}" 2>/dev/null | grep '^some' | head -1 | sed 's/.*total=//; s/ .*//')

            # 简单输出 before/after 的 avg10/avg60 以及 total 增量
            echo "  before: $(grep -A2 "^--- ${res}" "${before}" 2>/dev/null | grep '^some' | head -1)"
            echo "  after:  $(grep -A2 "^--- ${res}" "${after}" 2>/dev/null | grep '^some' | head -1)"
            if [[ -n "$before_some" && -n "$after_some" ]]; then
                local delta=$(( after_some - before_some ))
                local pct
                pct=$(awk "BEGIN{printf \"%.2f\", $delta / (${DIAG_DURATION} * 1000000) * 100}")
                echo "  some_total 增量: ${delta}us (${pct}% of wall time)"
            fi

            # full (memory/io only)
            before_full=$(grep -A3 "^--- ${res}" "${before}" 2>/dev/null | grep '^full' | head -1 | sed 's/.*total=//; s/ .*//')
            after_full=$(grep -A3 "^--- ${res}" "${after}" 2>/dev/null | grep '^full' | head -1 | sed 's/.*total=//; s/ .*//')
            if [[ -n "$before_full" && -n "$after_full" ]]; then
                local delta_full=$(( after_full - before_full ))
                local pct_full
                pct_full=$(awk "BEGIN{printf \"%.2f\", $delta_full / (${DIAG_DURATION} * 1000000) * 100}")
                echo "  full_total 增量: ${delta_full}us (${pct_full}% of wall time)"
            fi
            echo ""
        done
    } > "$output"
}

# ============================================================================
# 模块 7c: Top CPU 进程快照
# ============================================================================
collect_top_cpu_snapshot() {
    local output="${WORK_DIR}/top_cpu_snapshot.txt"
    {
        echo "=== 采集期间 Top CPU 进程 ==="
        echo "采集时间: $(date '+%Y-%m-%d %H:%M:%S')"
        echo ""
        # 获取 CPU 占用 top 15 进程
        ps -eo pid,ppid,user,%cpu,%mem,nlwp,psr,comm --sort=-%cpu 2>/dev/null | head -16
    } > "$output"
}

# ============================================================================
# 模块 8: 系统基线信息
# ============================================================================
collect_baseline() {
    local output="${WORK_DIR}/baseline.txt"
    {
        echo "=== 系统基线信息 ==="
        echo "采集时间: $(date '+%Y-%m-%d %H:%M:%S')"
        echo "主机名: $(hostname)"
        echo ""

        echo "--- 内核 ---"
        uname -a 2>/dev/null
        echo ""

        echo "--- CPU ---"
        lscpu 2>/dev/null || cat /proc/cpuinfo 2>/dev/null | head -30
        echo ""

        echo "--- CPU 频率 ---"
        if [[ -d /sys/devices/system/cpu/cpu0/cpufreq ]]; then
            for cpu_dir in /sys/devices/system/cpu/cpu[0-9]*/cpufreq/; do
                local cpu_id="${cpu_dir%/cpufreq/}"; cpu_id="${cpu_id##*/}"
                local cur_freq scaling_gov
                cur_freq=$(cat "${cpu_dir}/scaling_cur_freq" 2>/dev/null || echo "?")
                scaling_gov=$(cat "${cpu_dir}/scaling_governor" 2>/dev/null || echo "?")
                echo "${cpu_id}: ${cur_freq} kHz, governor=${scaling_gov}"
            done
        else
            echo "cpufreq: 不可用 (可能是固定频率或虚拟化环境)"
        fi
        echo ""

        echo "--- 内存 ---"
        free -h 2>/dev/null
        echo ""

        echo "--- NUMA ---"
        if command -v numactl &>/dev/null; then
            numactl --hardware 2>/dev/null || echo "numactl 执行失败"
        else
            echo "numactl 未安装"
        fi
        echo ""

        echo "--- EC2 实例类型 ---"
        local itype
        # IMDSv2
        local token
        token=$(curl -s --connect-timeout 1 -X PUT "http://169.254.169.254/latest/api/token" \
            -H "X-aws-ec2-metadata-token-ttl-seconds: 10" 2>/dev/null || true)
        if [[ -n "$token" ]]; then
            itype=$(curl -s --connect-timeout 1 -H "X-aws-ec2-metadata-token: ${token}" \
                "http://169.254.169.254/latest/meta-data/instance-type" 2>/dev/null || true)
        fi
        # IMDSv1 fallback
        if [[ -z "$itype" ]]; then
            itype=$(curl -s --connect-timeout 1 "http://169.254.169.254/latest/meta-data/instance-type" 2>/dev/null || true)
        fi
        echo "${itype:-不可用 (非EC2或metadata不可达)}"
        echo ""

        echo "--- 负载 ---"
        uptime 2>/dev/null
        echo ""

        echo "--- 网络连接 ---"
        ss -s 2>/dev/null || true
        echo ""

        echo "--- ENA 驱动 ---"
        if command -v ethtool &>/dev/null; then
            local iface
            iface=$(ip -o link show 2>/dev/null | awk -F: '/ens|eth/{gsub(/ /,"",$2); print $2; exit}')
            if [[ -n "$iface" ]]; then
                ethtool -i "$iface" 2>/dev/null | grep -E 'driver|version' || echo "不可用"
            else
                echo "未检测到 ENA 接口"
            fi
        else
            echo "ethtool 未安装"
        fi
    } > "$output"
}

# ============================================================================
# 模块 9: ENA 网络指标快照
# ============================================================================
collect_ena_snapshot() {
    local output="${WORK_DIR}/ena_snapshot.txt"

    if ! command -v ethtool &>/dev/null; then
        echo "ENA: ethtool 未安装" > "$output"
        return
    fi

    local iface
    iface=$(ip -o link show 2>/dev/null | awk -F: '/ens|eth/{gsub(/ /,"",$2); print $2; exit}')
    if [[ -z "$iface" ]]; then
        echo "ENA: 未检测到网络接口" > "$output"
        return
    fi

    {
        echo "=== ENA 网络指标 (接口: ${iface}) ==="
        ethtool -S "$iface" 2>/dev/null | grep -iE 'allowance|srd' || echo "无 ENA Allowance 指标"
    } > "$output"
}

# ============================================================================
# 探针开销统计
# ============================================================================

# 读取进程 CPU 时间 (utime+stime, 秒)
# 参数: PID
# 输出: CPU 秒数 (浮点)
_get_proc_cpu_seconds() {
    local pid="$1"
    if [[ -z "$pid" ]] || ! [[ -r "/proc/$pid/stat" ]]; then
        echo "0"
        return
    fi
    # /proc/PID/stat fields: 14=utime, 15=stime (in clock ticks)
    local ticks
    ticks=$(awk '{print $14 + $15}' "/proc/$pid/stat" 2>/dev/null) || { echo "0"; return; }
    local hz
    hz=$(getconf CLK_TCK 2>/dev/null) || hz=100
    awk "BEGIN {printf \"%.2f\", $ticks / $hz}"
}

# 在停止各采集器之前调用，记录它们的 CPU 耗时
# 注: perf/mpstat/atop 可能已退出，仅 bpftrace 仍存活
collect_probe_overhead() {
    local output="${WORK_DIR}/probe_overhead.txt"
    local total_cpu_sec=0

    {
        echo "=== 诊断探针开销 ==="
        echo ""

        # --- 仍存活的进程: 从 /proc/PID/stat 读取 ---
        echo "--- 采集器进程 CPU 耗时 ---"
        printf "%-16s %10s %10s  %s\n" "探针" "CPU秒" "占总CPU%" "来源"

        # bpftrace (仍在运行)
        local bt_cpu="0"
        if [[ -n "$BPFTRACE_PID" ]] && [[ -r "/proc/$BPFTRACE_PID/stat" ]]; then
            bt_cpu=$(_get_proc_cpu_seconds "$BPFTRACE_PID")
        fi
        local bt_pct
        bt_pct=$(awk "BEGIN {printf \"%.1f\", $bt_cpu / ($NUM_CPUS * $DIAG_DURATION) * 100}")
        printf "%-16s %9ss %9s%%  /proc/stat\n" "bpftrace" "$bt_cpu" "$bt_pct"
        total_cpu_sec=$(awk "BEGIN {printf \"%.2f\", $total_cpu_sec + $bt_cpu}")

        # perf/mpstat/atop — 已退出，从 /proc/PID/stat 尝试读取 (若仍可用)
        # 否则标记为 N/A (这些工具开销通常 <0.5%)
        local probes=(
            "perf-cs:${PERF_PID}"
            "perf-ipc:${PERF_IPC_PID}"
            "mpstat:${MPSTAT_PID}"
            "atop:${ATOP_PID}"
        )
        for entry in "${probes[@]}"; do
            local name="${entry%%:*}"
            local pid="${entry##*:}"
            local cpu_sec="0"
            local source="已退出(开销极小)"
            if [[ -n "$pid" ]] && [[ -r "/proc/$pid/stat" ]]; then
                cpu_sec=$(_get_proc_cpu_seconds "$pid")
                source="/proc/stat"
            fi
            local pct
            pct=$(awk "BEGIN {printf \"%.1f\", $cpu_sec / ($NUM_CPUS * $DIAG_DURATION) * 100}")
            printf "%-16s %9ss %9s%%  %s\n" "$name" "$cpu_sec" "$pct" "$source"
            total_cpu_sec=$(awk "BEGIN {printf \"%.2f\", $total_cpu_sec + $cpu_sec}")
        done

        # --- /proc/stat 采样器 ---
        printf "%-16s %9ss %9s%%  纯读 /proc/stat\n" "procstat采样" "~0" "~0"

        echo ""
        local total_avail
        total_avail=$(( NUM_CPUS * DIAG_DURATION ))
        local total_pct
        total_pct=$(awk "BEGIN {printf \"%.1f\", $total_cpu_sec / $total_avail * 100}")
        echo "合计: ~${total_cpu_sec}s CPU / ${total_avail}s 可用 (${NUM_CPUS}核×${DIAG_DURATION}s) = 探针总开销 ~${total_pct}%"

    } > "$output"
}


# ============================================================================
# 主流程
# ============================================================================
main() {
    preflight_check
    auto_detect_procs

    echo "================================================================================"
    echo " CPU 性能诊断工具"
    echo " 采集时长: ${DIAG_DURATION}s | 目标进程: ${TARGET_PROCS:-<auto>} | CPU: ${NUM_CPUS} 核"
    echo "================================================================================"
    echo ""

    # --- Phase 1: 采集前快照 ---
    log "Phase 1/4: 采集基线和前置快照..."
    collect_baseline
    collect_ena_snapshot
    [[ -n "$TARGET_PROCS" ]] && collect_proc_info "before"
    collect_softirq "before"
    collect_psi "before"

    # --- Phase 2: 启动并行采集器 ---
    log "Phase 2/4: 启动并行采集 (${DIAG_DURATION}s)..."
    start_procstat_sampler
    start_perf_stat
    start_bpftrace
    start_mpstat
    start_atop

    # --- Phase 3: 等待采集完成 ---
    log "Phase 3/4: 采集中..."

    # 等待定时采集器完成 (perf/mpstat/atop 各自 sleep DIAG_DURATION 后自行退出)
    log "等待 perf stat 完成..."
    [[ -n "$PERF_PID" ]] && wait "$PERF_PID" 2>/dev/null || true
    [[ -n "$PERF_IPC_PID" ]] && wait "$PERF_IPC_PID" 2>/dev/null || true
    log "等待 mpstat 完成..."
    [[ -n "$MPSTAT_PID" ]] && wait "$MPSTAT_PID" 2>/dev/null || true
    [[ -n "$ATOP_PID" ]] && wait "$ATOP_PID" 2>/dev/null || true

    # 在停止 bpftrace 之前，采集探针开销 (bpftrace 仍在运行)
    collect_probe_overhead

    # 停止 bpftrace (需要 SIGINT 触发 END 块)
    stop_bpftrace
    BPFTRACE_PID=""

    # 停止 /proc/stat 采样
    stop_procstat_sampler

    # 清理已完成的 PID
    PERF_PID=""
    PERF_IPC_PID=""
    MPSTAT_PID=""
    ATOP_PID=""

    # --- Phase 4: 采集后快照 + 计算增量 ---
    log "Phase 4/4: 采集后置快照..."
    [[ -n "$TARGET_PROCS" ]] && collect_proc_info "after"
    collect_softirq "after"
    collect_psi "after"
    collect_top_cpu_snapshot
    compute_proc_delta
    compute_softirq_delta
    compute_psi_delta

    echo ""
    echo "================================================================================"
    echo " 采集完成!"
    echo " 数据目录: ${WORK_DIR}"
    echo "================================================================================"
    echo ""
    echo "采集文件列表:"
    ls -lhS "$WORK_DIR"/ 2>/dev/null | tail -n +2
}

main "$@"
