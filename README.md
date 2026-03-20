# eBPF CPU Diagnostics

按需手动触发的 K8s 节点 CPU 性能诊断工具。基于 eBPF/bpftrace + PMU + /proc 采集多维度 CPU 性能数据，帮助快速定位生产环境中的 CPU 异常问题。

## 采集内容

| 维度 | 数据源 | 采集文件 |
|------|--------|----------|
| Per-CPU 每秒时序 | /proc/stat | `procstat_timeseries.txt` |
| PMU 硬件计数器 | perf stat | `perf_stat.txt`, `perf_stat_ipc.txt` |
| 调用栈 + 核间迁移 | bpftrace (eBPF) | `bpftrace_output.txt` |
| Per-CPU 利用率 | mpstat | `mpstat.txt` |
| 系统性能快照 | atop | `atop.txt` |
| 进程 CPU/cgroup/限流 | /proc + cgroup v2 | `proc_info_{before,after}.txt`, `proc_delta.txt` |
| softirq 增量 | /proc/softirqs | `softirq_{before,after}.txt`, `softirq_delta.txt` |
| PSI 压力指标 | /proc/pressure | `psi_{before,after}.txt`, `psi_delta.txt` |
| Top CPU 进程 | ps | `top_cpu_snapshot.txt` |
| 系统基线 | 多源 | `baseline.txt` |
| ENA 网络指标 | ethtool | `ena_snapshot.txt` |
| 探针开销 | /proc/PID/stat | `probe_overhead.txt` |

## 目标平台

- Rocky Linux 9.3 / 9.5
- AWS EC2 实例（Graviton ARM64 和 x86_64）
- 内核版本 >= 5.14

## 用法

```bash
# 默认 30 秒采集，自动检测 top CPU 进程
sudo ./ebpf-cpu-diagnostics.sh

# 指定采集时长和目标进程
sudo ./ebpf-cpu-diagnostics.sh -d 60 -p "valkey-server predixy"

# 查看帮助
sudo ./ebpf-cpu-diagnostics.sh -h
```

采集完成后输出数据目录路径，所有原始数据文件保存在 `/tmp/cpu_diag_<timestamp>_XXXXXX/` 下。

## 参数

| 参数 | 默认值 | 说明 |
|------|--------|------|
| `-d` | 30 | 采集时长 (秒) |
| `-p` | 自动检测 | 目标进程名，空格分隔 |
| `-f` | 99 | bpftrace 采样频率 (Hz) |

## 依赖

| 依赖 | 类型 | 说明 |
|------|------|------|
| bpftrace | 必需 | eBPF 堆栈采样 + 核间迁移追踪 |
| perf | 必需 | PMU 硬件性能计数器 |
| sysstat (mpstat) | 必需 | Per-CPU 利用率分解 |
| atop | 可选 | 系统级性能快照 |
| ethtool | 可选 | ENA 网络指标 |

## 测试

需要 [bats-core](https://github.com/bats-core/bats-core) 和 Bash 4+：

```bash
# Linux
bats tests/

# macOS (需要 Homebrew bash)
PATH="/opt/homebrew/bin:$PATH" bats tests/
```

## License

MIT
