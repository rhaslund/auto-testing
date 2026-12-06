# RustFS 发版前 72 小时稳定性浸泡（Soak）与性能基线门禁操作手册

本指南面向发版负责人与存储可靠性工程师，说明如何在正式切出生产版本（Release Tag）前，在**独立发版测试环境 / 跳板机（Jumpbox）**上执行 **零 GitHub Actions 分钟数消耗**的 `warp` 性能回归对比与 **72 小时混合负载耐久性、空间回收及资源泄漏验收**。

---

## 1. 设计原则与整体架构

- **100% 脱离 GitHub Actions**：72 小时长稳浸泡与大规模压测不应占用托管 CI Runner，也不会受 Runner 6 小时强杀限制影响。整套工具直接运行在压测跳板机（支持 `systemd-run --user`、`nohup` 或前台交互模式）。
- **零第三方 Python 强依赖（开箱即用）**：所有脚本兼容 **Python 3.9+**，默认采用纯标准库实现的 `AWS4-HMAC-SHA256`（SigV4）多线程连接池客户端；若宿主机已安装 `boto3`，也可通过 `--s3-backend boto3` 或 `--s3-backend auto` 切换。
- **断点可续跑（Crash-Resumable）**：实时维护地面真值账本 `soak-checkpoint.json`（记录所有存活对象的 `size`、`sha256`、`etag`、`version_id`、`seed` 及累计计数）。若跳板机维护重启，加 `--resume` 即可无缝续跑并抽检存量对象完整性。

### 核心组件清单

| 组件路径 | 职责说明 |
|---|---|
| `scripts/release_gate/run-pre-release-soak.sh` | 一键式发版门禁启动器（支持 `foreground` / `nohup` / `systemd`、`--smoke-minutes 5` 飞行前预检、`--status` 实时巡检、`--stop` 优雅停机） |
| `scripts/release_gate/soak_runner.py` | 72 小时多线程混合 S3 负载、数据逐比特校验、周期性磁盘空间回收波次、可选受控混沌注入与每节点 `/proc` 遥测采集及 7 项硬门禁裁决引擎 |
| `scripts/release_gate/perf_baseline_gate.py` | 解析并对比两份 `rustfs_performance_testing.sh` 结果目录（`summary.tsv`、`rounds.tsv`、`*.s3.json`），拦截吞吐下跌、P99 尾延迟恶化与清理残留错误 |

---

## 2. 7 大硬性发版签字门禁（Release Sign-Off Gates）

`soak_runner.py` 结束时生成 `soak-verdict.json` 与 `soak-report.md`，**必须 7 项全部 `PASS` 才会返回退出码 `0`**：

1. **`data_integrity`（零静默数据损坏）**：
   - `get_verify` 全量校验对象字节长度与精确 `SHA-256`；`range_get_verify` 随机字节区间读取并与确定性种子切片逐字节比对。
   - **任意 1 比特翻转或长度不符**立即记录 `P0_DATA_CORRUPTION` 并触发门禁失败。
2. **`availability_error_rate`（S3 可用性与批删契约）**：
   - 非故障窗口期 S3 异常错误率 `<= 0.001`（0.1%，可配置 `--max-error-rate`），且 `DeleteObjects` XML 响应中逐对象 `<Error>` 条目数为 `0`。
3. **`no_unexpected_restarts`（零非预期进程重启 / OOM）**：
   - 持续追踪各存储节点 `rustfs` 的 `(pid, starttime_ticks)`、`systemctl show -p NRestarts,Result` 与内核 `dmesg` OOM 记录。除受控混沌计划内的节点重启外，任何非预期 PID 变化或 OOM 均判 `FAIL`。
4. **`rss_memory_stability`（物理内存缓存平台期 vs 单调泄漏区分）**：
   - 剔除预热期（默认 `--warmup-minutes 30`）后，对每节点 `VmRSS` 计算**普通最小二乘（OLS）线性回归斜率（`MiB/h`）与拟合优度 $R^2$**：
   - 要求稳态斜率 `<= 2.0 MiB/h`（`--max-rss-slope-mib-per-hr`）且稳态峰值涨幅 `<= 25%`（`--max-rss-growth-pct`），既允许合理的页缓存/分配器稳定波动，又能精准捕获缓慢单调内存泄漏。
5. **`fd_stability`（文件描述符泄漏防护）**：
   - 稳态 `/proc/<pid>/fd` 增长斜率 `<= 1.0 FD/h`（`--max-fd-slope-per-hr`），且峰值 FD 占用率 `< 80%` 软限制。
6. **`zero_orphan_accumulation`（零临时文件与事务备份残留）**：
   - 结束时刻扫描各节点 `--data-glob`（默认 `/data/rustfs*`）：要求超过 `--stale-tmp-age-secs`（默认 1800s）的 `.rustfs.sys/tmp` 孤儿分片文件数与字节数为 `0`，陈旧 `xl.meta.bkp` 与 `rustfs_inline_rb*` 残留数为 `0`。
7. **`disk_space_reclamation`（物理磁盘空间回收闭环）**：
   - 每隔 `--reclaim-wave-hours`（默认 6 小时）暂缓写入，写入一批专用波次对象并测量集群物理已用空间增量，随后 100% 批量删除并在 `--reclaim-grace-secs` 窗口内验证物理磁盘已用字节至少回收 **`>= 85%`**（`--min-reclaim-ratio 0.85`），专门捕获“已 unlink 但被泄漏 FD 占住空间”、孤儿分片泄漏与墓碑膨胀。

---

## 3. 标准发版验收全流程（Step-by-Step Runbook）

### Step 1：跳板机环境与免密巡检准备

1. 确保跳板机到各存储节点（如 `rustfs-node1..4`）已配置 SSH 免密登录（用于每 60 秒只读采集 `/proc` 与 `.rustfs.sys/tmp` 状态）：
   ```bash
   for n in rustfs-node1 rustfs-node2 rustfs-node3 rustfs-node4; do
     ssh -o BatchMode=yes "$n" 'hostname && pgrep -a rustfs'
   done
   ```
2. 通过环境变量注入 S3 凭据（**严禁把密钥写在命令行参数中**，避免被 `ps aux` 暴露）：
   ```bash
   export RUSTFS_ACCESS_KEY="your-access-key"
   export RUSTFS_SECRET_KEY="your-secret-key"
   ```

---

### Step 2：5 分钟飞行前冒烟预检（Preflight Smoke）

在正式投入 72 小时之前，务必先跑一次 **5 分钟冒烟预检**，确认端点连通性、>1,000 键分页列举、多段分片上传/中止、SSH 节点遥测采集及空间回收波次全部链路畅通：

```bash
./scripts/release_gate/run-pre-release-soak.sh \
  --mode foreground \
  --smoke-minutes 5 \
  --endpoints "http://rustfs-node1:9000,http://rustfs-node2:9000,http://rustfs-node3:9000,http://rustfs-node4:9000" \
  --nodes "rustfs-node1,rustfs-node2,rustfs-node3,rustfs-node4" \
  --data-glob '/data/rustfs*' \
  --enable-worm \
  --output-dir /var/tmp/rustfs-preflight-smoke
```

检查输出目录中的 `/var/tmp/rustfs-preflight-smoke/soak-report.md` 显示 **PASS** 后，即可启动正式 72 小时验收。

---

### Step 3：`warp` 性能基线回归门禁对比

分别针对上一正式版（Baseline）与待发布候选版（Candidate）执行 `rustfs_performance_testing.sh` 后，运行性能回归门禁（可独立运行，也可在 Step 4 启动器中通过 `--perf-baseline` / `--perf-candidate` 一步串联）：

```bash
python3 scripts/release_gate/perf_baseline_gate.py \
  --baseline-dir /data/bench/warp-v1.0.0-baseline \
  --candidate-dir /data/bench/warp-v1.1.0-rc1 \
  --output-dir /data/release-gate/v1.1.0-rc1 \
  --max-throughput-drop-pct 10 \
  --max-p99-increase-pct 20
```

- 产物：`perf-gate-verdict.json` 与 `perf-gate-report.md`（包含每个 `(method, object_size)` 的 `obj/s`、`MiB/s`、`P50`、`P99`、`Worst` 对比及 `.s3.json` 清理回执校验）。
- 任一轮次吞吐下降超过 `10%`、P99 延迟上涨超过 `20%` 或出现 `cleanup_had_errors=true`，脚本立即以退出码 `1` 阻断发版。

---

### Step 4：后台守护启动正式 72 小时浸泡测试

推荐使用 `--mode systemd`（Linux `systemd-run --user` 守护）或 `--mode nohup` 一键脱离终端运行，避免 SSH 会话断开中断测试：

```bash
./scripts/release_gate/run-pre-release-soak.sh \
  --mode nohup \
  --duration-hours 72 \
  --concurrency 24 \
  --endpoints "http://rustfs-node1:9000,http://rustfs-node2:9000,http://rustfs-node3:9000,http://rustfs-node4:9000" \
  --nodes "rustfs-node1,rustfs-node2,rustfs-node3,rustfs-node4" \
  --data-glob '/data/rustfs*' \
  --enable-worm \
  --perf-baseline /data/bench/warp-v1.0.0-baseline \
  --perf-candidate /data/bench/warp-v1.1.0-rc1 \
  --output-dir /data/release-gate/v1.1.0-rc1-72h
```

> **可选受控混沌模式（`--enable-chaos`）**：若在专用容灾测试集群上验证滚动重启与瞬时坏盘恢复能力，可追加 `--enable-chaos --chaos-interval-hours 6 --heal-cmd 'mc admin heal local --recursive'`。运行器会自动将计划内单节点重启窗口登记到账本，既验证故障期间零数据损坏，又不会误报非预期重启。

---

### Step 5：72 小时运行期间实时巡检与中断续跑

随时查看当前运行进度、各节点最新内存/FD/孤儿文件指标及已完成回收波次：

```bash
# 查看结构化实时状态面板
./scripts/release_gate/run-pre-release-soak.sh --status /data/release-gate/v1.1.0-rc1-72h

# 实时跟踪控制台日志
tail -f /data/release-gate/v1.1.0-rc1-72h/soak-console.log
```

若跳板机需临时维护停机，可优雅刷盘停止并在恢复后继续剩余时长：

```bash
# 发送 SIGTERM 优雅保存 soak-checkpoint.json
./scripts/release_gate/run-pre-release-soak.sh --stop /data/release-gate/v1.1.0-rc1-72h

# 跳板机恢复后原地续跑剩余时长
./scripts/release_gate/run-pre-release-soak.sh \
  --mode nohup \
  --resume \
  --duration-hours 72 \
  --endpoints "http://rustfs-node1:9000,http://rustfs-node2:9000,http://rustfs-node3:9000,http://rustfs-node4:9000" \
  --nodes "rustfs-node1,rustfs-node2,rustfs-node3,rustfs-node4" \
  --output-dir /data/release-gate/v1.1.0-rc1-72h
```

---

### Step 6：最终发版签字放行与异常排查指南

72 小时结束后，核查输出目录 `/data/release-gate/v1.1.0-rc1-72h/` 下的核心签署证据并归档保存：

| 证据文件 | 签字核查要点 |
|---|---|
| `release-gate-summary.json` / `.md` | 统一门禁总结果必须为 `PASS`（同时涵盖 `perf_gate_verdict: PASS` 与 `soak_verdict: PASS`） |
| `soak-verdict.json` / `soak-report.md` | 7 项硬门禁全部 `PASS`，`integrity_violation_count == 0` |
| `perf-gate-verdict.json` / `perf-gate-report.md` | 所有 `(method, size)` 无超阈值回归、无 `.s3.json` 清理残留 |
| `telemetry.jsonl` | 72 小时完整逐分钟节点监控原始时间序列，可供绘制 RSS/FD 曲线留档 |

#### 常见门禁阻断根因速查

- **`data_integrity: FAIL`（最高优 P0 阻断）**：立即查看 `soak-verdict.json` 中的 `integrity_violations`（含桶名、键名、版本号、区间偏移、期望与实际 `SHA-256`、响应节点端点），保留对应存储节点的驱动器原盘与日志，严禁发版。
- **`rss_memory_stability: FAIL`（OLS 斜率 > 2.0 MiB/h 且 $R^2$ 较高）**：说明稳态后存在随时间线性增长的真实内存泄漏（如连接上下文、锁表条目或分片缓冲未释放），结合 `jeprof` / `heaptrack` 采样定位增长调用栈。
- **`disk_space_reclamation: FAIL`（回收率 < 85%）或 `zero_orphan_accumulation: FAIL`**：在对应节点执行 `lsof +L1` 检查是否存在已删除但仍被 `rustfs` 进程打开的文件句柄（`deleted` 状态 FD），并检查 `/data/rustfs*/.rustfs.sys/tmp` 中未清理的中止分片或超时上传残留。
