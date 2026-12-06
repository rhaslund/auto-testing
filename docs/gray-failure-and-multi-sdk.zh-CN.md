# RustFS Linux 块层灰故障（Gray Failure / Fsyncgate）混沌验证与多语言官方 AWS SDK 兼容性矩阵指南

本文档说明 RustFS **Linux 内核块设备层灰故障与 Fsyncgate 混沌验证套件**（`scripts/gray_failure_storage_chaos.py`、`rustfs-gray-failure-test.sh`）以及**多语言官方未修改 AWS SDK 兼容性矩阵**（`scripts/multi_sdk_compat_runner.py`）的架构设计、契约判据与 CLI 操作指南。

---

## 1. 为什么 `chmod 000` 不足以验证真实存储引擎可靠性？

传统文件级故障注入（如对磁盘目录执行 `chmod 000` 或直接删除目录）仅在 VFS 路径解析阶段立即返回干净的 `EACCES`/`ENOENT` 错误，内核线程不会阻塞，也不会触发页缓存脏页回写失败。而在真实生产集群中，濒临失效的 NVMe / SAS 磁盘通常表现为**灰故障（Gray Failure）**：

1. **高尾延迟抖动（Slow Disk）**：单盘读写耗时从亚毫秒飙升至数百毫秒，若纠删码（EC）法定人数读写未隔离慢盘，单块慢盘将拖垮整个 EC Set 的 P99 延迟。
2. **严重 I/O 挂起与线程饥饿（Hung Drive / `D`-State）**：故障盘挂起 I/O 达 10 秒以上，若阻塞式磁盘系统调用耗尽 Tokio `spawn_blocking` 线程池，会导致整个节点的健康检查与控制面雪崩假死。
3. **Fsyncgate 间歇性刷盘 `EIO` / 丢写**：写操作进入内核页缓存后，在 `fsync` 落盘阶段间歇性返回 `EIO` 或控制器断电丢弃未刷写块，极易引发撕裂写入（Torn `xl.meta`）或已确认写入丢失。
4. **底层块静默位翻转（Silent Bitrot）**：底层介质扇区发生静默字节损坏而文件系统无感知，若读取链路缺少每块 HighwayHash 完整性校验，损坏字节将直接污染客户端响应。

---

## 2. Linux Device-Mapper 块层灰故障驱动（`DmBlockFaultDriver`）

`scripts/gray_failure_storage_chaos.py` 基于 Linux 内核原生 `losetup` + `dmsetup`（`linear`、`dm-delay`、`dm-flakey`）与真实 XFS/ext4 文件系统构建可插拔块层故障驱动：

### 2.1 在线原子扇区表热切换（无需卸载 XFS）
驱动为每块测试盘（支持 `4..16` 盘单 EC Set 拓扑）创建稀疏镜像文件、绑定 `/dev/loopN`、建立 `/dev/mapper/rustfs-gray-<n>` `linear` 映射并格式化挂载 XFS。注入故障时无需 `umount`，直接执行原子切换：
- **正常态（`linear`）**：`0 <sectors> linear /dev/loopN 0`
- **慢盘/挂起态（`dm-delay`）**：`0 <sectors> delay /dev/loopN 0 <read_ms> /dev/loopN 0 <write_ms>`
- **间歇写失败（`dm-flakey`）**：`0 <sectors> flakey /dev/loopN 0 <up_s> <down_s> 1 error_writes`（支持 `error_writes`、`drop_writes` 与 `corrupt_bio_byte`）
- **切换协议**：`dmsetup suspend` -> `dmsetup load` -> `dmsetup resume`（从挂起态恢复至 `linear` 时自动启用 `dmsetup suspend --noflush`，防止在等待慢盘队列排空时卡死；且 `resume` 位于 `finally` 块中，即使 `load` 失败也保证解冻）。

### 2.2 三重防卡死护栏与无特权闭锁门禁（Fail-Closed）
- **预置独立进程看门狗**：挂载完成后立即通过 `systemd-run --on-active=<timeout>s`（无 systemd 容器环境自动降级为独立会话后台计时器）预埋 `restore-linear-watchdog.sh`，即使主测试进程被 `SIGKILL`，到期后仍会自动将所有 Device-Mapper 设备切回 `linear`。
- **严格逆序清理（Reverse-Order Teardown）**：退出或异常中断时，先停止测试服务并强制将全部 `dm` 目标恢复为 `linear`（确保 XFS 日志刷盘永不卡在故障目标上），再按创建逆序依次执行 `umount` -> `dmsetup remove --retry` -> `losetup -d`。
- **闭锁能力门禁（`BLOCKED_CAPABILITY`）**：在非 Linux 内核、非 `root`（`euid != 0`）或缺失 `losetup`/`dmsetup`/`mkfs.xfs` 的环境中运行时，**绝不伪造 `PASS`**，而是输出结构化 `BLOCKED_CAPABILITY` JSON 报告并以退出码 `2` 闭锁退出。

### 2.3 四大灰故障混沌用例（`GRAY-101` .. `GRAY-104`）

| 用例 ID | 故障模型 | 核心负载与观测指标 | 通过判据 |
| --- | --- | --- | --- |
| `GRAY-101` | 单盘 `dm-delay` `800ms` 读写延迟 | 16 并发工作线程持续 S3 `PUT`/`GET` + SHA-256 校验，对比基线与故障期 P50/P99 及吞吐 | **零 `5xx` 错误**、**零读取损坏**、故障期 P99 延迟受限于 SLA 阈值内（单慢盘不拖垮法定人数读写） |
| `GRAY-102` | 单盘 `dm-delay` `10,000ms` 严重挂起 | 并发 S3 读写同时高频探测 `/health/ready` 与 `/proc/<pid>/task` 线程数；随后切回 `linear` | `/health/ready` 全程保持 `200` 且延迟受控、Tokio 线程池数量有界无爆炸、恢复 `linear` 后读写立即恢复低延迟 |
| `GRAY-103` | `1..K` 盘 `dm-flakey`（`up 2s / down 3s error_writes`） | 并发混合 `PutObject`、`DeleteObject`、`CompleteMultipartUpload` -> 恢复 `linear` -> 触发 Admin v3 深度 Heal（`scanMode=2`） | **100% 已确认（HTTP 200）写入零丢失且 SHA-256 一致**、已删除对象不复活、磁盘零撕裂 `xl.meta` / 零残留 `xl.meta.bkp`、所有盘物理分片完全收敛 |
| `GRAY-104` | 绕过 VFS 直接翻转底层 Loop 镜像分片字节 + 驱逐内核页缓存（`POSIX_FADV_DONTNEED` / `drop_caches`） | 在线 S3 `GET` 验证读取重构 -> 触发 Admin v3 深度 Heal（`scanMode=2, updateParity=true`）修复磁盘分片 | 在线 `GET` 通过 HighwayHash 识别静默位翻转并透明重构出精确 SHA-256；Heal 完成后磁盘物理 `part.1` 恢复至故障前完全一致的 SHA-256 |

---

## 3. 多语言官方未修改 AWS SDK 兼容性矩阵

### 3.1 为什么单靠 `aws-cli` 远远不够？
新版多语言官方 AWS SDK 在协议细节上存在显著差异，尤其是默认开启的 **Flexible Checksums**：
- `boto3 >= 1.36`、`aws-sdk-rust`、`aws-sdk-go-v2` 与 `aws-sdk-java-v2` 默认发送 `Content-Encoding: aws-chunked`、`x-amz-content-sha256: STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER` 与尾随 `x-amz-checksum-crc32` 签名帧，并在读取时附带 `x-amz-checksum-mode: ENABLED`；
- `DeleteObjects` 在现代 SDK 中优先携带 `x-amz-checksum-crc32` 而非传统的 `Content-MD5`；
- `Range`（`HTTP 206 Partial Content`）响应若错误返回整对象 `x-amz-checksum-crc32`，会直接触发官方 SDK 抛出 `FlexibleChecksumError`；
- 不同语言对包含空格、`+`、UTF-8 多字节字符、`=`、`&` 的对象键（如 `a b+c/üñîçødé=1&2.bin`）具有严格的 URI 规范化与 XML 解码校验。

### 3.2 支持的生态与 10 项生产契约（`SDK-01` .. `SDK-10`）

`scripts/multi_sdk_compat_runner.py` 在隔离工作目录中自动生成可编译的最小原生工程并执行验证：
1. **`python-boto3`**：官方 `boto3` + `botocore`（开启 `request_checksum_calculation="when_supported"` 与 `response_checksum_validation="when_supported"`）。
2. **`rust-aws-sdk`**：生成标准 `Cargo.toml` + `src/main.rs`（官方 `aws-sdk-s3 = "1"` + `aws-config` + `tokio` + `reqwest`），执行 `cargo run`。
3. **`go-aws-sdk-v2`**：生成标准 `go.mod` + `main.go`（官方 `github.com/aws/aws-sdk-go-v2/service/s3` 与 `feature/s3/manager`），执行 `go run .`。
4. **`java-aws-sdk-v2`**：生成标准 Maven `pom.xml` + `S3CompatProbe.java`（官方 `software.amazon.awssdk:s3`），执行 `mvn compile exec:java`。
5. **`rclone`**：在 `0700` 目录内生成权限为 `0600` 的临时 `rclone.conf`（执行结束后立即擦除销毁），通过 `rclone copy/check/lsjson/cat/cleanup/delete/link/purge` 验证全链路互操作。
6. **`python-wire`（内置零依赖协议探针）**：仅使用 Python 3.9+ 标准库手写完整 `STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER` 分块签名帧与 SigV4 协议栈，用于无外部依赖的底层报文回归验证。

所有生态统一执行相同的 **10 项 RustFS 生产契约**：
- **`SDK-01`**：桶生命周期（`CreateBucket`、`HeadBucket`、`ListBuckets`、`DeleteBucket`）。
- **`SDK-02`**：默认 Flexible Checksums（`CRC32` + `ChecksumMode=ENABLED`）与特殊字符对象键（`a b+c/üñîçødé=1&2.bin`）往返校验。
- **`SDK-03`**：条件写入（`If-None-Match: *` 首次创建成功、重复创建返回 `412 PreconditionFailed`、`If-Match: <etag>` CAS 原子更新）。
- **`SDK-04`**：分段读取 `Range: bytes=100-499`（验证 `206` 与精确 400 字节切片）。
- **`SDK-05`**：分片上传（`>= 5 MiB` Part 1 + 尾分片 Part 2 + `ListParts` + `CompleteMultipartUpload` + 整对象 SHA-256 校验）。
- **`SDK-06`**：取消分片上传（`AbortMultipartUpload` + `ListMultipartUploads` 零孤儿残留验证）。
- **`SDK-07`**：批量删除 `DeleteObjects`（覆盖 `Quiet=false`/`Quiet=true` 及多版本桶 `DeleteMarker` 验证）。
- **`SDK-08`**：预签名 `PUT` 与预签名 `GET` 跨原生 HTTP 客户端往返校验。
- **`SDK-09`**：RustFS 原生 `SSE-S3`（`AES256`）加密往返与响应头严格校验。
- **`SDK-10`**：RustFS 原生 `SSE-KMS`（`aws:kms`）加密往返与密钥 ID 响应头校验（传入 `--enable-kms` 时启用）。

### 3.3 发布门禁闭锁策略（`--release-gate`）
`--missing-toolchain {fail,skip}` 控制缺失 SDK 工具链时的行为：
- 开发调试模式下默认为 `skip`（显式标记为 `SKIPPED_TOOLCHAIN`）；
- 开启 **`--release-gate`** 时，强制锁定为 **`fail`（`BLOCKED_TOOLCHAIN`，退出码 `1`）**，确保任何发版门禁绝不会因构建机缺少 `cargo`/`go`/`mvn`/`rclone`/`boto3` 而静默放行。

---

## 4. CLI 使用指南

### 4.1 运行 Linux 块层灰故障套件（需 Linux `root` 权限）
```bash
sudo ./rustfs-gray-failure-test.sh \
  --rustfs-bin /path/to/rustfs \
  --drives 4 \
  --cases all \
  --results-dir /tmp/rustfs-gray-report
```
也可验证 16 盘 EC 拓扑或仅执行环境能力预检：
```bash
sudo ./rustfs-gray-failure-test.sh --rustfs-bin /path/to/rustfs --drives 16 --cases GRAY-101,GRAY-103 --results-dir /tmp/rustfs-gray-16d
./rustfs-gray-failure-test.sh --preflight-only --results-dir /tmp/rustfs-gray-preflight
```
执行完成后，输出目录生成 `gray-failure-verdict.json` 与 `gray-failure-report.md`。

### 4.2 运行多语言官方 AWS SDK 兼容性矩阵
发布门禁全量验证（含 KMS）：
```bash
python3 -B scripts/multi_sdk_compat_runner.py \
  --endpoint https://127.0.0.1:9000 \
  --access-key "${RUSTFS_ACCESS_KEY}" \
  --secret-key "${RUSTFS_SECRET_KEY}" \
  --tls-ca-bundle /path/to/ca.crt \
  --enable-kms \
  --release-gate \
  --output-dir /tmp/rustfs-multi-sdk-report
```
仅生成 5 大语言原生工程模板以供离线编译缓存或代码审计：
```bash
python3 -B scripts/multi_sdk_compat_runner.py --generate-only /tmp/rustfs-sdk-harnesses
```
执行完成后，输出目录生成脱敏的 `multi-sdk-verdict.json` 与 `multi-sdk-report.md`。

### 4.3 运行离线语法检查与单元测试（零外部依赖，<10s）
```bash
bash -n rustfs-gray-failure-test.sh
shellcheck rustfs-gray-failure-test.sh
python3 -B -W error -m unittest -v test_gray_failure_storage_chaos.py test_multi_sdk_compat_runner.py
```
