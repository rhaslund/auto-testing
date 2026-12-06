# RustFS 生产高可用（HA）零停机滚动升级、中途崩溃恢复与在线降级回滚操作手册

本手册面向存储发版负责人、SRE 与内核研发工程师，定义 RustFS 分布式纠删码集群在发版上线与紧急回退场景下的**零停机滚动升级（Rolling Mixed-Version Upgrade）**、**50/50 混合版本跨节点协议兼容**、**升级中途 `SIGKILL` 崩溃自愈**及**在线逆向滚动降级回滚（Live Rolling Downgrade Rollback）**验收标准与标准操作流程（SOP）。

---

## 1. 架构目标与核心防线

传统的停机原地全量升级（`upgrade_in_place`）只能证明“新版本能读取旧版本落盘数据”，无法覆盖生产多节点集群最致命的四类高危故障：

1. **50/50 混合版本窗口协议撕裂**：逐台滚动重启期间，`N1, N2` 运行 `NEW` 而 `N3, N4` 仍运行 `OLD`。若节点间 `PeerDisk` 纠删分片读写、`RemoteLocker` 分布式锁（`If-Match` CAS）或跨节点 `MultipartUpload`（旧节点发起分片、新节点合并完成）存在 gRPC/HTTP 线协议不兼容，将在升级窗口直接引发客户端 `5xx` 雪崩。
2. **滚动重启流量抖动与尾延迟尖峰**：单节点排空或重启瞬间，存活的 3/4 节点法定人数（Quorum）必须零 `5xx`、零静默损坏持续承接读写流量。
3. **升级中途进程强杀（`SIGKILL`）导致元数据半写损坏**：如宿主机 OOM、电源闪断或 `systemd` 超时强杀发生在 `N3` 升级启动与集群重平衡期间，重启后必须保持 100% 字节级一致。
4. **线上紧急回滚（`NEW -> OLD`）静默丢数或腐败**：升级至 `100% NEW` 并承接生产新写入后，一旦发现严重性能退化需回退到 `OLD` 二进制，逆向滚动降级必须保证 **`OLD` 历史数据与 `NEW` 期间新写入数据 100% 字节级可读**（除非该大版本显式声明了不兼容磁盘格式变更，此时 `OLD` 进程必须 **Fail-Closed 干净拒绝启动**，严禁静默损坏磁盘分片）。

### 核心组件一览

| 组件路径 | 角色说明 |
| --- | --- |
| `scripts/rolling_upgrade_rollback.py` | 零第三方依赖（Python 3.9+ 标准库内置 `SigV4` 客户端，`boto3` 可选）高可用滚动升级、中途 `SIGKILL` 注入、持续后台流量探针与逆向降级回滚验证引擎；同时支持 **SSH Systemd 物理/VM 集群** 与 **本地双二进制 4 节点多进程集群** |
| `rustfs-upgrade-test.sh` | 升级兼容性主套件，新增 `--mode {in-place,rolling-ha,rolling-ha-with-rollback}` 与 `--with-rollback`，并扩展基础黄金种子覆盖 WORM 合规锁（`UPG-111`）及桶策略/标签/ILM/配额（`UPG-304`） |
| `scripts/upgrade_evidence.py` | 敏感凭据脱敏归档与 `rolling-upgrade-verdict.json` 结构化门禁校验器（`check-rolling-verdict`） |
| `test_rolling_upgrade_rollback.py` | 内置 4 节点多版本 HTTP/S3/Admin-v3 内存集群模拟器的全链路与变异故障注入单元测试套件 |

---

## 2. 用例矩阵与结构化故障码

### 2.1 新增高可用与控制面用例清单

| 用例 ID | 适用拓扑 / 模式 | 验证断言说明 |
| --- | --- | --- |
| `UPG-111` | 全拓扑（默认开启） | WORM 对象锁（`COMPLIANCE` 合规期、`GOVERNANCE` 治理期、`LegalHold=ON` 法律保留）升级后元数据不丢失，且带/不带 `x-amz-bypass-governance-retention` 的版本删除严格拦截（`403 AccessDenied`） |
| `UPG-304` | 全拓扑（默认开启） | 桶控制面状态跨升级持久化：Bucket Policy JSON、Bucket Tagging、Object Tagging、Lifecycle/ILM 过期规则与 Admin v3 硬配额（Quota）精确一致 |
| `UPG-501` | `multi-multi` (`rolling-ha*`) | 逐节点滚动升级 `N1 -> N2` 进入 **50/50 混合版本集群**，持续后台 HA 探针验证 `zero_downtime_availability_pct = 100%`、零 HTTP `5xx`、并记录 P50/P95/P99 延迟 |
| `UPG-502` | `multi-multi` (`rolling-ha*`) | 锁定 50/50 `OLD + NEW` 混合状态下验证：(1) `OLD` 发起并上传 Part 1 的未完成分片 `inflight_mpu_old` 在 `NEW`(`N1`) 上传 Part 2 并 `CompleteMultipartUpload`，随后从 `OLD`(`N3`) 全量校验 `SHA-256`；(2) `NEW`(`N1`) 发起分片并由 `OLD`(`N4`) 完成校验；(3) `NEW`(`N2`) 写入对象后立即在 `OLD`(`N3`) 读取并执行 `If-Match` CAS 条件更新（验证 `PeerDisk` + `RemoteLocker` 跨版本线协议兼容） |
| `UPG-503` | `multi-multi` (`rolling-ha*`) | 升级 `N3` 至 `NEW` 期间注入突发 `SIGKILL` (`kill -9`)，验证存活 3/4 节点零中断承接后台流量，`N3` 恢复并升级 `N4` 达成 **`100% NEW`** 后，全量校验所有 `OLD` 种子、混合窗口对象、WORM 锁、SSE（`SSE-S3`/`SSE-C`/`SSE-KMS`）及桶控制面状态 |
| `UPG-504` | `multi-multi` (`--with-rollback` / `rolling-ha-with-rollback`) | 在 `100% NEW` 写入全新世代数据（标准、多版本+DeleteMarker、分片、在途分片、WORM、SSE），保持后台 HA 探针运行，执行 **`N4 -> N3 -> N2 -> N1` 逆向滚动降级回滚**，并在 50/50 回滚中点校验跨版本读写与 `/minio/health/cluster` (`ready: true`) |
| `UPG-505` | `multi-multi` (`--with-rollback` / `rolling-ha-with-rollback`) | 回滚抵达 **`100% OLD`** 后，逐字节校验 **`OLD` 世代 + 混合窗口 + `NEW` 世代** 全部对象的 `SHA-256`、WORM 防删强制力、DeleteMarker 语义、SSE 解密及回滚后全新 `PUT`/`GET`/`CAS`/`DELETE` 闭环 |

### 2.2 关键阻断故障码（Failure Codes）

| 故障码 | 严重级别 | 触发条件与根因指向 |
| --- | --- | --- |
| `P0_ROLLBACK_DATA_CORRUPTION` | P0 阻断发版 | 逆向回滚至 `OLD`（或 50/50 回滚中点）后，`NEW` 世代或 `OLD` 世代对象出现任何 1 字节 `SHA-256` 不匹配、长度截断或 `404` 丢失 |
| `P0_UPGRADE_DATA_CORRUPTION` | P0 阻断发版 | 滚动升级至 `100% NEW`（含 `N3` `SIGKILL` 恢复后）出现对象内容损坏或版本链丢失 |
| `P0_MIXED_VERSION_RPC_INCOMPATIBLE` | P0 阻断发版 | 50/50 混合版本窗口期间跨节点分片合并、`PeerDisk` 读取或 `RemoteLocker` `If-Match` CAS 失败 |
| `P0_WORM_RETENTION_LOST` | P0 阻断发版 | 升级或回滚后 WORM 合规保留策略 / 法律保留丢失，或受保护版本被成功删除 |
| `P0_SSE_PROTECTION_LOST` | P0 阻断发版 | `SSE-S3` / `SSE-KMS` 加密头丢失，或 `SSE-C` 对象在未提供客户密钥/错误密钥时未被拒绝 |
| `P0_CONTROL_PLANE_LOST` | P0 阻断发版 | Bucket Policy、Bucket/Object Tagging、Lifecycle ILM 或 Admin v3 Quota 跨升级/回滚漂移 |
| `P1_HA_PROBER_5XX_SPIKE` | P1 阻断发版 | 节点滚动重启期间后台持续探针观测到非预期 HTTP `5xx` 响应（如法定人数抖动导致的 `503 SlowDown`） |

---

## 3. 四阶段执行流程（State Machine）

```
[100% OLD (N1..N4)]
   │  Phase 1: seed_golden_ha (0B..2MiB, 完成分片, 在途 inflight_mpu_old, 多版本+DeleteMarker, WORM, SSE-S3/C/KMS, Policy/Tag/ILM/Quota)
   ▼
[启动 ContinuousHaProber 后台持续流量探针 (GET+SHA256 / PUT / HEAD / If-Match CAS / DELETE)]
   │  逐台升级 N1 -> N2
   ▼
[50/50 Mixed Upgrade (N1,N2=NEW | N3,N4=OLD)] ──► UPG-501 & UPG-502 (跨版本 MPU 收尾 + 新建跨版本 MPU + 跨节点 CAS)
   │  升级 N3 -> 注入 SIGKILL (kill -9) -> 3/4 存活承接流量 -> 重启 N3 -> 升级 N4
   ▼
[100% NEW (N1..N4)] ────────────────────────────► UPG-503 (全量 SHA-256 + WORM + SSE + 控制面校验)
   │  Phase 4: 写入 NEW 世代全类型数据 + 在途 inflight_mpu_rollback
   │  逆向逐台降级 N4 -> N3 (50/50 回滚中点校验) -> N2 -> N1
   ▼
[100% OLD (N1..N4)] ────────────────────────────► UPG-504 & UPG-505 (OLD+NEW 双世代 100% SHA-256 + 回滚后新 CRUD + 探针 SLA 汇总)
```

---

## 4. 标准操作流程（Runbook）

### 场景一：本地双二进制 4 节点发布门禁（无需 SSH / VM，开发机与跳板机直跑）

编译或下载上一正式版二进制（`rustfs-v1.0.4`）与候选版二进制（`rustfs-v1.0.5-rc1`）后，直接在本机拉起 4 个独立进程（8 块本地纠删盘目录）跑完完整“滚动升级 + `SIGKILL` 强杀 + 在线降级回滚”闭环：

```bash
export RUSTFS_ACCESS_KEY="rustfsadmin"
export RUSTFS_SECRET_KEY="rustfssecret"

python3 scripts/rolling_upgrade_rollback.py \
  --local-old-bin /opt/bins/rustfs-v1.0.4 \
  --local-new-bin /opt/bins/rustfs-v1.0.5-rc1 \
  --drives-per-node 2 \
  --enable-kms \
  --output-dir /var/tmp/rustfs-rolling-gate
```

检查产物：
- `/var/tmp/rustfs-rolling-gate/rolling-upgrade-verdict.json`（`"verdict": "PASS"`）
- `/var/tmp/rustfs-rolling-gate/rolling-upgrade-report.md`

---

### 场景二：多节点 VM / 裸金属集群独立执行滚动升级与回滚验证

针对已部署 `OLD` 版本的 4 节点 `systemd` 集群（如 `vm000..vm003`，对应 S3 端点 `http://rustfs-node1:9000..node4:9000`；若前端挂载了 HAProxy/Nginx VIP 可通过 `--lb-endpoint` 传入）：

```bash
export RUSTFS_ACCESS_KEY="your-admin-access-key"
export RUSTFS_SECRET_KEY="your-admin-secret-key"

python3 scripts/rolling_upgrade_rollback.py \
  --cluster-mode ssh \
  --nodes "vm000,vm001,vm002,vm003" \
  --endpoints "http://rustfs-node1:9000,http://rustfs-node2:9000,http://rustfs-node3:9000,http://rustfs-node4:9000" \
  --ssh-user azureuser \
  --old-deb-url "https://dl.rustfs.com/releases/1.0.4/rustfs_1.0.4_amd64.deb" \
  --new-deb-url "https://dl.rustfs.com/releases/1.0.5-rc1/rustfs_1.0.5.rc1_amd64.deb" \
  --enable-kms \
  --output-dir /var/tmp/rustfs-ssh-rolling-verdict
```

> 若仅需验证零停机滚动升级至 `100% NEW`（不执行回退降级），追加 `--skip-rollback` 即可。

---

### 场景三：通过 `rustfs-upgrade-test.sh` 统一套件执行全拓扑 + 滚动 HA 回滚

`rustfs-upgrade-test.sh` 现支持三种升级模式（默认 `--mode in-place` 保持 100% 向后兼容）：

1. **全拓扑标准原地升级（含新增 `UPG-111` WORM 与 `UPG-304` 控制面断言）**：
   ```bash
   ./rustfs-upgrade-test.sh --all-topologies -y \
     --from-version 1.0.4 \
     --to-url https://dl.rustfs.com/artifacts/rustfs/packages/nightly/rustfs-nightly-latest.deb \
     --artifacts-dir /var/tmp/upg-inplace.artifacts
   ```

2. **多节点高可用零停机滚动升级（激活 `UPG-501..503`）**：
   ```bash
   ./rustfs-upgrade-test.sh --topology multi-multi --backends local -y \
     --mode rolling-ha \
     --from-url https://dl.rustfs.com/releases/1.0.4/rustfs_1.0.4_amd64.deb \
     --to-url https://dl.rustfs.com/releases/1.0.5-rc1/rustfs_1.0.5.rc1_amd64.deb \
     --artifacts-dir /var/tmp/upg-rolling-ha.artifacts
   ```

3. **多节点滚动升级 + 在线逆向降级回滚全闭环（激活 `UPG-501..505`）**：
   ```bash
   ./rustfs-upgrade-test.sh --topology multi-multi --backends local,vault-kv2 -y \
     --mode rolling-ha-with-rollback \
     --from-url https://dl.rustfs.com/releases/1.0.4/rustfs_1.0.4_amd64.deb \
     --to-url https://dl.rustfs.com/releases/1.0.5-rc1/rustfs_1.0.5.rc1_amd64.deb \
     --artifacts-dir /var/tmp/upg-rolling-rollback.artifacts
   ```
   （注：也可在默认模式下简写 `--with-rollback`，效果等同于在 `multi-multi` 拓扑启用 `rolling-ha-with-rollback`。）

---

### 场景四：跨大版本有意不兼容磁盘格式变更的 Fail-Closed 验证

当大版本升级（如 `v1.x -> v2.0`）有意升级了磁盘元数据格式版本且在 Release Notes 中明确声明不支持在线回退到 `v1.x` 时，必须传入 `--expect-incompatible-downgrade` 验证：
1. 第一台降级回 `OLD` 的节点在加载新版磁盘元数据时**立即干净拒绝启动（Fail-Closed）**；
2. 其余 3 台存活 `NEW` 节点组成的集群法定人数不受污染，所有已写入对象 `SHA-256` 保持 100% 完好：

```bash
./rustfs-upgrade-test.sh --topology multi-multi --backends local -y \
  --mode rolling-ha-with-rollback \
  --expect-incompatible-downgrade \
  --from-url <v1-deb-url> --to-url <v2-deb-url>
```

---

## 5. 本地离线单元测试与语法自检

所有脚本与模拟器均不依赖外部云资源或第三方 Python 包，提交变更前必须通过以下严格校验（零警告模式）：

```bash
bash -n rustfs-upgrade-test.sh
shellcheck -S error rustfs-upgrade-test.sh
python3 -B -W error -m unittest -v test_rustfs_upgrade.py test_rolling_upgrade_rollback.py
```
