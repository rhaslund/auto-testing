# RustFS 双独立多节点集群双向复制（Active-Active）冲突与广域网混沌验收手册

本手册面向分布式存储与容灾可靠性工程师，说明如何使用 `scripts/multi_cluster_replication_chaos.py` 对两套**完全独立的多节点纠删码集群（`Site A` $M$ 节点 $\leftrightarrow$ `Site B` $N$ 节点）**执行双向主主（Active-Active）写写冲突、写删冲突、目标整站长期断服 + 源站 Leader 滚动重启积压持久化、双端降级法定人数（Degraded Quorum）叠加高抖动丢包广域网（WAN），以及跨站点 IAM / 桶策略 / 生命周期同步与吊销凭证实时拦截验收。

---

## 1. 背景与架构升级动机

历史复制脚本仅将“4 节点主集群 `:9000` $\to$ 首节点同机单盘回环实例 `rustfs-rep2 (:19000)`”作为单向冒烟目标，无法暴露以下生产级多机房灾难故障：

1. **Active-Active 跨站点脑裂（Split-Brain）**：WAN 断链期间，两端同时向同一桶、同一 Key 写入不同内容或自定义元数据时，恢复后两端是否确定性收敛到完全一致的当前赢家版本（`ETag` + `SHA-256` + `VersionId`）。
2. **战败并发版本静默丢失（Silent Data Loss）**：冲突裁决落败的一方写入必须完整保留在 S3 多版本历史（`ListObjectVersions` 非当前版本）中，且两端全部节点均可按 `VersionId` 逐字节读取并匹配 `SHA-256`。
3. **`REPLICA` 无限乒乓死循环（Replication Ping-Pong Loop）**：副本落盘若错误地再次触发反向复制事件，会导致版本号与磁盘流量指数级膨胀。
4. **源站重启丢弃待复制积压队列（MRF / Replication Queue Durability）**：当灾备站点整站不可达时，源站积压的标准对象、`>= 5 MiB` 多段分片对象、标签、WORM 锁（`GOVERNANCE` / `LegalHold`）与 SSE 加密对象在**源站主协调节点重启后**不能丢失。
5. **跨站吊销凭证僵尸窗口（Zombie Revoked Credentials）**：一端禁用或删除泄露的 IAM 用户后，恢复连接时对端集群所有节点必须立即以 `403 AccessDenied` 拒绝该密钥。

```mermaid
flowchart LR
  subgraph SiteA["Site A 独立多节点集群 (a1..aM)"]
    A1["a1:9000 (Leader)"]
    A2["a2:9000"]
    A3["a3:9000"]
    A4["a4:9000"]
  end

  subgraph WAN["可插拔 WAN 混沌网关 / nftables + tc"]
    G["断网分区 / 延迟抖动 / 随机丢包"]
  end

  subgraph SiteB["Site B 独立多节点集群 (b1..bN)"]
    B1["b1:9000"]
    B2["b2:9000"]
    B3["b3:9000"]
    B4["b4:9000"]
  end

  SiteA <-->|"Active-Active 双向桶复制 & 站点复制"| G <--> SiteB
```

---

## 2. 5 大核心分布式复制混沌场景（`REPL-CHAOS-01` ~ `05`）

运行器对每个场景在**两个集群的全部节点（共 $M + N$ 个端点）**逐一执行 `ListObjectVersions`、`GET /bucket/key` 与 `GET /bucket/key?versionId=...` 全量字节级 `SHA-256` 校验：

| 场景编号 | 场景名称 | 注入故障与并发负载 | 硬门禁裁决条件（任一违背即阻断） |
|---|---|---|---|
| `REPL-CHAOS-01` | **Active-Active 同键并发 `PUT` vs `PUT` 冲突收敛** | 切断跨站点 WAN，多线程同时向 Site A 各节点与 Site B 各节点的**相同 Key** 并发写入不同负载与元数据，随后恢复 WAN | 1) $M+N$ 全节点当前可见对象 `SHA-256`、`ETag`、`VersionId` 100% 一致（零脑裂 `SPLIT_BRAIN_DIVERGENCE`）；<br>2) 所有并发战败写入均作为非当前版本完整保留在两端 `ListObjectVersions` 中且按 `VersionId` 读取 `SHA-256` 一致（零丢数据 `LOST_NONCURRENT_VERSION`）；<br>3) 稳态观察期内版本总数严格恒定（零乒乓循环 `INFINITE_REPLICATION_LOOP`）。 |
| `REPL-CHAOS-02` | **Active-Active 同键 `PUT` vs `DELETE` 及指定 `VersionId` 硬删冲突** | WAN 分区期间并发执行：Site A `PutObject` vs Site B `DeleteObject`（软删标记）、反向软删冲突、以及 Site A 新写入 `v2` vs Site B `DeleteObject(VersionId=v1)` 永久版本删除 | $M+N$ 全节点当前可见性严格一致（同为 `404` 且最新 `DeleteMarker` 一致，或同为 `200` 且 `SHA-256` 一致）；并发新写入版本可读，指定硬删的旧 `v1` 在两端彻底清除。 |
| `REPL-CHAOS-03` | **Site B 整站长期宕机 + Site A 主节点重启积压恢复** | 关闭整个 Site B 集群所有节点 $\to$ 向 Site A 写入标准对象、`>= 5 MiB` Multipart 对象、S3 Tagging、WORM（`GOVERNANCE` + `LegalHold=ON`）、SSE-S3 与 SSE-C 加密对象 $\to$ **重启 Site A 节点 0** $\to$ 拉起 Site B | 1) 全量积压对象 100% 追平且 `SHA-256` 一致（防积压丢失 `BACKLOG_DROPPED_ON_RESTART`）；<br>2) `x-amz-replication-status` 源端为 `COMPLETED`、目标端为 `REPLICA`；<br>3) Site B 副本保留标签、SSE 头及 WORM 锁（对 Site B 副本发起违规删除必须返回 `403`）。 |
| `REPL-CHAOS-04` | **双端降级法定人数（Degraded Quorum）+ 高延迟高丢包 WAN** | 同时下线 Site A 1 个存储节点与 Site B 1 个存储节点，并在跨站点链路注入延迟/抖动与 `25%` 丢包，驱动混合写入与 `>= 5 MiB` 分片上传；恢复 WAN 与故障节点 | 包含**重新加入并完成修复的故障节点**在内的全部 $M+N$ 节点达到 100% 比特级 `SHA-256` 与 `VersionId` 集合收敛，零损坏分片。 |
| `REPL-CHAOS-05` | **Active-Active IAM / 桶策略 / 生命周期并发冲突与凭证吊销** | 开启双向站点复制 $\to$ 断网期间在两端并发修改桶策略、生命周期规则、角色策略，并在 Site A **禁用并删除泄露账户**、在 Site B 新增授权账户 $\to$ 恢复 WAN | 两端 `list-users`、`list-canned-policies`、`GetBucketPolicy`、`GetBucketLifecycle` 一致收敛；**被吊销凭证在 Site A 与 Site B 的每一个节点上均被强制 `403` 拒绝**（防 `REVOKED_CREDENTIAL_ACCEPTED`）。 |

---

## 3. 快速上手与三种运行模式

所有工具兼容 **Python 3.9+** 且**零第三方 pip 依赖**（内置纯标准库 `AWS4-HMAC-SHA256` 签名客户端与四层 TCP 混沌中继网关 `WanTcpRelayGate`）。

### 3.1 本地零外部依赖单元测试与故障注入自检

```bash
python3 -B -W error -m unittest -v test_multi_cluster_replication_chaos.py
```

该测试套件会在内存中拉起两套独立 3 节点 HTTP S3/Admin 模拟集群，依次验证收敛算法 **100% PASS**，并主动注入脑裂、丢弃非当前版本、`REPLICA` 乒乓死循环、重启丢积压、WORM 锁剥离、重入节点坏分片、未同步吊销凭证等 7 类缺陷，验证门禁均能精确拦截并报出对应错误码。

### 3.2 针对两套现存独立多节点集群执行混沌验收

通过环境变量注入凭据（避免命令行泄露密钥），配合内置 `--use-proxy-gate` 或自定义 `--fault-hook-cmd`（对接 `nftables` / `tc` / `systemctl`）：

```bash
export RUSTFS_ACCESS_KEY="your-root-access-key"
export RUSTFS_SECRET_KEY="your-root-secret-key"

python3 scripts/multi_cluster_replication_chaos.py \
  --site-a-endpoints "http://site-a-node1:9000,http://site-a-node2:9000,http://site-a-node3:9000,http://site-a-node4:9000" \
  --site-b-endpoints "http://site-b-node1:9000,http://site-b-node2:9000,http://site-b-node3:9000,http://site-b-node4:9000" \
  --fault-hook-cmd "/opt/chaos/wan_and_systemd_hook.sh" \
  --converge-timeout-sec 120 \
  --output-dir /var/tmp/rustfs-repl-chaos-evidence
```

> **`--fault-hook-cmd` 环境变量约定**：脚本执行时会收到 `CHAOS_ACTION`（取值为 `partition-wan`、`degrade-wan`、`heal-wan`、`stop-site`、`start-site`、`stop-node`、`start-node`、`restart-node`）以及 `CHAOS_SITE`、`CHAOS_NODE_INDEX`、`CHAOS_LATENCY_MS`、`CHAOS_JITTER_MS`、`CHAOS_DROP_RATE`。若仅执行网络分区类场景（`REPL-CHAOS-01,REPL-CHAOS-02,REPL-CHAOS-05`），可直接加 `--use-proxy-gate` 免 root 运行。

### 3.3 基于 `--rustfs-bin` 自动拉起两套独立多节点集群（本地多进程或 Docker 网络）

```bash
# 本地多进程自动编排（Site A 4x2 <-> Site B 4x2 + 内置 TCP 混沌网关）
python3 scripts/multi_cluster_replication_chaos.py \
  --rustfs-bin /path/to/rustfs \
  --provision-mode local \
  --site-a-nodes 4 \
  --site-b-nodes 4 \
  --drives-per-node 2 \
  --output-dir /var/tmp/rustfs-local-dual-cluster

# Docker 独立桥接容器编排（使用 tc netem 与 docker network disconnect 注入真实网络故障）
python3 scripts/multi_cluster_replication_chaos.py \
  --rustfs-bin /path/to/linux-rustfs \
  --provision-mode docker \
  --site-a-nodes 3 \
  --site-b-nodes 3 \
  --drives-per-node 2 \
  --output-dir /var/tmp/rustfs-docker-dual-cluster
```

---

## 4. 验收产物与常见阻断排查

指定 `--output-dir` 后会生成自动脱敏的签署报告：

- `multi-cluster-replication-verdict.json`：包含总裁决 `verdict`（`PASS` / `FAIL`）、双集群节点拓扑、各场景耗时、收敛节点计数与错误码。
- `multi-cluster-replication-report.md`：适合归档到发版工单的 Markdown 汇总表。

### 常见阻断错误码速查

- **`SPLIT_BRAIN_DIVERGENCE`**：检查两端系统时钟偏差及复制冲突比较器是否对同一毫秒/纳秒内的并发版本采用确定性全序（如 `(LastModified, VersionId / ETag)` 字典序兜底）。
- **`LOST_NONCURRENT_VERSION`**：目标端接收并发副本时错误地覆盖了本地已有版本而非追加进版本链；核查 `xl.meta` 版本数组合并逻辑。
- **`INFINITE_REPLICATION_LOOP`**：`REPLICA` 状态写入未跳过源端事件入队；检查 `PutObject` 复制入口对 `REPLICA` 标记的幂等短路。
- **`BACKLOG_DROPPED_ON_RESTART`**：待复制队列仅驻留内存而未写入持久化 MRF / 队列日志；检查源节点重启前后的持久化恢复路径。
- **`REVOKED_CREDENTIAL_ACCEPTED`**：IAM 状态变更未通过 `site-replication` 推送或对端节点内存 IAM 缓存未及时失效。
