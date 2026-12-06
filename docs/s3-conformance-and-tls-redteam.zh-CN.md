# RustFS S3 语义一致性测试与全链路 TLS/mTLS 防御性验证指南

本文档说明 RustFS 在第三方 S3 协议一致性套件（Ceph `s3-tests`、MinIO `mint`）上的**语义过滤机制**，以及**全链路 TLS/mTLS 与防御性输入边界验证套件**（`TLS-101..104`、`SEC-RED-101..110`）的设计原理与 CLI 用法。

---

## 1. 为什么必须对 `s3-tests` 与 `mint` 进行语义过滤？

业界常用的开源 S3 测试集（Ceph `s3-tests` 与 MinIO `mint`）不仅包含标准 AWS S3 RFC 协议用例，还混入了大量绑定各自存储引擎内部实现的**厂商私有扩展**。若不加区分地全量执行，会产生大量伪失败噪音，掩盖真正的协议回归。

### 1.1 Ceph `s3-tests` 排除的厂商专有语义
`configs/s3-conformance-rustfs-profile.json` 通过 pytest marker 表达式与正则规则剥离以下 Ceph RGW 私有能力：
- **RGW 多租户命名空间（`tenant$`）**：如 `tenant$bucket` 冒号/美元符租户桶寻址，不属于标准 AWS S3 规范。
- **RGW 管理与集群同步接口（`rgw_admin`、`radosgw`、`ceph`）**：RGW Zonegroup 多站点同步、RADOS placement rule 等内部特性。
- **OpenStack 生态耦合认证（`keystone`、`swift`）**：Keystone Token 与 Swift 兼容层测试。
- **RGW 专有 KMS 绑定（`sse_kms` RGW Barbican/Vault 私有头部约定）**。

同时完整保留标准 **AWS S3 RFC 核心模块**：
- Bucket CRUD、ListObjects V1/V2、Multipart Upload、Range 分段读取
- 条件请求头（`If-Match` / `If-None-Match` / `If-Modified-Since` / `If-Unmodified-Since`）
- Object Tagging、Bucket Versioning、Object Lock（WORM 合规保留与 Legal Hold）
- Checksums（SHA-256 等完整性校验）、CORS 跨域规则、Presigned URLs 预签名访问

### 1.2 MinIO `mint` 允许与排除的目标矩阵
- **允许执行的标准 AWS S3 SDK / CLI 目标**：
  `aws-sdk-go`、`aws-sdk-java`、`aws-sdk-php`、`aws-sdk-ruby`、`awscli`、`s3cmd`
- **排除的 MinIO / KES 私有目标与扩展**：
  `mc`（含 `mc admin` 私有管理命令）、`kes`、`minio-go-kes`、`minio-js-admin`、`iam-minio`、`sts-ldap`，以及依赖 `x-minio-*` 私有扩展头的用例。

---

## 2. 一致性结果分类与基线零回归门禁

`scripts/s3_conformance_runner.py` 将每条测试结果严格归入以下 5 类：

| 分类 | 含义 | 门禁退出码影响 |
| --- | --- | --- |
| `PASS` | 标准 AWS S3 RFC 用例通过 | 正常（`0`） |
| `EXCLUDED_VENDOR_SEMANTICS` | 命中 Ceph RGW 或 MinIO/KES 厂商私有语义过滤规则 | 正常（`0`，透明审计记录） |
| `KNOWN_UNSUPPORTED` | 命中 `known_unsupported` 白名单且附带明确架构原因（如废弃的 Email XML ACL / `?torrent`） | 正常（`0`） |
| `FAIL` | 未在白名单内的标准 S3 协议失败或异常跳过 | **阻断门禁（退出码 `1`）** |
| `REGRESSION` | 锁定在 `passing_baseline_cases` 基线中的已通过用例出现非 `PASS` 结果（优先级高于白名单，零回归容忍） | **阻断门禁（退出码 `1`）** |

### 凭据安全保护
运行期间，`s3_conformance_runner.py` 仅在权限为 `0700` 的临时目录内生成权限为 `0600` 的临时 `s3tests.conf`，测试结束后立即销毁；写入输出目录的 `conformance-summary.json`、`conformance-report.md` 及 `s3tests.redacted.conf` 会自动对 AccessKey、SecretKey、URL 内嵌凭据与 `Authorization` 签名头执行全量脱敏（`<REDACTED>`）。

---

## 3. 全链路 TLS/mTLS 与防御性安全边界矩阵

`scripts/security_redteam_cases.py` 仅依赖 Python 3.9+ 标准库与 `openssl` CLI，提供独立测试 PKI 生成（`generate_pki_bundle`）及 14 项安全验证用例。每项防御性用例均要求服务端以干净的 HTTP `4xx` 拒绝非法输入（严禁出现 `5xx` 或进程崩溃），并在用例末尾校验 `/health/ready` 返回 `200`。

### 3.1 TLS 与双向认证（`TLS-101` .. `TLS-104`）
- **`TLS-101`**：严格 CA 校验下的 TLS 1.2/1.3 签名 S3 `PUT`/`HEAD`/`GET` 往返校验，并验证向同一 TLS 端口发送明文 HTTP 请求被安全拒绝。
- **`TLS-102`**：客户端与服务端证书信任链验证（拒绝不受信任 CA、拒绝 SAN 主机名不匹配证书、拒绝已过期叶证书）。
- **`TLS-103`**：mTLS 双向认证强制校验（合法客户端证书放行 `200`，缺失客户端证书或非受信任 CA 签发的客户端证书在握手层或 `401`/`403` 被拒绝）。
- **`TLS-104`**：在线证书热重载验证（在持续并发 S3 `PUT`/`GET` 读写流量下轮换服务端叶证书，验证新连接展示新证书序列号且并发请求零失败）。

### 3.2 防御性输入与权限边界验证（`SEC-RED-101` .. `SEC-RED-110`）
- **`SEC-RED-101`（XML DOCTYPE/实体注入拒绝）**：验证 `DeleteObjects`、`CompleteMultipartUpload`、`PutBucketLifecycleConfiguration` 拒绝 `<!DOCTYPE ...>` / `<!ENTITY ...>` 声明，返回 `400 MalformedXML` 且零外部实体连接。
- **`SEC-RED-102`（XML 嵌套深度与规模边界）**：验证深层嵌套（>300 层）及超限重复节点（1500 个 `<Object>`）在 5 秒内快速返回 `4xx`。
- **`SEC-RED-103`（Snowball 归档路径规范化与符号链接拒绝）**：验证 `x-amz-meta-snowball-auto-extract: true` 拒绝 `..` 父目录穿越与非法前缀，且绝不因绝对路径或符号链接（Symlink）产生越界对象键。
- **`SEC-RED-104`（出站目标 URL 白名单与元数据 IP/回环拒绝）**：验证 Admin Webhook、审计 Webhook 与桶复制远程目标接口拒绝云元数据地址 `169.254.169.254`、本地回环地址及指向内部地址的 HTTP `302` 跳转。
- **`SEC-RED-105`（SigV4 时间戳偏移、签名篡改与 Content-SHA256 校验）**：验证 `±16m` 时间偏移返回 `403 RequestTimeTooSkewed`，篡改签名或已签名头返回 `403 SignatureDoesNotMatch`，Body 哈希不匹配拒绝写入且后续 `HEAD` 返回 `404`。
- **`SEC-RED-106`（URL 编码路径穿越与 `.rustfs.sys` 隔离）**：通过原始报文验证 `%2e%2e` 编码路径与 `.rustfs.sys` 内部保留前缀请求均被拒绝（`400`/`403`/`404`），无内部敏感配置泄露。
- **`SEC-RED-107`（IAM 最小权限与 Admin v3 边界）**：验证绑定 `readonly` 策略的普通 S3 用户访问 Admin v3 用户、策略、KMS、存储池接口均返回 `403 AccessDenied`。
- **`SEC-RED-108`（多节点分布式 IAM / 服务账号吊销传播）**：在节点 1 禁用/删除 IAM 用户及删除 Service Account 后，立即遍历所有对等节点 `2..N` 验证实时生效 `403`，无陈旧缓存命中。
- **`SEC-RED-109`（超大 HTTP 请求头与分块传输帧边界）**：验证超过 `64 KiB` 的请求头及非法/溢出 `Transfer-Encoding: chunked` 帧长度返回干净 `4xx`（`400`/`411`/`413`/`431`），同时 `/health/ready` 保持 `200`。
- **`SEC-RED-110`（并发慢速客户端隔离）**：验证少量半开慢速请求头连接不会阻塞并发正常 S3 `PUT`/`GET` 业务读写。

---

## 4. CLI 使用指南

### 4.1 查看 S3 一致性语义过滤执行计划
```bash
python3 -B scripts/s3_conformance_runner.py \
  --mode plan \
  --profile configs/s3-conformance-rustfs-profile.json \
  --output-dir /tmp/rustfs-conformance-plan
```

### 4.2 针对运行中的 RustFS 执行 `s3-tests` 或 `mint`
```bash
python3 -B scripts/s3_conformance_runner.py \
  --mode all \
  --endpoint https://127.0.0.1:9000 \
  --access-key "${RUSTFS_ACCESS_KEY}" \
  --secret-key "${RUSTFS_SECRET_KEY}" \
  --tls-ca-bundle /path/to/ca.crt \
  --profile configs/s3-conformance-rustfs-profile.json \
  --s3-tests-dir /opt/s3-tests \
  --mint-dir /opt/mint \
  --output-dir /tmp/rustfs-conformance-results
```

### 4.3 使用 `rustfs-tls-redteam-test.sh` 自动拉起本地 4 节点 HTTPS 集群并全量验证
```bash
./rustfs-tls-redteam-test.sh \
  --rustfs-bin /path/to/rustfs \
  --nodes 4 \
  --with-s3-conformance \
  --results-dir /tmp/rustfs-tls-redteam-report
```
执行完成后，`/tmp/rustfs-tls-redteam-report` 下将生成汇总机器可读报告 `results.json` 与 Markdown 报告 `report.md`。

### 4.4 针对外部已部署的多节点 HTTPS 集群运行
```bash
./rustfs-tls-redteam-test.sh \
  --endpoint https://node1.rustfs.internal:9000 \
  --endpoints https://node1.rustfs.internal:9000,https://node2.rustfs.internal:9000,https://node3.rustfs.internal:9000,https://node4.rustfs.internal:9000 \
  --mtls-endpoint https://mtls.rustfs.internal:9443 \
  --pki-dir /path/to/pki \
  --results-dir /tmp/rustfs-external-audit
```

### 4.5 运行离线自检与单元测试
```bash
bash -n rustfs-tls-redteam-test.sh
shellcheck rustfs-tls-redteam-test.sh
python3 -B -m unittest -v test_s3_conformance_runner.py test_security_redteam_cases.py
```
