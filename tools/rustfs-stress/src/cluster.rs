use anyhow::{Context, Result, anyhow};
use std::fs::File;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::TcpStream;

pub struct SpawnedLocalCluster {
    _temp_dir: TempDir,
    binary_path: PathBuf,
    volumes_arg: String,
    access_key: String,
    secret_key: String,
    otlp_endpoint: Option<String>,
    extra_env: Vec<(String, String)>,
    nodes: Vec<LocalNodeSlot>,
}

struct LocalNodeSlot {
    address: String,
    node_dir: PathBuf,
    log_path: PathBuf,
    child: Option<Child>,
}

impl SpawnedLocalCluster {
    #[allow(clippy::too_many_arguments)]
    pub async fn start(
        binary_path: &Path,
        node_count: usize,
        drives_per_node: usize,
        access_key: &str,
        secret_key: &str,
        otlp_endpoint: Option<String>,
        extra_env: Vec<(String, String)>,
        log_dir: &Path,
    ) -> Result<Self> {
        if !binary_path.is_file() {
            return Err(anyhow!(
                "rustfs binary does not exist at {}",
                binary_path.display()
            ));
        }
        std::fs::create_dir_all(log_dir)?;
        let temp_dir = tempfile::Builder::new()
            .prefix("rustfs-stress-cluster-")
            .tempdir()?;

        let mut nodes = Vec::with_capacity(node_count);
        let mut all_volume_urls = Vec::with_capacity(node_count * drives_per_node);

        for n in 0..node_count {
            let port = pick_unused_port()?;
            let address = format!("127.0.0.1:{port}");
            let node_dir = temp_dir.path().join(format!("node{n}"));
            std::fs::create_dir_all(&node_dir)?;
            for d in 0..drives_per_node {
                let drive_dir = node_dir.join(format!("drive{d}"));
                std::fs::create_dir_all(&drive_dir)?;
                if node_count == 1 {
                    all_volume_urls.push(drive_dir.to_string_lossy().into_owned());
                } else {
                    all_volume_urls
                        .push(format!("http://{address}{}", drive_dir.to_string_lossy()));
                }
            }
            let log_path = log_dir.join(format!("rustfs-node{n}.log"));
            nodes.push(LocalNodeSlot {
                address,
                node_dir,
                log_path,
                child: None,
            });
        }

        let volumes_arg = all_volume_urls.join(" ");
        let mut cluster = Self {
            _temp_dir: temp_dir,
            binary_path: binary_path.to_path_buf(),
            volumes_arg,
            access_key: access_key.to_string(),
            secret_key: secret_key.to_string(),
            otlp_endpoint,
            extra_env,
            nodes,
        };

        for idx in 0..node_count {
            cluster.spawn_node_process(idx)?;
        }
        for idx in 0..node_count {
            cluster
                .wait_node_http_ready(idx, Duration::from_secs(45))
                .await?;
        }
        Ok(cluster)
    }

    pub fn endpoints(&self) -> Vec<String> {
        self.nodes
            .iter()
            .map(|n| format!("http://{}", n.address))
            .collect()
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub async fn restart_node(&mut self, node_idx: usize, down_pause: Duration) -> Result<()> {
        self.stop_node_process(node_idx);
        tokio::time::sleep(down_pause).await;
        self.spawn_node_process(node_idx)?;
        // Return as soon as TCP accepts so the caller can immediately probe `/minio/health/cluster` vs `PutObject`!
        self.wait_node_tcp_accept(node_idx, Duration::from_secs(20))
            .await
    }

    pub async fn wait_all_nodes_ready(&self, timeout: Duration) -> Result<()> {
        for idx in 0..self.nodes.len() {
            self.wait_node_http_ready(idx, timeout).await?;
        }
        Ok(())
    }

    fn spawn_node_process(&mut self, node_idx: usize) -> Result<()> {
        let slot = &mut self.nodes[node_idx];
        let stdout_file = File::create(&slot.log_path).or_else(|_| {
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&slot.log_path)
        })?;
        let stderr_file = stdout_file.try_clone()?;

        let mut cmd = Command::new(&self.binary_path);
        let node_obs_log_dir = slot
            .log_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(format!("node{node_idx}-obs"));
        let _ = std::fs::create_dir_all(&node_obs_log_dir);
        cmd.env("RUSTFS_VOLUMES", &self.volumes_arg)
            .env("RUSTFS_ADDRESS", &slot.address)
            .env("RUSTFS_ACCESS_KEY", &self.access_key)
            .env("RUSTFS_SECRET_KEY", &self.secret_key)
            .env(
                "RUSTFS_RPC_SECRET",
                "rustfs-stress-internode-rpc-secret-2026",
            )
            .env("RUSTFS_CONSOLE_ENABLE", "false")
            .env("RUSTFS_UNSAFE_BYPASS_DISK_CHECK", "true")
            .env("RUSTFS_HEALTH_MINIMAL_RESPONSE_ENABLE", "false")
            .env("RUSTFS_OBS_PUT_STAGE_METRICS_ENABLED", "true")
            .env("RUSTFS_OBS_LOG_STDOUT_ENABLED", "true")
            .env("RUSTFS_OBS_LOGGER_LEVEL", "warn")
            .env("RUSTFS_OBS_LOG_DIRECTORY", &node_obs_log_dir)
            .env("RUST_LOG", "rustfs=warn");

        if let Some(otlp) = &self.otlp_endpoint {
            cmd.env("RUSTFS_OBS_METRICS_EXPORT_ENABLED", "true")
                .env("RUSTFS_OBS_METRIC_ENDPOINT", otlp)
                .env("RUSTFS_OBS_METER_INTERVAL", "1");
        }

        for (k, v) in &self.extra_env {
            cmd.env(k, v);
        }

        cmd.current_dir(&slot.node_dir)
            .stdout(Stdio::from(stdout_file))
            .stderr(Stdio::from(stderr_file));

        let child = cmd.spawn().with_context(|| {
            format!("failed to spawn rustfs node {node_idx} on {}", slot.address)
        })?;
        slot.child = Some(child);
        Ok(())
    }

    fn stop_node_process(&mut self, node_idx: usize) {
        if let Some(mut child) = self.nodes[node_idx].child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    async fn wait_node_tcp_accept(&self, node_idx: usize, timeout: Duration) -> Result<()> {
        let addr = &self.nodes[node_idx].address;
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if TcpStream::connect(addr).await.is_ok() {
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(anyhow!(
                    "timed out waiting for TCP accept on node {node_idx} ({addr})"
                ));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    async fn wait_node_http_ready(&self, node_idx: usize, timeout: Duration) -> Result<()> {
        let addr = &self.nodes[node_idx].address;
        let uri: http::Uri = format!("http://{addr}/health/ready").parse()?;
        let client =
            hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
                .build_http::<http_body_util::Full<bytes::Bytes>>();
        let deadline = tokio::time::Instant::now() + timeout;

        loop {
            let req = http::Request::builder()
                .method(http::Method::GET)
                .uri(uri.clone())
                .body(http_body_util::Full::new(bytes::Bytes::new()))?;
            if let Ok(Ok(resp)) =
                tokio::time::timeout(Duration::from_secs(2), client.request(req)).await
                && resp.status() == http::StatusCode::OK
            {
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                let tail =
                    std::fs::read_to_string(&self.nodes[node_idx].log_path).unwrap_or_default();
                let tail_excerpt: String = tail
                    .chars()
                    .rev()
                    .take(1500)
                    .collect::<String>()
                    .chars()
                    .rev()
                    .collect();
                return Err(anyhow!(
                    "node {node_idx} ({addr}) failed /health/ready within {timeout:?}. Log tail:\n{tail_excerpt}"
                ));
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
}

impl Drop for SpawnedLocalCluster {
    fn drop(&mut self) {
        for idx in 0..self.nodes.len() {
            self.stop_node_process(idx);
        }
    }
}

/// Provisions or connects to an isolated 4-node x 4-disk OrbStack Debian Linux cluster (`rfs-stress-n1..n4`)
/// with 4 loop-mounted ext4 block devices per VM (`st_dev` check enabled, never touching `rfs4p-*`).
pub struct OrbstackIsolatedCluster {
    vm_names: Vec<String>,
    endpoints: Vec<String>,
    ephemeral_cleanup: bool,
}

impl OrbstackIsolatedCluster {
    pub fn start_isolated(
        linux_binary_path: &Path,
        vm_prefix: &str,
        access_key: &str,
        secret_key: &str,
        otlp_host_port: Option<u16>,
        ephemeral_cleanup: bool,
    ) -> Result<Self> {
        if !linux_binary_path.is_file() {
            return Err(anyhow!(
                "orbstack-4x4 mode requires a Linux arm64/x86_64 rustfs binary at {}",
                linux_binary_path.display()
            ));
        }
        let vm_names: Vec<String> = (1..=4).map(|i| format!("{vm_prefix}-n{i}")).collect();
        let mut ips = Vec::with_capacity(4);

        for vm in &vm_names {
            let status = Command::new("orbctl")
                .args([
                    "create",
                    "--cpus",
                    "2",
                    "--memory",
                    "2G",
                    "debian:trixie",
                    vm,
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            let _ = status;
            let ip_out = Command::new("orbctl")
                .args(["run", "-m", vm, "-u", "root", "hostname", "-I"])
                .output()
                .with_context(|| format!("failed to query IP of OrbStack VM {vm}"))?;
            let ip = String::from_utf8_lossy(&ip_out.stdout)
                .split_whitespace()
                .next()
                .ok_or_else(|| anyhow!("empty IP for OrbStack VM {vm}"))?
                .to_string();
            ips.push(ip);
        }

        let volumes_arg = ips
            .iter()
            .flat_map(|ip| (1..=4).map(move |d| format!("http://{ip}:9000/data/rustfs{d}")))
            .collect::<Vec<_>>()
            .join(" ");

        let linux_bin_str = linux_binary_path.to_string_lossy();
        for (idx, vm) in vm_names.iter().enumerate() {
            let otlp_env = otlp_host_port
                .map(|p| {
                    format!(
                        "export RUSTFS_OBS_METRICS_EXPORT_ENABLED=true RUSTFS_OBS_METRIC_ENDPOINT=http://host.internal:{p}/v1/metrics RUSTFS_OBS_METER_INTERVAL=1;"
                    )
                })
                .unwrap_or_default();
            let script = format!(
                r#"set -e
pkill -9 -x rustfs || true
mkdir -p /var/lib/rustfs-loop /usr/local/bin
for d in 1 2 3 4; do
  mkdir -p /data/rustfs$d
  if ! mountpoint -q /data/rustfs$d; then
    truncate -s 2G /var/lib/rustfs-loop/disk$d.img
    mkfs.ext4 -F -q /var/lib/rustfs-loop/disk$d.img
    mount -o loop /var/lib/rustfs-loop/disk$d.img /data/rustfs$d
  fi
  rm -rf /data/rustfs$d/* /data/rustfs$d/.rustfs.sys 2>/dev/null || true
done
cp "{linux_bin_str}" /usr/local/bin/rustfs
chmod +x /usr/local/bin/rustfs
{otlp_env}
RUSTFS_VOLUMES="{volumes_arg}" \
RUSTFS_ADDRESS="0.0.0.0:9000" \
RUSTFS_ACCESS_KEY="{access_key}" \
RUSTFS_SECRET_KEY="{secret_key}" \
RUSTFS_RPC_SECRET="rustfs-stress-internode-rpc-secret-2026" \
RUSTFS_CONSOLE_ENABLE="false" \
nohup /usr/local/bin/rustfs >/var/log/rustfs-stress.log 2>&1 &
"#,
            );
            let out = Command::new("orbctl")
                .args(["run", "-m", vm, "-u", "root", "bash", "-lc", &script])
                .output()
                .with_context(|| format!("failed to bootstrap node {idx} ({vm})"))?;
            if !out.status.success() {
                return Err(anyhow!(
                    "bootstrap failed on {vm}: {}",
                    String::from_utf8_lossy(&out.stderr)
                ));
            }
        }

        let endpoints = ips
            .into_iter()
            .map(|ip| format!("http://{ip}:9000"))
            .collect();
        Ok(Self {
            vm_names,
            endpoints,
            ephemeral_cleanup,
        })
    }

    pub fn endpoints(&self) -> &[String] {
        &self.endpoints
    }
}

impl Drop for OrbstackIsolatedCluster {
    fn drop(&mut self) {
        if self.ephemeral_cleanup {
            for vm in &self.vm_names {
                let _ = Command::new("orbctl").args(["delete", "-f", vm]).status();
            }
        }
    }
}

fn pick_unused_port() -> Result<u16> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?.port())
}

#[cfg(test)]
mod multipart_abort_rejoin;
#[cfg(test)]
mod offline_preferred_voter;
