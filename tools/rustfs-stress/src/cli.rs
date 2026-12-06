use crate::config::{ClusterMode, HttpProtocolMode, ScenarioKind};
use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "rustfs-stress",
    version,
    about = "High-performance zero-retry S3 stress & HTTP 503 root-cause attribution framework for RustFS"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Run stress scenarios and generate 503 root-cause attribution artifacts (exits 0 unless transport/cluster startup fails)
    Run(RunArgs),
    /// Run pre-release stress gate and exit with code 2 if any 503 SLA gate policy is violated
    Gate(RunArgs),
    /// Compare Baseline vs Candidate `stress-summary.json` artifacts and emit Markdown diff table
    Compare(CompareArgs),
}

#[derive(Debug, Clone, Args)]
pub struct RunArgs {
    /// Built-in profile (`pr-smoke` or `release-gate`), overridden if `--config` is passed
    #[arg(long, default_value = "pr-smoke")]
    pub profile: String,

    /// Optional path to a TOML stress profile configuration file
    #[arg(long)]
    pub config: Option<PathBuf>,

    /// Optional filter to run only specific scenario(s)
    #[arg(long, value_delimiter = ',')]
    pub scenarios: Vec<ScenarioKind>,

    /// Override concurrency steps (comma-separated, e.g. `64,128,256,512`)
    #[arg(long, value_delimiter = ',')]
    pub concurrency_steps: Vec<usize>,

    /// Override per-step duration in seconds
    #[arg(long)]
    pub step_duration_secs: Option<u64>,

    /// Cluster target mode: `spawn-local`, `orbstack-4x4`, or `external`
    #[arg(long, value_enum, default_value_t = ClusterMode::SpawnLocal)]
    pub cluster_mode: ClusterMode,

    /// Path to `rustfs` server binary (required for `spawn-local` and `orbstack-4x4`)
    #[arg(long, env = "RUSTFS_BINARY")]
    pub rustfs_bin: Option<PathBuf>,

    /// Number of nodes when `cluster-mode=spawn-local` (e.g., 4 for 4x4 distributed, 1 for 1x4 single-node)
    #[arg(long, default_value_t = 4)]
    pub local_nodes: usize,

    /// Drives per node when `cluster-mode=spawn-local`
    #[arg(long, default_value_t = 4)]
    pub local_drives: usize,

    /// Extra `KEY=VALUE` env vars passed to spawned local `rustfs` node processes
    #[arg(long = "server-env")]
    pub server_env: Vec<String>,

    /// S3 endpoints when `cluster-mode=external` (comma-separated)
    #[arg(long, value_delimiter = ',')]
    pub endpoints: Vec<String>,

    /// S3 / Admin access key
    #[arg(long, env = "RUSTFS_ACCESS_KEY", default_value = "rustfsstresskey")]
    pub access_key: String,

    /// S3 / Admin secret key
    #[arg(
        long,
        env = "RUSTFS_SECRET_KEY",
        default_value = "rustfs-stress-secret-2026"
    )]
    pub secret_key: String,

    /// AWS signing region
    #[arg(long, default_value = "us-east-1")]
    pub region: String,

    /// Client HTTP protocol (`http1` or `http2`)
    #[arg(long, value_enum, default_value_t = HttpProtocolMode::Http1)]
    pub protocol: HttpProtocolMode,

    /// Sign requests with `UNSIGNED-PAYLOAD` to maximize client throughput
    #[arg(long, default_value_t = true)]
    pub unsigned_payload: bool,

    /// Per-request client timeout in seconds
    #[arg(long, default_value_t = 35)]
    pub request_timeout_secs: u64,

    /// Bind port for embedded OTLP `/v1/metrics` receiver (`0` picks an ephemeral port)
    #[arg(long, default_value_t = 0)]
    pub otlp_bind_port: u16,

    /// Enable shadow SDK retry probe on 503s to measure how many 503s standard 3-attempt retries mask
    #[arg(long, default_value_t = false)]
    pub sdk_retry_shadow: bool,

    /// Require `x-rustfs-503-subcause` header on every HTTP 503 response during gate evaluation
    #[arg(long, default_value_t = false)]
    pub require_subcause_header: bool,

    /// Output directory for `stress-summary.json`, `503-events.jsonl`, `root-cause-verdict.json`, and `STRESS_503_REPORT.md`
    #[arg(long, default_value = "./stress-artifacts")]
    pub out_dir: PathBuf,

    /// VM name prefix when `cluster-mode=orbstack-4x4` (isolated from existing VMs)
    #[arg(long, default_value = "rfs-stress")]
    pub orbstack_prefix: String,
}

#[derive(Debug, Clone, Args)]
pub struct CompareArgs {
    /// Path to baseline `stress-summary.json`
    #[arg(long)]
    pub baseline: PathBuf,
    /// Path to candidate `stress-summary.json`
    #[arg(long)]
    pub candidate: PathBuf,
    /// Optional path to write Markdown comparison output
    #[arg(long)]
    pub output: Option<PathBuf>,
    /// Minimum candidate/baseline successful requests per second for every overload step.
    #[arg(long, requires = "max_overload_p99_ratio")]
    pub min_overload_goodput_ratio: Option<f64>,
    /// Maximum candidate/baseline successful-request P99 for the same overload steps.
    #[arg(long, requires = "min_overload_goodput_ratio")]
    pub max_overload_p99_ratio: Option<f64>,
}
