use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    clap::ValueEnum,
)]
#[serde(rename_all = "kebab-case")]
pub enum ScenarioKind {
    SmallPutStorm,
    HotKeyContention,
    MultipartBlitz,
    ReadListSaturation,
    MixedReleaseGate,
    ReadinessRecovery,
}

impl ScenarioKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SmallPutStorm => "small-put-storm",
            Self::HotKeyContention => "hot-key-contention",
            Self::MultipartBlitz => "multipart-blitz",
            Self::ReadListSaturation => "read-list-saturation",
            Self::MixedReleaseGate => "mixed-release-gate",
            Self::ReadinessRecovery => "readiness-recovery",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::SmallPutStorm => {
                "4KiB-64KiB concurrent PUT/GET storm stressing internode gRPC channel concurrency, H2 window, fsync group commit, and replay cache"
            }
            Self::HotKeyContention => {
                "High-concurrency mixed PUT/GET/HEAD/DELETE on K hot keys stressing distributed namespace locks, writer-preference starvation, and remote lock breaker"
            }
            Self::MultipartBlitz => {
                "Concurrent CreateMultipartUpload + small/large UploadPart + UploadPartCopy + >=32MiB PutObject stressing foreground write admission semaphore"
            }
            Self::ReadListSaturation => {
                "Concurrent GetObject exceeding 128 disk read permits + concurrent ListObjectsV2 prefix storm stressing ListReadBudget and 5s walk_dir timeouts"
            }
            Self::MixedReleaseGate => {
                "Realistic pre-release ramp (45% GET, 30% Small PUT, 10% Multipart/Large PUT, 10% LIST, 5% BatchDelete) finding the exact 503 concurrency knee"
            }
            Self::ReadinessRecovery => {
                "Rolling single-node restart under continuous write/read traffic probing /minio/health/cluster vs zero-gap PutObject for false-readiness 503 windows"
            }
        }
    }

    pub fn all_default() -> Vec<Self> {
        vec![
            Self::SmallPutStorm,
            Self::HotKeyContention,
            Self::MultipartBlitz,
            Self::ReadListSaturation,
            Self::MixedReleaseGate,
            Self::ReadinessRecovery,
        ]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum ClusterMode {
    SpawnLocal,
    Orbstack4x4,
    External,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum, Default)]
#[serde(rename_all = "kebab-case")]
pub enum HttpProtocolMode {
    #[default]
    Http1,
    Http2,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StressProfileConfig {
    pub profile_name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub gate_policy: GatePolicy,
    pub scenarios: Vec<ScenarioConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioConfig {
    pub kind: ScenarioKind,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub concurrency_steps: Vec<usize>,
    pub step_duration_secs: u64,
    #[serde(default = "default_small_size")]
    pub small_object_bytes: usize,
    #[serde(default = "default_large_size")]
    pub large_object_bytes: usize,
    #[serde(default = "default_part_size")]
    pub multipart_part_bytes: usize,
    #[serde(default = "default_parts_per_upload")]
    pub multipart_parts_count: usize,
    #[serde(default = "default_hot_keys")]
    pub hot_key_count: usize,
    #[serde(default = "default_seed_objects")]
    pub seed_objects: usize,
    #[serde(default)]
    pub enable_versioning: bool,
}

fn default_true() -> bool {
    true
}
fn default_small_size() -> usize {
    8 * 1024
}
fn default_large_size() -> usize {
    32 * 1024 * 1024
}
fn default_part_size() -> usize {
    5 * 1024 * 1024
}
fn default_parts_per_upload() -> usize {
    4
}
fn default_hot_keys() -> usize {
    4
}
fn default_seed_objects() -> usize {
    256
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatePolicy {
    /// Concurrency threshold up to which unexpected non-contention 503 rate must not exceed `max_safe_step_503_rate`.
    #[serde(default = "default_safe_concurrency_ceiling")]
    pub safe_concurrency_ceiling: usize,
    /// Maximum first-attempt failure ratio in a safe step. Scenario overrides permit
    /// extra 503s but leave this limit in force for transport and unexpected responses.
    #[serde(default)]
    pub max_safe_step_503_rate: f64,
    /// Required first attempts per step, excluding traffic sent directly to a restarting peer.
    #[serde(default = "default_min_step_attempts")]
    pub min_step_attempts: u64,

    /// Maximum tolerated HTTP 5xx responses other than 503 across all steps (zero by default).
    #[serde(default)]
    pub max_http_500_count: u64,
    /// Maximum tolerated false-readiness 503 count (where `/minio/health/cluster` returned 200 immediately beforehand).
    #[serde(default)]
    pub max_false_readiness_503_count: u64,
    /// Require 100% of observed 503s to have an identified cause (via header or dissector classification) when `require_attributed_503` is true.
    #[serde(default)]
    pub require_subcause_header: bool,
    /// Optional per-scenario overrides for max 503 rate at safe concurrency.
    #[serde(default)]
    pub scenario_max_503_rate: BTreeMap<String, f64>,
}

fn default_min_step_attempts() -> u64 {
    1
}

fn default_safe_concurrency_ceiling() -> usize {
    128
}

impl Default for GatePolicy {
    fn default() -> Self {
        let mut scenario_max_503_rate = BTreeMap::new();
        // Hot-key contention (K=4 keys under c>=64 writers) intentionally triggers lock contention; allow bounded contention at extreme fan-in.
        scenario_max_503_rate.insert("hot-key-contention".to_string(), 0.25);
        Self {
            safe_concurrency_ceiling: 128,
            max_safe_step_503_rate: 0.0,
            min_step_attempts: 1,
            max_http_500_count: 0,
            max_false_readiness_503_count: 0,
            require_subcause_header: false,
            scenario_max_503_rate,
        }
    }
}

impl StressProfileConfig {
    pub fn builtin_pr_smoke() -> Self {
        let mut scenario_max_503_rate = BTreeMap::new();
        scenario_max_503_rate.insert("hot-key-contention".to_string(), 0.50);
        scenario_max_503_rate.insert("multipart-blitz".to_string(), 0.15);
        Self {
            profile_name: "pr-smoke".to_string(),
            description: "Fast 4x4 pre-merge high-concurrency 503 smoke gate".to_string(),
            gate_policy: GatePolicy {
                safe_concurrency_ceiling: 64,
                max_safe_step_503_rate: 0.05,
                min_step_attempts: 1,
                max_http_500_count: 0,
                max_false_readiness_503_count: 0,
                require_subcause_header: false,
                scenario_max_503_rate,
            },
            scenarios: vec![
                ScenarioConfig {
                    kind: ScenarioKind::SmallPutStorm,
                    enabled: true,
                    concurrency_steps: vec![64, 128, 256],
                    step_duration_secs: 4,
                    small_object_bytes: 8 * 1024,
                    large_object_bytes: 32 * 1024 * 1024,
                    multipart_part_bytes: 5 * 1024 * 1024,
                    multipart_parts_count: 2,
                    hot_key_count: 4,
                    seed_objects: 128,
                    enable_versioning: false,
                },
                ScenarioConfig {
                    kind: ScenarioKind::MultipartBlitz,
                    enabled: true,
                    concurrency_steps: vec![32, 64],
                    step_duration_secs: 4,
                    small_object_bytes: 8 * 1024,
                    large_object_bytes: 32 * 1024 * 1024,
                    multipart_part_bytes: 5 * 1024 * 1024,
                    multipart_parts_count: 3,
                    hot_key_count: 4,
                    seed_objects: 64,
                    enable_versioning: false,
                },
                ScenarioConfig {
                    kind: ScenarioKind::HotKeyContention,
                    enabled: true,
                    concurrency_steps: vec![32, 64, 128],
                    step_duration_secs: 4,
                    small_object_bytes: 4 * 1024,
                    large_object_bytes: 32 * 1024 * 1024,
                    multipart_part_bytes: 5 * 1024 * 1024,
                    multipart_parts_count: 2,
                    hot_key_count: 4,
                    seed_objects: 16,
                    enable_versioning: true,
                },
                ScenarioConfig {
                    kind: ScenarioKind::MixedReleaseGate,
                    enabled: true,
                    concurrency_steps: vec![64, 128, 256],
                    step_duration_secs: 4,
                    small_object_bytes: 8 * 1024,
                    large_object_bytes: 32 * 1024 * 1024,
                    multipart_part_bytes: 5 * 1024 * 1024,
                    multipart_parts_count: 2,
                    hot_key_count: 8,
                    seed_objects: 128,
                    enable_versioning: false,
                },
            ],
        }
    }

    pub fn builtin_release_gate() -> Self {
        Self {
            profile_name: "release-gate".to_string(),
            description:
                "Full 6-scenario pre-release high-concurrency stress & 503 attribution suite"
                    .to_string(),
            gate_policy: GatePolicy {
                safe_concurrency_ceiling: 128,
                max_safe_step_503_rate: 0.002,
                min_step_attempts: 100,
                max_http_500_count: 0,
                max_false_readiness_503_count: 0,
                require_subcause_header: false,
                ..GatePolicy::default()
            },
            scenarios: vec![
                ScenarioConfig {
                    kind: ScenarioKind::SmallPutStorm,
                    enabled: true,
                    concurrency_steps: vec![64, 128, 256, 512],
                    step_duration_secs: 5,
                    small_object_bytes: 16 * 1024,
                    large_object_bytes: 32 * 1024 * 1024,
                    multipart_part_bytes: 5 * 1024 * 1024,
                    multipart_parts_count: 3,
                    hot_key_count: 8,
                    seed_objects: 256,
                    enable_versioning: false,
                },
                ScenarioConfig {
                    kind: ScenarioKind::HotKeyContention,
                    enabled: true,
                    concurrency_steps: vec![32, 64, 128, 256],
                    step_duration_secs: 5,
                    small_object_bytes: 4 * 1024,
                    large_object_bytes: 32 * 1024 * 1024,
                    multipart_part_bytes: 5 * 1024 * 1024,
                    multipart_parts_count: 2,
                    hot_key_count: 4,
                    seed_objects: 16,
                    enable_versioning: true,
                },
                ScenarioConfig {
                    kind: ScenarioKind::MultipartBlitz,
                    enabled: true,
                    concurrency_steps: vec![32, 64, 128, 192],
                    step_duration_secs: 6,
                    small_object_bytes: 8 * 1024,
                    large_object_bytes: 32 * 1024 * 1024,
                    multipart_part_bytes: 5 * 1024 * 1024,
                    multipart_parts_count: 3,
                    hot_key_count: 8,
                    seed_objects: 64,
                    enable_versioning: false,
                },
                ScenarioConfig {
                    kind: ScenarioKind::ReadListSaturation,
                    enabled: true,
                    concurrency_steps: vec![64, 128, 256, 512],
                    step_duration_secs: 5,
                    small_object_bytes: 32 * 1024,
                    large_object_bytes: 32 * 1024 * 1024,
                    multipart_part_bytes: 5 * 1024 * 1024,
                    multipart_parts_count: 2,
                    hot_key_count: 8,
                    seed_objects: 300,
                    enable_versioning: false,
                },
                ScenarioConfig {
                    kind: ScenarioKind::MixedReleaseGate,
                    enabled: true,
                    concurrency_steps: vec![64, 128, 256, 512],
                    step_duration_secs: 5,
                    small_object_bytes: 8 * 1024,
                    large_object_bytes: 32 * 1024 * 1024,
                    multipart_part_bytes: 5 * 1024 * 1024,
                    multipart_parts_count: 2,
                    hot_key_count: 8,
                    seed_objects: 200,
                    enable_versioning: false,
                },
                ScenarioConfig {
                    kind: ScenarioKind::ReadinessRecovery,
                    enabled: true,
                    concurrency_steps: vec![64],
                    step_duration_secs: 10,
                    small_object_bytes: 4 * 1024,
                    large_object_bytes: 32 * 1024 * 1024,
                    multipart_part_bytes: 5 * 1024 * 1024,
                    multipart_parts_count: 2,
                    hot_key_count: 16,
                    seed_objects: 64,
                    enable_versioning: false,
                },
            ],
        }
    }

    pub fn from_toml_file(path: &PathBuf) -> anyhow::Result<Self> {
        let raw = std::fs::read_to_string(path)?;
        let cfg = toml::from_str(&raw)?;
        Ok(cfg)
    }
}
