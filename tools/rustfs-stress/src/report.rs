use crate::config::GatePolicy;
use crate::dissector::Dissected503Event;
use crate::telemetry::AdminSpikeEvidence;
use crate::workloads::{ScenarioRunResult, StepMetrics};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RootCauseEntry {
    pub rank: usize,
    pub canonical_cause: String,
    pub count: u64,
    pub share_percent: f64,
    pub affected_scenarios: Vec<String>,
    pub dominant_cliff_bucket: String,
    pub server_code_location_hint: String,
    pub recommended_remediation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GateEvaluation {
    pub passed: bool,
    pub violations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComparisonWorkload {
    pub scenarios: Vec<crate::config::ScenarioConfig>,
    pub protocol: crate::config::HttpProtocolMode,
    pub request_timeout_secs: u64,
    pub unsigned_payload: bool,
    pub sdk_retry_shadow: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StressRunReport {
    pub profile_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comparison_workload: Option<ComparisonWorkload>,
    pub generated_at_utc: String,
    pub cluster_mode: String,
    pub endpoints: Vec<String>,
    pub otlp_batches_received: u64,
    pub total_requests: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub safe_concurrency_ceiling: Option<usize>,
    pub total_503: u64,
    pub total_500: u64,
    pub overall_503_rate: f64,
    pub gate_evaluation: GateEvaluation,
    pub ranked_root_causes: Vec<RootCauseEntry>,
    pub scenarios: Vec<ScenarioRunResult>,
    pub admin_spike_snapshots_captured: usize,
}

#[allow(clippy::too_many_arguments)]
pub fn build_run_report(
    profile_name: &str,
    cluster_mode: &str,
    endpoints: Vec<String>,
    otlp_batches_received: u64,
    policy: &GatePolicy,
    scenarios: Vec<ScenarioRunResult>,
    events_503: &[Dissected503Event],
    admin_snapshots: &[AdminSpikeEvidence],
) -> StressRunReport {
    let total_requests: u64 = scenarios.iter().map(|s| s.total_requests).sum();
    let total_503: u64 = scenarios.iter().map(|s| s.total_503).sum();
    let total_500: u64 = scenarios.iter().map(|s| s.total_500).sum();
    let overall_503_rate = if total_requests > 0 {
        total_503 as f64 / total_requests as f64
    } else {
        0.0
    };

    let ranked_root_causes = rank_root_causes(&scenarios, events_503);
    let gate_evaluation = evaluate_gate(policy, &scenarios);

    StressRunReport {
        comparison_workload: None,
        profile_name: profile_name.to_string(),
        generated_at_utc: chrono::Utc::now().to_rfc3339(),
        cluster_mode: cluster_mode.to_string(),
        endpoints,
        otlp_batches_received,
        total_requests,
        safe_concurrency_ceiling: Some(policy.safe_concurrency_ceiling),
        total_503,
        total_500,
        overall_503_rate: (overall_503_rate * 1_000_000.0).round() / 1_000_000.0,
        gate_evaluation,
        ranked_root_causes,
        scenarios,
        admin_spike_snapshots_captured: admin_snapshots.len(),
    }
}

fn evaluate_gate(policy: &GatePolicy, scenarios: &[ScenarioRunResult]) -> GateEvaluation {
    let mut violations = Vec::new();
    let total_500: u64 = scenarios.iter().map(|s| s.total_500).sum();
    if total_500 > policy.max_http_500_count {
        violations.push(format!(
            "HTTP 5xx responses other than 503 ({total_500}) exceeded max_http_500_count ({})",
            policy.max_http_500_count
        ));
    }

    let total_false_readiness: u64 = scenarios
        .iter()
        .flat_map(|s| &s.steps)
        .map(|st| st.false_readiness_503_count)
        .sum();
    if total_false_readiness > policy.max_false_readiness_503_count {
        violations.push(format!(
            "False-readiness 503 count ({total_false_readiness}) after cluster and node readiness returned 200 exceeded {}",
            policy.max_false_readiness_503_count
        ));
    }

    if !std::iter::once(&policy.max_safe_step_503_rate)
        .chain(policy.scenario_max_503_rate.values())
        .all(|rate| (0.0..=1.0).contains(rate))
    {
        violations
            .push("First-attempt rate limits must be finite proportions in [0, 1]".to_string());
    }
    if scenarios.is_empty() {
        violations.push("No scenarios were measured".to_string());
    }
    for sc in scenarios {
        if sc.steps.is_empty() {
            violations.push(format!("Scenario `{}` has no measured steps", sc.scenario));
        }
        for st in &sc.steps {
            let label = format!("{} c={}", sc.scenario, st.concurrency);
            let Some(evidence) = &st.first_attempts else {
                violations.push(format!("{label}: first-attempt measurements unavailable"));
                continue;
            };
            let attempts: u64 = evidence.operations.values().map(|op| op.total()).sum();
            let success: u64 = evidence.operations.values().map(|op| op.success).sum();
            if attempts < policy.min_step_attempts.max(1) || success == 0 {
                violations.push(format!("{label}: {attempts} measured attempts, {success} successful 2xx (minimum {} attempts and one success)", policy.min_step_attempts.max(1)));
            }
            if sc.scenario == "readiness-recovery" && evidence.recovery_verified != Some(true) {
                violations.push(format!(
                    "{label}: missing verified restart, first cold reads, or post-readiness write evidence"
                ));
            }
            if evidence.post_ready_unexpected > 0 {
                violations.push(format!("{label}: {} writes after confirmed readiness failed with a transport or unexpected response", evidence.post_ready_unexpected));
            }
            if policy.require_subcause_header && evidence.missing_subcause_headers > 0 {
                violations.push(format!(
                    "{label}: {} HTTP 503 responses lacked x-rustfs-503-subcause",
                    evidence.missing_subcause_headers
                ));
            }
            if st.concurrency <= policy.safe_concurrency_ceiling && attempts > 0 {
                let mut ordinary_errors = 0;
                let mut failures = 0;
                for (name, op) in &evidence.operations {
                    let unexpected = op.transport + op.unexpected_response;
                    let unavailable = op.unavailable();
                    failures += unexpected + unavailable;
                    ordinary_errors += unexpected;
                    if sc.scenario == "hot-key-contention" {
                        // This workload writes the same fixed set of keys. Only the server's exact
                        // namespace lock timeout on its writes qualifies for the contention budget.
                        let contention = if matches!(name.as_str(), "PutObject" | "DeleteObject") {
                            op.service_unavailable
                                .get("namespace_lock_timeout")
                                .copied()
                                .unwrap_or(0)
                        } else {
                            0
                        };
                        ordinary_errors += unavailable - contention;
                    }
                }
                let rate_limit = policy
                    .scenario_max_503_rate
                    .get(&sc.scenario)
                    .copied()
                    .unwrap_or(policy.max_safe_step_503_rate);
                if ordinary_errors as f64 / attempts as f64 > policy.max_safe_step_503_rate
                    || failures as f64 / attempts as f64 > rate_limit
                {
                    violations.push(format!("{label}: {failures}/{attempts} first-attempt failures (limit {:.3}%), including {ordinary_errors} failures subject to the ordinary budget (limit {:.3}%)", rate_limit * 100.0, policy.max_safe_step_503_rate * 100.0));
                }
            }
        }
    }

    GateEvaluation {
        passed: violations.is_empty(),
        violations,
    }
}

fn rank_root_causes(
    scenarios: &[ScenarioRunResult],
    events_503: &[Dissected503Event],
) -> Vec<RootCauseEntry> {
    let mut totals: BTreeMap<String, u64> = BTreeMap::new();
    let mut by_scenario: BTreeMap<String, std::collections::BTreeSet<String>> = BTreeMap::new();
    let mut cliff_votes: BTreeMap<String, BTreeMap<String, u64>> = BTreeMap::new();

    for sc in scenarios {
        for st in &sc.steps {
            for (cause, &cnt) in &st.causes_breakdown {
                *totals.entry(cause.clone()).or_insert(0) += cnt;
                by_scenario
                    .entry(cause.clone())
                    .or_default()
                    .insert(format!("{}@c={}", sc.scenario, st.concurrency));
            }
        }
    }

    for ev in events_503 {
        *cliff_votes
            .entry(ev.canonical_cause.clone())
            .or_default()
            .entry(ev.cliff_bucket.as_str().to_string())
            .or_insert(0) += 1;
    }

    let grand_total: u64 = totals.values().sum();
    let mut vec_causes: Vec<(String, u64)> = totals.into_iter().collect();
    vec_causes.sort_by_key(|a| std::cmp::Reverse(a.1));

    vec_causes
        .into_iter()
        .enumerate()
        .map(|(idx, (cause, count))| {
            let dominant_cliff = cliff_votes
                .get(&cause)
                .and_then(|m| m.iter().max_by_key(|(_, v)| *v).map(|(k, _)| k.clone()))
                .unwrap_or_else(|| "n/a".to_string());
            let (hint, fix) = code_hint_for_cause(&cause);
            RootCauseEntry {
                rank: idx + 1,
                share_percent: if grand_total > 0 {
                    ((count as f64 / grand_total as f64) * 10_000.0).round() / 100.0
                } else {
                    0.0
                },
                affected_scenarios: by_scenario
                    .remove(&cause)
                    .map(|s| s.into_iter().collect())
                    .unwrap_or_default(),
                canonical_cause: cause,
                count,
                dominant_cliff_bucket: dominant_cliff,
                server_code_location_hint: hint.to_string(),
                recommended_remediation: fix.to_string(),
            }
        })
        .collect()
}

fn code_hint_for_cause(cause: &str) -> (&'static str, &'static str) {
    match cause {
        "foreground_write_large_put_admission" | "foreground_write_admission" => (
            "rustfs/src/storage/concurrency/manager.rs (RUSTFS_PUT_LARGE_FOREGROUND_ADMISSION, 32 slots / 250ms wait)",
            "Decouple >=32MiB PutObject permits from queued UploadPart bursts, raise wait timeout above 250ms, or scale admission slots with cores/drives",
        ),
        "foreground_write_multipart_part_admission" => (
            "rustfs/src/app/multipart_usecase/upload_part.rs & storage/concurrency/manager.rs (MIN_SIZE_BYTES=0, 256 shared permits)",
            "Bypass foreground large-write semaphore for small bounded UploadParts (<=8MiB) or allocate a dedicated multipart permit budget",
        ),
        "foreground_write_multipart_copy_admission" => (
            "rustfs/src/app/multipart_usecase/upload_part_copy.rs:402 (try_admit_multipart_part_copy 0ms non-blocking reject)",
            "Acquire foreground write admission with bounded wait before taking source object locks, or separate copy admission from UploadPart queue",
        ),
        "namespace_lock_timeout" => (
            "crates/lock/src/distributed_lock.rs & crates/lock/src/fast_lock/state.rs (RUSTFS_OBJECT_LOCK_ACQUIRE_TIMEOUT=5s)",
            "Enable internode channel isolation so bulk I/O cannot stall Lock/UnLock RPCs; mitigate writer-preference reader starvation on hot keys",
        ),
        "namespace_lock_unavailable" => (
            "crates/ecstore/src/cluster/rpc/remote_locker.rs (in_flight_limit=128, 3-timeout circuit breaker) & distributed_lock.rs",
            "Prevent bulk RPC head-of-line blocking on peer lock channels and gate /minio/health/cluster readiness on peer lock channel health",
        ),
        "storage_write_quorum" => (
            "crates/protos/src/lib.rs (INTERNODE_CONTROL_RPC_CONCURRENCY_LIMIT=64, 2MiB H2 window) & crates/ecstore/src/disk/error_reduce.rs",
            "Enable RUSTFS_INTERNODE_CHANNEL_ISOLATION=true by default and enlarge internode HTTP/2 stream/connection windows (4MiB/16MiB)",
        ),
        "storage_read_quorum" | "list_read_quorum_5s_walkdir_cliff" => (
            "rustfs/src/storage/sse.rs (SlowDownRead) & crates/ecstore/src/runtime/instance.rs (ListReadBudget=64, 5s walk_dir timeout)",
            "Isolate internode bulk ReadAll/BatchReadVersion channels and prevent ListReadBudget starvation of metadata quorum reads",
        ),
        "disk_read_permit_exhausted" => (
            "rustfs/src/storage/concurrency/manager.rs (RUSTFS_OBJECT_MAX_CONCURRENT_DISK_READS=64 + 64 degraded, 5s wait)",
            "Scale foreground disk read permits for NVMe/multi-drive pools or tune RUSTFS_OBJECT_MAX_CONCURRENT_DISK_READS",
        ),
        "internode_replay_cache_overflow" => (
            "rustfs/src/storage/rpc/http_service.rs:2188 (RUSTFS_INTERNODE_RPC_REPLAY_CACHE_CAPACITY=1048576)",
            "Shard/evict expired replay-cache nonces faster or raise RUSTFS_INTERNODE_RPC_REPLAY_CACHE_CAPACITY for high-RPS clusters",
        ),
        "storage_timeout" => (
            "crates/config/src/constants/drive.rs (RUSTFS_DRIVE_METADATA_TIMEOUT_SECS=5s) & ecstore remote_disk",
            "Isolate internode bulk RPCs from metadata RPCs and tune RUSTFS_DRIVE_TIMEOUT_PROFILE=high_latency on shared/rotational media",
        ),
        "faulty_or_missing_disk" => (
            "crates/ecstore/src/disk/error_reduce.rs & drive health active check (RUSTFS_DRIVE_ACTIVE_CHECK_TIMEOUT_SECS=5s)",
            "Prevent transient peer RPC queue delays from marking healthy remote drives suspect/faulty",
        ),
        "internode_rpc_unavailable" => (
            "crates/protos/src/lib.rs & tonic peer channel transport",
            "Keep internode channel isolation enabled and verify peer health / H2 keepalive stability",
        ),
        "readiness_pending"
        | "readiness_pending:iam"
        | "readiness_pending:storage_quorum"
        | "readiness_pending:startup_finalization" => (
            "rustfs/src/server/readiness.rs & rustfs/src/server/health.rs",
            "Route client load via /health/ready or /minio/health/cluster so restarting nodes are drained until FullReady",
        ),
        _ => (
            "rustfs/src/error.rs & rustfs/src/server/gateway_handlers/error.rs",
            "Inspect x-rustfs-503-subcause header, OTLP metric deltas, and /rustfs/admin/v3/top/locks snapshot in artifacts",
        ),
    }
}

pub fn write_artifacts(
    out_dir: &Path,
    report: &StressRunReport,
    events_503: &[Dissected503Event],
    admin_snapshots: &[AdminSpikeEvidence],
) -> Result<()> {
    std::fs::create_dir_all(out_dir)?;

    let summary_path = out_dir.join("stress-summary.json");
    std::fs::write(&summary_path, serde_json::to_vec_pretty(report)?)?;

    let verdict_path = out_dir.join("root-cause-verdict.json");
    std::fs::write(
        &verdict_path,
        serde_json::to_vec_pretty(&report.ranked_root_causes)?,
    )?;

    let admin_path = out_dir.join("admin-spike-snapshots.json");
    std::fs::write(&admin_path, serde_json::to_vec_pretty(admin_snapshots)?)?;

    let events_path = out_dir.join("503-events.jsonl");
    let mut writer = BufWriter::new(File::create(events_path)?);
    for ev in events_503 {
        serde_json::to_writer(&mut writer, ev)?;
        writer.write_all(b"\n")?;
    }
    writer.flush()?;

    let md_path = out_dir.join("STRESS_503_REPORT.md");
    std::fs::write(md_path, render_markdown_report(report))?;
    Ok(())
}

pub fn render_markdown_report(report: &StressRunReport) -> String {
    let mut md = String::with_capacity(8192);
    let verdict_badge = if report.gate_evaluation.passed {
        "PASS"
    } else {
        "FAIL"
    };
    let _ = writeln!(
        md,
        "# RustFS High-Concurrency Stress & 503 Attribution Report\n"
    );
    let _ = writeln!(md, "- **Profile**: `{}`", report.profile_name);
    let _ = writeln!(md, "- **Gate Verdict**: **{}**", verdict_badge);
    let _ = writeln!(
        md,
        "- **Cluster Mode**: `{}` (`{}`)",
        report.cluster_mode,
        report.endpoints.join(", ")
    );
    let _ = writeln!(
        md,
        "- **Total Requests (Zero-Retry)**: `{}` | **Total 503**: `{}` (`{:.3}%`) | **Other HTTP 5xx**: `{}` | **OTLP Batches**: `{}`\n",
        report.total_requests,
        report.total_503,
        report.overall_503_rate * 100.0,
        report.total_500,
        report.otlp_batches_received
    );

    if let Some(ceiling) = report.safe_concurrency_ceiling {
        let _ = writeln!(
            md,
            "First-attempt rate budgets apply through c={ceiling}. Higher steps characterize overload. The minimum sample, successful response, non-503 HTTP 5xx and recovery checks span all steps.\n"
        );
    }
    if !report.gate_evaluation.violations.is_empty() {
        let _ = writeln!(md, "## Gate Violations\n");
        for v in &report.gate_evaluation.violations {
            let _ = writeln!(md, "- {}", v);
        }
        let _ = writeln!(md);
    }

    let _ = writeln!(md, "## Ranked HTTP 503 Root Causes\n");
    if report.ranked_root_causes.is_empty() {
        let _ = writeln!(
            md,
            "_Zero HTTP 503 responses observed across all concurrency steps._\n"
        );
    } else {
        let _ = writeln!(
            md,
            "| Rank | Canonical Cause | Count | Share | Dominant Latency Cliff | Code Path | Recommended Fix |"
        );
        let _ = writeln!(md, "|---:|---|---:|---:|---|---|---|");
        for rc in &report.ranked_root_causes {
            let _ = writeln!(
                md,
                "| {} | `{}` | {} | {:.2}% | `{}` | `{}` | {} |",
                rc.rank,
                rc.canonical_cause,
                rc.count,
                rc.share_percent,
                rc.dominant_cliff_bucket,
                rc.server_code_location_hint,
                rc.recommended_remediation
            );
        }
        let _ = writeln!(md);
    }

    let _ = writeln!(md, "## Scenario Concurrency Ramp Breakdown\n");
    let _ = writeln!(
        md,
        "| Scenario | Concurrency | Requests | QPS | 503 Count | 503 Rate | OK P50 (ms) | OK P99 (ms) | 503 P50 (ms) | Top Causes |"
    );
    let _ = writeln!(md, "|---|---:|---:|---:|---:|---:|---:|---:|---:|---|");
    for sc in &report.scenarios {
        for st in &sc.steps {
            let causes_str = if st.causes_breakdown.is_empty() {
                "-".to_string()
            } else {
                st.causes_breakdown
                    .iter()
                    .map(|(k, v)| format!("{k}:{v}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let _ = writeln!(
                md,
                "| `{}` | {} | {} | {:.1} | {} | {:.2}% | {:.2} | {:.2} | {:.2} | {} |",
                sc.scenario,
                st.concurrency,
                st.total_requests,
                st.qps,
                st.http_503_count,
                st.error_503_rate * 100.0,
                st.ok_latency.p50_ms,
                st.ok_latency.p99_ms,
                st.err_503_latency.p50_ms,
                causes_str
            );
        }
    }
    let _ = writeln!(md, "\n## First attempts by operation\n");
    let _ = writeln!(
        md,
        "| Scenario | c | Target | Operation | Attempts | 2xx | Expected 404 | Transport | Other failures | 503s by cause |"
    );
    let _ = writeln!(md, "|---|---:|---|---|---:|---:|---:|---:|---:|---|");
    for sc in &report.scenarios {
        for st in &sc.steps {
            if let Some(evidence) = &st.first_attempts {
                for (lane, ops) in [
                    ("measured", &evidence.operations),
                    ("restart target", &evidence.restart_target),
                ] {
                    for (name, op) in ops {
                        let causes = op
                            .service_unavailable
                            .iter()
                            .map(|(cause, n)| format!("{cause}: {n}"))
                            .collect::<Vec<_>>()
                            .join(", ");
                        let _ = writeln!(
                            md,
                            "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
                            sc.scenario,
                            st.concurrency,
                            lane,
                            name,
                            op.total(),
                            op.success,
                            op.expected_not_found,
                            op.transport,
                            op.unexpected_response,
                            causes
                        );
                    }
                }
            }
        }
    }
    for sc in &report.scenarios {
        for st in &sc.steps {
            if let Some(evidence) = &st.first_attempts
                && let Some(verified) = evidence.recovery_verified
            {
                let cold_reads = match evidence.first_cold_reads_verified {
                    Some(true) => "passed",
                    Some(false) => "failed",
                    None => "unavailable",
                };
                let _ = writeln!(
                    md,
                    "\nRecovery c={}: {} cluster-only observations, first cold reads {cold_reads}, {} successful writes in {} post-readiness probes, verified={verified}.",
                    st.concurrency,
                    evidence.cluster_only_probes,
                    evidence.post_ready_successes,
                    evidence.post_ready_probes
                );
            }
        }
    }
    md
}

fn successful_qps(step: &StepMetrics) -> String {
    // Historical ok_2xx_count included selected 404 responses.
    if step.first_attempts.is_some() && step.duration_secs > 0.0 {
        format!("{:.1}", step.ok_2xx_count as f64 / step.duration_secs)
    } else {
        "n/a".to_string()
    }
}

pub fn render_ab_comparison(baseline: &StressRunReport, candidate: &StressRunReport) -> String {
    let mut md = String::with_capacity(4096);
    let _ = writeln!(md, "# RustFS Before vs. After A/B Stress 503 Comparison\n");
    let _ = writeln!(
        md,
        "- **Baseline Total 503**: `{}` / `{}` (`{:.3}%`) | Gate: `{}`",
        baseline.total_503,
        baseline.total_requests,
        baseline.overall_503_rate * 100.0,
        if baseline.gate_evaluation.passed {
            "PASS"
        } else {
            "FAIL"
        }
    );
    let _ = writeln!(
        md,
        "- **Candidate Total 503**: `{}` / `{}` (`{:.3}%`) | Gate: `{}`\n",
        candidate.total_503,
        candidate.total_requests,
        candidate.overall_503_rate * 100.0,
        if candidate.gate_evaluation.passed {
            "PASS"
        } else {
            "FAIL"
        }
    );

    if baseline.safe_concurrency_ceiling.is_none() || candidate.safe_concurrency_ceiling.is_none() {
        let _ = writeln!(
            md,
            "Historical gate verdicts use the policy of their original run. Historical OK latency may include 404s, and first-attempt evidence is unavailable.\n"
        );
    }
    let _ = writeln!(
        md,
        "| Scenario | Concurrency | Baseline QPS | Candidate QPS | Baseline 2xx/s | Candidate 2xx/s | Baseline 503 (%) | Candidate 503 (%) | Baseline P99 (ms) | Candidate P99 (ms) |"
    );
    let _ = writeln!(md, "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|");

    for b_sc in &baseline.scenarios {
        let c_sc = candidate
            .scenarios
            .iter()
            .find(|s| s.scenario == b_sc.scenario);
        for b_st in &b_sc.steps {
            let c_st =
                c_sc.and_then(|s| s.steps.iter().find(|st| st.concurrency == b_st.concurrency));
            if let Some(c_st) = c_st {
                let _ = writeln!(
                    md,
                    "| `{}` | {} | {:.1} | {:.1} | {} | {} | {} ({:.2}%) | {} ({:.2}%) | {:.2} | {:.2} |",
                    b_sc.scenario,
                    b_st.concurrency,
                    b_st.qps,
                    c_st.qps,
                    successful_qps(b_st),
                    successful_qps(c_st),
                    b_st.http_503_count,
                    b_st.error_503_rate * 100.0,
                    c_st.http_503_count,
                    c_st.error_503_rate * 100.0,
                    b_st.ok_latency.p99_ms,
                    c_st.ok_latency.p99_ms,
                );
            }
        }
    }
    md
}

#[cfg(test)]
mod gate_tests {
    use super::*;
    use crate::workloads::{FirstAttempts, OperationAttempts};

    fn scenario(name: &str, concurrency: usize, evidence: FirstAttempts) -> ScenarioRunResult {
        ScenarioRunResult {
            scenario: name.to_owned(),
            steps: vec![StepMetrics {
                concurrency,
                first_attempts: Some(evidence),
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    fn evidence(op: OperationAttempts) -> FirstAttempts {
        FirstAttempts {
            operations: BTreeMap::from([("PutObject".to_owned(), op)]),
            ..Default::default()
        }
    }

    #[test]
    fn empty_or_unusable_measurements_never_pass() {
        let policy = GatePolicy::default();
        assert!(!evaluate_gate(&policy, &[]).passed);
        assert!(!evaluate_gate(&policy, &[ScenarioRunResult::default()]).passed);
        for c in [64, 512] {
            for counts in [
                OperationAttempts::default(),
                OperationAttempts {
                    transport: 400,
                    ..Default::default()
                },
                OperationAttempts {
                    unexpected_response: 400,
                    ..Default::default()
                },
                OperationAttempts {
                    expected_not_found: 400,
                    ..Default::default()
                },
            ] {
                assert!(
                    !evaluate_gate(
                        &policy,
                        &[scenario("hot-key-contention", c, evidence(counts))]
                    )
                    .passed
                );
            }
        }
        let policy = GatePolicy {
            min_step_attempts: 100,
            ..policy
        };
        let few = evidence(OperationAttempts {
            success: 99,
            ..Default::default()
        });
        assert!(!evaluate_gate(&policy, &[scenario("mixed-release-gate", 64, few)]).passed);
    }

    #[test]
    fn exact_safe_budget_and_hot_key_override_apply_to_first_attempts() {
        let policy = GatePolicy {
            max_safe_step_503_rate: 0.002,
            ..Default::default()
        };
        let counts = OperationAttempts {
            success: 499,
            transport: 1,
            ..Default::default()
        };
        assert!(
            evaluate_gate(
                &policy,
                &[scenario("mixed-release-gate", 128, evidence(counts))]
            )
            .passed
        );
        let counts = OperationAttempts {
            success: 398,
            transport: 1,
            unexpected_response: 1,
            ..Default::default()
        };
        assert!(
            !evaluate_gate(
                &policy,
                &[scenario(
                    "hot-key-contention",
                    128,
                    evidence(counts.clone())
                )]
            )
            .passed
        );
        assert!(
            evaluate_gate(
                &policy,
                &[scenario("hot-key-contention", 256, evidence(counts))]
            )
            .passed
        );
        let counts = OperationAttempts {
            success: 750,
            expected_not_found: 1,
            service_unavailable: BTreeMap::from([("namespace_lock_timeout".into(), 249)]),
            ..Default::default()
        };
        assert!(
            evaluate_gate(
                &policy,
                &[scenario("hot-key-contention", 128, evidence(counts))]
            )
            .passed
        );
        let rare = OperationAttempts {
            success: 4_000_000,
            service_unavailable: BTreeMap::from([("quorum".into(), 1)]),
            ..Default::default()
        };
        assert!(
            !evaluate_gate(
                &GatePolicy::default(),
                &[scenario("mixed", 128, evidence(rare))]
            )
            .passed
        );
    }

    #[test]
    fn hot_key_allowance_covers_only_attributed_lock_timeouts_on_hot_writes() {
        let policy = GatePolicy {
            max_safe_step_503_rate: 0.002,
            ..Default::default()
        };
        for (operation, cause, allowed) in [
            ("PutObject", "namespace_lock_timeout", true),
            ("DeleteObject", "namespace_lock_timeout", true),
            ("GetObject", "namespace_lock_timeout", false),
            ("PutObject", "storage_write_quorum", false),
            ("PutObject", "namespace_lock_unavailable", false),
            ("PutObject", "service_unavailable_other", false),
            ("PutObject", "service_unavailable_5s_timeout_cliff", false),
        ] {
            let counts = OperationAttempts {
                success: 760,
                service_unavailable: BTreeMap::from([(cause.into(), 240)]),
                ..Default::default()
            };
            let sample = FirstAttempts {
                operations: BTreeMap::from([(operation.into(), counts)]),
                ..Default::default()
            };
            assert_eq!(
                evaluate_gate(&policy, &[scenario("hot-key-contention", 128, sample)]).passed,
                allowed,
                "{operation}/{cause}"
            );
        }
        // Exercise each ceiling independently, including exactly at both limits.
        for (lock_timeouts, quorum_failures, allowed) in
            [(248, 0, true), (249, 0, false), (240, 1, false)]
        {
            let counts = OperationAttempts {
                success: 1000 - lock_timeouts - quorum_failures - 2,
                transport: 1,
                unexpected_response: 1,
                service_unavailable: BTreeMap::from([
                    ("namespace_lock_timeout".into(), lock_timeouts),
                    ("storage_write_quorum".into(), quorum_failures),
                ]),
                ..Default::default()
            };
            assert_eq!(
                evaluate_gate(
                    &policy,
                    &[scenario("hot-key-contention", 128, evidence(counts))]
                )
                .passed,
                allowed
            );
        }
        // User-configured overrides for other scenarios keep their original 503 semantics.
        let policy = GatePolicy {
            scenario_max_503_rate: BTreeMap::from([("multipart-blitz".into(), 0.25)]),
            ..policy
        };
        let counts = OperationAttempts {
            success: 760,
            service_unavailable: BTreeMap::from([("foreground_write_admission".into(), 240)]),
            ..Default::default()
        };
        assert!(
            evaluate_gate(
                &policy,
                &[scenario("multipart-blitz", 128, evidence(counts))]
            )
            .passed
        );
    }

    #[test]
    fn restart_target_does_not_inflate_the_survivor_traffic_error_budget() {
        let policy = GatePolicy::default();
        let mut data = evidence(OperationAttempts {
            success: 500,
            ..Default::default()
        });
        data.restart_target.insert(
            "PutObject".into(),
            OperationAttempts {
                transport: 200,
                ..Default::default()
            },
        );
        data.recovery_verified = Some(false);
        assert!(
            !evaluate_gate(&policy, &[scenario("readiness-recovery", 64, data.clone())]).passed
        );
        data.recovery_verified = Some(true);
        data.post_ready_successes = 1;
        data.post_ready_probes = 1;
        assert!(evaluate_gate(&policy, &[scenario("readiness-recovery", 64, data.clone())]).passed);
        data.post_ready_unexpected = 1;
        assert!(!evaluate_gate(&policy, &[scenario("readiness-recovery", 64, data)]).passed);
    }
}
