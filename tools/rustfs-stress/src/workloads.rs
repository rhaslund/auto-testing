use crate::client::{AttemptTarget, RawS3Response, ZeroRetryS3Client};
use crate::cluster::SpawnedLocalCluster;
use crate::config::{ScenarioConfig, ScenarioKind};
use crate::dissector::{
    Dissected503Event, LatencySummary, LatencyTracker, dissect_response, parse_s3_xml_errors,
};
use crate::signer::PrehashedPayload;
use crate::telemetry::{AdminDiagnosticsCorrelator, OtlpMetricsStore};
use anyhow::Result;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// One outcome per measured S3 request, before any optional shadow retry.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OperationAttempts {
    pub success: u64,
    pub expected_not_found: u64,
    pub transport: u64,
    pub unexpected_response: u64,
    pub service_unavailable: BTreeMap<String, u64>,
}

impl OperationAttempts {
    pub fn unavailable(&self) -> u64 {
        self.service_unavailable.values().sum()
    }
    pub fn total(&self) -> u64 {
        self.success
            + self.expected_not_found
            + self.transport
            + self.unexpected_response
            + self.unavailable()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FirstAttempts {
    /// Normal traffic, including writes pinned to a recovered node after its health probe passed.
    pub operations: BTreeMap<String, OperationAttempts>,
    /// Unpinned workload requests routed directly to the deliberately restarted node.
    pub restart_target: BTreeMap<String, OperationAttempts>,
    pub missing_subcause_headers: u64,
    pub post_ready_probes: u64,
    pub post_ready_successes: u64,
    pub post_ready_unexpected: u64,
    pub cluster_only_probes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_cold_reads_verified: Option<bool>,
    pub recovery_verified: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(Default))]
pub struct StepMetrics {
    pub concurrency: usize,
    pub duration_secs: f64,
    pub total_requests: u64,
    pub qps: f64,
    /// Absent in reports produced before first-attempt accounting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_attempts: Option<FirstAttempts>,
    pub ok_2xx_count: u64,
    pub http_4xx_count: u64,
    pub http_500_count: u64,
    pub http_503_count: u64,
    pub embedded_200_503_count: u64,
    pub transport_error_count: u64,
    pub connection_close_on_503_count: u64,
    pub false_readiness_503_count: u64,
    /// Number of 503s that succeeded on immediate follow-up shadow retry (quantifies SDK retry masking!).
    pub sdk_shadow_masked_503_count: u64,
    pub error_503_rate: f64,
    pub causes_breakdown: BTreeMap<String, u64>,
    pub s3_codes_breakdown: BTreeMap<String, u64>,
    pub operations_503_breakdown: BTreeMap<String, u64>,
    pub endpoint_503_skew: BTreeMap<String, u64>,
    pub ok_latency: LatencySummary,
    pub err_503_latency: LatencySummary,
    pub otlp_metric_deltas: BTreeMap<String, f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(Default))]
pub struct ScenarioRunResult {
    pub scenario: String,
    pub description: String,
    pub first_503_concurrency_knee: Option<usize>,
    pub max_zero_503_concurrency: Option<usize>,
    pub total_requests: u64,
    pub total_503: u64,
    pub total_500: u64,
    pub steps: Vec<StepMetrics>,
}

enum Outcome<'a> {
    Success,
    ExpectedNotFound,
    Transport,
    UnexpectedResponse,
    Unavailable(&'a str),
}

impl FirstAttempts {
    fn record(
        &mut self,
        operation: &str,
        outcome: Outcome<'_>,
        direct_restart: bool,
        after_ready: bool,
    ) {
        let lane = if direct_restart {
            &mut self.restart_target
        } else {
            &mut self.operations
        };
        let op = lane.entry(operation.to_owned()).or_default();
        if after_ready {
            self.post_ready_probes += 1;
            self.post_ready_successes += u64::from(matches!(outcome, Outcome::Success));
            self.post_ready_unexpected += u64::from(matches!(
                outcome,
                Outcome::Transport | Outcome::UnexpectedResponse
            ));
        }
        match outcome {
            Outcome::Success => op.success += 1,
            Outcome::ExpectedNotFound => op.expected_not_found += 1,
            Outcome::Transport => op.transport += 1,
            Outcome::UnexpectedResponse => op.unexpected_response += 1,
            Outcome::Unavailable(cause) => {
                *op.service_unavailable.entry(cause.to_owned()).or_default() += 1
            }
        }
    }
}

fn expected_hot_key_miss(scenario: &str, response: &RawS3Response) -> bool {
    if scenario != "hot-key-contention" || response.status != http::StatusCode::NOT_FOUND {
        return false;
    }
    match response.operation {
        "HeadObject" => response.body.is_empty(),
        "GetObject" => parse_s3_xml_errors(&response.body).iter().any(|error| {
            matches!(
                error.code.as_str(),
                "NoSuchKey" | "NoSuchVersion" | "NotFound"
            )
        }),
        _ => false,
    }
}

struct SharedStepCollector {
    scenario: String,
    concurrency: usize,
    total_requests: AtomicU64,
    ok_2xx_count: AtomicU64,
    http_4xx_count: AtomicU64,
    http_500_count: AtomicU64,
    http_503_count: AtomicU64,
    embedded_200_503_count: AtomicU64,
    transport_error_count: AtomicU64,
    connection_close_on_503_count: AtomicU64,
    false_readiness_503_count: AtomicU64,
    sdk_shadow_masked_503_count: AtomicU64,
    ok_latency: Mutex<LatencyTracker>,
    err_503_latency: Mutex<LatencyTracker>,
    causes_breakdown: Mutex<BTreeMap<String, u64>>,
    s3_codes_breakdown: Mutex<BTreeMap<String, u64>>,
    operations_503_breakdown: Mutex<BTreeMap<String, u64>>,
    endpoint_503_skew: Mutex<BTreeMap<String, u64>>,
    sampled_503_events: Mutex<Vec<Dissected503Event>>,
    correlator: AdminDiagnosticsCorrelator,
    restart_target: Option<String>,
    attempts: Mutex<FirstAttempts>,
}

impl SharedStepCollector {
    fn new(
        scenario: &str,
        concurrency: usize,
        correlator: AdminDiagnosticsCorrelator,
        restart_target: Option<String>,
    ) -> Self {
        Self {
            scenario: scenario.to_string(),
            concurrency,
            total_requests: AtomicU64::new(0),
            ok_2xx_count: AtomicU64::new(0),
            http_4xx_count: AtomicU64::new(0),
            http_500_count: AtomicU64::new(0),
            http_503_count: AtomicU64::new(0),
            embedded_200_503_count: AtomicU64::new(0),
            transport_error_count: AtomicU64::new(0),
            connection_close_on_503_count: AtomicU64::new(0),
            false_readiness_503_count: AtomicU64::new(0),
            sdk_shadow_masked_503_count: AtomicU64::new(0),
            ok_latency: Mutex::new(LatencyTracker::default()),
            err_503_latency: Mutex::new(LatencyTracker::default()),
            causes_breakdown: Mutex::new(BTreeMap::new()),
            s3_codes_breakdown: Mutex::new(BTreeMap::new()),
            operations_503_breakdown: Mutex::new(BTreeMap::new()),
            endpoint_503_skew: Mutex::new(BTreeMap::new()),
            sampled_503_events: Mutex::new(Vec::new()),
            correlator,
            restart_target,
            attempts: Mutex::new(FirstAttempts::default()),
        }
    }

    fn record_response(&self, res: Result<RawS3Response>, explicit_false_readiness: bool) -> bool {
        self.record_result(res, explicit_false_readiness, true)
    }

    fn record_result(
        &self,
        res: Result<RawS3Response>,
        explicit_false_readiness: bool,
        valid_payload: bool,
    ) -> bool {
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        let (operation, endpoint) = match &res {
            Ok(resp) => (resp.operation, Some(resp.endpoint.as_str())),
            Err(error) => error
                .downcast_ref::<AttemptTarget>()
                .map(|target| (target.operation, Some(target.endpoint.as_str())))
                .unwrap_or(("unattributed", None)),
        };
        let direct_restart = !explicit_false_readiness
            && endpoint.is_some()
            && endpoint == self.restart_target.as_deref();
        let record = |outcome| {
            self.attempts.lock().record(
                operation,
                outcome,
                direct_restart,
                explicit_false_readiness,
            )
        };
        let Ok(ref resp) = res else {
            record(Outcome::Transport);
            self.transport_error_count.fetch_add(1, Ordering::Relaxed);
            return false;
        };

        let health_was_200 = explicit_false_readiness
            || self
                .correlator
                .health_cluster_is_200
                .load(Ordering::Relaxed);
        if let Some(ev) = dissect_response(
            &self.scenario,
            self.concurrency,
            resp.operation,
            &resp.endpoint,
            resp.status,
            &resp.headers,
            &resp.body,
            resp.latency_us,
            health_was_200,
        ) {
            record(Outcome::Unavailable(&ev.canonical_cause));
            if !ev.embedded_in_200_xml && ev.subcause_header.as_deref().is_none_or(str::is_empty) {
                self.attempts.lock().missing_subcause_headers += 1;
            }
            self.http_503_count.fetch_add(1, Ordering::Relaxed);
            if ev.embedded_in_200_xml {
                self.embedded_200_503_count.fetch_add(1, Ordering::Relaxed);
            }
            if ev.connection_closed {
                self.connection_close_on_503_count
                    .fetch_add(1, Ordering::Relaxed);
            }
            if explicit_false_readiness {
                self.false_readiness_503_count
                    .fetch_add(1, Ordering::Relaxed);
            }
            self.err_503_latency.lock().record(resp.latency_us);
            *self
                .causes_breakdown
                .lock()
                .entry(ev.canonical_cause.clone())
                .or_insert(0) += 1;
            *self
                .s3_codes_breakdown
                .lock()
                .entry(ev.s3_code.clone())
                .or_insert(0) += 1;
            *self
                .operations_503_breakdown
                .lock()
                .entry(ev.operation.clone())
                .or_insert(0) += 1;
            *self
                .endpoint_503_skew
                .lock()
                .entry(ev.endpoint.clone())
                .or_insert(0) += 1;

            let mut events = self.sampled_503_events.lock();
            if events.len() < 2_500 {
                events.push(ev);
            }
            drop(events);
            self.correlator.notify_503_spike();
            return true;
        }

        // These S3 operations may return an application error inside an HTTP 200.
        let embedded_error = resp.status == http::StatusCode::OK
            && matches!(
                resp.operation,
                "DeleteObjects" | "CompleteMultipartUpload" | "CopyObject" | "UploadPartCopy"
            )
            && !parse_s3_xml_errors(&resp.body).is_empty();
        if resp.status.is_success() && !embedded_error && valid_payload {
            record(Outcome::Success);
            self.ok_2xx_count.fetch_add(1, Ordering::Relaxed);
            self.ok_latency.lock().record(resp.latency_us);
        } else if expected_hot_key_miss(&self.scenario, resp) {
            record(Outcome::ExpectedNotFound);
        } else {
            record(Outcome::UnexpectedResponse);
            if resp.status.is_client_error() {
                self.http_4xx_count.fetch_add(1, Ordering::Relaxed);
            } else if resp.status.is_server_error() {
                self.http_500_count.fetch_add(1, Ordering::Relaxed);
            }
        }
        false
    }
}

struct PayloadBank {
    small: PrehashedPayload,
    large: PrehashedPayload,
    part: PrehashedPayload,
}

pub async fn execute_scenario(
    cfg: &ScenarioConfig,
    client: &ZeroRetryS3Client,
    otlp_store: Option<&OtlpMetricsStore>,
    correlator: &AdminDiagnosticsCorrelator,
    mut local_cluster: Option<&mut SpawnedLocalCluster>,
    sdk_retry_shadow: bool,
    all_503_events_out: &mut Vec<Dissected503Event>,
) -> Result<ScenarioRunResult> {
    let bucket = format!(
        "stress-{}-{}",
        cfg.kind.as_str(),
        &uuid::Uuid::new_v4().simple().to_string()[..6]
    );
    client.ensure_bucket(&bucket, cfg.enable_versioning).await?;

    let payloads = Arc::new(PayloadBank {
        small: PrehashedPayload::deterministic(cfg.small_object_bytes, 0x1111),
        large: PrehashedPayload::deterministic(cfg.large_object_bytes, 0x2222),
        part: PrehashedPayload::deterministic(cfg.multipart_part_bytes, 0x3333),
    });

    // Seed baseline objects for GET / HEAD / LIST / UploadPartCopy workloads.
    seed_bucket(
        client,
        &bucket,
        cfg.seed_objects,
        &payloads.small,
        &payloads.part,
    )
    .await?;

    let mut steps_out = Vec::with_capacity(cfg.concurrency_steps.len());
    let mut first_503_knee = None;
    let mut max_zero_503 = None;

    for &concurrency in &cfg.concurrency_steps {
        let before_otlp = otlp_store
            .map(OtlpMetricsStore::snapshot)
            .unwrap_or_default();
        let restart_idx = 2;
        let restart_target = (cfg.kind == ScenarioKind::ReadinessRecovery
            && local_cluster
                .as_ref()
                .is_some_and(|cluster| cluster.node_count() >= 4))
        .then(|| client.endpoints()[restart_idx].base_url.clone());
        let cold_key = if restart_target.is_some() {
            let key = format!("rejoin-cold/{}", uuid::Uuid::new_v4().simple());
            let response = client.put_object(&bucket, &key, &payloads.part).await?;
            anyhow::ensure!(
                response.status.is_success(),
                "cold rejoin seed failed: {}",
                response.status
            );
            Some(key)
        } else {
            None
        };
        let collector = Arc::new(SharedStepCollector::new(
            cfg.kind.as_str(),
            concurrency,
            correlator.clone(),
            restart_target,
        ));
        let stop = Arc::new(AtomicBool::new(false));
        let step_started = Instant::now();
        let step_duration = Duration::from_secs(cfg.step_duration_secs);

        // Spawn N concurrent zero-retry worker tasks.
        let mut handles = Vec::with_capacity(concurrency);
        for worker_id in 0..concurrency {
            let cli = client.clone();
            let bkt = bucket.clone();
            let col = Arc::clone(&collector);
            let stop_flag = Arc::clone(&stop);
            let sc_cfg = cfg.clone();
            let bank = Arc::clone(&payloads);

            handles.push(tokio::spawn(async move {
                let mut iter: u64 = 0;
                while !stop_flag.load(Ordering::Relaxed) {
                    run_single_worker_op(
                        worker_id,
                        iter,
                        &sc_cfg,
                        &cli,
                        &bkt,
                        &bank,
                        &col,
                        sdk_retry_shadow,
                    )
                    .await;
                    iter = iter.wrapping_add(1);
                }
            }));
        }

        if cfg.kind == ScenarioKind::ReadinessRecovery {
            collector.attempts.lock().recovery_verified = Some(false);
            if let Some(cluster) = local_cluster.as_deref_mut()
                && let Some(cold_key) = cold_key.as_deref()
            {
                tokio::time::sleep(Duration::from_secs(2)).await;
                if cluster
                    .restart_node(restart_idx, Duration::from_millis(800))
                    .await
                    .is_ok()
                {
                    let mut first_cold_reads = None;
                    let probe_deadline = Instant::now() + Duration::from_secs(5);
                    while Instant::now() < probe_deadline {
                        let admission = tokio::time::timeout_at(
                            probe_deadline.into(),
                            crate::rejoin_probe::admission(client, restart_idx),
                        )
                        .await;
                        match admission {
                            Ok(crate::rejoin_probe::RejoinAdmission::ClusterOnly) => {
                                collector.attempts.lock().cluster_only_probes += 1;
                            }
                            Ok(crate::rejoin_probe::RejoinAdmission::NodeAndClusterReady) => {
                                let probe_key =
                                    format!("readiness-probe/{}", uuid::Uuid::new_v4().simple());
                                let put = client.put_object_pinned(
                                    &bucket,
                                    &probe_key,
                                    &payloads.small,
                                    restart_idx,
                                );
                                let put_res = if first_cold_reads.is_none() {
                                    let reads = tokio::time::timeout_at(
                                        probe_deadline.into(),
                                        crate::rejoin_probe::first_cold_reads_match(
                                            client,
                                            &bucket,
                                            cold_key,
                                            &payloads.part.bytes,
                                        ),
                                    );
                                    let (put_res, reads) = tokio::join!(put, reads);
                                    first_cold_reads = Some(reads.unwrap_or(false));
                                    put_res
                                } else {
                                    put.await
                                };
                                collector.record_response(put_res, true);
                            }
                            Ok(crate::rejoin_probe::RejoinAdmission::ClusterUnavailable) => {}
                            Err(_) => break,
                        }
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    let ready = cluster
                        .wait_all_nodes_ready(Duration::from_secs(30))
                        .await
                        .is_ok();
                    let mut attempts = collector.attempts.lock();
                    attempts.first_cold_reads_verified = first_cold_reads;
                    attempts.recovery_verified = Some(
                        ready
                            && attempts.post_ready_successes > 0
                            && first_cold_reads == Some(true),
                    );
                }
                let remaining = step_duration.saturating_sub(step_started.elapsed());
                if !remaining.is_zero() {
                    tokio::time::sleep(remaining).await;
                }
            } else {
                tokio::time::sleep(step_duration).await;
            }
        } else {
            tokio::time::sleep(step_duration).await;
        }

        stop.store(true, Ordering::Relaxed);
        for h in handles {
            h.await?;
        }
        let elapsed_secs = step_started.elapsed().as_secs_f64().max(0.001);

        // Allow 1.2s for the 1s OTLP exporter interval in RustFS to flush the step's counters.
        if otlp_store.is_some() {
            tokio::time::sleep(Duration::from_millis(1200)).await;
        }
        let after_otlp = otlp_store
            .map(OtlpMetricsStore::snapshot)
            .unwrap_or_default();
        let otlp_deltas = OtlpMetricsStore::diff(&before_otlp, &after_otlp);

        let total = collector.total_requests.load(Ordering::Relaxed);
        let c503 = collector.http_503_count.load(Ordering::Relaxed);
        let c500 = collector.http_500_count.load(Ordering::Relaxed);
        if c503 > 0 && first_503_knee.is_none() {
            first_503_knee = Some(concurrency);
        }
        if c503 == 0
            && first_503_knee.is_none()
            && collector.ok_2xx_count.load(Ordering::Relaxed) > 0
        {
            max_zero_503 = Some(concurrency);
        }

        all_503_events_out.extend(collector.sampled_503_events.lock().drain(..));

        let rate = if total > 0 {
            c503 as f64 / total as f64
        } else {
            0.0
        };
        let ok_lat = collector.ok_latency.lock().summary();
        let err_lat = collector.err_503_latency.lock().summary();

        let step_metrics = StepMetrics {
            concurrency,
            first_attempts: Some(std::mem::take(&mut *collector.attempts.lock())),
            duration_secs: (elapsed_secs * 100.0).round() / 100.0,
            total_requests: total,
            qps: ((total as f64 / elapsed_secs) * 10.0).round() / 10.0,
            ok_2xx_count: collector.ok_2xx_count.load(Ordering::Relaxed),
            http_4xx_count: collector.http_4xx_count.load(Ordering::Relaxed),
            http_500_count: c500,
            http_503_count: c503,
            embedded_200_503_count: collector.embedded_200_503_count.load(Ordering::Relaxed),
            transport_error_count: collector.transport_error_count.load(Ordering::Relaxed),
            connection_close_on_503_count: collector
                .connection_close_on_503_count
                .load(Ordering::Relaxed),
            false_readiness_503_count: collector.false_readiness_503_count.load(Ordering::Relaxed),
            sdk_shadow_masked_503_count: collector
                .sdk_shadow_masked_503_count
                .load(Ordering::Relaxed),
            error_503_rate: (rate * 1_000_000.0).round() / 1_000_000.0,
            causes_breakdown: collector.causes_breakdown.lock().clone(),
            s3_codes_breakdown: collector.s3_codes_breakdown.lock().clone(),
            operations_503_breakdown: collector.operations_503_breakdown.lock().clone(),
            endpoint_503_skew: collector.endpoint_503_skew.lock().clone(),
            ok_latency: ok_lat,
            err_503_latency: err_lat,
            otlp_metric_deltas: otlp_deltas,
        };
        eprintln!(
            "[rustfs-stress] {} c={} -> reqs={} qps={:.1} 503={} ({:.2}%) p99_ok={:.1}ms causes={:?}",
            cfg.kind.as_str(),
            concurrency,
            step_metrics.total_requests,
            step_metrics.qps,
            step_metrics.http_503_count,
            step_metrics.error_503_rate * 100.0,
            step_metrics.ok_latency.p99_ms,
            step_metrics.causes_breakdown
        );
        steps_out.push(step_metrics);
    }

    let total_requests = steps_out.iter().map(|s| s.total_requests).sum();
    let total_503 = steps_out.iter().map(|s| s.http_503_count).sum();
    let total_500 = steps_out.iter().map(|s| s.http_500_count).sum();

    Ok(ScenarioRunResult {
        scenario: cfg.kind.as_str().to_string(),
        description: cfg.kind.description().to_string(),
        first_503_concurrency_knee: first_503_knee,
        max_zero_503_concurrency: max_zero_503,
        total_requests,
        total_503,
        total_500,
        steps: steps_out,
    })
}

async fn seed_bucket(
    client: &ZeroRetryS3Client,
    bucket: &str,
    seed_count: usize,
    small_payload: &PrehashedPayload,
    part_payload: &PrehashedPayload,
) -> Result<()> {
    // Seed a copy-source object for UploadPartCopy
    let response = client
        .put_object(bucket, "copy-src/part-template", part_payload)
        .await?;
    anyhow::ensure!(
        response.status.is_success(),
        "copy source seed failed: {}",
        response.status
    );

    let sem = Arc::new(tokio::sync::Semaphore::new(32));
    let mut tasks = Vec::with_capacity(seed_count);
    for idx in 0..seed_count {
        let permit = Arc::clone(&sem).acquire_owned().await?;
        let cli = client.clone();
        let bkt = bucket.to_string();
        let p = small_payload.clone();
        tasks.push(tokio::spawn(async move {
            let _permit = permit;
            let prefix = idx % 8;
            let key = format!("seed/p{prefix}/obj-{idx:05}");
            let response = cli.put_object(&bkt, &key, &p).await?;
            anyhow::ensure!(
                response.status.is_success(),
                "seed PUT failed for {key}: {}",
                response.status
            );
            Ok::<(), anyhow::Error>(())
        }));
    }
    for t in tasks {
        t.await??;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_single_worker_op(
    worker_id: usize,
    iter: u64,
    cfg: &ScenarioConfig,
    client: &ZeroRetryS3Client,
    bucket: &str,
    bank: &PayloadBank,
    collector: &SharedStepCollector,
    sdk_retry_shadow: bool,
) {
    let selector = ((worker_id as u64).wrapping_mul(31).wrapping_add(iter)) % 100;

    match cfg.kind {
        ScenarioKind::SmallPutStorm => {
            if selector < 70 {
                let key = format!("storm/w{worker_id}/obj-{}", iter % 512);
                let saw_503 = collector
                    .record_response(client.put_object(bucket, &key, &bank.small).await, false);
                if saw_503 && sdk_retry_shadow {
                    shadow_retry_put(client, bucket, &key, &bank.small, collector).await;
                }
            } else {
                let idx = ((worker_id as u64 + iter) as usize) % cfg.seed_objects.max(1);
                let key = format!("seed/p{}/obj-{idx:05}", idx % 8);
                let _ = collector.record_response(client.get_object(bucket, &key).await, false);
            }
        }
        ScenarioKind::HotKeyContention => {
            let hot_idx = ((worker_id as u64 + iter) as usize) % cfg.hot_key_count.max(1);
            let key = format!("hotkey/shared-{hot_idx}");
            match selector {
                0..=44 => {
                    let saw_503 = collector
                        .record_response(client.put_object(bucket, &key, &bank.small).await, false);
                    if saw_503 && sdk_retry_shadow {
                        shadow_retry_put(client, bucket, &key, &bank.small, collector).await;
                    }
                }
                45..=79 => {
                    let _ = collector.record_response(client.get_object(bucket, &key).await, false);
                }
                80..=91 => {
                    let _ =
                        collector.record_response(client.head_object(bucket, &key).await, false);
                }
                _ => {
                    let _ =
                        collector.record_response(client.delete_object(bucket, &key).await, false);
                }
            }
        }
        ScenarioKind::MultipartBlitz => {
            // Mix of:
            // - 35% >=32 MiB direct PutObject (250ms foreground write admission gate!)
            // - 45% Multipart lifecycle with small UploadPart
            // - 20% Multipart UploadPartCopy (0ms non-blocking try_admit!)
            if selector < 35 {
                let key = format!("mp-large-put/w{worker_id}/obj-{}", iter % 16);
                let saw_503 = collector
                    .record_response(client.put_object(bucket, &key, &bank.large).await, false);
                if saw_503 && sdk_retry_shadow {
                    shadow_retry_put(client, bucket, &key, &bank.large, collector).await;
                }
            } else {
                let key = format!("mp-upload/w{worker_id}/obj-{iter}");
                let (create_resp, maybe_uid) =
                    match client.create_multipart_upload(bucket, &key).await {
                        Ok(created) => created,
                        Err(error) => {
                            collector.record_response(Err(error), false);
                            return;
                        }
                    };
                collector.record_result(Ok(create_resp), false, maybe_uid.is_some());
                let Some(uid) = maybe_uid else {
                    return;
                };

                let mut etags = Vec::with_capacity(cfg.multipart_parts_count);
                let mut aborted = false;
                for pnum in 1..=cfg.multipart_parts_count {
                    let part_res = if selector >= 80 && pnum == 1 {
                        client
                            .upload_part_copy(
                                bucket,
                                &key,
                                &uid,
                                pnum,
                                bucket,
                                "copy-src/part-template",
                            )
                            .await
                    } else {
                        client
                            .upload_part(bucket, &key, &uid, pnum, &bank.part)
                            .await
                    };
                    match part_res {
                        Ok((resp, maybe_etag)) => {
                            let is_503 =
                                collector.record_result(Ok(resp), false, maybe_etag.is_some());
                            if let Some(etag) = maybe_etag.filter(|_| !is_503) {
                                etags.push((pnum, etag));
                            } else {
                                aborted = true;
                                break;
                            }
                        }
                        Err(e) => {
                            let _ = collector.record_response(Err(e), false);
                            aborted = true;
                            break;
                        }
                    }
                }
                if aborted {
                    // Compensating cleanup is outside the measured workload.
                    let _ = client.abort_multipart_upload(bucket, &key, &uid).await;
                } else {
                    let _ = collector.record_response(
                        client
                            .complete_multipart_upload(bucket, &key, &uid, &etags)
                            .await,
                        false,
                    );
                }
            }
        }
        ScenarioKind::ReadListSaturation => {
            if selector < 65 {
                let idx = ((worker_id as u64 * 17 + iter) as usize) % cfg.seed_objects.max(1);
                let key = format!("seed/p{}/obj-{idx:05}", idx % 8);
                let _ = collector.record_response(client.get_object(bucket, &key).await, false);
            } else {
                let prefix = format!("seed/p{}/", (worker_id + iter as usize) % 8);
                let _ = collector
                    .record_response(client.list_objects_v2(bucket, &prefix, 200).await, false);
            }
        }
        ScenarioKind::MixedReleaseGate | ScenarioKind::ReadinessRecovery => match selector {
            0..=44 => {
                let idx = ((worker_id as u64 + iter) as usize) % cfg.seed_objects.max(1);
                let key = format!("seed/p{}/obj-{idx:05}", idx % 8);
                let _ = collector.record_response(client.get_object(bucket, &key).await, false);
            }
            45..=74 => {
                let key = format!("mix/w{worker_id}/obj-{}", iter % 256);
                let _ = collector
                    .record_response(client.put_object(bucket, &key, &bank.small).await, false);
            }
            75..=84 => {
                let key = format!("mix-large/w{worker_id}/obj-{}", iter % 8);
                let _ = collector
                    .record_response(client.put_object(bucket, &key, &bank.large).await, false);
            }
            85..=94 => {
                let prefix = format!("seed/p{}/", iter % 8);
                let _ = collector
                    .record_response(client.list_objects_v2(bucket, &prefix, 100).await, false);
            }
            _ => {
                let k1 = format!("mix/w{worker_id}/obj-{}", iter.wrapping_sub(1) % 256);
                let k2 = format!("mix/w{worker_id}/obj-{}", iter.wrapping_sub(2) % 256);
                let _ = collector
                    .record_response(client.delete_objects_batch(bucket, &[k1, k2]).await, false);
            }
        },
    }
}

async fn shadow_retry_put(
    client: &ZeroRetryS3Client,
    bucket: &str,
    key: &str,
    payload: &PrehashedPayload,
    collector: &SharedStepCollector,
) {
    for backoff_ms in [150u64, 400u64] {
        tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
        if let Ok(resp) = client.put_object(bucket, key, payload).await
            && resp.status.is_success()
        {
            collector
                .sdk_shadow_masked_503_count
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
    }
}

#[cfg(test)]
mod first_attempt_tests {
    use super::*;
    use crate::{config::HttpProtocolMode, signer::SigV4Signer};
    use bytes::Bytes;
    use http::{HeaderMap, StatusCode};

    fn response(operation: &'static str, status: StatusCode, body: &'static [u8]) -> RawS3Response {
        RawS3Response {
            operation,
            endpoint: "http://returning".into(),
            status,
            headers: HeaderMap::new(),
            body: Bytes::from_static(body),
            latency_us: 350,
        }
    }

    #[test]
    fn only_hot_object_read_races_allow_not_found() {
        let missing = response(
            "GetObject",
            StatusCode::NOT_FOUND,
            b"<Error><Code>NoSuchKey</Code></Error>",
        );
        assert!(expected_hot_key_miss("hot-key-contention", &missing));
        assert!(!expected_hot_key_miss("read-list-saturation", &missing));
        let no_bucket = response(
            "GetObject",
            StatusCode::NOT_FOUND,
            b"<Error><Code>NoSuchBucket</Code></Error>",
        );
        assert!(!expected_hot_key_miss("hot-key-contention", &no_bucket));
        assert!(expected_hot_key_miss(
            "hot-key-contention",
            &response("HeadObject", StatusCode::NOT_FOUND, b"")
        ));
    }

    #[tokio::test]
    async fn attempt_outcomes_and_restart_lanes_are_disjoint() {
        let client = ZeroRetryS3Client::new(
            &["http://127.0.0.1:1".into()],
            SigV4Signer::new("test", "test", "us-east-1"),
            HttpProtocolMode::Http1,
            false,
            Duration::from_millis(100),
        )
        .unwrap();
        let diagnostics = AdminDiagnosticsCorrelator::start(client);
        let counts = SharedStepCollector::new(
            "readiness-recovery",
            64,
            diagnostics.clone(),
            Some("http://returning".into()),
        );
        let unavailable = response(
            "PutObject",
            StatusCode::SERVICE_UNAVAILABLE,
            b"<Error><Code>SlowDown</Code></Error>",
        );
        assert!(counts.record_response(Ok(unavailable), true));
        counts.record_response(
            Err(anyhow::Error::new(AttemptTarget {
                operation: "CreateMultipartUpload",
                endpoint: "http://returning".into(),
            })),
            false,
        );
        counts.record_response(Ok(response("PutObject", StatusCode::OK, b"")), true);
        counts.record_response(
            Ok(response(
                "DeleteObjects",
                StatusCode::OK,
                b"<DeleteResult><Error><Code>AccessDenied</Code></Error></DeleteResult>",
            )),
            false,
        );
        let evidence = counts.attempts.lock();
        assert_eq!(evidence.post_ready_probes, 2);
        assert_eq!(evidence.post_ready_successes, 1);
        assert_eq!(evidence.operations["PutObject"].success, 1);
        assert_eq!(evidence.operations["PutObject"].unavailable(), 1);
        assert_eq!(
            evidence.restart_target["CreateMultipartUpload"].transport,
            1
        );
        assert_eq!(
            evidence.restart_target["DeleteObjects"].unexpected_response,
            1
        );
        assert_eq!(evidence.missing_subcause_headers, 1);
        assert_eq!(counts.total_requests.load(Ordering::Relaxed), 4);
        assert_eq!(counts.ok_latency.lock().summary().count, 1);
        diagnostics.stop_and_take_evidence();
    }
}
