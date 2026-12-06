use crate::client::ZeroRetryS3Client;
use anyhow::Result;
use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use flate2::read::GzDecoder;
use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
use opentelemetry_proto::tonic::metrics::v1::metric::Data;
use opentelemetry_proto::tonic::metrics::v1::number_data_point::Value as NumberValue;
use parking_lot::RwLock;
use prost::Message;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Read;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::net::TcpListener;
use tokio::sync::Notify;

const INTERESTING_METRIC_PREFIXES: &[&str] = &[
    "rustfs.put_object.foreground_admission",
    "rustfs.upload_part.foreground_admission",
    "rustfs.get_object.disk_permit",
    "rustfs_s3_503_responses_total",
    "rustfs_s3_http_requests_total",
    "rustfs_s3_lock_failures_total",
    "rustfs_object_lock_acquire_failures_total",
    "rustfs_object_lock_diag_slow_acquire_total",
    "rustfs_remote_lock_rpc_timeouts_total",
    "rustfs_remote_lock_request_suppressed_total",
    "rustfs_remote_lock_channel_evictions_total",
    "rustfs_system_storage_erasure_write_quorum_failures_total",
    "rustfs_system_network_internode_operation_errors_total",
    "rustfs_system_network_internode_operation_stall_timeouts_total",
    "rustfs_system_network_internode_replay_cache_overflow_total",
    "rustfs_system_network_internode_replay_cache_entries",
    "rustfs_bucket_quota_check_failed_total",
    "rustfs_list_path_raw_stall_total",
    "rustfs_disk_io_admission_total",
    "rustfs_io_queue_utilization_percent",
];

fn is_interesting_metric(name: &str) -> bool {
    INTERESTING_METRIC_PREFIXES
        .iter()
        .any(|p| name.starts_with(p))
}

#[derive(Clone, Default)]
pub struct OtlpMetricsStore {
    latest_values: Arc<RwLock<BTreeMap<String, f64>>>,
    export_batches_received: Arc<std::sync::atomic::AtomicU64>,
}

impl OtlpMetricsStore {
    pub fn snapshot(&self) -> BTreeMap<String, f64> {
        self.latest_values.read().clone()
    }

    pub fn batches_received(&self) -> u64 {
        self.export_batches_received.load(Ordering::Relaxed)
    }

    pub fn diff(
        before: &BTreeMap<String, f64>,
        after: &BTreeMap<String, f64>,
    ) -> BTreeMap<String, f64> {
        let mut delta = BTreeMap::new();
        for (k, &v_after) in after {
            let v_before = before.get(k).copied().unwrap_or(0.0);
            let diff = v_after - v_before;
            if diff.abs() > 1e-9 {
                delta.insert(k.clone(), (diff * 1000.0).round() / 1000.0);
            }
        }
        delta
    }

    fn ingest_otlp_request(&self, req: ExportMetricsServiceRequest) {
        self.export_batches_received.fetch_add(1, Ordering::Relaxed);
        let mut guard = self.latest_values.write();
        for rm in req.resource_metrics {
            let node_attr = rm
                .resource
                .as_ref()
                .and_then(|r| {
                    r.attributes.iter().find_map(|kv| {
                        if matches!(
                            kv.key.as_str(),
                            "service.instance.id" | "host.name" | "net.host.port"
                        ) {
                            kv.value
                                .as_ref()
                                .and_then(|v| v.value.as_ref())
                                .map(|val| format!("{val:?}"))
                        } else {
                            None
                        }
                    })
                })
                .unwrap_or_default();

            for sm in rm.scope_metrics {
                for metric in sm.metrics {
                    if !is_interesting_metric(&metric.name) {
                        continue;
                    }
                    let Some(data) = metric.data else { continue };
                    match data {
                        Data::Sum(sum) => {
                            for dp in sum.data_points {
                                let key =
                                    format_series_key(&metric.name, &node_attr, &dp.attributes);
                                let val = extract_number_value(dp.value);
                                // Cumulative counters from multiple nodes: if node_attr is empty, keep max or sum per distinct label set.
                                let entry = guard.entry(key).or_insert(0.0);
                                if sum.is_monotonic && node_attr.is_empty() {
                                    *entry = entry.max(val);
                                } else {
                                    *entry = val;
                                }
                            }
                        }
                        Data::Gauge(gauge) => {
                            for dp in gauge.data_points {
                                let key =
                                    format_series_key(&metric.name, &node_attr, &dp.attributes);
                                guard.insert(key, extract_number_value(dp.value));
                            }
                        }
                        Data::Histogram(hist) => {
                            for dp in hist.data_points {
                                let count_key = format!(
                                    "{}_count{}",
                                    metric.name,
                                    format_attrs(&node_attr, &dp.attributes)
                                );
                                guard.insert(count_key, dp.count as f64);
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }
}

fn extract_number_value(v: Option<NumberValue>) -> f64 {
    match v {
        Some(NumberValue::AsInt(i)) => i as f64,
        Some(NumberValue::AsDouble(d)) => d,
        None => 0.0,
    }
}

fn format_series_key(
    name: &str,
    node_attr: &str,
    attrs: &[opentelemetry_proto::tonic::common::v1::KeyValue],
) -> String {
    format!("{name}{}", format_attrs(node_attr, attrs))
}

fn format_attrs(
    node_attr: &str,
    attrs: &[opentelemetry_proto::tonic::common::v1::KeyValue],
) -> String {
    let mut pairs = Vec::new();
    if !node_attr.is_empty() {
        pairs.push(format!("node={node_attr}"));
    }
    for kv in attrs {
        if let Some(val) = kv.value.as_ref().and_then(|v| v.value.as_ref()) {
            use opentelemetry_proto::tonic::common::v1::any_value::Value;
            let s = match val {
                Value::StringValue(s) => s.clone(),
                Value::IntValue(i) => i.to_string(),
                Value::BoolValue(b) => b.to_string(),
                Value::DoubleValue(d) => d.to_string(),
                _ => continue,
            };
            pairs.push(format!("{}={}", kv.key, s));
        }
    }
    pairs.sort();
    if pairs.is_empty() {
        String::new()
    } else {
        format!("{{{}}}", pairs.join(","))
    }
}

pub struct EmbeddedOtlpServer {
    pub listen_addr: SocketAddr,
    pub store: OtlpMetricsStore,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

impl EmbeddedOtlpServer {
    pub async fn start(bind_addr: SocketAddr) -> Result<Self> {
        let store = OtlpMetricsStore::default();
        let app = Router::new()
            .route("/v1/metrics", post(handle_otlp_metrics))
            .with_state(store.clone());

        let listener = TcpListener::bind(bind_addr).await?;
        let listen_addr = listener.local_addr()?;
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();

        tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = rx.await;
                })
                .await;
        });

        Ok(Self {
            listen_addr,
            store,
            shutdown_tx: Some(tx),
        })
    }

    pub fn endpoint_url(&self) -> String {
        format!("http://{}/v1/metrics", self.listen_addr)
    }
}

impl Drop for EmbeddedOtlpServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

async fn handle_otlp_metrics(
    State(store): State<OtlpMetricsStore>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    let is_gzip = headers
        .get(axum::http::header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("gzip"));

    let raw_bytes = if is_gzip {
        let mut decoder = GzDecoder::new(&body[..]);
        let mut out = Vec::new();
        if decoder.read_to_end(&mut out).is_err() {
            return StatusCode::BAD_REQUEST;
        }
        out
    } else {
        body.to_vec()
    };

    if let Ok(req) = ExportMetricsServiceRequest::decode(&raw_bytes[..]) {
        store.ingest_otlp_request(req);
        return StatusCode::OK;
    }

    StatusCode::OK
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AdminSpikeEvidence {
    pub captured_at_ms: i64,
    pub endpoint: String,
    pub top_locks: Option<serde_json::Value>,
    pub cluster_snapshot: Option<serde_json::Value>,
}

/// Continuously tracks `/minio/health/cluster` readiness and captures `/rustfs/admin/v3/top/locks`
/// + `/rustfs/admin/v4/cluster/snapshot` immediately when notified of a 503 spike.
#[derive(Clone)]
pub struct AdminDiagnosticsCorrelator {
    pub health_cluster_is_200: Arc<AtomicBool>,
    spike_notify: Arc<Notify>,
    evidence: Arc<RwLock<Vec<AdminSpikeEvidence>>>,
    stop_flag: Arc<AtomicBool>,
}

impl AdminDiagnosticsCorrelator {
    pub fn start(client: ZeroRetryS3Client) -> Self {
        let health_cluster_is_200 = Arc::new(AtomicBool::new(true));
        let spike_notify = Arc::new(Notify::new());
        let evidence = Arc::new(RwLock::new(Vec::new()));
        let stop_flag = Arc::new(AtomicBool::new(false));

        let health_clone = Arc::clone(&health_cluster_is_200);
        let notify_clone = Arc::clone(&spike_notify);
        let evidence_clone = Arc::clone(&evidence);
        let stop_clone = Arc::clone(&stop_flag);

        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_millis(500));
            let mut last_spike_capture = std::time::Instant::now()
                .checked_sub(std::time::Duration::from_secs(10))
                .unwrap_or_else(std::time::Instant::now);

            while !stop_clone.load(Ordering::Relaxed) {
                tokio::select! {
                    _ = interval.tick() => {
                        if let Ok(resp) = client.send_unsigned_get(0, "/minio/health/cluster").await {
                            health_clone.store(resp.status == StatusCode::OK, Ordering::Relaxed);
                        }
                    }
                    _ = notify_clone.notified() => {
                        if last_spike_capture.elapsed() < std::time::Duration::from_secs(2) {
                            continue;
                        }
                        if evidence_clone.read().len() >= 24 {
                            continue;
                        }
                        last_spike_capture = std::time::Instant::now();
                        for idx in 0..client.endpoints().len().min(4) {
                            let ep = client.endpoints()[idx].base_url.clone();
                            let top_locks = client
                                .admin_get_json(idx, "/rustfs/admin/v3/top/locks?count=50&stale=false")
                                .await
                                .ok();
                            let cluster_snapshot = client
                                .admin_get_json(idx, "/rustfs/admin/v4/cluster/snapshot")
                                .await
                                .ok();
                            if top_locks.is_some() || cluster_snapshot.is_some() {
                                evidence_clone.write().push(AdminSpikeEvidence {
                                    captured_at_ms: chrono::Utc::now().timestamp_millis(),
                                    endpoint: ep,
                                    top_locks,
                                    cluster_snapshot,
                                });
                            }
                        }
                    }
                }
            }
        });

        Self {
            health_cluster_is_200,
            spike_notify,
            evidence,
            stop_flag,
        }
    }

    pub fn notify_503_spike(&self) {
        self.spike_notify.notify_one();
    }

    pub fn stop_and_take_evidence(&self) -> Vec<AdminSpikeEvidence> {
        self.stop_flag.store(true, Ordering::Relaxed);
        self.spike_notify.notify_waiters();
        self.evidence.read().clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use opentelemetry_proto::tonic::metrics::v1::{
        Metric, NumberDataPoint, ResourceMetrics, ScopeMetrics, Sum,
    };

    #[tokio::test]
    async fn embedded_otlp_receiver_ingests_protobuf_metrics() {
        let server = EmbeddedOtlpServer::start("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let before = server.store.snapshot();

        let req = ExportMetricsServiceRequest {
            resource_metrics: vec![ResourceMetrics {
                resource: None,
                scope_metrics: vec![ScopeMetrics {
                    scope: None,
                    metrics: vec![Metric {
                        name: "rustfs.upload_part.foreground_admission.total".to_string(),
                        data: Some(Data::Sum(Sum {
                            is_monotonic: true,
                            aggregation_temporality: 2,
                            data_points: vec![NumberDataPoint {
                                attributes: vec![],
                                value: Some(NumberValue::AsInt(42)),
                                ..Default::default()
                            }],
                        })),
                        ..Default::default()
                    }],
                    schema_url: String::new(),
                }],
                schema_url: String::new(),
            }],
        };

        let mut encoded = Vec::new();
        req.encode(&mut encoded).unwrap();

        let client =
            hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
                .build_http::<http_body_util::Full<Bytes>>();
        let http_req = http::Request::builder()
            .method(http::Method::POST)
            .uri(server.endpoint_url())
            .header("content-type", "application/x-protobuf")
            .body(http_body_util::Full::new(Bytes::from(encoded)))
            .unwrap();
        let resp = client.request(http_req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let after = server.store.snapshot();
        let delta = OtlpMetricsStore::diff(&before, &after);
        assert_eq!(
            delta.get("rustfs.upload_part.foreground_admission.total"),
            Some(&42.0)
        );
    }
}
