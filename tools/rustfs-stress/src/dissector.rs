use http::{HeaderMap, StatusCode};
use quick_xml::Reader;
use quick_xml::events::Event;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LatencyCliffBucket {
    /// < 10 ms: immediate non-blocking rejection (e.g., UploadPartCopy try_admit, strict limit, readiness)
    ImmediateSub10ms,
    /// 10 ms .. 150 ms: fast contention or queue overflow
    Fast10To150ms,
    /// 150 ms .. 450 ms: matches `RUSTFS_PUT_LARGE_FOREGROUND_ADMISSION_WAIT_TIMEOUT_MS = 250ms`
    LargePutGate250msWindow,
    /// 450 ms .. 2500 ms: moderate queue / peer retry backoff
    Moderate450To2500ms,
    /// 2500 ms .. 4200 ms: matches `RUSTFS_OBJECT_LOCK_RPC_TIMEOUT_MS = 3000ms` / connect timeout `3s`
    PeerRpc3sWindow,
    /// 4200 ms .. 6500 ms: THE 5s CLIFF (`OBJECT_LOCK_ACQUIRE_TIMEOUT=5s`, `DISK_PERMIT_WAIT=5s`, `DRIVE_METADATA/WALKDIR=5s`)
    FiveSecondTimeoutCliff,
    /// 6500 ms .. 12500 ms: matches `RUSTFS_PUT_MULTIPART_FOREGROUND_ADMISSION_WAIT_TIMEOUT_MS = 10000ms` / `DISK_READ=10s`
    TenSecondMultipartOrDiskCliff,
    /// > 12.5 s: 30s RPC / bucket op queue / write stall timeout
    ExtendedOver12s,
}

impl LatencyCliffBucket {
    pub fn from_micros(us: u64) -> Self {
        let ms = us / 1_000;
        match ms {
            0..=9 => Self::ImmediateSub10ms,
            10..=149 => Self::Fast10To150ms,
            150..=449 => Self::LargePutGate250msWindow,
            450..=2_499 => Self::Moderate450To2500ms,
            2_500..=4_199 => Self::PeerRpc3sWindow,
            4_200..=6_500 => Self::FiveSecondTimeoutCliff,
            6_501..=12_500 => Self::TenSecondMultipartOrDiskCliff,
            _ => Self::ExtendedOver12s,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::ImmediateSub10ms => "<10ms (immediate_reject)",
            Self::Fast10To150ms => "10-150ms (fast_reject)",
            Self::LargePutGate250msWindow => "150-450ms (~250ms_large_put_gate)",
            Self::Moderate450To2500ms => "450-2500ms (backoff_wait)",
            Self::PeerRpc3sWindow => "2.5-4.2s (~3s_peer_rpc_timeout)",
            Self::FiveSecondTimeoutCliff => "4.2-6.5s (~5s_lock_drive_permit_cliff)",
            Self::TenSecondMultipartOrDiskCliff => "6.5-12.5s (~10s_multipart_or_disk_cliff)",
            Self::ExtendedOver12s => ">12.5s (30s_rpc_or_stall)",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Dissected503Event {
    pub timestamp_ms: i64,
    pub scenario: String,
    pub concurrency: usize,
    pub operation: String,
    pub endpoint: String,
    pub http_status: u16,
    /// True when HTTP status was 200 OK (e.g., DeleteObjects / CompleteMultipartUpload) but embedded XML carried ServiceUnavailable/SlowDown.
    pub embedded_in_200_xml: bool,
    pub s3_code: String,
    pub s3_message: String,
    pub error_cause_header: Option<String>,
    pub subcause_header: Option<String>,
    pub readiness_pending_header: Option<String>,
    pub retry_after: Option<String>,
    pub request_id: Option<String>,
    pub connection_closed: bool,
    pub latency_us: u64,
    pub cliff_bucket: LatencyCliffBucket,
    pub canonical_cause: String,
    pub health_cluster_was_200: bool,
}

#[derive(Debug, Default, Clone)]
pub struct ParsedXmlError {
    pub code: String,
    pub message: String,
    pub request_id: Option<String>,
}

/// Parses standard S3 `<Error><Code>...</Code><Message>...</Message></Error>` as well as
/// batch `DeleteResult` `<Error><Code>...</Code></Error>` entries.
pub fn parse_s3_xml_errors(body: &[u8]) -> Vec<ParsedXmlError> {
    if body.is_empty() {
        return Vec::new();
    }
    let xml_cow = String::from_utf8_lossy(body);
    let mut reader = Reader::from_str(&xml_cow);
    reader.config_mut().trim_text(true);
    let mut in_error = false;
    let mut current_tag = String::new();
    let mut current = ParsedXmlError::default();
    let mut errors = Vec::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local = e.local_name();
                let name: &str = local.as_ref();
                if name == "Error" {
                    in_error = true;
                    current = ParsedXmlError::default();
                } else if in_error {
                    current_tag = name.to_string();
                }
            }
            Ok(Event::End(e)) => {
                let local = e.local_name();
                let name: &str = local.as_ref();
                if name == "Error" && in_error {
                    in_error = false;
                    if !current.code.is_empty() {
                        errors.push(std::mem::take(&mut current));
                    }
                }
                current_tag.clear();
            }
            Ok(Event::Text(t)) if in_error => {
                let val: &str = t.as_ref();
                match current_tag.as_str() {
                    "Code" => current.code = val.to_string(),
                    "Message" => current.message = val.to_string(),
                    "RequestId" => current.request_id = Some(val.to_string()),
                    _ => {}
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }
    errors
}

pub fn is_503_s3_code(code: &str) -> bool {
    matches!(
        code,
        "ServiceUnavailable" | "SlowDown" | "SlowDownRead" | "Busy"
    )
}

/// Maps HTTP headers + S3 XML code/message + latency cliff into a precise root-cause bucket.
#[allow(clippy::too_many_arguments)]
pub fn classify_canonical_503_cause(
    operation: &str,
    s3_code: &str,
    s3_message: &str,
    error_cause_header: Option<&str>,
    subcause_header: Option<&str>,
    readiness_pending_header: Option<&str>,
    retry_after: Option<&str>,
    cliff_bucket: LatencyCliffBucket,
) -> String {
    // 1. Exact server-emitted fine-grained subcause header (`x-rustfs-503-subcause`) takes highest priority.
    if let Some(sub) = subcause_header.filter(|s| !s.is_empty()) {
        return sub.to_string();
    }
    // 2. Legacy closed-set `x-rustfs-error-cause` (`namespace_lock_timeout`, `namespace_lock_unavailable`, `storage_write_quorum`).
    if let Some(cause) = error_cause_header.filter(|s| !s.is_empty()) {
        return cause.to_string();
    }
    // 3. Global readiness gate (`x-rustfs-readiness-pending: storage_quorum | iam | startup_finalization`).
    if let Some(pending) = readiness_pending_header.filter(|s| !s.is_empty()) {
        return format!("readiness_pending:{pending}");
    }

    // 4. S3 XML code + message + operation + latency cliff gray-box attribution for unmodified binaries.
    let msg_lower = s3_message.to_ascii_lowercase();
    if s3_code == "SlowDownRead" {
        return "storage_read_quorum".to_string();
    }
    if s3_code == "Busy" {
        return "s3_select_busy".to_string();
    }
    if s3_code == "SlowDown" {
        if msg_lower.contains("write concurrency limit reached")
            || msg_lower.contains("foreground write concurrency")
        {
            return match operation {
                "UploadPart" => "foreground_write_multipart_part_admission".to_string(),
                "UploadPartCopy" => "foreground_write_multipart_copy_admission".to_string(),
                "PutObject"
                    if matches!(
                        cliff_bucket,
                        LatencyCliffBucket::LargePutGate250msWindow
                            | LatencyCliffBucket::ImmediateSub10ms
                            | LatencyCliffBucket::Fast10To150ms
                    ) =>
                {
                    "foreground_write_large_put_admission".to_string()
                }
                _ => "foreground_write_admission".to_string(),
            };
        }
        if msg_lower.contains("disk read concurrency limit reached") {
            return "disk_read_permit_exhausted".to_string();
        }
        if msg_lower.contains("cold-fill") || msg_lower.contains("cache") {
            return "object_cache_cold_fill_rejected".to_string();
        }
        if msg_lower.contains("table listing exceeded") {
            return "table_list_scan_limit".to_string();
        }
        if retry_after == Some("1") && operation.contains("Bucket") {
            return "bucket_operation_admission".to_string();
        }
        if msg_lower.contains("resource requested is unreadable") {
            if operation.contains("Delete") {
                return "delete_recovery_work_limit_or_slowdown".to_string();
            }
            return "storage_slowdown_or_commit_lock_budget".to_string();
        }
        return "slowdown_other".to_string();
    }

    // `ServiceUnavailable` without `x-rustfs-error-cause`
    if msg_lower.contains("quota") {
        return "quota_usage_unavailable".to_string();
    }
    if msg_lower.contains("server context is not ready") || msg_lower.contains("iam unavailable") {
        return "server_context_or_iam_not_ready".to_string();
    }
    if msg_lower.contains("replay") {
        return "internode_replay_cache_overflow".to_string();
    }
    if operation == "ListObjectsV2"
        && matches!(cliff_bucket, LatencyCliffBucket::FiveSecondTimeoutCliff)
    {
        return "list_read_quorum_5s_walkdir_cliff".to_string();
    }
    if matches!(cliff_bucket, LatencyCliffBucket::FiveSecondTimeoutCliff) {
        return "service_unavailable_5s_timeout_cliff".to_string();
    }
    if matches!(cliff_bucket, LatencyCliffBucket::PeerRpc3sWindow) {
        return "internode_rpc_unavailable_3s_window".to_string();
    }
    "service_unavailable_unattributed".to_string()
}

#[allow(clippy::too_many_arguments)]
pub fn dissect_response(
    scenario: &str,
    concurrency: usize,
    operation: &str,
    endpoint: &str,
    status: StatusCode,
    headers: &HeaderMap,
    body: &[u8],
    latency_us: u64,
    health_cluster_was_200: bool,
) -> Option<Dissected503Event> {
    let header_str = |name: &str| -> Option<String> {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    let connection_closed = headers
        .get(http::header::CONNECTION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("close"));
    let cliff_bucket = LatencyCliffBucket::from_micros(latency_us);

    if status == StatusCode::SERVICE_UNAVAILABLE {
        let parsed = parse_s3_xml_errors(body);
        let first = parsed.into_iter().next().unwrap_or_else(|| ParsedXmlError {
            code: "PlainHttp503".to_string(),
            message: String::from_utf8_lossy(&body[..body.len().min(256)])
                .trim()
                .to_string(),
            request_id: None,
        });
        let error_cause = header_str("x-rustfs-error-cause");
        let subcause = header_str("x-rustfs-503-subcause");
        let readiness_pending = header_str("x-rustfs-readiness-pending");
        let retry_after = header_str("retry-after");
        let request_id = header_str("x-amz-request-id").or(first.request_id);
        let canonical_cause = classify_canonical_503_cause(
            operation,
            &first.code,
            &first.message,
            error_cause.as_deref(),
            subcause.as_deref(),
            readiness_pending.as_deref(),
            retry_after.as_deref(),
            cliff_bucket,
        );

        return Some(Dissected503Event {
            timestamp_ms: chrono::Utc::now().timestamp_millis(),
            scenario: scenario.to_string(),
            concurrency,
            operation: operation.to_string(),
            endpoint: endpoint.to_string(),
            http_status: status.as_u16(),
            embedded_in_200_xml: false,
            s3_code: first.code,
            s3_message: first.message,
            error_cause_header: error_cause,
            subcause_header: subcause,
            readiness_pending_header: readiness_pending,
            retry_after,
            request_id,
            connection_closed,
            latency_us,
            cliff_bucket,
            canonical_cause,
            health_cluster_was_200,
        });
    }

    // Also inspect HTTP 200 responses on batch DeleteObjects / CompleteMultipartUpload for embedded 503 XML errors!
    if status == StatusCode::OK
        && matches!(
            operation,
            "DeleteObjects" | "CompleteMultipartUpload" | "CopyObject" | "UploadPartCopy"
        )
    {
        let parsed = parse_s3_xml_errors(body);
        if let Some(err) = parsed.into_iter().find(|e| is_503_s3_code(&e.code)) {
            let canonical_cause = classify_canonical_503_cause(
                operation,
                &err.code,
                &err.message,
                None,
                None,
                None,
                None,
                cliff_bucket,
            );
            return Some(Dissected503Event {
                timestamp_ms: chrono::Utc::now().timestamp_millis(),
                scenario: scenario.to_string(),
                concurrency,
                operation: operation.to_string(),
                endpoint: endpoint.to_string(),
                http_status: 200,
                embedded_in_200_xml: true,
                s3_code: err.code,
                s3_message: err.message,
                error_cause_header: None,
                subcause_header: None,
                readiness_pending_header: None,
                retry_after: None,
                request_id: header_str("x-amz-request-id").or(err.request_id),
                connection_closed,
                latency_us,
                cliff_bucket,
                canonical_cause,
                health_cluster_was_200,
            });
        }
    }

    None
}

const LATENCY_SAMPLE_LIMIT: usize = 250_000;

/// Percentiles are exact up to the limit, then estimated from a uniform sample
/// of the whole step. Count, mean, maximum and cliff buckets use every observation.
#[derive(Debug, Clone, Default)]
pub struct LatencyTracker {
    samples_us: Vec<u64>,
    rng: fastrand::Rng,
    count: u64,
    sum_us: u128,
    max_us: u64,
    cliff_counts: BTreeMap<String, u64>,
}

impl LatencyTracker {
    pub fn record(&mut self, latency_us: u64) {
        self.count += 1;
        self.sum_us += u128::from(latency_us);
        self.max_us = self.max_us.max(latency_us);
        if self.samples_us.len() < LATENCY_SAMPLE_LIMIT {
            self.samples_us.push(latency_us);
        } else {
            // Reservoir sampling (Algorithm R): observation n replaces a
            // uniformly chosen slot with probability LATENCY_SAMPLE_LIMIT / n.
            let slot = self.rng.u64(..self.count);
            if slot < LATENCY_SAMPLE_LIMIT as u64 {
                self.samples_us[slot as usize] = latency_us;
            }
        }
        let bucket = LatencyCliffBucket::from_micros(latency_us);
        *self
            .cliff_counts
            .entry(bucket.as_str().to_string())
            .or_insert(0) += 1;
    }

    pub fn summary(&self) -> LatencySummary {
        if self.samples_us.is_empty() {
            return LatencySummary::default();
        }
        let mut sorted = self.samples_us.clone();
        sorted.sort_unstable();
        let pct = |p: f64| -> f64 {
            let idx = (((sorted.len() - 1) as f64) * p).round() as usize;
            sorted[idx.min(sorted.len() - 1)] as f64 / 1_000.0
        };
        LatencySummary {
            count: self.count,
            avg_ms: (self.sum_us as f64 / self.count as f64) / 1_000.0,
            p50_ms: pct(0.50),
            p95_ms: pct(0.95),
            p99_ms: pct(0.99),
            p999_ms: pct(0.999),
            max_ms: self.max_us as f64 / 1_000.0,
            cliff_buckets: self.cliff_counts.clone(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LatencySummary {
    pub count: u64,
    pub avg_ms: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub p999_ms: f64,
    pub max_ms: f64,
    pub cliff_buckets: BTreeMap<String, u64>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    #[test]
    fn latency_percentiles_cover_slow_requests_after_the_reservoir_fills() {
        let mut tracker = LatencyTracker {
            rng: fastrand::Rng::with_seed(3),
            ..Default::default()
        };
        for _ in 0..LATENCY_SAMPLE_LIMIT {
            tracker.record(1_000);
        }
        let before = tracker.summary();
        assert_eq!(before.count, LATENCY_SAMPLE_LIMIT as u64);
        assert_eq!(before.p99_ms, 1.0);

        for _ in 0..LATENCY_SAMPLE_LIMIT {
            tracker.record(100_000);
        }
        tracker.record(500_000);
        let after = tracker.summary();
        let count = (2 * LATENCY_SAMPLE_LIMIT + 1) as u64;
        assert_eq!(tracker.samples_us.len(), LATENCY_SAMPLE_LIMIT);
        assert_eq!(after.count, count);
        assert_eq!(after.cliff_buckets.values().sum::<u64>(), count);
        assert_eq!(after.p99_ms, 100.0);
        assert_eq!(after.max_ms, 500.0);
        let expected_mean_ms = (101.0 * LATENCY_SAMPLE_LIMIT as f64 + 500.0) / count as f64;
        assert!((after.avg_ms - expected_mean_ms).abs() < 1e-12);
    }

    #[test]
    fn dissects_namespace_lock_timeout_503_and_5s_cliff() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-rustfs-error-cause",
            HeaderValue::from_static("namespace_lock_timeout"),
        );
        headers.insert("retry-after", HeaderValue::from_static("1"));
        headers.insert("x-amz-request-id", HeaderValue::from_static("req-123"));
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?><Error><Code>ServiceUnavailable</Code><Message>The service is unavailable. Please retry.</Message></Error>"#;

        let ev = dissect_response(
            "hot-key-contention",
            256,
            "PutObject",
            "http://127.0.0.1:9000",
            StatusCode::SERVICE_UNAVAILABLE,
            &headers,
            xml,
            5_012_000,
            true,
        )
        .expect("should dissect 503");

        assert_eq!(ev.canonical_cause, "namespace_lock_timeout");
        assert_eq!(ev.cliff_bucket, LatencyCliffBucket::FiveSecondTimeoutCliff);
        assert_eq!(ev.retry_after.as_deref(), Some("1"));
    }

    #[test]
    fn prefers_fine_grained_subcause_header_over_generic_slowdown() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-rustfs-503-subcause",
            HeaderValue::from_static("foreground_write_multipart_copy_admission"),
        );
        let xml = br#"<Error><Code>SlowDown</Code><Message>write concurrency limit reached, please reduce your request rate</Message></Error>"#;

        let ev = dissect_response(
            "multipart-blitz",
            128,
            "UploadPartCopy",
            "http://127.0.0.1:9001",
            StatusCode::SERVICE_UNAVAILABLE,
            &headers,
            xml,
            1_200,
            true,
        )
        .expect("should dissect 503");

        assert_eq!(
            ev.canonical_cause,
            "foreground_write_multipart_copy_admission"
        );
        assert_eq!(ev.cliff_bucket, LatencyCliffBucket::ImmediateSub10ms);
    }

    #[test]
    fn catches_embedded_503_inside_http_200_delete_objects_batch() {
        let headers = HeaderMap::new();
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?><DeleteResult><Error><Key>k1</Key><Code>ServiceUnavailable</Code><Message>The service is unavailable.</Message></Error></DeleteResult>"#;

        let ev = dissect_response(
            "mixed-release-gate",
            256,
            "DeleteObjects",
            "http://127.0.0.1:9000",
            StatusCode::OK,
            &headers,
            xml,
            5_050_000,
            true,
        )
        .expect("should catch embedded batch 503");

        assert!(ev.embedded_in_200_xml);
        assert_eq!(ev.s3_code, "ServiceUnavailable");
        assert_eq!(ev.canonical_cause, "service_unavailable_5s_timeout_cliff");
    }
}
