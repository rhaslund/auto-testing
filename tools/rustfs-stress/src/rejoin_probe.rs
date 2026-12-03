use crate::client::ZeroRetryS3Client;
use bytes::Bytes;
use http::StatusCode;
use tokio::task::JoinSet;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RejoinAdmission {
    ClusterUnavailable,
    ClusterOnly,
    NodeAndClusterReady,
}

/// Observe write quorum and the returning node's S3 admission on the same backend.
/// Cluster health can be green while that node is still finalizing startup.
pub(crate) async fn admission(client: &ZeroRetryS3Client, endpoint_idx: usize) -> RejoinAdmission {
    let (cluster, node) = tokio::join!(
        client.send_unsigned_get(endpoint_idx, "/minio/health/cluster"),
        client.send_unsigned_get(endpoint_idx, "/health/ready"),
    );
    if !cluster.is_ok_and(|response| response.status == StatusCode::OK) {
        RejoinAdmission::ClusterUnavailable
    } else if node.is_ok_and(|response| response.status == StatusCode::OK) {
        RejoinAdmission::NodeAndClusterReady
    } else {
        RejoinAdmission::ClusterOnly
    }
}

/// Issue exactly one GET per backend for a key untouched by the workload.
pub(crate) async fn first_cold_reads_match(
    client: &ZeroRetryS3Client,
    bucket: &str,
    key: &str,
    expected: &Bytes,
) -> bool {
    let mut reads = JoinSet::new();
    for endpoint in 0..client.endpoints().len() {
        let client = client.clone();
        let bucket = bucket.to_owned();
        let key = key.to_owned();
        reads.spawn(async move { client.get_object_at(&bucket, &key, Some(endpoint)).await });
    }
    let mut all_match = true;
    while let Some(result) = reads.join_next().await {
        all_match &= result.is_ok_and(|response| {
            response.is_ok_and(|response| {
                response.status == StatusCode::OK && response.body == *expected
            })
        });
    }
    all_match
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config::HttpProtocolMode, signer::SigV4Signer};
    use axum::{Router, routing::get};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use std::time::Duration;
    use tokio::{net::TcpListener, task::JoinSet};

    #[tokio::test]
    async fn admission_requires_both_successes_on_the_pinned_backend() {
        let mut servers = JoinSet::new();
        let mut endpoints = Vec::new();
        let unavailable = StatusCode::SERVICE_UNAVAILABLE;
        for (cluster, node) in [
            (StatusCode::OK, unavailable),
            (unavailable, StatusCode::OK),
            (StatusCode::OK, StatusCode::OK),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            endpoints.push(format!("http://{}", listener.local_addr().unwrap()));
            let app = Router::new()
                .route("/minio/health/cluster", get(move || async move { cluster }))
                .route("/health/ready", get(move || async move { node }));
            servers.spawn(async move { axum::serve(listener, app).await.unwrap() });
        }
        let client = ZeroRetryS3Client::new(
            &endpoints,
            SigV4Signer::new("test", "test", "us-east-1"),
            HttpProtocolMode::Http1,
            false,
            Duration::from_secs(2),
        )
        .unwrap();
        assert_eq!(
            admission(&client, 1).await,
            RejoinAdmission::ClusterUnavailable
        );
        assert_eq!(admission(&client, 0).await, RejoinAdmission::ClusterOnly);
        assert_eq!(
            admission(&client, 2).await,
            RejoinAdmission::NodeAndClusterReady
        );
    }

    #[tokio::test]
    async fn first_cold_reads_require_exact_bytes_on_every_backend_without_retry() {
        for (replies, success) in [
            ([(StatusCode::OK, "latest"); 3], true),
            (
                [
                    (StatusCode::OK, "latest"),
                    (StatusCode::OK, "stale"),
                    (StatusCode::OK, "latest"),
                ],
                false,
            ),
            (
                [
                    (StatusCode::OK, "latest"),
                    (StatusCode::SERVICE_UNAVAILABLE, ""),
                    (StatusCode::OK, "latest"),
                ],
                false,
            ),
        ] {
            let mut servers = JoinSet::new();
            let mut endpoints = Vec::new();
            let mut calls = Vec::new();
            for reply in replies {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                endpoints.push(format!("http://{}", listener.local_addr().unwrap()));
                let count = Arc::new(AtomicUsize::new(0));
                calls.push(count.clone());
                let app = Router::new().route(
                    "/bucket/cold",
                    get(move || {
                        count.fetch_add(1, Ordering::Relaxed);
                        async move { reply }
                    }),
                );
                servers.spawn(async move { axum::serve(listener, app).await.unwrap() });
            }
            let client = ZeroRetryS3Client::new(
                &endpoints,
                SigV4Signer::new("test", "test", "us-east-1"),
                HttpProtocolMode::Http1,
                false,
                Duration::from_secs(2),
            )
            .unwrap();
            assert_eq!(
                first_cold_reads_match(&client, "bucket", "cold", &Bytes::from_static(b"latest"))
                    .await,
                success
            );
            assert!(calls.iter().all(|count| count.load(Ordering::Relaxed) == 1));
        }
    }
}
