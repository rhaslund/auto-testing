use super::SpawnedLocalCluster;
use crate::client::{RawS3Response, ZeroRetryS3Client};
use crate::config::HttpProtocolMode;
use crate::signer::{PrehashedPayload, SigV4Signer, aws_uri_encode};
use anyhow::{Context, Result};
use bytes::Bytes;
use http::{HeaderMap, Method, StatusCode};
use serde_json::Value;
use std::{path::PathBuf, time::Duration};

const BUCKET: &str = "mpu-abort-rejoin";
const KEY: &str = "during-outage";

async fn wait_for_all_drives(client: &ZeroRetryS3Client) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(90), async {
        loop {
            let mut ready = true;
            for node in 0..client.endpoints().len() {
                let (cluster, probe) = tokio::join!(
                    client.send_unsigned_get(node, "/minio/health/cluster"),
                    client.send_unsigned_get(node, "/health/ready"),
                );
                ready &= cluster.is_ok_and(|response| response.status == StatusCode::OK);
                ready &= probe.is_ok_and(|response| {
                    let payload: Value = serde_json::from_slice(&response.body).unwrap_or_default();
                    let storage = &payload["details"]["storage"];
                    response.status == StatusCode::OK
                        && payload["ready"] == true
                        && storage["source"] == "local_runtime"
                        && storage["writeQuorum"] == true
                        && storage["missingDrives"]
                            .as_array()
                            .is_some_and(Vec::is_empty)
                        && storage["unavailableDrives"]
                            .as_array()
                            .is_some_and(Vec::is_empty)
                });
            }
            if ready {
                return;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .context("all three coordinators must see the returned storage member")
}

async fn list_parts(
    client: &ZeroRetryS3Client,
    upload_id: &str,
    node: usize,
) -> Result<RawS3Response> {
    let path = format!(
        "/{BUCKET}/{KEY}?uploadId={}",
        aws_uri_encode(upload_id, true)
    );
    client
        .send_signed(
            "ListParts",
            Method::GET,
            &path,
            HeaderMap::new(),
            Bytes::new(),
            None,
            Some(node),
        )
        .await
}

#[tokio::test]
#[ignore = "requires a candidate RustFS binary in RUSTFS_BINARY"]
async fn mpu_abort_after_member_rejoin() -> Result<()> {
    let binary = std::env::var_os("RUSTFS_BINARY").context("set RUSTFS_BINARY to a candidate")?;
    let binary = PathBuf::from(binary).canonicalize()?;
    let access = "mpu-rejoin-fixture";
    let secret = uuid::Uuid::new_v4().simple().to_string();
    let logs = tempfile::tempdir()?;
    let mut cluster = SpawnedLocalCluster::start(
        &binary,
        3,
        1,
        access,
        &secret,
        None,
        [
            ("RUSTFS_ERASURE_SET_DRIVE_COUNT", "3"),
            ("RUSTFS_STORAGE_CLASS_STANDARD", "EC:1"),
            ("RUSTFS_STORAGE_CLASS_RRS", "EC:1"),
        ]
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .to_vec(),
        logs.path(),
    )
    .await?;
    let endpoints = cluster.endpoints();
    let signer = SigV4Signer::new(access, &secret, "us-east-1");
    let all = ZeroRetryS3Client::new(
        &endpoints,
        signer.clone(),
        HttpProtocolMode::Http1,
        false,
        Duration::from_secs(10),
    )?;
    let coordinator = ZeroRetryS3Client::new(
        &endpoints[..1],
        signer,
        HttpProtocolMode::Http1,
        false,
        Duration::from_secs(10),
    )?;
    wait_for_all_drives(&all).await?;
    coordinator.ensure_bucket(BUCKET, false).await?;
    let existing = PrehashedPayload::deterministic(4096, 9818);
    assert_eq!(
        coordinator.put_object(BUCKET, KEY, &existing).await?.status,
        StatusCode::OK
    );

    let (_, before) = coordinator
        .create_multipart_upload(BUCKET, "before-outage")
        .await?;
    let before = before.context("healthy Create must return an upload ID")?;
    cluster.stop_node_process(2);
    let (created, during) = coordinator.create_multipart_upload(BUCKET, KEY).await?;
    assert_eq!(created.status, StatusCode::OK);
    let during = during.context("degraded Create must return an upload ID")?;
    for (key, upload_id) in [("before-outage", &before), (KEY, &during)] {
        let response = coordinator
            .abort_multipart_upload(BUCKET, key, upload_id)
            .await?;
        assert_eq!(
            response.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{response:?}"
        );
        assert_eq!(
            response.headers["x-rustfs-error-cause"],
            "storage_write_quorum"
        );
    }

    cluster.spawn_node_process(2)?;
    wait_for_all_drives(&all).await?;
    let healthy_control = coordinator
        .abort_multipart_upload(BUCKET, "before-outage", &before)
        .await?;
    assert_eq!(
        healthy_control.status,
        StatusCode::NO_CONTENT,
        "{healthy_control:?}"
    );
    assert_eq!(list_parts(&all, &during, 0).await?.status, StatusCode::OK);
    let recovered = coordinator
        .abort_multipart_upload(BUCKET, KEY, &during)
        .await?;
    assert_eq!(recovered.status, StatusCode::NO_CONTENT, "{recovered:?}");
    for node in 0..endpoints.len() {
        let parts = list_parts(&all, &during, node).await?;
        assert_eq!(parts.status, StatusCode::NOT_FOUND, "{parts:?}");
        assert!(String::from_utf8_lossy(&parts.body).contains("<Code>NoSuchUpload</Code>"));
        let object = all
            .send_signed(
                "GetObject",
                Method::GET,
                &format!("/{BUCKET}/{KEY}"),
                HeaderMap::new(),
                Bytes::new(),
                None,
                Some(node),
            )
            .await?;
        assert_eq!(object.status, StatusCode::OK, "{object:?}");
        assert_eq!(object.body, existing.bytes);
    }
    Ok(())
}
