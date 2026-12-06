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

async fn wait_for_writable_members(
    client: &ZeroRetryS3Client,
    online: usize,
    drives_per_member: usize,
) -> Result<()> {
    let offline = (client.endpoints().len() - online) * drives_per_member;
    tokio::time::timeout(Duration::from_secs(90), async {
        loop {
            let mut ready = true;
            for node in 0..online {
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
                            .is_some_and(|drives| {
                                drives.len() == offline
                                    && drives.iter().all(|drive| drive["hostOnline"] == false)
                            })
                });
            }
            if ready {
                return;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .with_context(|| {
        format!("the {online} live coordinators must see {offline} offline drives and write quorum")
    })
}

async fn list_parts(
    client: &ZeroRetryS3Client,
    key: &str,
    upload_id: &str,
    node: usize,
) -> Result<RawS3Response> {
    let path = format!(
        "/{BUCKET}/{key}?uploadId={}",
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
    verify_abort_after_rejoin(3, 1).await
}

#[tokio::test]
#[ignore = "requires a candidate RustFS binary in RUSTFS_BINARY"]
async fn mpu_abort_after_member_rejoin_on_four_nodes_with_four_drives() -> Result<()> {
    verify_abort_after_rejoin(4, 4).await
}

async fn verify_abort_after_rejoin(nodes: usize, drives_per_member: usize) -> Result<()> {
    let binary = std::env::var_os("RUSTFS_BINARY").context("set RUSTFS_BINARY to a candidate")?;
    let binary = PathBuf::from(binary).canonicalize()?;
    let access = "mpu-rejoin-fixture";
    let secret = uuid::Uuid::new_v4().simple().to_string();
    let logs = tempfile::tempdir()?;
    let mut cluster = SpawnedLocalCluster::start(
        &binary,
        nodes,
        drives_per_member,
        access,
        &secret,
        None,
        vec![
            (
                "RUSTFS_ERASURE_SET_DRIVE_COUNT".to_owned(),
                (nodes * drives_per_member).to_string(),
            ),
            (
                "RUSTFS_STORAGE_CLASS_STANDARD".to_owned(),
                format!("EC:{drives_per_member}"),
            ),
            (
                "RUSTFS_STORAGE_CLASS_RRS".to_owned(),
                format!("EC:{drives_per_member}"),
            ),
        ],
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
    wait_for_writable_members(&all, nodes, drives_per_member).await?;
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
    cluster.stop_node_process(nodes - 1);
    wait_for_writable_members(&all, nodes - 1, drives_per_member).await?;
    let (created, during) = coordinator.create_multipart_upload(BUCKET, KEY).await?;
    assert_eq!(created.status, StatusCode::OK);
    let during = during.context("degraded Create must return an upload ID")?;
    let (created, held) = coordinator.create_multipart_upload(BUCKET, KEY).await?;
    assert_eq!(created.status, StatusCode::OK);
    let held = held.context("the upload kept for rejoin must have an ID")?;
    assert_ne!(during, held);

    // At write quorum, Abort closes uploads whether the offline member has an active root or no root.
    for (key, upload_id) in [("before-outage", &before), (KEY, &during)] {
        let response = coordinator
            .abort_multipart_upload(BUCKET, key, upload_id)
            .await?;
        assert_eq!(response.status, StatusCode::NO_CONTENT, "{response:?}");
    }

    cluster.stop_node_process(nodes - 2);
    let blocked = coordinator
        .abort_multipart_upload(BUCKET, KEY, &held)
        .await?;
    assert_eq!(
        blocked.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{blocked:?}"
    );
    // Below write quorum the namespace lock can reject the request before it reaches storage.
    let cause = blocked.headers["x-rustfs-error-cause"].to_str()?;
    assert!(
        matches!(
            cause,
            "storage_write_quorum" | "namespace_lock_unavailable" | "namespace_lock_timeout"
        ),
        "{blocked:?}"
    );

    cluster.spawn_node_process(nodes - 2)?;
    cluster.spawn_node_process(nodes - 1)?;
    wait_for_writable_members(&all, nodes, drives_per_member).await?;
    for node in 0..endpoints.len() {
        let active = list_parts(&all, KEY, &held, node).await?;
        assert_eq!(active.status, StatusCode::OK, "{active:?}");
    }
    let recovered = coordinator
        .abort_multipart_upload(BUCKET, KEY, &held)
        .await?;
    assert_eq!(recovered.status, StatusCode::NO_CONTENT, "{recovered:?}");
    for node in 0..endpoints.len() {
        for (key, upload_id) in [("before-outage", &before), (KEY, &during), (KEY, &held)] {
            let parts = list_parts(&all, key, upload_id, node).await?;
            assert_eq!(parts.status, StatusCode::NOT_FOUND, "{parts:?}");
            assert!(String::from_utf8_lossy(&parts.body).contains("<Code>NoSuchUpload</Code>"));
        }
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
