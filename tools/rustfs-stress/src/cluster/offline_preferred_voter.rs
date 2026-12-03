use super::SpawnedLocalCluster;
use crate::client::ZeroRetryS3Client;
use crate::config::HttpProtocolMode;
use crate::signer::{PrehashedPayload, SigV4Signer};
use anyhow::{Context, Result, ensure};
use http::{HeaderMap, Method, StatusCode, header};
use serde_json::Value;
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::{sync::Barrier, task::JoinSet};

const BUCKET: &str = "preferred-voter-offline";
const KEY: &str = "contended";
const OFFLINE_VOTER: usize = 0;
const DRIVES_PER_NODE: usize = 4;
const WRITERS: usize = 12;

async fn observes_degraded_write_quorum(client: &ZeroRetryS3Client, node: usize) -> bool {
    let (cluster, readiness) = tokio::join!(
        client.send_unsigned_get(node, "/minio/health/cluster"),
        client.send_unsigned_get(node, "/health/ready"),
    );
    cluster.is_ok_and(|response| response.status == StatusCode::OK)
        && readiness.is_ok_and(|response| {
            if response.status != StatusCode::OK {
                return false;
            }
            let Ok(report) = serde_json::from_slice::<Value>(&response.body) else {
                return false;
            };
            let storage = &report["details"]["storage"];
            storage["source"] == "local_runtime"
                && storage["writeQuorum"] == true
                && storage["missingDrives"]
                    .as_array()
                    .is_some_and(Vec::is_empty)
                && storage["unavailableDrives"]
                    .as_array()
                    .is_some_and(|drives| {
                        drives.len() == DRIVES_PER_NODE
                            && drives.iter().all(|drive| drive["hostOnline"] == false)
                    })
        })
}

#[tokio::test]
#[ignore = "requires a candidate RustFS binary in RUSTFS_BINARY"]
async fn offline_preferred_voter_serializes_conditional_writes() -> Result<()> {
    let binary = std::env::var_os("RUSTFS_BINARY").context("set RUSTFS_BINARY to a candidate")?;
    let binary = PathBuf::from(binary).canonicalize()?;
    let access_key = "preferred-voter-fixture";
    let secret_key = uuid::Uuid::new_v4().simple().to_string();
    let logs = tempfile::tempdir()?;
    let mut cluster = SpawnedLocalCluster::start(
        &binary,
        4,
        DRIVES_PER_NODE,
        access_key,
        &secret_key,
        None,
        [
            ("RUSTFS_ERASURE_SET_DRIVE_COUNT", "16"),
            ("RUSTFS_STORAGE_CLASS_STANDARD", "EC:4"),
            (
                "RUSTFS_PUT_COMMIT_NAMESPACE_LOCK_ACQUIRE_TIMEOUT_MS",
                "2000",
            ),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .to_vec(),
        logs.path(),
    )
    .await?;
    let client = ZeroRetryS3Client::new(
        &cluster.endpoints(),
        SigV4Signer::new(access_key, &secret_key, "us-east-1"),
        HttpProtocolMode::Http1,
        false,
        Duration::from_secs(5),
    )?;
    client.ensure_bucket(BUCKET, false).await?;
    let initial = PrehashedPayload::deterministic(64 * 1024, 0);
    let seed = client.put_object_pinned(BUCKET, KEY, &initial, 1).await?;
    ensure!(
        seed.status == StatusCode::OK,
        "seed PUT returned {}",
        seed.status
    );
    let etag = seed
        .headers
        .get(header::ETAG)
        .context("missing seed ETag")?
        .clone();

    // The lock registry preserves the fixture's configured volume order.
    cluster.stop_node_process(OFFLINE_VOTER);
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let (one, two, three) = tokio::join!(
                observes_degraded_write_quorum(&client, 1),
                observes_degraded_write_quorum(&client, 2),
                observes_degraded_write_quorum(&client, 3),
            );
            if one && two && three {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .context("the three survivors did not observe four unavailable drives with write quorum")?;

    let barrier = Arc::new(Barrier::new(WRITERS));
    let mut writes = JoinSet::new();
    let path = format!("/{BUCKET}/{KEY}");
    for ordinal in 0..WRITERS {
        let client = client.clone();
        let barrier = barrier.clone();
        let path = path.clone();
        let mut headers = HeaderMap::new();
        headers.insert(header::IF_MATCH, etag.clone());
        writes.spawn(async move {
            let payload = PrehashedPayload::deterministic(64 * 1024, ordinal as u64 + 1);
            barrier.wait().await;
            let response = client
                .send_signed(
                    "PutObject",
                    Method::PUT,
                    &path,
                    headers,
                    payload.bytes.clone(),
                    Some(&payload.sha256_hex),
                    Some(1 + ordinal % 3),
                )
                .await?;
            Ok::<_, anyhow::Error>((response, payload.bytes))
        });
    }

    let mut winner = None;
    while let Some(result) = writes.join_next().await {
        let (response, bytes) = result??;
        match response.status {
            StatusCode::OK => {
                ensure!(
                    winner.replace(bytes).is_none(),
                    "multiple writes matched the original ETag"
                );
            }
            StatusCode::PRECONDITION_FAILED => {}
            status => {
                let cause = response
                    .headers
                    .get("x-rustfs-503-subcause")
                    .and_then(|value| value.to_str().ok());
                anyhow::bail!("conditional PUT returned {status}, subcause={cause:?}");
            }
        }
    }
    let winner = winner.context("no write committed while the preferred voter was offline")?;
    for node in 1..cluster.node_count() {
        let read = client.get_object_at(BUCKET, KEY, Some(node)).await?;
        ensure!(
            read.status == StatusCode::OK && read.body == winner,
            "survivor {node} did not return the winning bytes"
        );
    }
    Ok(())
}
