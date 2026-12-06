use crate::config::HttpProtocolMode;
use crate::signer::{
    EMPTY_SHA256, PrehashedPayload, SigV4Signer, UNSIGNED_PAYLOAD, aws_uri_encode, md5_base64,
};
use anyhow::{Context, Result, anyhow};
use bytes::Bytes;
use chrono::Utc;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use quick_xml::Reader;
use quick_xml::events::Event;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct EndpointTarget {
    pub base_url: String,
    pub host_authority: String,
}

impl EndpointTarget {
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim().trim_end_matches('/').to_string();
        let parsed =
            url::Url::parse(&trimmed).with_context(|| format!("invalid endpoint URL: {raw}"))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| anyhow!("missing host in {raw}"))?;
        let host_authority = match parsed.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_string(),
        };
        Ok(Self {
            base_url: trimmed,
            host_authority,
        })
    }
}

#[derive(Debug)]
pub struct RawS3Response {
    pub operation: &'static str,
    pub endpoint: String,
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
    pub latency_us: u64,
}

/// Retain the chosen target when an attempt fails before a response is available.
#[derive(Debug)]
pub(crate) struct AttemptTarget {
    pub operation: &'static str,
    pub endpoint: String,
}

impl std::fmt::Display for AttemptTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} against {}", self.operation, self.endpoint)
    }
}

impl std::error::Error for AttemptTarget {}

#[derive(Clone)]
pub struct ZeroRetryS3Client {
    inner: Client<HttpConnector, Full<Bytes>>,
    endpoints: Arc<Vec<EndpointTarget>>,
    rr_cursor: Arc<AtomicUsize>,
    signer: SigV4Signer,
    unsigned_payload: bool,
    request_timeout: Duration,
}

impl ZeroRetryS3Client {
    pub fn new(
        raw_endpoints: &[String],
        signer: SigV4Signer,
        protocol: HttpProtocolMode,
        unsigned_payload: bool,
        request_timeout: Duration,
    ) -> Result<Self> {
        if raw_endpoints.is_empty() {
            return Err(anyhow!("at least one S3 endpoint is required"));
        }
        let endpoints = raw_endpoints
            .iter()
            .map(|s| EndpointTarget::parse(s))
            .collect::<Result<Vec<_>>>()?;

        let mut connector = HttpConnector::new();
        connector.set_nodelay(true);
        connector.set_keepalive(Some(Duration::from_secs(30)));
        connector.set_connect_timeout(Some(Duration::from_secs(5)));

        let mut builder = Client::builder(TokioExecutor::new());
        builder.retry_canceled_requests(false);
        builder.pool_idle_timeout(Duration::from_secs(60));
        builder.pool_max_idle_per_host(2048);
        if protocol == HttpProtocolMode::Http2 {
            builder.http2_only(true);
        }

        Ok(Self {
            inner: builder.build(connector),
            endpoints: Arc::new(endpoints),
            rr_cursor: Arc::new(AtomicUsize::new(0)),
            signer,
            unsigned_payload,
            request_timeout,
        })
    }

    pub fn endpoints(&self) -> &[EndpointTarget] {
        &self.endpoints
    }

    fn pick_endpoint(&self, pin_idx: Option<usize>) -> &EndpointTarget {
        match pin_idx {
            Some(idx) => &self.endpoints[idx % self.endpoints.len()],
            None => {
                let idx = self.rr_cursor.fetch_add(1, Ordering::Relaxed);
                &self.endpoints[idx % self.endpoints.len()]
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn send_signed(
        &self,
        operation: &'static str,
        method: Method,
        path_and_query: &str,
        mut extra_headers: HeaderMap,
        body: Bytes,
        payload_sha256: Option<&str>,
        pin_endpoint: Option<usize>,
    ) -> Result<RawS3Response> {
        let ep = self.pick_endpoint(pin_endpoint);
        let full_url = format!("{}{}", ep.base_url, path_and_query);
        let uri: Uri = full_url
            .parse()
            .with_context(|| format!("invalid URI {full_url}"))?;

        if !body.is_empty() || matches!(method, Method::PUT | Method::POST) {
            extra_headers.insert(http::header::CONTENT_LENGTH, HeaderValue::from(body.len()));
        }

        let hash_owned;
        let payload_hash = if body.is_empty() {
            EMPTY_SHA256
        } else if self.unsigned_payload {
            UNSIGNED_PAYLOAD
        } else if let Some(pre) = payload_sha256 {
            pre
        } else {
            hash_owned = crate::signer::hex_sha256(&body);
            &hash_owned
        };

        self.signer.sign_headers(
            &method,
            &uri,
            &ep.host_authority,
            &mut extra_headers,
            payload_hash,
            Utc::now(),
        );

        let mut req = http::Request::builder().method(method).uri(uri);
        if let Some(hdrs) = req.headers_mut() {
            *hdrs = extra_headers;
        }
        let req = req
            .body(Full::new(body))
            .context("failed to build hyper request")?;

        async {
            let started = Instant::now();
            let deadline = tokio::time::Instant::now() + self.request_timeout;
            let resp = tokio::time::timeout_at(deadline, self.inner.request(req))
                .await
                .with_context(|| {
                    format!(
                        "{operation} timed out on client after {:?}",
                        self.request_timeout
                    )
                })?
                .with_context(|| format!("{operation} transport error against {}", ep.base_url))?;

            let status = resp.status();
            let headers = resp.headers().clone();
            let collected = tokio::time::timeout_at(deadline, resp.into_body().collect())
                .await
                .with_context(|| format!("{operation} response body timed out"))?
                .with_context(|| format!("{operation} response body read failed"))?
                .to_bytes();
            let latency_us = started.elapsed().as_micros() as u64;

            Ok::<_, anyhow::Error>(RawS3Response {
                operation,
                endpoint: ep.base_url.clone(),
                status,
                headers,
                body: collected,
                latency_us,
            })
        }
        .await
        .with_context(|| AttemptTarget {
            operation,
            endpoint: ep.base_url.clone(),
        })
    }

    pub async fn send_unsigned_get(
        &self,
        endpoint_idx: usize,
        path: &str,
    ) -> Result<RawS3Response> {
        let ep = self.pick_endpoint(Some(endpoint_idx));
        let full_url = format!("{}{}", ep.base_url, path);
        let uri: Uri = full_url.parse()?;
        let req = http::Request::builder()
            .method(Method::GET)
            .uri(uri)
            .header(http::header::HOST, &ep.host_authority)
            .body(Full::new(Bytes::new()))?;
        let started = Instant::now();
        let resp = tokio::time::timeout(Duration::from_secs(5), self.inner.request(req)).await??;
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = resp.into_body().collect().await?.to_bytes();
        Ok(RawS3Response {
            operation: "HealthProbe",
            endpoint: ep.base_url.clone(),
            status,
            headers,
            body,
            latency_us: started.elapsed().as_micros() as u64,
        })
    }

    pub async fn ensure_bucket(&self, bucket: &str, enable_versioning: bool) -> Result<()> {
        let path = format!("/{bucket}");
        for attempt in 1..=6 {
            let resp = self
                .send_signed(
                    "CreateBucket",
                    Method::PUT,
                    &path,
                    HeaderMap::new(),
                    Bytes::new(),
                    None,
                    Some(0),
                )
                .await?;
            if resp.status.is_success() || resp.status == StatusCode::CONFLICT {
                break;
            }
            let body_str = String::from_utf8_lossy(&resp.body);
            if body_str.contains("BucketAlreadyOwnedByYou")
                || body_str.contains("BucketAlreadyExists")
            {
                break;
            }
            if resp.status == StatusCode::SERVICE_UNAVAILABLE && attempt < 6 {
                tokio::time::sleep(Duration::from_millis(500 * attempt)).await;
                continue;
            }
            return Err(anyhow!(
                "CreateBucket({bucket}) failed with {}: {}",
                resp.status,
                body_str
            ));
        }
        if enable_versioning {
            let xml = Bytes::from_static(
                b"<VersioningConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Status>Enabled</Status></VersioningConfiguration>",
            );
            for attempt in 1..=6 {
                let vresp = self
                    .send_signed(
                        "PutBucketVersioning",
                        Method::PUT,
                        &format!("/{bucket}?versioning"),
                        HeaderMap::new(),
                        xml.clone(),
                        None,
                        Some(0),
                    )
                    .await?;
                if vresp.status.is_success() {
                    break;
                }
                if vresp.status == StatusCode::SERVICE_UNAVAILABLE && attempt < 6 {
                    tokio::time::sleep(Duration::from_millis(500 * attempt)).await;
                    continue;
                }
                return Err(anyhow!(
                    "PutBucketVersioning({bucket}) failed with {}: {}",
                    vresp.status,
                    String::from_utf8_lossy(&vresp.body)
                ));
            }
        }
        Ok(())
    }

    pub async fn put_object(
        &self,
        bucket: &str,
        key: &str,
        payload: &PrehashedPayload,
    ) -> Result<RawS3Response> {
        let path = format!("/{bucket}/{}", encode_key(key));
        self.send_signed(
            "PutObject",
            Method::PUT,
            &path,
            HeaderMap::new(),
            payload.bytes.clone(),
            Some(&payload.sha256_hex),
            None,
        )
        .await
    }

    pub async fn put_object_pinned(
        &self,
        bucket: &str,
        key: &str,
        payload: &PrehashedPayload,
        endpoint_idx: usize,
    ) -> Result<RawS3Response> {
        let path = format!("/{bucket}/{}", encode_key(key));
        self.send_signed(
            "PutObject",
            Method::PUT,
            &path,
            HeaderMap::new(),
            payload.bytes.clone(),
            Some(&payload.sha256_hex),
            Some(endpoint_idx),
        )
        .await
    }

    pub async fn get_object(&self, bucket: &str, key: &str) -> Result<RawS3Response> {
        self.get_object_at(bucket, key, None).await
    }

    pub(crate) async fn get_object_at(
        &self,
        bucket: &str,
        key: &str,
        endpoint_idx: Option<usize>,
    ) -> Result<RawS3Response> {
        let path = format!("/{bucket}/{}", encode_key(key));
        self.send_signed(
            "GetObject",
            Method::GET,
            &path,
            HeaderMap::new(),
            Bytes::new(),
            None,
            endpoint_idx,
        )
        .await
    }

    pub async fn head_object(&self, bucket: &str, key: &str) -> Result<RawS3Response> {
        let path = format!("/{bucket}/{}", encode_key(key));
        self.send_signed(
            "HeadObject",
            Method::HEAD,
            &path,
            HeaderMap::new(),
            Bytes::new(),
            None,
            None,
        )
        .await
    }

    pub async fn delete_object(&self, bucket: &str, key: &str) -> Result<RawS3Response> {
        let path = format!("/{bucket}/{}", encode_key(key));
        self.send_signed(
            "DeleteObject",
            Method::DELETE,
            &path,
            HeaderMap::new(),
            Bytes::new(),
            None,
            None,
        )
        .await
    }

    pub async fn delete_objects_batch(
        &self,
        bucket: &str,
        keys: &[String],
    ) -> Result<RawS3Response> {
        let mut xml = String::from("<Delete><Quiet>true</Quiet>");
        for k in keys {
            xml.push_str("<Object><Key>");
            xml.push_str(&xml_escape(k));
            xml.push_str("</Key></Object>");
        }
        xml.push_str("</Delete>");
        let body = Bytes::from(xml);
        let md5 = md5_base64(&body);
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("content-md5"),
            HeaderValue::from_str(&md5)?,
        );
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/xml"),
        );
        self.send_signed(
            "DeleteObjects",
            Method::POST,
            &format!("/{bucket}?delete"),
            headers,
            body,
            None,
            None,
        )
        .await
    }

    pub async fn list_objects_v2(
        &self,
        bucket: &str,
        prefix: &str,
        max_keys: usize,
    ) -> Result<RawS3Response> {
        let path = format!(
            "/{bucket}?list-type=2&max-keys={max_keys}&prefix={}",
            aws_uri_encode(prefix, true)
        );
        self.send_signed(
            "ListObjectsV2",
            Method::GET,
            &path,
            HeaderMap::new(),
            Bytes::new(),
            None,
            None,
        )
        .await
    }

    pub async fn create_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
    ) -> Result<(RawS3Response, Option<String>)> {
        let path = format!("/{bucket}/{}?uploads", encode_key(key));
        let resp = self
            .send_signed(
                "CreateMultipartUpload",
                Method::POST,
                &path,
                HeaderMap::new(),
                Bytes::new(),
                None,
                None,
            )
            .await?;
        let upload_id = if resp.status.is_success() {
            extract_xml_tag(&resp.body, "UploadId")
        } else {
            None
        };
        Ok((resp, upload_id))
    }

    pub async fn upload_part(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        part_number: usize,
        payload: &PrehashedPayload,
    ) -> Result<(RawS3Response, Option<String>)> {
        let path = format!(
            "/{bucket}/{}?partNumber={part_number}&uploadId={}",
            encode_key(key),
            aws_uri_encode(upload_id, true)
        );
        let resp = self
            .send_signed(
                "UploadPart",
                Method::PUT,
                &path,
                HeaderMap::new(),
                payload.bytes.clone(),
                Some(&payload.sha256_hex),
                None,
            )
            .await?;
        let etag = resp
            .headers
            .get(http::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        Ok((resp, etag))
    }

    pub async fn upload_part_copy(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        part_number: usize,
        source_bucket: &str,
        source_key: &str,
    ) -> Result<(RawS3Response, Option<String>)> {
        let path = format!(
            "/{bucket}/{}?partNumber={part_number}&uploadId={}",
            encode_key(key),
            aws_uri_encode(upload_id, true)
        );
        let mut headers = HeaderMap::new();
        let copy_source = format!("/{source_bucket}/{}", encode_key(source_key));
        headers.insert(
            HeaderName::from_static("x-amz-copy-source"),
            HeaderValue::from_str(&copy_source)?,
        );
        let resp = self
            .send_signed(
                "UploadPartCopy",
                Method::PUT,
                &path,
                headers,
                Bytes::new(),
                None,
                None,
            )
            .await?;
        let etag = if resp.status.is_success() {
            extract_xml_tag(&resp.body, "ETag")
        } else {
            None
        };
        Ok((resp, etag))
    }

    pub async fn complete_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        parts: &[(usize, String)],
    ) -> Result<RawS3Response> {
        let mut xml = String::from("<CompleteMultipartUpload>");
        for (part_num, etag) in parts {
            xml.push_str(&format!(
                "<Part><PartNumber>{part_num}</PartNumber><ETag>{}</ETag></Part>",
                xml_escape(etag)
            ));
        }
        xml.push_str("</CompleteMultipartUpload>");
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/xml"),
        );
        let path = format!(
            "/{bucket}/{}?uploadId={}",
            encode_key(key),
            aws_uri_encode(upload_id, true)
        );
        self.send_signed(
            "CompleteMultipartUpload",
            Method::POST,
            &path,
            headers,
            Bytes::from(xml),
            None,
            None,
        )
        .await
    }

    pub async fn abort_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
    ) -> Result<RawS3Response> {
        let path = format!(
            "/{bucket}/{}?uploadId={}",
            encode_key(key),
            aws_uri_encode(upload_id, true)
        );
        self.send_signed(
            "AbortMultipartUpload",
            Method::DELETE,
            &path,
            HeaderMap::new(),
            Bytes::new(),
            None,
            None,
        )
        .await
    }

    pub async fn admin_get_json(
        &self,
        endpoint_idx: usize,
        path_and_query: &str,
    ) -> Result<serde_json::Value> {
        let resp = self
            .send_signed(
                "AdminDiagnostic",
                Method::GET,
                path_and_query,
                HeaderMap::new(),
                Bytes::new(),
                None,
                Some(endpoint_idx),
            )
            .await?;
        if !resp.status.is_success() {
            return Err(anyhow!(
                "Admin GET {path_and_query} returned {}: {}",
                resp.status,
                String::from_utf8_lossy(&resp.body)
            ));
        }
        let val = serde_json::from_slice(&resp.body)?;
        Ok(val)
    }
}

fn encode_key(key: &str) -> String {
    aws_uri_encode(key.trim_start_matches('/'), false)
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn extract_xml_tag(body: &[u8], tag_name: &str) -> Option<String> {
    let xml_str = std::str::from_utf8(body).ok()?;
    let mut reader = Reader::from_str(xml_str);
    reader.config_mut().trim_text(true);
    let mut inside = false;
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                inside = e.local_name().as_ref() == tag_name;
            }
            Ok(Event::End(_)) => {
                inside = false;
            }
            Ok(Event::Text(t)) if inside => {
                let val: &str = t.as_ref();
                return Some(val.to_string());
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }
    None
}
