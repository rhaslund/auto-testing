use bytes::Bytes;
use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Uri};
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt::Write as _;

type HmacSha256 = Hmac<Sha256>;

pub const UNSIGNED_PAYLOAD: &str = "UNSIGNED-PAYLOAD";
pub const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

#[derive(Clone)]
pub struct PrehashedPayload {
    pub bytes: Bytes,
    pub sha256_hex: String,
}

impl PrehashedPayload {
    pub fn deterministic(len: usize, seed: u64) -> Self {
        let mut buf = vec![0u8; len];
        let mut state = seed ^ 0x9E37_79B9_7F4A_7C15;
        for chunk in buf.chunks_mut(8) {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let bytes = state.to_le_bytes();
            let copy_len = chunk.len().min(8);
            chunk[..copy_len].copy_from_slice(&bytes[..copy_len]);
        }
        let sha256_hex = hex_sha256(&buf);
        Self {
            bytes: Bytes::from(buf),
            sha256_hex,
        }
    }
}

#[derive(Clone)]
pub struct SigV4Signer {
    access_key: String,
    secret_key: String,
    region: String,
    service: String,
    day_key_cache: std::sync::Arc<Mutex<HashMap<String, [u8; 32]>>>,
}

impl SigV4Signer {
    pub fn new(
        access_key: impl Into<String>,
        secret_key: impl Into<String>,
        region: impl Into<String>,
    ) -> Self {
        Self {
            access_key: access_key.into(),
            secret_key: secret_key.into(),
            region: region.into(),
            service: "s3".to_string(),
            day_key_cache: std::sync::Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn access_key(&self) -> &str {
        &self.access_key
    }

    fn derive_signing_key(&self, date_yyyymmdd: &str) -> [u8; 32] {
        if let Some(cached) = self.day_key_cache.lock().get(date_yyyymmdd).copied() {
            return cached;
        }
        let k_secret = format!("AWS4{}", self.secret_key);
        let k_date = hmac_sha256(k_secret.as_bytes(), date_yyyymmdd.as_bytes());
        let k_region = hmac_sha256(&k_date, self.region.as_bytes());
        let k_service = hmac_sha256(&k_region, self.service.as_bytes());
        let k_signing = hmac_sha256(&k_service, b"aws4_request");
        let mut cache = self.day_key_cache.lock();
        if cache.len() >= 16 {
            cache.clear();
        }
        cache.insert(date_yyyymmdd.to_string(), k_signing);
        k_signing
    }

    /// Signs an HTTP request in-place with AWS Signature Version 4.
    pub fn sign_headers(
        &self,
        method: &Method,
        uri: &Uri,
        host_authority: &str,
        headers: &mut HeaderMap,
        payload_hash: &str,
        now: DateTime<Utc>,
    ) {
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date_stamp = &amz_date[..8];

        headers.insert(
            http::header::HOST,
            HeaderValue::from_str(host_authority).expect("valid host header"),
        );
        headers.insert(
            HeaderName::from_static("x-amz-date"),
            HeaderValue::from_str(&amz_date).expect("valid x-amz-date"),
        );
        headers.insert(
            HeaderName::from_static("x-amz-content-sha256"),
            HeaderValue::from_str(payload_hash).expect("valid payload hash"),
        );

        let canonical_uri = encode_uri_path(uri.path());
        let canonical_query = canonicalize_query(uri.query().unwrap_or(""));

        let mut sorted_headers: Vec<(String, String)> = headers
            .iter()
            .filter_map(|(k, v)| {
                let name = k.as_str().to_ascii_lowercase();
                let val = v.to_str().ok()?.trim().to_string();
                Some((name, collapse_spaces(&val)))
            })
            .collect();
        sorted_headers.sort_by(|a, b| a.0.cmp(&b.0));

        let mut canonical_headers = String::with_capacity(sorted_headers.len() * 32);
        let mut signed_headers_list = Vec::with_capacity(sorted_headers.len());
        for (name, val) in &sorted_headers {
            let _ = writeln!(canonical_headers, "{name}:{val}");
            signed_headers_list.push(name.as_str());
        }
        signed_headers_list.dedup();
        let signed_headers = signed_headers_list.join(";");

        let canonical_request = format!(
            "{}\n{}\n{}\n{}\n{}\n{}",
            method.as_str(),
            canonical_uri,
            canonical_query,
            canonical_headers,
            signed_headers,
            payload_hash
        );

        let credential_scope = format!(
            "{}/{}/{}/aws4_request",
            date_stamp, self.region, self.service
        );
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{}\n{}\n{}",
            amz_date,
            credential_scope,
            hex_sha256(canonical_request.as_bytes())
        );

        let signing_key = self.derive_signing_key(date_stamp);
        let signature = hex_encode(&hmac_sha256(&signing_key, string_to_sign.as_bytes()));
        let auth_header = format!(
            "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
            self.access_key, credential_scope, signed_headers, signature
        );

        headers.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_str(&auth_header).expect("valid authorization header"),
        );
    }
}

pub fn hex_sha256(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    hex_encode(&digest)
}

pub fn md5_base64(data: &[u8]) -> String {
    use md5::Digest as _;
    let digest = md5::Md5::digest(data);
    base64_encode(&digest)
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(data);
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn collapse_spaces(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_space = false;
    for ch in input.chars() {
        if ch.is_ascii_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    out
}

pub fn aws_uri_encode(input: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        let unreserved = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~');
        if unreserved || (!encode_slash && byte == b'/') {
            out.push(byte as char);
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

fn encode_uri_path(path: &str) -> String {
    if path.is_empty() {
        return "/".to_string();
    }
    aws_uri_encode(path, false)
}

fn canonicalize_query(raw_query: &str) -> String {
    if raw_query.is_empty() {
        return String::new();
    }
    let mut pairs: Vec<(String, String)> = raw_query
        .split('&')
        .filter(|s| !s.is_empty())
        .map(|part| {
            let (k, v) = part.split_once('=').unwrap_or((part, ""));
            let decoded_k = percent_decode(k);
            let decoded_v = percent_decode(v);
            (
                aws_uri_encode(&decoded_k, true),
                aws_uri_encode(&decoded_v, true),
            )
        })
        .collect();
    pairs.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn canonical_query_sorts_subresources_and_params() {
        let q = canonicalize_query("uploads&partNumber=2&uploadId=abc~123");
        assert_eq!(q, "partNumber=2&uploadId=abc~123&uploads=");
    }

    #[test]
    fn signs_deterministic_s3_put_request() {
        let signer = SigV4Signer::new("rustfsadmin", "rustfsadmin", "us-east-1");
        let uri: Uri = "http://127.0.0.1:9000/stress-bkt/dir/obj-1?partNumber=1&uploadId=u1"
            .parse()
            .unwrap();
        let mut headers = HeaderMap::new();
        let fixed_time = Utc.with_ymd_and_hms(2026, 12, 2, 0, 0, 0).unwrap();
        signer.sign_headers(
            &Method::PUT,
            &uri,
            "127.0.0.1:9000",
            &mut headers,
            UNSIGNED_PAYLOAD,
            fixed_time,
        );
        let auth = headers
            .get(http::header::AUTHORIZATION)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(auth.starts_with(
            "AWS4-HMAC-SHA256 Credential=rustfsadmin/20261202/us-east-1/s3/aws4_request"
        ));
        assert!(auth.contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date"));
    }
}
