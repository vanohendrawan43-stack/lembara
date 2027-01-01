use crate::db::Database;
use chrono::Utc;
use ring::{digest, hmac};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Duration;

const CLOUD_CONFIG_KEY: &str = "cloud_s3_config";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudS3Config {
    pub enabled: bool,
    pub endpoint: String, // e.g. https://<account>.r2.cloudflarestorage.com or https://s3.ap-southeast-1.amazonaws.com
    pub region: String,   // e.g. auto | us-east-1 | ap-southeast-1
    pub bucket: String,
    pub prefix: String, // e.g. lembara-backups/
    pub access_key: String,
    #[serde(default)]
    pub secret_key_enc: String,
    #[serde(default)]
    pub allow_local_endpoint: bool,
}

impl Default for CloudS3Config {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: String::new(),
            region: "auto".to_string(),
            bucket: String::new(),
            prefix: "lembara-backups/".to_string(),
            access_key: String::new(),
            secret_key_enc: String::new(),
            allow_local_endpoint: false,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CloudS3ConfigView {
    pub enabled: bool,
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub prefix: String,
    pub access_key: String,
    pub has_secret_key: bool,
    pub allow_local_endpoint: bool,
}

#[derive(Debug, Deserialize)]
pub struct SaveCloudS3Request {
    pub enabled: bool,
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    #[serde(default)]
    pub prefix: String,
    pub access_key: String,
    #[serde(default)]
    pub secret_key: String,
    #[serde(default)]
    pub allow_local_endpoint: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct CloudObject {
    pub key: String,
    pub size_bytes: u64,
    pub last_modified: String,
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

/// AWS SigV4 RFC 3986 URI percent-encoding (BUG-04).
pub fn uri_encode_rfc3986(input: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if unreserved || (!encode_slash && b == b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

pub fn parse_s3_next_continuation_token(xml: &str) -> Option<String> {
    let is_trunc = xml
        .find("<IsTruncated>")
        .and_then(|s| xml[s + 13..].find("</IsTruncated>").map(|e| xml[s + 13..s + 13 + e].trim()))
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    if !is_trunc {
        return None;
    }
    let start = xml.find("<NextContinuationToken>")?;
    let after = &xml[start + 23..];
    let end = after.find("</NextContinuationToken>")?;
    let tok = unescape_xml(after[..end].trim());
    if tok.is_empty() { None } else { Some(tok) }
}

fn sha256_hex(data: &[u8]) -> String {
    hex_lower(digest::digest(&digest::SHA256, data).as_ref())
}

fn hmac_sha256_raw(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::sign(&k, msg).as_ref().to_vec()
}

/// Native AWS Signature Version 4 header generator (zero external AWS SDK).
/// Returns `(amz_date, payload_hash, authorization_header)`.
pub fn build_sigv4_headers(
    method: &str,
    host: &str,
    canonical_uri: &str,
    canonical_query: &str,
    region: &str,
    access_key: &str,
    secret_key: &str,
    payload_sha256: &str,
    amz_date: &str, // YYYYMMDDTHHMMSSZ
) -> (String, String, String) {
    let date_stamp = &amz_date[..8];
    let canonical_headers = format!(
        "host:{}\nx-amz-content-sha256:{}\nx-amz-date:{}\n",
        host, payload_sha256, amz_date
    );
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method, canonical_uri, canonical_query, canonical_headers, signed_headers, payload_sha256
    );
    let credential_scope = format!("{}/{}/s3/aws4_request", date_stamp, region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{}",
        amz_date,
        credential_scope,
        sha256_hex(canonical_request.as_bytes())
    );

    let k_date = hmac_sha256_raw(format!("AWS4{}", secret_key).as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256_raw(&k_date, region.as_bytes());
    let k_service = hmac_sha256_raw(&k_region, b"s3");
    let k_signing = hmac_sha256_raw(&k_service, b"aws4_request");
    let signature = hex_lower(&hmac_sha256_raw(&k_signing, string_to_sign.as_bytes()));

    let auth = format!(
        "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
        access_key, credential_scope, signed_headers, signature
    );
    (amz_date.to_string(), payload_sha256.to_string(), auth)
}

pub fn load_config(db: &Database) -> CloudS3Config {
    db.get_setting(CLOUD_CONFIG_KEY)
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str::<CloudS3Config>(&raw).ok())
        .unwrap_or_default()
}

pub fn validate_s3_endpoint(url_str: &str, allow_local: bool) -> Result<reqwest::Url, String> {
    if allow_local {
        let parsed = reqwest::Url::parse(url_str.trim())
            .map_err(|e| format!("Endpoint S3 tidak valid: {}", e))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err("Endpoint S3 harus diawali http:// atau https://".to_string());
        }
        if parsed.host_str().is_none() {
            return Err("Endpoint S3 tidak memiliki hostname".to_string());
        }
        Ok(parsed)
    } else {
        let (parsed, _, _) = crate::modules::files::validate_remote_url_host(url_str)?;
        Ok(parsed)
    }
}

pub fn load_config_view(db: &Database) -> CloudS3ConfigView {
    let c = load_config(db);
    CloudS3ConfigView {
        enabled: c.enabled,
        endpoint: c.endpoint,
        region: c.region,
        bucket: c.bucket,
        prefix: c.prefix,
        access_key: c.access_key,
        has_secret_key: !c.secret_key_enc.is_empty(),
        allow_local_endpoint: c.allow_local_endpoint,
    }
}

pub fn save_config(
    db: &Database,
    vault_key: &str,
    req: SaveCloudS3Request,
) -> Result<CloudS3ConfigView, String> {
    let endpoint = req.endpoint.trim().trim_end_matches('/').to_string();
    if req.enabled {
        let _ = validate_s3_endpoint(&endpoint, req.allow_local_endpoint)?;
        if req.bucket.trim().is_empty() || req.access_key.trim().is_empty() {
            return Err("Endpoint, Bucket, dan Access Key wajib diisi saat Cloud Backup aktif".to_string());
        }
    }
    let existing = load_config(db);
    let secret_key_enc = if !req.secret_key.trim().is_empty() {
        crate::crypto::encrypt_secret(req.secret_key.trim(), vault_key)
    } else {
        existing.secret_key_enc
    };
    if req.enabled && secret_key_enc.is_empty() {
        return Err("Secret Key wajib diisi untuk mengaktifkan Cloud Backup".to_string());
    }

    let mut prefix = req.prefix.trim().trim_start_matches('/').to_string();
    if !prefix.is_empty() && !prefix.ends_with('/') {
        prefix.push('/');
    }

    let cfg = CloudS3Config {
        enabled: req.enabled,
        endpoint,
        region: if req.region.trim().is_empty() {
            "auto".to_string()
        } else {
            req.region.trim().to_string()
        },
        bucket: req.bucket.trim().to_string(),
        prefix,
        access_key: req.access_key.trim().to_string(),
        secret_key_enc,
        allow_local_endpoint: req.allow_local_endpoint,
    };

    let json = serde_json::to_string(&cfg).map_err(|e| e.to_string())?;
    db.set_setting(CLOUD_CONFIG_KEY, &json)?;
    Ok(load_config_view(db))
}

fn decrypt_s3_secret(cfg: &CloudS3Config, primary_key: &str, fallback_key: &str) -> Result<String, String> {
    crate::crypto::decrypt_secret_with_fallback(&cfg.secret_key_enc, primary_key, fallback_key)
        .map(|(p, _)| p)
        .ok_or_else(|| "Gagal mendekripsi S3 Secret Key (simpan ulang Secret Key)".to_string())
}

fn s3_host_header(url: &reqwest::Url) -> Result<String, String> {
    let host = url.host_str().ok_or_else(|| "Endpoint S3 tidak valid".to_string())?;
    match url.port() {
        Some(p) => Ok(format!("{}:{}", host, p)),
        None => Ok(host.to_string()),
    }
}

fn unescape_xml(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

pub fn parse_s3_list_xml(xml: &str) -> Vec<CloudObject> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<Contents>") {
        let after = &rest[start + 10..];
        let Some(end) = after.find("</Contents>") else { break };
        let block = &after[..end];
        let extract = |tag: &str| -> String {
            let open = format!("<{}>", tag);
            let close = format!("</{}>", tag);
            if let Some(a) = block.find(&open) {
                let b = &block[a + open.len()..];
                if let Some(c) = b.find(&close) {
                    return unescape_xml(b[..c].trim());
                }
            }
            String::new()
        };
        let key = extract("Key");
        if !key.is_empty() {
            out.push(CloudObject {
                key,
                size_bytes: extract("Size").parse().unwrap_or(0),
                last_modified: extract("LastModified"),
            });
        }
        rest = &after[end + 11..];
    }
    out
}

pub async fn test_connection(
    db: &Database,
    primary_key: &str,
    fallback_key: &str,
) -> Result<String, String> {
    let cfg = load_config(db);
    if cfg.endpoint.is_empty() || cfg.bucket.is_empty() || cfg.access_key.is_empty() {
        return Err("Konfigurasi S3/R2/MinIO belum lengkap".to_string());
    }
    let secret = decrypt_s3_secret(&cfg, primary_key, fallback_key)?;
    let parsed = validate_s3_endpoint(&cfg.endpoint, cfg.allow_local_endpoint)?;
    let host = s3_host_header(&parsed)?;
    let canonical_uri = format!("/{}", cfg.bucket.trim_matches('/'));
    let canonical_query = "list-type=2&max-keys=1";
    let amz_date = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    let empty_hash = sha256_hex(b"");

    let (date_hdr, hash_hdr, auth_hdr) = build_sigv4_headers(
        "GET",
        &host,
        &canonical_uri,
        canonical_query,
        &cfg.region,
        &cfg.access_key,
        &secret,
        &empty_hash,
        &amz_date,
    );

    let full_url = format!("{}{}?{}", cfg.endpoint.trim_end_matches('/'), canonical_uri, canonical_query);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .map_err(|e| e.to_string())?;

    let resp = client
        .get(&full_url)
        .header("x-amz-date", date_hdr)
        .header("x-amz-content-sha256", hash_hdr)
        .header("Authorization", auth_hdr)
        .send()
        .await
        .map_err(|e| format!("Gagal menghubungi endpoint S3: {}", e))?;

    if resp.status().is_success() {
        Ok(format!("Koneksi S3/R2 ke bucket '{}' berhasil (HTTP {}).", cfg.bucket, resp.status().as_u16()))
    } else {
        let code = resp.status().as_u16();
        let body = resp.text().await.unwrap_or_default();
        Err(format!("Bucket menolak koneksi (HTTP {}): {}", code, body.chars().take(240).collect::<String>()))
    }
}

pub async fn list_remote_objects(
    db: &Database,
    primary_key: &str,
    fallback_key: &str,
) -> Result<Vec<CloudObject>, String> {
    let cfg = load_config(db);
    if cfg.endpoint.is_empty() || cfg.bucket.is_empty() || cfg.access_key.is_empty() {
        return Ok(vec![]);
    }
    let secret = decrypt_s3_secret(&cfg, primary_key, fallback_key)?;
    let parsed = validate_s3_endpoint(&cfg.endpoint, cfg.allow_local_endpoint)?;
    let host = s3_host_header(&parsed)?;
    let canonical_uri = format!("/{}", uri_encode_rfc3986(cfg.bucket.trim_matches('/'), false));
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .map_err(|e| e.to_string())?;

    let mut all_objs: Vec<CloudObject> = Vec::new();
    let mut continuation_token: Option<String> = None;

    for _page in 0..20 {
        // Canonical query parameters MUST be sorted alphabetically by key per AWS SigV4
        let mut params: Vec<(&str, String)> = vec![
            ("list-type", "2".to_string()),
            ("max-keys", "100".to_string()),
        ];
        if let Some(ref tok) = continuation_token {
            params.push(("continuation-token", uri_encode_rfc3986(tok, true)));
        }
        if !cfg.prefix.is_empty() {
            params.push(("prefix", uri_encode_rfc3986(&cfg.prefix, true)));
        }
        params.sort_by(|a, b| a.0.cmp(b.0));
        let canonical_query = params
            .iter()
            .map(|(k, v)| format!("{}={}", k, v))
            .collect::<Vec<_>>()
            .join("&");

        let amz_date = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
        let empty_hash = sha256_hex(b"");

        let (date_hdr, hash_hdr, auth_hdr) = build_sigv4_headers(
            "GET",
            &host,
            &canonical_uri,
            &canonical_query,
            &cfg.region,
            &cfg.access_key,
            &secret,
            &empty_hash,
            &amz_date,
        );

        let full_url = format!("{}{}?{}", cfg.endpoint.trim_end_matches('/'), canonical_uri, canonical_query);
        let resp = client
            .get(&full_url)
            .header("x-amz-date", date_hdr)
            .header("x-amz-content-sha256", hash_hdr)
            .header("Authorization", auth_hdr)
            .send()
            .await
            .map_err(|e| format!("Gagal list objek S3: {}", e))?;

        if !resp.status().is_success() {
            return Err(format!("S3 list gagal (HTTP {})", resp.status().as_u16()));
        }
        let xml = resp.text().await.unwrap_or_default();
        all_objs.extend(parse_s3_list_xml(&xml));
        continuation_token = parse_s3_next_continuation_token(&xml);
        if continuation_token.is_none() {
            break;
        }
    }

    if !cfg.prefix.is_empty() {
        all_objs.retain(|o| o.key.starts_with(&cfg.prefix));
    }
    all_objs.sort_by(|a, b| b.last_modified.cmp(&a.last_modified));
    Ok(all_objs)
}

pub fn resolve_local_backup_path(data_dir: &Path, source: &str, filename: &str) -> Result<PathBuf, String> {
    if filename.contains('/') || filename.contains('\\') || filename.contains("..") || filename.is_empty() {
        return Err("Nama file backup tidak valid".to_string());
    }
    let sub = match source {
        "db" => "db",
        "site" => "sites",
        _ => return Err("source harus 'db' atau 'site'".to_string()),
    };
    let p = data_dir.join("backups").join(sub).join(filename);
    if !p.is_file() {
        return Err(format!("File backup '{}' tidak ditemukan", filename));
    }
    Ok(p)
}

/// Uploads a local backup file to S3/R2/MinIO using AWS SigV4 (`UNSIGNED-PAYLOAD` streaming).
pub async fn upload_file_to_s3(
    db: &Database,
    primary_key: &str,
    fallback_key: &str,
    local_path: &Path,
    remote_name: &str,
) -> Result<String, String> {
    let cfg = load_config(db);
    if !cfg.enabled || cfg.endpoint.is_empty() || cfg.bucket.is_empty() {
        return Err("Cloud Backup S3/R2 belum diaktifkan atau belum dikonfigurasi".to_string());
    }
    let secret = decrypt_s3_secret(&cfg, primary_key, fallback_key)?;
    let parsed = validate_s3_endpoint(&cfg.endpoint, cfg.allow_local_endpoint)?;
    let host = s3_host_header(&parsed)?;

    let object_key = format!("{}{}", cfg.prefix, remote_name.trim_start_matches('/'));
    let canonical_uri = format!(
        "/{}/{}",
        uri_encode_rfc3986(cfg.bucket.trim_matches('/'), false),
        uri_encode_rfc3986(&object_key, false)
    );
    let amz_date = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    // UNSIGNED-PAYLOAD enables true streaming upload via tokio::fs::File without buffering in RAM
    let payload_hash = "UNSIGNED-PAYLOAD";

    let (date_hdr, hash_hdr, auth_hdr) = build_sigv4_headers(
        "PUT",
        &host,
        &canonical_uri,
        "",
        &cfg.region,
        &cfg.access_key,
        &secret,
        payload_hash,
        &amz_date,
    );

    let meta = tokio::fs::metadata(local_path)
        .await
        .map_err(|e| format!("Gagal membaca metadata file: {}", e))?;
    let file = tokio::fs::File::open(local_path)
        .await
        .map_err(|e| format!("Gagal membuka file backup: {}", e))?;
    let stream = tokio_util::io::ReaderStream::new(file);
    let body = reqwest::Body::wrap_stream(stream);

    let full_url = format!("{}{}", cfg.endpoint.trim_end_matches('/'), canonical_uri);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(600))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .map_err(|e| e.to_string())?;

    let resp = client
        .put(&full_url)
        .header("x-amz-date", date_hdr)
        .header("x-amz-content-sha256", hash_hdr)
        .header("Authorization", auth_hdr)
        .header("Content-Length", meta.len().to_string())
        .header("Content-Type", "application/gzip")
        .body(body)
        .send()
        .await
        .map_err(|e| format!("Gagal mengunggah ke S3/R2: {}", e))?;

    if resp.status().is_success() {
        Ok(format!("s3://{}/{} ({} bytes)", cfg.bucket, object_key, meta.len()))
    } else {
        let code = resp.status().as_u16();
        let err_body = resp.text().await.unwrap_or_default();
        Err(format!(
            "Upload S3 gagal (HTTP {}): {}",
            code,
            err_body.chars().take(240).collect::<String>()
        ))
    }
}

pub async fn delete_remote_object(
    db: &Database,
    primary_key: &str,
    fallback_key: &str,
    key: &str,
) -> Result<String, String> {
    let key = key.trim().trim_start_matches('/');
    if key.is_empty() || key.contains("..") || key.contains('\0') {
        return Err("Object key tidak valid".to_string());
    }
    let cfg = load_config(db);
    if cfg.endpoint.is_empty() || cfg.bucket.is_empty() || cfg.access_key.is_empty() {
        return Err("Konfigurasi S3/R2 belum lengkap".to_string());
    }
    if !cfg.prefix.is_empty() && !key.starts_with(&cfg.prefix) {
        return Err(format!(
            "Object key harus berada di bawah prefix '{}'",
            cfg.prefix
        ));
    }
    let secret = decrypt_s3_secret(&cfg, primary_key, fallback_key)?;
    let parsed = validate_s3_endpoint(&cfg.endpoint, cfg.allow_local_endpoint)?;
    let host = s3_host_header(&parsed)?;
    let canonical_uri = format!(
        "/{}/{}",
        uri_encode_rfc3986(cfg.bucket.trim_matches('/'), false),
        uri_encode_rfc3986(key, false)
    );
    let amz_date = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    let empty_hash = sha256_hex(b"");

    let (date_hdr, hash_hdr, auth_hdr) = build_sigv4_headers(
        "DELETE",
        &host,
        &canonical_uri,
        "",
        &cfg.region,
        &cfg.access_key,
        &secret,
        &empty_hash,
        &amz_date,
    );

    let full_url = format!("{}{}", cfg.endpoint.trim_end_matches('/'), canonical_uri);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .map_err(|e| e.to_string())?;

    let resp = client
        .delete(&full_url)
        .header("x-amz-date", date_hdr)
        .header("x-amz-content-sha256", hash_hdr)
        .header("Authorization", auth_hdr)
        .send()
        .await
        .map_err(|e| format!("Gagal menghapus objek S3: {}", e))?;

    if resp.status().is_success() || resp.status().as_u16() == 404 {
        Ok(format!("Objek '{}' dihapus dari bucket '{}'", key, cfg.bucket))
    } else {
        let code = resp.status().as_u16();
        let body = resp.text().await.unwrap_or_default();
        Err(format!(
            "Gagal hapus objek S3 (HTTP {}): {}",
            code,
            body.chars().take(240).collect::<String>()
        ))
    }
}

pub async fn rotate_cloud_objects(
    db: &Database,
    primary_key: &str,
    fallback_key: &str,
    sub_prefix: &str,
    keep: usize,
) -> usize {
    let cfg = load_config(db);
    let full_prefix = format!("{}{}", cfg.prefix, sub_prefix.trim_start_matches('/'));
    let Ok(objs) = list_remote_objects(db, primary_key, fallback_key).await else {
        return 0;
    };
    let mut matched: Vec<CloudObject> = objs
        .into_iter()
        .filter(|o| o.key.starts_with(&full_prefix))
        .collect();
    matched.sort_by(|a, b| b.last_modified.cmp(&a.last_modified).then_with(|| b.key.cmp(&a.key)));

    let mut deleted = 0usize;
    for old in matched.into_iter().skip(keep.max(1)) {
        if delete_remote_object(db, primary_key, fallback_key, &old.key)
            .await
            .is_ok()
        {
            deleted += 1;
        }
    }
    deleted
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_aws_sigv4_signature_deterministic_and_format() {
        let (date, hash, auth) = build_sigv4_headers(
            "GET",
            "s3.amazonaws.com",
            "/my-bucket",
            "list-type=2&max-keys=1",
            "us-east-1",
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "20261230T120000Z",
        );
        assert_eq!(date, "20261230T120000Z");
        assert_eq!(hash.len(), 64);
        assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261230/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="));
        let sig = auth.rsplit("Signature=").next().unwrap();
        assert_eq!(sig.len(), 64);
    }

    #[test]
    fn test_parse_s3_list_xml() {
        let xml = r#"<ListBucketResult><Contents><Key>lembara-backups/db&amp;prod_2026.sql.gz</Key><LastModified>2026-12-30T10:00:00.000Z</LastModified><Size>4096</Size></Contents></ListBucketResult>"#;
        let objs = parse_s3_list_xml(xml);
        assert_eq!(objs.len(), 1);
        assert_eq!(objs[0].key, "lembara-backups/db&prod_2026.sql.gz");
        assert_eq!(objs[0].size_bytes, 4096);
    }

    #[test]
    fn test_rfc3986_uri_encoding_and_next_continuation_token() {
        assert_eq!(
            uri_encode_rfc3986("lembara backups/db+1&2.sql.gz", false),
            "lembara%20backups/db%2B1%262.sql.gz"
        );
        assert_eq!(uri_encode_rfc3986("a/b+c", true), "a%2Fb%2Bc");

        let xml_trunc = "<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>tok&amp;123</NextContinuationToken></ListBucketResult>";
        assert_eq!(parse_s3_next_continuation_token(xml_trunc).as_deref(), Some("tok&123"));
        let xml_done = "<ListBucketResult><IsTruncated>false</IsTruncated><NextContinuationToken>ignored</NextContinuationToken></ListBucketResult>";
        assert!(parse_s3_next_continuation_token(xml_done).is_none());
    }
}
