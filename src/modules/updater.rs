use crate::db::Database;
#[cfg(target_os = "linux")]
use ring::digest;
use serde::{Deserialize, Serialize};
use std::path::Path;
#[cfg(target_os = "linux")]
use std::path::PathBuf;
use std::time::Duration;
#[cfg(target_os = "linux")]
use tokio::io::AsyncWriteExt;

const UPDATER_CONFIG_KEY: &str = "updater_config";
pub const DEFAULT_GITHUB_REPO: &str = "vanohendrawan43-stack/lembara";
#[cfg(target_os = "linux")]
const MAX_BINARY_BYTES: u64 = 80 * 1024 * 1024; // 80 MB

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdaterConfig {
    pub repo: String,
    #[serde(default)]
    pub github_token_enc: String,
}

impl Default for UpdaterConfig {
    fn default() -> Self {
        Self {
            repo: DEFAULT_GITHUB_REPO.to_string(),
            github_token_enc: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdaterConfigView {
    pub repo: String,
    pub has_token: bool,
    pub current_version: String,
    pub arch: String,
}

#[derive(Debug, Deserialize)]
pub struct SaveUpdaterConfigRequest {
    pub repo: String,
    #[serde(default)]
    pub github_token: Option<String>,
    #[serde(default)]
    pub clear_token: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub release_name: String,
    pub release_notes: String,
    pub published_at: String,
    pub asset_name: String,
    pub asset_size: u64,
    pub has_checksum: bool,
    pub repo: String,
    pub has_token: bool,
    pub arch: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateApplyResult {
    pub ok: bool,
    pub from_version: String,
    pub to_version: String,
    pub sha256: String,
    pub binary_path: String,
}

#[derive(Debug, Deserialize)]
struct GhRelease {
    tag_name: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    assets: Vec<GhAsset>,
}

#[derive(Debug, Deserialize)]
struct GhAsset {
    name: String,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    url: String,
    size: u64,
}

pub fn validate_repo_slug(repo: &str) -> Result<String, String> {
    let r = repo.trim();
    let Some((owner, name)) = r.split_once('/') else {
        return Err("Format GitHub repo harus 'owner/repo'".to_string());
    };
    if owner.is_empty()
        || name.is_empty()
        || name.contains('/')
        || r.contains("..")
        || r.len() > 128
    {
        return Err(format!("Slug GitHub repo tidak valid: '{}'", repo));
    }
    let valid_part = |p: &str| {
        p.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    };
    if !valid_part(owner) || !valid_part(name) {
        return Err(format!(
            "Repo hanya boleh berisi huruf, angka, '.', '_', '-' (ditolak: '{}')",
            repo
        ));
    }
    Ok(format!("{}/{}", owner, name))
}

pub fn detect_linux_asset_name() -> Result<&'static str, String> {
    match std::env::consts::ARCH {
        "x86_64" => Ok("lembara-linux-x86_64"),
        "aarch64" => Ok("lembara-linux-aarch64"),
        other => Err(format!(
            "Arsitektur '{}' belum didukung untuk binary prebuilt otomatis",
            other
        )),
    }
}

/// Parses `(major, minor, patch, pre_release_opt)` so `2.0.1-rc1 < 2.0.1` (BUG-13).
pub fn parse_semver_full(v: &str) -> Option<(u64, u64, u64, Option<String>)> {
    let cleaned = v.trim().trim_start_matches('v').trim_start_matches('V');
    let without_build = cleaned.split('+').next()?;
    let (core, pre) = match without_build.split_once('-') {
        Some((c, p)) if !p.trim().is_empty() => (c, Some(p.trim().to_string())),
        Some((c, _)) => (c, None),
        None => (without_build, None),
    };
    let mut parts = core.split('.');
    let major: u64 = parts.next()?.parse().ok()?;
    let minor: u64 = parts.next()?.parse().ok()?;
    let patch: u64 = parts.next().unwrap_or("0").parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch, pre))
}

#[cfg(test)]
pub fn parse_semver(v: &str) -> Option<(u64, u64, u64)> {
    parse_semver_full(v).map(|(maj, min, pat, _)| (maj, min, pat))
}

pub fn is_newer_version(current: &str, latest: &str) -> bool {
    let (Some((cmaj, cmin, cpat, cpre)), Some((lmaj, lmin, lpat, lpre))) =
        (parse_semver_full(current), parse_semver_full(latest))
    else {
        return false;
    };
    match (lmaj, lmin, lpat).cmp(&(cmaj, cmin, cpat)) {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Equal => match (cpre, lpre) {
            // Stable release (None) is newer than a pre-release (Some) of the same version
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (None, None) => false,
            (Some(cp), Some(lp)) => lp > cp,
        },
    }
}

pub fn parse_sha256sums(content: &str, asset_name: &str) -> Option<String> {
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(hash) = parts.next() else { continue };
        let Some(fname) = parts.next() else { continue };
        let clean_name = fname.trim_start_matches('*');
        if clean_name == asset_name
            && hash.len() == 64
            && hash.chars().all(|c| c.is_ascii_hexdigit())
        {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

pub fn load_config(db: &Database) -> UpdaterConfig {
    db.get_setting(UPDATER_CONFIG_KEY)
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str::<UpdaterConfig>(&s).ok())
        .unwrap_or_default()
}

pub fn load_config_view(db: &Database) -> UpdaterConfigView {
    let cfg = load_config(db);
    UpdaterConfigView {
        repo: cfg.repo,
        has_token: !cfg.github_token_enc.is_empty(),
        current_version: env!("CARGO_PKG_VERSION").to_string(),
        arch: std::env::consts::ARCH.to_string(),
    }
}

pub fn save_config(
    db: &Database,
    vault_key: &str,
    req: SaveUpdaterConfigRequest,
) -> Result<UpdaterConfigView, String> {
    let repo = validate_repo_slug(&req.repo)?;
    let existing = load_config(db);

    let github_token_enc = if req.clear_token {
        String::new()
    } else if let Some(tok) = req.github_token.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        crate::crypto::encrypt_secret(tok, vault_key)
    } else {
        existing.github_token_enc
    };

    let cfg = UpdaterConfig {
        repo,
        github_token_enc,
    };
    let json = serde_json::to_string(&cfg).map_err(|e| e.to_string())?;
    db.set_setting(UPDATER_CONFIG_KEY, &json)?;
    Ok(load_config_view(db))
}

fn resolve_repo_and_token(
    db: &Database,
    primary_key: &str,
    fallback_key: &str,
    repo_override: Option<&str>,
    token_override: Option<&str>,
) -> Result<(String, Option<String>), String> {
    let cfg = load_config(db);
    let repo = match repo_override.map(str::trim).filter(|s| !s.is_empty()) {
        Some(r) => validate_repo_slug(r)?,
        None => validate_repo_slug(&cfg.repo)?,
    };
    let token = if let Some(t) = token_override.map(str::trim).filter(|s| !s.is_empty()) {
        Some(t.to_string())
    } else if !cfg.github_token_enc.is_empty() {
        crate::crypto::decrypt_secret_with_fallback(&cfg.github_token_enc, primary_key, fallback_key)
            .map(|(p, _)| p)
    } else {
        None
    };
    Ok((repo, token))
}

fn build_gh_client(timeout_secs: u64) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .user_agent(format!("LEMBARA/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| format!("Gagal membuat HTTP client: {}", e))
}

async fn fetch_latest_release(repo: &str, token: Option<&str>) -> Result<GhRelease, String> {
    let client = build_gh_client(20)?;
    let url = format!("https://api.github.com/repos/{}/releases/latest", repo);
    let mut req = client
        .get(&url)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28");
    if let Some(tok) = token {
        req = req.header("Authorization", format!("Bearer {}", tok));
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("Gagal menghubungi GitHub Releases API: {}", e))?;
    let status = resp.status();
    if !status.is_success() {
        let code = status.as_u16();
        let hint = if code == 404 {
            " (pastikan rilis sudah dipublikasikan, atau isi GitHub Token jika repo Private)"
        } else if code == 401 || code == 403 {
            " (token GitHub tidak valid / rate limit tercapai)"
        } else {
            ""
        };
        return Err(format!("GitHub API HTTP {}{}", code, hint));
    }
    resp.json::<GhRelease>()
        .await
        .map_err(|e| format!("Respon GitHub Release tidak valid: {}", e))
}

pub async fn check_for_update(
    db: &Database,
    primary_key: &str,
    fallback_key: &str,
    repo_override: Option<&str>,
    token_override: Option<&str>,
) -> Result<UpdateCheckResult, String> {
    let (repo, token) = resolve_repo_and_token(db, primary_key, fallback_key, repo_override, token_override)?;
    let rel = fetch_latest_release(&repo, token.as_deref()).await?;

    let asset_name = detect_linux_asset_name().unwrap_or("lembara-linux-x86_64");
    let asset = rel.assets.iter().find(|a| a.name == asset_name);
    let has_checksum = rel.assets.iter().any(|a| a.name == "SHA256SUMS.txt");

    let current = env!("CARGO_PKG_VERSION").to_string();
    let latest = rel.tag_name.trim().to_string();
    let update_available = is_newer_version(&current, &latest);

    Ok(UpdateCheckResult {
        current_version: current,
        latest_version: latest.clone(),
        update_available,
        release_name: rel.name.unwrap_or(latest),
        release_notes: rel.body.unwrap_or_default(),
        published_at: rel.published_at.unwrap_or_default(),
        asset_name: asset_name.to_string(),
        asset_size: asset.map(|a| a.size).unwrap_or(0),
        has_checksum,
        repo,
        has_token: token.is_some(),
        arch: std::env::consts::ARCH.to_string(),
    })
}

#[cfg(target_os = "linux")]
fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

pub async fn apply_self_update(
    db: &Database,
    primary_key: &str,
    fallback_key: &str,
    repo_override: Option<&str>,
    token_override: Option<&str>,
    target_bin_override: Option<&Path>,
) -> Result<UpdateApplyResult, String> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (db, primary_key, fallback_key, repo_override, token_override, target_bin_override);
        return Err("Self-update binary otomatis hanya didukung pada server Linux.".to_string());
    }

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::PermissionsExt;
        use tokio::process::Command;

        let asset_name = detect_linux_asset_name()?;
        let (repo, token) =
            resolve_repo_and_token(db, primary_key, fallback_key, repo_override, token_override)?;
        let rel = fetch_latest_release(&repo, token.as_deref()).await?;

        let bin_asset = rel
            .assets
            .iter()
            .find(|a| a.name == asset_name)
            .ok_or_else(|| {
                format!(
                    "Asset '{}' tidak ditemukan pada rilis '{}'",
                    asset_name, rel.tag_name
                )
            })?;
        let sum_asset = rel
            .assets
            .iter()
            .find(|a| a.name == "SHA256SUMS.txt")
            .ok_or_else(|| "File SHA256SUMS.txt tidak ditemukan pada rilis (verifikasi wajib)".to_string())?;

        if bin_asset.size > MAX_BINARY_BYTES {
            return Err(format!(
                "Ukuran binary ({} bytes) melebihi batas aman 80 MB",
                bin_asset.size
            ));
        }

        let client = build_gh_client(300)?;

        // 1. Download SHA256SUMS.txt via API asset URL (works for both Private & Public repos)
        let mut sum_req = client
            .get(&sum_asset.url)
            .header("Accept", "application/octet-stream");
        if let Some(ref tok) = token {
            sum_req = sum_req.header("Authorization", format!("Bearer {}", tok));
        }
        let sum_resp = sum_req
            .send()
            .await
            .map_err(|e| format!("Gagal mengunduh SHA256SUMS.txt: {}", e))?;
        if !sum_resp.status().is_success() {
            return Err(format!(
                "Gagal mengunduh SHA256SUMS.txt (HTTP {})",
                sum_resp.status().as_u16()
            ));
        }
        let sum_text = sum_resp.text().await.map_err(|e| e.to_string())?;
        let expected_sha256 = parse_sha256sums(&sum_text, asset_name).ok_or_else(|| {
            format!(
                "Hash SHA-256 untuk '{}' tidak ditemukan di SHA256SUMS.txt",
                asset_name
            )
        })?;

        // 2. Determine target binary path & temp path on same filesystem for atomic rename
        let target_bin: PathBuf = match target_bin_override {
            Some(p) => p.to_path_buf(),
            None => std::env::current_exe()
                .unwrap_or_else(|_| PathBuf::from("/usr/local/bin/lembara")),
        };
        let parent_dir = target_bin
            .parent()
            .ok_or_else(|| "Direktori induk binary tidak valid".to_string())?;
        let temp_bin = parent_dir.join(format!(".lembara_update_{:08x}.tmp", rand::random::<u32>()));

        // 3. Stream binary download + incremental SHA-256 hash
        let mut bin_req = client
            .get(&bin_asset.url)
            .header("Accept", "application/octet-stream");
        if let Some(ref tok) = token {
            bin_req = bin_req.header("Authorization", format!("Bearer {}", tok));
        }
        let mut bin_resp = bin_req
            .send()
            .await
            .map_err(|e| format!("Gagal mengunduh binary {}: {}", asset_name, e))?;
        if !bin_resp.status().is_success() {
            return Err(format!(
                "Gagal mengunduh binary (HTTP {})",
                bin_resp.status().as_u16()
            ));
        }

        let mut file = tokio::fs::File::create(&temp_bin)
            .await
            .map_err(|e| format!("Gagal membuat file sementara {}: {}", temp_bin.display(), e))?;
        let mut hasher = digest::Context::new(&digest::SHA256);
        let mut total_bytes: u64 = 0;

        while let Some(chunk) = bin_resp
            .chunk()
            .await
            .map_err(|e| {
                let _ = std::fs::remove_file(&temp_bin);
                format!("Gagal membaca stream binary: {}", e)
            })?
        {
            total_bytes = total_bytes.saturating_add(chunk.len() as u64);
            if total_bytes > MAX_BINARY_BYTES {
                drop(file);
                let _ = std::fs::remove_file(&temp_bin);
                return Err("Unduhan binary melebihi batas aman 80 MB".to_string());
            }
            hasher.update(&chunk);
            file.write_all(&chunk).await.map_err(|e| {
                let _ = std::fs::remove_file(&temp_bin);
                format!("Gagal menulis file sementara: {}", e)
            })?;
        }
        if let Err(e) = file.flush().await {
            drop(file);
            let _ = std::fs::remove_file(&temp_bin);
            return Err(format!("Gagal flush file sementara update: {}", e));
        }
        drop(file);

        // 4. Mandatory constant-time SHA-256 verification
        let actual_sha256 = hex_lower(hasher.finish().as_ref());
        if !crate::auth::constant_time_eq(&actual_sha256, &expected_sha256) {
            let _ = std::fs::remove_file(&temp_bin);
            return Err(format!(
                "Verifikasi SHA-256 GAGAL! Expected {}, got {}",
                expected_sha256, actual_sha256
            ));
        }

        // 5. chmod 0755 & ELF sanity check (`<temp_bin> --version`, timeout 10s)
        std::fs::set_permissions(&temp_bin, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| {
                let _ = std::fs::remove_file(&temp_bin);
                format!("Gagal chmod 0755: {}", e)
            })?;

        let check_out = tokio::time::timeout(
            Duration::from_secs(10),
            Command::new(&temp_bin).arg("--version").output(),
        )
        .await
        .map_err(|_| {
            let _ = std::fs::remove_file(&temp_bin);
            "Sanity check binary baru timeout (>10s)".to_string()
        })?
        .map_err(|e| {
            let _ = std::fs::remove_file(&temp_bin);
            format!("Sanity check ELF gagal dijalankan (arsitektur/glibc tidak cocok): {}", e)
        })?;

        if !check_out.status.success() {
            let _ = std::fs::remove_file(&temp_bin);
            return Err(format!(
                "Sanity check --version gagal: {}",
                String::from_utf8_lossy(&check_out.stderr).trim()
            ));
        }

        // 6. Backup existing binary & atomic rename
        let backup_bin = PathBuf::from(format!("{}.prev.bak", target_bin.display()));
        if target_bin.exists() {
            let _ = std::fs::copy(&target_bin, &backup_bin);
        }
        std::fs::rename(&temp_bin, &target_bin).map_err(|e| {
            let _ = std::fs::remove_file(&temp_bin);
            format!("Gagal atomic rename ke {}: {}", target_bin.display(), e)
        })?;

        Ok(UpdateApplyResult {
            ok: true,
            from_version: env!("CARGO_PKG_VERSION").to_string(),
            to_version: rel.tag_name,
            sha256: actual_sha256,
            binary_path: target_bin.to_string_lossy().to_string(),
        })
    }
}

pub fn schedule_service_restart() {
    #[cfg(target_os = "linux")]
    tokio::spawn(async {
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let _ = tokio::process::Command::new("systemctl")
            .args(["restart", "lembara"])
            .output()
            .await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_repo_slug() {
        assert_eq!(
            validate_repo_slug("vanohendrawan43-stack/lembara").unwrap(),
            "vanohendrawan43-stack/lembara"
        );
        assert!(validate_repo_slug("https://github.com/a/b").is_err());
        assert!(validate_repo_slug("../evil/repo").is_err());
        assert!(validate_repo_slug("owner only").is_err());
        assert!(validate_repo_slug("a/b/c").is_err());
    }

    #[test]
    fn test_semver_parsing_and_comparison() {
        assert_eq!(parse_semver("2.0.0"), Some((2, 0, 0)));
        assert_eq!(parse_semver("v2.0.1"), Some((2, 0, 1)));
        assert_eq!(parse_semver("V2.1.0-rc1"), Some((2, 1, 0)));
        assert!(is_newer_version("2.0.0", "v2.0.1"));
        assert!(!is_newer_version("2.0.0", "v2.0.0"));
        assert!(!is_newer_version("v2.0.0", "2.0.0"));
        assert!(is_newer_version("2.0.9", "v2.1.0"));
        assert!(!is_newer_version("2.1.0", "v2.0.9"));
        // Pre-release ordering (BUG-13): 2.0.1-rc1 < 2.0.1
        assert!(is_newer_version("2.0.1-rc1", "v2.0.1"));
        assert!(!is_newer_version("2.0.1", "v2.0.1-rc1"));
        assert!(is_newer_version("2.0.1-rc1", "v2.0.1-rc2"));
    }

    #[test]
    fn test_parse_sha256sums() {
        let h1 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let h2 = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
        let sums = format!(
            "{}  lembara-linux-x86_64\n{} *lembara-linux-aarch64\nbadhash  corrupt-file\n",
            h1, h2
        );
        assert_eq!(
            parse_sha256sums(&sums, "lembara-linux-x86_64").as_deref(),
            Some(h1)
        );
        assert_eq!(
            parse_sha256sums(&sums, "lembara-linux-aarch64").as_deref(),
            Some(h2)
        );
        assert!(parse_sha256sums(&sums, "corrupt-file").is_none());
        assert!(parse_sha256sums(&sums, "missing").is_none());
    }

    #[test]
    fn test_updater_config_token_vault_roundtrip() {
        let tmp = std::env::temp_dir().join(format!(
            "lembara_updater_test_{}_{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let _ = std::fs::create_dir_all(&tmp);
        let db = Database::open(&tmp.join("test.db")).expect("open db");
        let vault_key = "test-vault-key-32-chars-minimum!!";

        let view = save_config(
            &db,
            vault_key,
            SaveUpdaterConfigRequest {
                repo: "vanohendrawan43-stack/lembara".to_string(),
                github_token: Some("ghp_secretToken123456".to_string()),
                clear_token: false,
            },
        )
        .expect("save config");
        assert!(view.has_token);

        let raw = load_config(&db);
        assert!(raw.github_token_enc.starts_with("v3:"));
        let (repo, tok) =
            resolve_repo_and_token(&db, vault_key, "fallback", None, None).expect("resolve");
        assert_eq!(repo, "vanohendrawan43-stack/lembara");
        assert_eq!(tok.as_deref(), Some("ghp_secretToken123456"));

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
