use crate::db::Database;
use chrono::{DateTime, Utc};
use rusqlite::params;
use serde::Serialize;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

const MAX_EDIT_BYTES: u64 = 5 * 1024 * 1024; // 5 MB
pub const MAX_DOWNLOAD_BYTES: u64 = 100 * 1024 * 1024; // 100 MB
const MAX_REMOTE_DOWNLOAD_BYTES: u64 = 200 * 1024 * 1024; // 200 MB
const MAX_PREVIEW_BYTES: u64 = 20 * 1024 * 1024; // 20 MB
const MAX_ARCHIVE_ENTRIES: usize = 10_000;
const MAX_ARCHIVE_UNCOMPRESSED_BYTES: u64 = 500 * 1024 * 1024;
const MAX_DIR_SIZE_ENTRIES: usize = 50_000;
const MAX_SEARCH_DEPTH: usize = 8;
const MAX_SEARCH_RESULTS: usize = 200;
const MAX_SEARCH_CONTENT_BYTES: u64 = 2 * 1024 * 1024; // 2 MB

#[derive(Debug, Clone, Serialize)]
pub struct FileEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub size: u64,
    pub mode: String,
    pub modified: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DirListing {
    pub path: String,
    pub parent: Option<String>,
    pub entries: Vec<FileEntry>,
}

pub fn default_browse_path() -> String {
    #[cfg(target_os = "linux")]
    {
        if Path::new("/www/wwwroot").is_dir() {
            return "/www/wwwroot".to_string();
        }
        "/".to_string()
    }
    #[cfg(not(target_os = "linux"))]
    {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .to_string_lossy()
            .to_string()
    }
}

fn is_protected_system_path(path: &Path) -> bool {
    let norm = path.to_string_lossy().trim_end_matches(['/', '\\']).to_lowercase();
    matches!(
        norm.as_str(),
        "" | "/"
            | "/bin"
            | "/boot"
            | "/dev"
            | "/etc"
            | "/home"
            | "/lib"
            | "/lib64"
            | "/proc"
            | "/root"
            | "/sbin"
            | "/sys"
            | "/usr"
            | "/var"
            | "/www"
            | "c:"
            | "c:\\windows"
            | "c:\\program files"
    )
}

fn has_parent_traversal(p: &Path) -> bool {
    p.components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
}

#[cfg(unix)]
fn format_mode(meta: &fs::Metadata) -> String {
    use std::os::unix::fs::PermissionsExt;
    format!("{:04o}", meta.permissions().mode() & 0o7777)
}

#[cfg(not(unix))]
fn format_mode(meta: &fs::Metadata) -> String {
    if meta.permissions().readonly() {
        "ro".to_string()
    } else {
        "rw".to_string()
    }
}

pub fn list_dir(raw_path: Option<&str>) -> Result<DirListing, String> {
    let target = raw_path
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(default_browse_path()));

    let canonical = fs::canonicalize(&target)
        .map_err(|e| format!("Path tidak ditemukan {:?}: {}", target, e))?;

    if !canonical.is_dir() {
        return Err("Path bukan direktori".to_string());
    }

    let mut entries = Vec::new();
    let rd = fs::read_dir(&canonical).map_err(|e| format!("Gagal membaca direktori: {}", e))?;
    for item in rd.flatten() {
        let p = item.path();
        let is_symlink = item.file_type().map(|t| t.is_symlink()).unwrap_or(false);
        // Follow symlinks so symlinked directories (/bin, /lib, /sbin) are properly recognized as dirs
        let meta = match fs::metadata(&p).or_else(|_| item.metadata()) {
            Ok(m) => m,
            Err(_) => continue,
        };
        let modified = meta
            .modified()
            .ok()
            .map(|t| {
                let dt: DateTime<Utc> = t.into();
                dt.format("%Y-%m-%d %H:%M:%S").to_string()
            })
            .unwrap_or_else(|| "-".to_string());

        entries.push(FileEntry {
            name: item.file_name().to_string_lossy().to_string(),
            path: p.to_string_lossy().to_string(),
            is_dir: meta.is_dir(),
            is_symlink,
            size: if meta.is_dir() { 0 } else { meta.len() },
            mode: format_mode(&meta),
            modified,
        });
    }

    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    let parent = canonical.parent().map(|p| p.to_string_lossy().to_string());

    Ok(DirListing {
        path: canonical.to_string_lossy().to_string(),
        parent,
        entries,
    })
}

pub fn read_text_file(raw_path: &str) -> Result<(String, String), String> {
    let canonical =
        fs::canonicalize(raw_path).map_err(|e| format!("File tidak ditemukan: {}", e))?;
    let meta = fs::metadata(&canonical).map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("Target bukan file".to_string());
    }
    if meta.len() > MAX_EDIT_BYTES {
        return Err(format!(
            "File terlalu besar untuk editor ({} bytes, maks 5 MB)",
            meta.len()
        ));
    }
    let bytes = fs::read(&canonical).map_err(|e| format!("Gagal membaca file: {}", e))?;
    if bytes.contains(&0) {
        return Err("File terdeteksi sebagai binary, gunakan tombol Download".to_string());
    }
    let text =
        String::from_utf8(bytes).map_err(|_| "File bukan teks UTF-8 yang valid".to_string())?;
    Ok((canonical.to_string_lossy().to_string(), text))
}

pub fn sanitize_download_filename(name: &str) -> String {
    let base = Path::new(name)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let cleaned: String = base
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '"' | '\\' | '/' | ';'))
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "download.bin".to_string()
    } else {
        cleaned
    }
}

pub fn prepare_download_file(raw_path: &str) -> Result<(PathBuf, String, u64), String> {
    let canonical =
        fs::canonicalize(raw_path).map_err(|e| format!("File tidak ditemukan: {}", e))?;
    let meta = fs::metadata(&canonical).map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("Target bukan file (compress dulu jika ingin unduh folder)".to_string());
    }
    if meta.len() > MAX_DOWNLOAD_BYTES {
        return Err("File melebihi batas unduh 100 MB".to_string());
    }
    let raw_name = canonical
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "download.bin".to_string());
    let name = sanitize_download_filename(&raw_name);
    Ok((canonical, name, meta.len()))
}

pub fn prepare_upload_paths(raw_dir: &str, filename: &str) -> Result<(PathBuf, PathBuf), String> {
    let dir = fs::canonicalize(raw_dir)
        .map_err(|e| format!("Direktori tujuan tidak ditemukan: {}", e))?;
    if !dir.is_dir() {
        return Err("Target upload bukan direktori".to_string());
    }
    let clean_name = Path::new(filename)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    if clean_name.is_empty()
        || clean_name == "."
        || clean_name == ".."
        || clean_name.chars().any(|c| c.is_control() || matches!(c, '/' | '\\'))
    {
        return Err("Nama file upload tidak valid".to_string());
    }
    let dest = dir.join(&clean_name);
    let unique = format!(
        ".lembara_upload_{}_{}.tmp",
        Utc::now().timestamp_nanos_opt().unwrap_or(0),
        rand::random::<u32>()
    );
    let temp = dir.join(unique);
    Ok((temp, dest))
}

pub fn write_text_file(raw_path: &str, content: &str) -> Result<String, String> {
    let p = PathBuf::from(raw_path.trim());
    if p.as_os_str().is_empty() || has_parent_traversal(&p) || is_protected_system_path(&p) {
        return Err("Path file tidak valid atau dilindungi".to_string());
    }
    if content.len() as u64 > MAX_EDIT_BYTES {
        return Err("Konten melebihi batas 5 MB".to_string());
    }
    let parent = p
        .parent()
        .ok_or_else(|| "Direktori induk tidak valid".to_string())?;
    let canonical_parent = fs::canonicalize(parent)
        .map_err(|e| format!("Direktori induk tidak ditemukan: {}", e))?;
    let file_name = p
        .file_name()
        .ok_or_else(|| "Nama file tidak valid".to_string())?;
    let final_path = canonical_parent.join(file_name);

    fs::write(&final_path, content).map_err(|e| format!("Gagal menyimpan file: {}", e))?;
    Ok(final_path.to_string_lossy().to_string())
}

pub fn create_directory(raw_path: &str) -> Result<String, String> {
    let p = PathBuf::from(raw_path.trim());
    if p.as_os_str().is_empty() || has_parent_traversal(&p) || is_protected_system_path(&p) {
        return Err("Path direktori tidak valid atau dilindungi".to_string());
    }
    fs::create_dir_all(&p).map_err(|e| format!("Gagal membuat folder: {}", e))?;
    Ok(p.to_string_lossy().to_string())
}

/// Resolves the parent directory canonically while preserving the final path component
/// so symlinks (including broken symlinks) are operated on themselves rather than their target (BUG-07).
fn resolve_entry_preserving_symlink(raw_path: &str) -> Result<PathBuf, String> {
    let p = PathBuf::from(raw_path.trim());
    if p.as_os_str().is_empty() || has_parent_traversal(&p) {
        return Err("Path target tidak valid".to_string());
    }
    let name = p
        .file_name()
        .ok_or_else(|| "Tidak diizinkan menghapus direktori root".to_string())?;
    let parent = p
        .parent()
        .filter(|par| !par.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let canon_parent = fs::canonicalize(parent)
        .map_err(|e| format!("Direktori induk tidak ditemukan: {}", e))?;
    let target = canon_parent.join(name);
    if fs::symlink_metadata(&target).is_err() {
        return Err(format!("Target tidak ditemukan: {}", raw_path));
    }
    Ok(target)
}

pub fn delete_entry(raw_path: &str) -> Result<String, String> {
    let target = resolve_entry_preserving_symlink(raw_path)?;
    if is_protected_system_path(&target) {
        return Err("Tidak diizinkan menghapus direktori sistem kritis".to_string());
    }
    let meta = fs::symlink_metadata(&target)
        .map_err(|e| format!("Target tidak ditemukan: {}", e))?;
    if meta.file_type().is_symlink() {
        // Remove only the symlink itself — never follow into the target directory!
        #[cfg(windows)]
        {
            fs::remove_file(&target)
                .or_else(|_| fs::remove_dir(&target))
                .map_err(|e| format!("Gagal menghapus symlink: {}", e))?;
        }
        #[cfg(not(windows))]
        {
            fs::remove_file(&target).map_err(|e| format!("Gagal menghapus symlink: {}", e))?;
        }
    } else if meta.is_dir() {
        fs::remove_dir_all(&target).map_err(|e| format!("Gagal menghapus folder: {}", e))?;
    } else {
        fs::remove_file(&target).map_err(|e| format!("Gagal menghapus file: {}", e))?;
    }
    Ok(target.to_string_lossy().to_string())
}

pub fn chmod_entry(raw_path: &str, mode_str: &str) -> Result<String, String> {
    let clean = mode_str.trim();
    if !(3..=4).contains(&clean.len()) || !clean.chars().all(|c| ('0'..='7').contains(&c)) {
        return Err("Mode chmod harus 3-4 digit octal (contoh: 644, 755, 0600)".to_string());
    }
    let canonical =
        fs::canonicalize(raw_path).map_err(|e| format!("Target tidak ditemukan: {}", e))?;
    if is_protected_system_path(&canonical) {
        return Err("Tidak diizinkan mengubah permission path sistem kritis".to_string());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let parsed = u32::from_str_radix(clean, 8).map_err(|_| "Mode octal tidak valid".to_string())?;
        fs::set_permissions(&canonical, fs::Permissions::from_mode(parsed))
            .map_err(|e| format!("Gagal chmod: {}", e))?;
        Ok(format!("Permission {} diubah menjadi {:04o}", canonical.display(), parsed))
    }

    #[cfg(not(unix))]
    {
        Err(format!("chmod ({}) hanya tersedia di Linux/Unix", clean))
    }
}

pub async fn compress_entry(raw_path: &str) -> Result<String, String> {
    let canonical =
        fs::canonicalize(raw_path).map_err(|e| format!("Target tidak ditemukan: {}", e))?;
    if is_protected_system_path(&canonical) {
        return Err("Path sistem dilindungi".to_string());
    }
    let parent = canonical
        .parent()
        .ok_or_else(|| "Direktori induk tidak ditemukan".to_string())?;
    let name = canonical
        .file_name()
        .ok_or_else(|| "Nama target tidak valid".to_string())?
        .to_string_lossy()
        .to_string();
    let archive_name = format!("{}.tar.gz", name);
    let archive_path = parent.join(&archive_name);

    let out = Command::new("tar")
        .args(["--force-local", "-czf", &archive_name, "--", &name])
        .current_dir(parent)
        .output()
        .await
        .map_err(|e| format!("Gagal menjalankan tar: {}", e))?;

    if out.status.success() {
        Ok(archive_path.to_string_lossy().to_string())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

pub fn validate_archive_entry_path(entry: &str) -> Result<(), String> {
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        return Err("Entry arsip kosong".to_string());
    }
    if trimmed.contains('\0') {
        return Err("Entry arsip mengandung null byte".to_string());
    }
    if trimmed.starts_with('/') || trimmed.starts_with('\\') {
        return Err(format!("Zip/Tar Slip terdeteksi (path absolut): {}", trimmed));
    }
    if trimmed.len() >= 2 && trimmed.as_bytes()[1] == b':' {
        return Err(format!("Zip/Tar Slip terdeteksi (drive prefix): {}", trimmed));
    }
    for comp in trimmed.split(['/', '\\']) {
        if comp == ".." {
            return Err(format!("Zip/Tar Slip terdeteksi (parent traversal): {}", trimmed));
        }
    }
    Ok(())
}

pub fn validate_symlink_target(entry_path: &str, link_target: &str) -> Result<(), String> {
    let target = link_target.trim();
    if target.is_empty() {
        return Err("Target symlink kosong".to_string());
    }
    if target.starts_with('/') || target.starts_with('\\') || (target.len() >= 2 && target.as_bytes()[1] == b':') {
        return Err(format!("Symlink arsip mengarah ke path absolut: {} -> {}", entry_path, target));
    }
    let mut depth: i32 = 0;
    let parts: Vec<&str> = entry_path
        .trim()
        .split(['/', '\\'])
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if parts.len() > 1 {
        depth = (parts.len() - 1) as i32;
    }
    for comp in target.split(['/', '\\']) {
        match comp {
            "" | "." => {}
            ".." => {
                depth -= 1;
                if depth < 0 {
                    return Err(format!(
                        "Symlink arsip menunjuk keluar direktori target: {} -> {}",
                        entry_path, target
                    ));
                }
            }
            _ => depth += 1,
        }
    }
    Ok(())
}

fn extract_after_n_tokens(line: &str, n: usize) -> &str {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut tokens = 0usize;
    while i < bytes.len() && tokens < n {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            return "";
        }
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        tokens += 1;
    }
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    &line[i..]
}

pub fn validate_tar_listing(stdout: &str) -> Result<(), String> {
    let mut count: usize = 0;
    let mut total_bytes: u64 = 0;
    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        count += 1;
        if count > MAX_ARCHIVE_ENTRIES {
            return Err(format!("Arsip melebihi batas maksimal {} file", MAX_ARCHIVE_ENTRIES));
        }
        let mut iter = line.split_whitespace();
        let perms = iter.next().unwrap_or("");
        let _owner = iter.next();
        let size_str = iter.next().unwrap_or("0");
        let _date = iter.next();
        let _time = iter.next();
        let rest_start = extract_after_n_tokens(line, 5);
        if rest_start.is_empty() {
            continue;
        }
        let size: u64 = size_str.parse().unwrap_or(0);
        total_bytes = total_bytes.saturating_add(size);
        if total_bytes > MAX_ARCHIVE_UNCOMPRESSED_BYTES {
            return Err("Ukuran arsip tak terkompresi melebihi batas aman 500 MB (indikasi archive bomb)".to_string());
        }

        if perms.starts_with('l') {
            if let Some((entry_path, target)) = rest_start.split_once(" -> ") {
                validate_archive_entry_path(entry_path)?;
                validate_symlink_target(entry_path, target)?;
            } else {
                validate_archive_entry_path(rest_start)?;
            }
        } else if perms.starts_with('h') {
            if let Some((entry_path, target)) = rest_start.split_once(" link to ") {
                validate_archive_entry_path(entry_path)?;
                validate_archive_entry_path(target)?;
            } else {
                validate_archive_entry_path(rest_start)?;
            }
        } else {
            validate_archive_entry_path(rest_start)?;
        }
    }
    Ok(())
}

pub fn validate_zip_listing(stdout: &str) -> Result<(), String> {
    let mut count: usize = 0;
    let mut total_bytes: u64 = 0;
    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty()
            || line.starts_with("Archive:")
            || line.starts_with("Zip file size:")
            || line.ends_with("uncompressed")
        {
            continue;
        }
        // `unzip -Z` (zipinfo) format: perms ver os uncomp_size type method date time path
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 9 {
            continue;
        }
        let perms = parts[0];
        if perms.starts_with('l') {
            return Err(format!("Symlink dalam arsip .zip ditolak demi keamanan: {}", parts[8..].join(" ")));
        }
        count += 1;
        if count > MAX_ARCHIVE_ENTRIES {
            return Err(format!("Arsip .zip melebihi batas maksimal {} file", MAX_ARCHIVE_ENTRIES));
        }
        let size: u64 = parts[3].parse().unwrap_or(0);
        total_bytes = total_bytes.saturating_add(size);
        if total_bytes > MAX_ARCHIVE_UNCOMPRESSED_BYTES {
            return Err("Ukuran .zip tak terkompresi melebihi batas aman 500 MB (indikasi zip bomb)".to_string());
        }
        let path = parts[8..].join(" ");
        validate_archive_entry_path(&path)?;
    }
    Ok(())
}

pub async fn extract_archive(raw_path: &str) -> Result<String, String> {
    let canonical =
        fs::canonicalize(raw_path).map_err(|e| format!("Arsip tidak ditemukan: {}", e))?;
    let parent = canonical
        .parent()
        .ok_or_else(|| "Direktori induk tidak ditemukan".to_string())?;
    let lower = canonical.to_string_lossy().to_lowercase();
    let canon_str = canonical.to_string_lossy().to_string();
    let parent_str = parent.to_string_lossy().to_string();

    let out = if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        let inspect = Command::new("tar")
            .args(["--force-local", "-tvzf", &canon_str])
            .output()
            .await
            .map_err(|e| format!("Gagal memeriksa isi arsip tar: {}", e))?;
        if !inspect.status.success() {
            return Err(String::from_utf8_lossy(&inspect.stderr).trim().to_string());
        }
        validate_tar_listing(&String::from_utf8_lossy(&inspect.stdout))?;

        Command::new("tar")
            .args([
                "--force-local",
                "--no-absolute-names",
                "--no-same-owner",
                "--no-same-permissions",
                "-xzf",
                &canon_str,
                "-C",
                &parent_str,
            ])
            .output()
            .await
            .map_err(|e| format!("Gagal menjalankan tar: {}", e))?
    } else if lower.ends_with(".zip") {
        let inspect = Command::new("unzip")
            .args(["-Z", &canon_str])
            .output()
            .await
            .map_err(|e| format!("Gagal memeriksa isi arsip zip: {}", e))?;
        if !inspect.status.success() {
            return Err(String::from_utf8_lossy(&inspect.stderr).trim().to_string());
        }
        validate_zip_listing(&String::from_utf8_lossy(&inspect.stdout))?;

        Command::new("unzip")
            .args(["-o", &canon_str, "-d", &parent_str])
            .output()
            .await
            .map_err(|e| format!("Gagal menjalankan unzip (install unzip jika belum ada): {}", e))?
    } else {
        return Err("Format arsip harus .tar.gz, .tgz, atau .zip".to_string());
    };

    if out.status.success() {
        Ok(format!("Arsip berhasil diekstrak ke {}", parent.display()))
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct TrashItem {
    pub id: i64,
    pub original_path: String,
    pub trash_path: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub deleted_by: String,
    pub deleted_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DirSizeInfo {
    pub path: String,
    pub size_bytes: u64,
    pub files: usize,
    pub dirs: usize,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SearchHit {
    pub path: String,
    pub name: String,
    pub is_dir: bool,
    pub snippet: Option<String>,
}

fn trash_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("trash")
}

pub fn validate_single_name(name: &str) -> Result<String, String> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.len() > 255
        || trimmed.chars().any(|c| c.is_control() || matches!(c, '/' | '\\' | '\0'))
    {
        return Err("Nama file/folder tidak valid (tanpa /, \\, .., atau karakter kontrol)".to_string());
    }
    Ok(trimmed.to_string())
}

fn copy_dir_recursive_no_symlink(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| format!("Gagal membuat folder {}: {}", dst.display(), e))?;
    let rd = fs::read_dir(src).map_err(|e| format!("Gagal membaca folder {}: {}", src.display(), e))?;
    for entry in rd.flatten() {
        let p = entry.path();
        let meta = fs::symlink_metadata(&p).map_err(|e| e.to_string())?;
        if meta.file_type().is_symlink() {
            continue;
        }
        let target = dst.join(entry.file_name());
        if meta.is_dir() {
            copy_dir_recursive_no_symlink(&p, &target)?;
        } else if meta.is_file() {
            fs::copy(&p, &target)
                .map_err(|e| format!("Gagal menyalin {}: {}", p.display(), e))?;
        }
    }
    Ok(())
}

fn move_path_with_fallback(src: &Path, dst: &Path) -> Result<(), String> {
    if fs::rename(src, dst).is_ok() {
        return Ok(());
    }
    // Cross-device (EXDEV) fallback: copy then remove
    let meta = fs::symlink_metadata(src).map_err(|e| format!("Gagal membaca metadata: {}", e))?;
    if meta.is_dir() {
        copy_dir_recursive_no_symlink(src, dst)?;
        fs::remove_dir_all(src).map_err(|e| format!("Gagal membersihkan sumber setelah pindah: {}", e))?;
    } else {
        fs::copy(src, dst).map_err(|e| format!("Gagal menyalin lintas filesystem: {}", e))?;
        fs::remove_file(src).map_err(|e| format!("Gagal menghapus sumber setelah pindah: {}", e))?;
    }
    Ok(())
}

fn is_same_or_descendant(candidate_dest: &Path, src: &Path) -> bool {
    candidate_dest == src || candidate_dest.starts_with(src)
}

fn non_conflicting_copy_path(dest_dir: &Path, name: &str, is_dir: bool) -> PathBuf {
    let base_target = dest_dir.join(name);
    if !base_target.exists() {
        return base_target;
    }
    let (stem, ext) = if !is_dir {
        if let Some((s, e)) = name.rsplit_once('.') {
            if !s.is_empty() {
                (s.to_string(), format!(".{}", e))
            } else {
                (name.to_string(), String::new())
            }
        } else {
            (name.to_string(), String::new())
        }
    } else {
        (name.to_string(), String::new())
    };
    for i in 1..1000 {
        let suffix = if i == 1 {
            "_copy".to_string()
        } else {
            format!("_copy{}", i)
        };
        let candidate = dest_dir.join(format!("{}{}{}", stem, suffix, ext));
        if !candidate.exists() {
            return candidate;
        }
    }
    dest_dir.join(format!("{}_{}{}", stem, Utc::now().timestamp(), ext))
}

// --- Recycle Bin (Trash) ---

pub fn move_to_trash(
    db: &Database,
    data_dir: &Path,
    raw_path: &str,
    deleted_by: &str,
) -> Result<TrashItem, String> {
    let canonical = resolve_entry_preserving_symlink(raw_path)?;
    if is_protected_system_path(&canonical) {
        return Err("Tidak diizinkan menghapus direktori sistem kritis".to_string());
    }
    let tdir = trash_dir(data_dir);
    fs::create_dir_all(&tdir).map_err(|e| format!("Gagal membuat direktori trash: {}", e))?;
    let canon_tdir = fs::canonicalize(&tdir).unwrap_or_else(|_| tdir.clone());
    if canonical == canon_tdir || canonical.starts_with(&canon_tdir) {
        return Err("Tidak diizinkan memindahkan folder trash ke dalam trash".to_string());
    }

    let meta = fs::symlink_metadata(&canonical).map_err(|e| e.to_string())?;
    let is_dir = meta.is_dir();
    let size_bytes = if is_dir {
        calc_dir_size(&canonical.to_string_lossy())
            .map(|d| d.size_bytes)
            .unwrap_or(0)
    } else {
        meta.len()
    };

    let raw_name = canonical
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "item".to_string());
    let safe_name = sanitize_download_filename(&raw_name);
    let unique_name = format!(
        "{}_{}_{}",
        Utc::now().timestamp_millis(),
        rand::random::<u32>(),
        safe_name
    );
    let trash_target = canon_tdir.join(&unique_name);

    move_path_with_fallback(&canonical, &trash_target)?;

    let orig_str = canonical.to_string_lossy().to_string();
    let trash_str = trash_target.to_string_lossy().to_string();
    let now = Utc::now().to_rfc3339();

    let id = db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO file_trash (original_path, trash_path, is_dir, size_bytes, deleted_by, deleted_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![orig_str, trash_str, if is_dir { 1 } else { 0 }, size_bytes as i64, deleted_by, now],
        )
        .map_err(|e| format!("Gagal mencatat item trash: {}", e))?;
        Ok(conn.last_insert_rowid())
    })?;

    Ok(TrashItem {
        id,
        original_path: orig_str,
        trash_path: trash_str,
        is_dir,
        size_bytes,
        deleted_by: deleted_by.to_string(),
        deleted_at: now,
    })
}

pub fn list_trash(db: &Database) -> Result<Vec<TrashItem>, String> {
    db.with_conn(|conn| {
        let mut stmt = conn
            .prepare(
                "SELECT id, original_path, trash_path, is_dir, size_bytes, deleted_by, deleted_at \
                 FROM file_trash ORDER BY id DESC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| {
                Ok(TrashItem {
                    id: r.get(0)?,
                    original_path: r.get(1)?,
                    trash_path: r.get(2)?,
                    is_dir: r.get::<_, i64>(3)? != 0,
                    size_bytes: r.get::<_, i64>(4)?.max(0) as u64,
                    deleted_by: r.get(5)?,
                    deleted_at: r.get(6)?,
                })
            })
            .map_err(|e| e.to_string())?;
        Ok(rows.flatten().collect())
    })
}

pub fn restore_trash_item(db: &Database, id: i64) -> Result<String, String> {
    let item: Option<TrashItem> = db.with_conn(|conn| {
        let mut stmt = conn
            .prepare(
                "SELECT id, original_path, trash_path, is_dir, size_bytes, deleted_by, deleted_at \
                 FROM file_trash WHERE id = ?1",
            )
            .map_err(|e| e.to_string())?;
        let mut rows = stmt
            .query_map(params![id], |r| {
                Ok(TrashItem {
                    id: r.get(0)?,
                    original_path: r.get(1)?,
                    trash_path: r.get(2)?,
                    is_dir: r.get::<_, i64>(3)? != 0,
                    size_bytes: r.get::<_, i64>(4)?.max(0) as u64,
                    deleted_by: r.get(5)?,
                    deleted_at: r.get(6)?,
                })
            })
            .map_err(|e| e.to_string())?;
        match rows.next() {
            Some(Ok(it)) => Ok(Some(it)),
            Some(Err(e)) => Err(e.to_string()),
            None => Ok(None),
        }
    })?;

    let Some(item) = item else {
        return Err("Item trash tidak ditemukan".to_string());
    };
    let trash_path = PathBuf::from(&item.trash_path);
    if !trash_path.exists() {
        let _ = db.with_conn(|c| {
            let _ = c.execute("DELETE FROM file_trash WHERE id = ?1", params![id]);
            Ok(())
        });
        return Err("File fisik di trash sudah tidak ada (catatan dibersihkan)".to_string());
    }

    let orig = PathBuf::from(&item.original_path);
    if let Some(parent) = orig.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Gagal membuat folder tujuan restore: {}", e))?;
    }
    let dest = if orig.exists() {
        let fname = orig
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "restored".to_string());
        let parent = orig.parent().unwrap_or_else(|| Path::new("."));
        parent.join(format!("{}.restored_{}", fname, Utc::now().timestamp()))
    } else {
        orig
    };

    move_path_with_fallback(&trash_path, &dest)?;
    db.with_conn(|conn| {
        conn.execute("DELETE FROM file_trash WHERE id = ?1", params![id])
            .map_err(|e| e.to_string())?;
        Ok(())
    })?;
    Ok(dest.to_string_lossy().to_string())
}

pub fn delete_trash_item(db: &Database, id: i64) -> Result<String, String> {
    let trash_path_opt: Option<String> = db.with_conn(|conn| {
        let mut stmt = conn
            .prepare("SELECT trash_path FROM file_trash WHERE id = ?1")
            .map_err(|e| e.to_string())?;
        let mut rows = stmt
            .query_map(params![id], |r| r.get::<_, String>(0))
            .map_err(|e| e.to_string())?;
        match rows.next() {
            Some(Ok(p)) => Ok(Some(p)),
            Some(Err(e)) => Err(e.to_string()),
            None => Ok(None),
        }
    })?;

    let Some(tp) = trash_path_opt else {
        return Err("Item trash tidak ditemukan".to_string());
    };
    let p = PathBuf::from(&tp);
    if p.exists() {
        if p.is_dir() {
            fs::remove_dir_all(&p).map_err(|e| format!("Gagal hapus permanen folder trash: {}", e))?;
        } else {
            fs::remove_file(&p).map_err(|e| format!("Gagal hapus permanen file trash: {}", e))?;
        }
    }
    db.with_conn(|conn| {
        conn.execute("DELETE FROM file_trash WHERE id = ?1", params![id])
            .map_err(|e| e.to_string())?;
        Ok(())
    })?;
    Ok(tp)
}

pub fn empty_trash(db: &Database, data_dir: &Path) -> Result<usize, String> {
    let items = list_trash(db)?;
    let count = items.len();
    for item in items {
        let p = PathBuf::from(&item.trash_path);
        if p.exists() {
            if p.is_dir() {
                let _ = fs::remove_dir_all(&p);
            } else {
                let _ = fs::remove_file(&p);
            }
        }
    }
    db.with_conn(|conn| {
        conn.execute("DELETE FROM file_trash", []).map_err(|e| e.to_string())?;
        Ok(())
    })?;
    let tdir = trash_dir(data_dir);
    if tdir.exists() {
        if let Ok(rd) = fs::read_dir(&tdir) {
            for e in rd.flatten() {
                let ep = e.path();
                if ep.is_dir() {
                    let _ = fs::remove_dir_all(ep);
                } else {
                    let _ = fs::remove_file(ep);
                }
            }
        }
    }
    Ok(count)
}

// --- Pro & Batch File Operations ---

pub fn rename_entry(raw_path: &str, new_name: &str) -> Result<String, String> {
    let clean_name = validate_single_name(new_name)?;
    let canonical =
        fs::canonicalize(raw_path).map_err(|e| format!("Target tidak ditemukan: {}", e))?;
    if is_protected_system_path(&canonical) {
        return Err("Tidak diizinkan mengubah nama path sistem kritis".to_string());
    }
    let parent = canonical
        .parent()
        .ok_or_else(|| "Direktori induk tidak ditemukan".to_string())?;
    let dest = parent.join(&clean_name);
    if dest.exists() {
        return Err(format!("Target '{}' sudah ada di direktori ini", clean_name));
    }
    fs::rename(&canonical, &dest).map_err(|e| format!("Gagal rename: {}", e))?;
    Ok(dest.to_string_lossy().to_string())
}

pub fn copy_entries(paths: &[String], raw_dest_dir: &str) -> Result<Vec<String>, String> {
    if paths.is_empty() {
        return Err("Daftar file/folder kosong".to_string());
    }
    let dest_dir = fs::canonicalize(raw_dest_dir)
        .map_err(|e| format!("Direktori tujuan tidak ditemukan: {}", e))?;
    if !dest_dir.is_dir() {
        return Err("Tujuan copy bukan direktori".to_string());
    }
    let mut copied = Vec::new();
    for raw in paths {
        let src = fs::canonicalize(raw).map_err(|e| format!("Sumber '{}' tidak ditemukan: {}", raw, e))?;
        let meta = fs::symlink_metadata(&src).map_err(|e| e.to_string())?;
        if meta.is_dir() && is_same_or_descendant(&dest_dir, &src) {
            return Err(format!(
                "Tidak dapat menyalin folder '{}' ke dalam dirinya sendiri",
                src.display()
            ));
        }
        let name = src
            .file_name()
            .ok_or_else(|| "Nama sumber tidak valid".to_string())?
            .to_string_lossy()
            .to_string();
        let target = non_conflicting_copy_path(&dest_dir, &name, meta.is_dir());
        if meta.is_dir() {
            copy_dir_recursive_no_symlink(&src, &target)?;
        } else {
            fs::copy(&src, &target).map_err(|e| format!("Gagal menyalin '{}': {}", name, e))?;
        }
        copied.push(target.to_string_lossy().to_string());
    }
    Ok(copied)
}

pub fn move_entries(paths: &[String], raw_dest_dir: &str) -> Result<Vec<String>, String> {
    if paths.is_empty() {
        return Err("Daftar file/folder kosong".to_string());
    }
    let dest_dir = fs::canonicalize(raw_dest_dir)
        .map_err(|e| format!("Direktori tujuan tidak ditemukan: {}", e))?;
    if !dest_dir.is_dir() {
        return Err("Tujuan move bukan direktori".to_string());
    }
    let mut moved = Vec::new();
    for raw in paths {
        let src = fs::canonicalize(raw).map_err(|e| format!("Sumber '{}' tidak ditemukan: {}", raw, e))?;
        if is_protected_system_path(&src) {
            return Err(format!("Path sistem kritis dilindungi: {}", src.display()));
        }
        let meta = fs::symlink_metadata(&src).map_err(|e| e.to_string())?;
        if meta.is_dir() && is_same_or_descendant(&dest_dir, &src) {
            return Err(format!(
                "Tidak dapat memindahkan folder '{}' ke dalam dirinya sendiri",
                src.display()
            ));
        }
        let name = src
            .file_name()
            .ok_or_else(|| "Nama sumber tidak valid".to_string())?
            .to_string_lossy()
            .to_string();
        let target = dest_dir.join(&name);
        if target == src {
            continue;
        }
        if target.exists() {
            return Err(format!("Target '{}' sudah ada di direktori tujuan", name));
        }
        move_path_with_fallback(&src, &target)?;
        moved.push(target.to_string_lossy().to_string());
    }
    Ok(moved)
}

pub async fn batch_compress(paths: &[String], archive_name_opt: Option<&str>) -> Result<String, String> {
    if paths.is_empty() {
        return Err("Pilih minimal 1 file/folder untuk dikompres".to_string());
    }
    let mut parent_opt: Option<PathBuf> = None;
    let mut names = Vec::new();
    for raw in paths {
        let canonical =
            fs::canonicalize(raw).map_err(|e| format!("Target '{}' tidak ditemukan: {}", raw, e))?;
        if is_protected_system_path(&canonical) {
            return Err("Path sistem dilindungi".to_string());
        }
        let parent = canonical
            .parent()
            .ok_or_else(|| "Direktori induk tidak ditemukan".to_string())?
            .to_path_buf();
        match &parent_opt {
            None => parent_opt = Some(parent),
            Some(prev) if prev != &parent => {
                return Err("Semua file/folder yang dikompres harus berada dalam direktori yang sama".to_string());
            }
            _ => {}
        }
        let name = canonical
            .file_name()
            .ok_or_else(|| "Nama target tidak valid".to_string())?
            .to_string_lossy()
            .to_string();
        names.push(name);
    }

    let parent = parent_opt.ok_or_else(|| "Direktori induk kosong".to_string())?;
    let mut archive_name = match archive_name_opt.map(str::trim).filter(|s| !s.is_empty()) {
        Some(custom) => validate_single_name(custom)?,
        None => format!("archive_{}.tar.gz", Utc::now().format("%Y%m%d_%H%M%S")),
    };
    if !archive_name.to_lowercase().ends_with(".tar.gz") && !archive_name.to_lowercase().ends_with(".tgz") {
        archive_name.push_str(".tar.gz");
    }
    let archive_path = parent.join(&archive_name);

    let mut args = vec!["-czf".to_string(), archive_name, "--".to_string()];
    args.extend(names);
    let out = Command::new("tar")
        .args(&args)
        .current_dir(&parent)
        .output()
        .await
        .map_err(|e| format!("Gagal menjalankan tar: {}", e))?;

    if out.status.success() {
        Ok(archive_path.to_string_lossy().to_string())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

pub fn calc_dir_size(raw_path: &str) -> Result<DirSizeInfo, String> {
    let canonical =
        fs::canonicalize(raw_path).map_err(|e| format!("Path tidak ditemukan: {}", e))?;
    let mut stack = vec![canonical.clone()];
    let mut total_bytes: u64 = 0;
    let mut files: usize = 0;
    let mut dirs: usize = 0;
    let mut seen: usize = 0;
    let mut truncated = false;

    while let Some(cur) = stack.pop() {
        let Ok(meta) = fs::symlink_metadata(&cur) else { continue };
        if meta.file_type().is_symlink() {
            continue;
        }
        seen += 1;
        if seen > MAX_DIR_SIZE_ENTRIES {
            truncated = true;
            break;
        }
        if meta.is_file() {
            files += 1;
            total_bytes = total_bytes.saturating_add(meta.len());
        } else if meta.is_dir() {
            if cur != canonical {
                dirs += 1;
            }
            if let Ok(rd) = fs::read_dir(&cur) {
                for entry in rd.flatten() {
                    stack.push(entry.path());
                }
            }
        }
    }

    Ok(DirSizeInfo {
        path: canonical.to_string_lossy().to_string(),
        size_bytes: total_bytes,
        files,
        dirs,
        truncated,
    })
}

// --- Search, Anti-SSRF Remote Download & Safe Inline Preview ---

pub fn search_files(raw_dir: &str, query: &str, search_content: bool) -> Result<Vec<SearchHit>, String> {
    let q = query.trim();
    if q.is_empty() || q.len() > 128 {
        return Err("Kata kunci pencarian harus 1-128 karakter".to_string());
    }
    let q_lower = q.to_lowercase();
    let root = fs::canonicalize(raw_dir)
        .map_err(|e| format!("Direktori pencarian tidak ditemukan: {}", e))?;
    if !root.is_dir() {
        return Err("Target pencarian bukan direktori".to_string());
    }

    let mut hits = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(root, 0)];

    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_SEARCH_DEPTH || hits.len() >= MAX_SEARCH_RESULTS {
            continue;
        }
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for entry in rd.flatten() {
            if hits.len() >= MAX_SEARCH_RESULTS {
                break;
            }
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else { continue };
            if meta.file_type().is_symlink() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            let is_dir = meta.is_dir();

            if !search_content {
                if name.to_lowercase().contains(&q_lower) {
                    hits.push(SearchHit {
                        path: p.to_string_lossy().to_string(),
                        name,
                        is_dir,
                        snippet: None,
                    });
                }
            } else if meta.is_file() && meta.len() <= MAX_SEARCH_CONTENT_BYTES {
                if let Ok(bytes) = fs::read(&p) {
                    if !bytes.contains(&0) {
                        if let Ok(text) = String::from_utf8(bytes) {
                            for (idx, line) in text.lines().enumerate() {
                                if line.to_lowercase().contains(&q_lower) {
                                    let trimmed = line.trim();
                                    let snip: String = trimmed.chars().take(160).collect();
                                    hits.push(SearchHit {
                                        path: p.to_string_lossy().to_string(),
                                        name,
                                        is_dir: false,
                                        snippet: Some(format!("L{}: {}", idx + 1, snip)),
                                    });
                                    break;
                                }
                            }
                        }
                    }
                }
            }

            if is_dir && depth < MAX_SEARCH_DEPTH {
                stack.push((p, depth + 1));
            }
        }
    }

    Ok(hits)
}

pub fn is_ssrf_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            let is_cgnat = oct[0] == 100 && (oct[1] & 0b1100_0000) == 64;
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || is_cgnat
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_ssrf_blocked_ip(IpAddr::V4(mapped));
            }
            let seg0 = v6.segments()[0];
            let is_link_local_v6 = (seg0 & 0xffc0) == 0xfe80;
            let is_ula_v6 = (seg0 & 0xfe00) == 0xfc00;
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_link_local_v6
                || is_ula_v6
        }
    }
}

pub fn validate_remote_url_host(url_str: &str) -> Result<(reqwest::Url, String, u16), String> {
    let parsed = reqwest::Url::parse(url_str.trim())
        .map_err(|e| format!("URL tidak valid: {}", e))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("Hanya URL http:// atau https:// yang diizinkan".to_string());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "URL tidak memiliki hostname".to_string())?
        .trim()
        .trim_matches(['[', ']'])
        .to_string();
    let host_lower = host.to_ascii_lowercase();
    if host_lower == "localhost"
        || host_lower.ends_with(".localhost")
        || host_lower.ends_with(".local")
        || host_lower == "metadata.google.internal"
    {
        return Err(format!("Host '{}' diblokir (proteksi anti-SSRF)", host));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_ssrf_blocked_ip(ip) {
            return Err(format!("IP '{}' diblokir (proteksi anti-SSRF)", ip));
        }
    }
    let port = parsed.port_or_known_default().unwrap_or(80);
    Ok((parsed, host, port))
}

pub async fn remote_download_file(
    raw_dir: &str,
    url_str: &str,
    filename_opt: Option<&str>,
) -> Result<(String, u64), String> {
    let mut current_url = url_str.trim().to_string();
    let mut final_resp = None;

    for _hop in 0..=5 {
        let (parsed, host, port) = validate_remote_url_host(&current_url)?;
        let resolved: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(|e| format!("Gagal resolve DNS '{}': {}", host, e))?
            .collect();
        if resolved.is_empty() {
            return Err(format!("DNS '{}' tidak menghasilkan alamat IP", host));
        }
        for sa in &resolved {
            if is_ssrf_blocked_ip(sa.ip()) {
                return Err(format!(
                    "Tujuan '{}' mengarah ke IP terlarang {} (proteksi anti-SSRF)",
                    host,
                    sa.ip()
                ));
            }
        }
        let pinned_sa = resolved[0];
        let hop_client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(300))
            .redirect(reqwest::redirect::Policy::none())
            .resolve(&host, pinned_sa)
            .build()
            .map_err(|e| format!("Gagal membuat HTTP client: {}", e))?;

        let resp = hop_client
            .get(parsed.clone())
            .send()
            .await
            .map_err(|e| format!("Gagal mengunduh URL: {}", e))?;

        if resp.status().is_redirection() {
            let loc = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| "Redirect tanpa header Location".to_string())?;
            let next_url = parsed
                .join(loc)
                .map_err(|e| format!("Redirect URL tidak valid: {}", e))?;
            current_url = next_url.to_string();
            continue;
        }

        if !resp.status().is_success() {
            return Err(format!("Server mengembalikan HTTP {}", resp.status().as_u16()));
        }
        final_resp = Some((parsed, resp));
        break;
    }

    let (final_url, mut resp) = final_resp.ok_or_else(|| "Terlalu banyak redirect (> 5)".to_string())?;

    if let Some(cl) = resp.content_length() {
        if cl > MAX_REMOTE_DOWNLOAD_BYTES {
            return Err("Ukuran file melebihi batas remote download 200 MB".to_string());
        }
    }

    let raw_name = filename_opt
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| {
            final_url
                .path_segments()
                .and_then(|mut segs| segs.next_back())
                .filter(|s| !s.is_empty())
                .unwrap_or("downloaded_file")
                .to_string()
        });
    let safe_name = sanitize_download_filename(&raw_name);

    let dir = fs::canonicalize(raw_dir)
        .map_err(|e| format!("Direktori tujuan tidak ditemukan: {}", e))?;
    if !dir.is_dir() {
        return Err("Target direktori download tidak valid".to_string());
    }
    let dest_path = dir.join(&safe_name);
    let temp_path = dir.join(format!(
        ".lembara_dl_{}_{}.tmp",
        Utc::now().timestamp_nanos_opt().unwrap_or(0),
        rand::random::<u32>()
    ));

    let mut out_file = tokio::fs::File::create(&temp_path)
        .await
        .map_err(|e| format!("Gagal membuat file sementara: {}", e))?;

    let mut written: u64 = 0;
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("Gagal membaca stream download: {}", e))?
    {
        written += chunk.len() as u64;
        if written > MAX_REMOTE_DOWNLOAD_BYTES {
            drop(out_file);
            let _ = tokio::fs::remove_file(&temp_path).await;
            return Err("Download dihentikan: melebihi batas aman 200 MB".to_string());
        }
        if let Err(e) = out_file.write_all(&chunk).await {
            drop(out_file);
            let _ = tokio::fs::remove_file(&temp_path).await;
            return Err(format!("Gagal menulis file: {}", e));
        }
    }
    out_file
        .flush()
        .await
        .map_err(|e| format!("Gagal flush file: {}", e))?;
    drop(out_file);

    tokio::fs::rename(&temp_path, &dest_path).await.map_err(|e| {
        let _ = fs::remove_file(&temp_path);
        format!("Gagal menyimpan file hasil download: {}", e)
    })?;

    Ok((dest_path.to_string_lossy().to_string(), written))
}

pub fn prepare_preview_file(raw_path: &str) -> Result<(PathBuf, &'static str, u64), String> {
    let canonical =
        fs::canonicalize(raw_path).map_err(|e| format!("File tidak ditemukan: {}", e))?;
    let meta = fs::metadata(&canonical).map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("Target preview bukan file".to_string());
    }
    if meta.len() > MAX_PREVIEW_BYTES {
        return Err("File terlalu besar untuk preview inline (maks 20 MB)".to_string());
    }
    let ext = canonical
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let mime: &'static str = match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "pdf" => "application/pdf",
        _ => {
            return Err(
                "Preview inline hanya mendukung gambar aman (png/jpg/gif/webp/ico) dan pdf (svg/html ditolak)"
                    .to_string(),
            )
        }
    };
    Ok((canonical, mime, meta.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_archive_entry_path_validation() {
        assert!(validate_archive_entry_path("app/index.html").is_ok());
        assert!(validate_archive_entry_path("./nested/file.txt").is_ok());
        assert!(validate_archive_entry_path("/etc/passwd").is_err());
        assert!(validate_archive_entry_path("../evil.sh").is_err());
        assert!(validate_archive_entry_path("sub/../../escape.txt").is_err());
        assert!(validate_archive_entry_path("a\\..\\b").is_err());
        assert!(validate_archive_entry_path("C:\\Windows\\win.ini").is_err());
    }

    #[test]
    fn test_archive_symlink_escape_detection() {
        assert!(validate_symlink_target("a/b/link", "../c.txt").is_ok());
        assert!(validate_symlink_target("a/link", "sibling.txt").is_ok());
        assert!(validate_symlink_target("link", "/etc/shadow").is_err());
        assert!(validate_symlink_target("a/link", "../../etc/passwd").is_err());
    }

    #[test]
    fn test_tar_and_zip_listing_guards() {
        let ok_tar = "-rw-r--r-- root/root 1024 2026-12-30 10:00 app/index.html\n";
        assert!(validate_tar_listing(ok_tar).is_ok());

        let slip_tar = "-rw-r--r-- root/root 100 2026-12-30 10:00 ../../etc/cron.d/pwn\n";
        assert!(validate_tar_listing(slip_tar).is_err());

        let sym_tar = "lrwxrwxrwx root/root 0 2026-12-30 10:00 a/bad -> ../../etc/passwd\n";
        assert!(validate_tar_listing(sym_tar).is_err());

        let bomb_tar = "-rw-r--r-- root/root 600000000 2026-12-30 10:00 huge.bin\n";
        assert!(validate_tar_listing(bomb_tar).is_err());

        // Real GNU tar multi-space aligned output with absolute path MUST be rejected (SEC-01)
        let gnu_tar_abs = "-rw-r--r-- root/root       100 2026-12-30 10:00 /etc/cron.d/pwn\n";
        assert!(validate_tar_listing(gnu_tar_abs).is_err());
        let gnu_tar_spaced_safe = "-rw-r--r-- root/root      4096 2026-12-30 10:00 app/my file.txt\n";
        assert!(validate_tar_listing(gnu_tar_spaced_safe).is_ok());

        let ok_zip = "-rw-r--r--  3.0 unx     2048 tx defN 26-Dec-30 10:00 site/app.js\n";
        assert!(validate_zip_listing(ok_zip).is_ok());

        let slip_zip = "-rw-r--r--  3.0 unx       42 tx defN 26-Dec-30 10:00 ../escape.txt\n";
        assert!(validate_zip_listing(slip_zip).is_err());

        let sym_zip = "lrwxrwxrwx  3.0 unx       12 tx stor 26-Dec-30 10:00 sym_link\n";
        assert!(validate_zip_listing(sym_zip).is_err());
    }

    #[test]
    fn test_sanitize_download_filename() {
        assert_eq!(sanitize_download_filename("backup_2026.tar.gz"), "backup_2026.tar.gz");
        assert_eq!(sanitize_download_filename("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_download_filename("bad\"name\r\n;x.txt"), "badnamex.txt");
        assert_eq!(sanitize_download_filename(".."), "download.bin");
    }

    #[test]
    fn test_rename_validation() {
        assert!(validate_single_name("valid_file.txt").is_ok());
        assert!(validate_single_name("../escape").is_err());
        assert!(validate_single_name("a/b").is_err());
        assert!(validate_single_name("a\\b").is_err());
        assert!(validate_single_name("bad\0name").is_err());
        assert!(validate_single_name("..").is_err());
    }

    #[test]
    fn test_copy_move_into_self_rejected() {
        let base = std::env::temp_dir().join(format!("lembara_cm_test_{}", rand::random::<u64>()));
        let sub = base.join("folder_a").join("nested");
        fs::create_dir_all(&sub).unwrap();
        let src = base.join("folder_a").to_string_lossy().to_string();
        let dst = sub.to_string_lossy().to_string();

        assert!(copy_entries(&[src.clone()], &dst).is_err());
        assert!(move_entries(&[src], &dst).is_err());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_trash_and_restore_roundtrip() {
        let base = std::env::temp_dir().join(format!("lembara_trash_test_{}", rand::random::<u64>()));
        let data_dir = base.join("data");
        let work_dir = base.join("work");
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(&work_dir).unwrap();

        let db = Database::open(&data_dir.join("test.db")).unwrap();
        let sample = work_dir.join("hello.txt");
        fs::write(&sample, "lembara trash test").unwrap();

        let item = move_to_trash(&db, &data_dir, &sample.to_string_lossy(), "admin").unwrap();
        assert!(!sample.exists());
        assert!(Path::new(&item.trash_path).exists());
        assert_eq!(list_trash(&db).unwrap().len(), 1);

        let restored = restore_trash_item(&db, item.id).unwrap();
        assert!(Path::new(&restored).exists());
        assert_eq!(fs::read_to_string(&restored).unwrap(), "lembara trash test");
        assert!(list_trash(&db).unwrap().is_empty());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_search_files_name_and_content() {
        let base = std::env::temp_dir().join(format!("lembara_search_test_{}", rand::random::<u64>()));
        fs::create_dir_all(base.join("sub")).unwrap();
        fs::write(base.join("sub").join("config_prod.toml"), "port = 8443\nsecret_marker = true\n").unwrap();

        let name_hits = search_files(&base.to_string_lossy(), "config_prod", false).unwrap();
        assert_eq!(name_hits.len(), 1);
        assert!(name_hits[0].snippet.is_none());

        let content_hits = search_files(&base.to_string_lossy(), "secret_marker", true).unwrap();
        assert_eq!(content_hits.len(), 1);
        assert!(content_hits[0].snippet.as_deref().unwrap().contains("L2:"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_anti_ssrf_remote_url_and_ip() {
        assert!(is_ssrf_blocked_ip("127.0.0.1".parse().unwrap()));
        assert!(is_ssrf_blocked_ip("169.254.169.254".parse().unwrap()));
        assert!(is_ssrf_blocked_ip("10.0.0.5".parse().unwrap()));
        assert!(is_ssrf_blocked_ip("172.16.0.1".parse().unwrap()));
        assert!(is_ssrf_blocked_ip("192.168.1.67".parse().unwrap()));
        assert!(is_ssrf_blocked_ip("::1".parse().unwrap()));
        assert!(is_ssrf_blocked_ip("fe80::1".parse().unwrap()));
        assert!(is_ssrf_blocked_ip("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!is_ssrf_blocked_ip("93.184.216.34".parse().unwrap()));

        assert!(validate_remote_url_host("http://127.0.0.1:8080/a").is_err());
        assert!(validate_remote_url_host("http://169.254.169.254/latest/meta-data/").is_err());
        assert!(validate_remote_url_host("http://localhost/secret").is_err());
        assert!(validate_remote_url_host("http://[::1]:8443/").is_err());
        assert!(validate_remote_url_host("file:///etc/passwd").is_err());
        assert!(validate_remote_url_host("https://example.com/release.tar.gz").is_ok());
    }

    #[test]
    fn test_resolve_entry_preserving_symlink_rejects_traversal() {
        let base = std::env::temp_dir().join(format!("lembara_sym_test_{}", rand::random::<u64>()));
        fs::create_dir_all(&base).unwrap();
        let sample = base.join("real.txt");
        fs::write(&sample, "keep").unwrap();

        let resolved = resolve_entry_preserving_symlink(&sample.to_string_lossy()).unwrap();
        assert_eq!(resolved.file_name().unwrap(), "real.txt");
        assert!(resolve_entry_preserving_symlink(&format!("{}/../etc", base.display())).is_err());
        assert!(delete_entry(&sample.to_string_lossy()).is_ok());
        assert!(!sample.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let target_dir = base.join("important_dir");
            fs::create_dir_all(&target_dir).unwrap();
            let link = base.join("current_link");
            symlink(&target_dir, &link).unwrap();
            assert!(delete_entry(&link.to_string_lossy()).is_ok());
            assert!(!link.exists());
            assert!(target_dir.exists(), "deleting symlink must NOT delete target directory");

            let broken = base.join("broken_link");
            symlink(base.join("nonexistent_target"), &broken).unwrap();
            assert!(delete_entry(&broken.to_string_lossy()).is_ok());
            assert!(fs::symlink_metadata(&broken).is_err());
        }

        let _ = fs::remove_dir_all(&base);
    }
}
