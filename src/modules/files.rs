use chrono::{DateTime, Utc};
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};
use tokio::process::Command;

const MAX_EDIT_BYTES: u64 = 5 * 1024 * 1024; // 5 MB
pub const MAX_DOWNLOAD_BYTES: u64 = 100 * 1024 * 1024; // 100 MB
const MAX_ARCHIVE_ENTRIES: usize = 10_000;
const MAX_ARCHIVE_UNCOMPRESSED_BYTES: u64 = 500 * 1024 * 1024;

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

pub fn delete_entry(raw_path: &str) -> Result<String, String> {
    let canonical =
        fs::canonicalize(raw_path).map_err(|e| format!("Target tidak ditemukan: {}", e))?;
    if is_protected_system_path(&canonical) {
        return Err("Tidak diizinkan menghapus direktori sistem kritis".to_string());
    }
    if canonical.is_dir() {
        fs::remove_dir_all(&canonical).map_err(|e| format!("Gagal menghapus folder: {}", e))?;
    } else {
        fs::remove_file(&canonical).map_err(|e| format!("Gagal menghapus file: {}", e))?;
    }
    Ok(canonical.to_string_lossy().to_string())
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
        .args(["-czf", &archive_name, "--", &name])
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
        let rest_start = line
            .splitn(6, char::is_whitespace)
            .nth(5)
            .map(str::trim_start)
            .unwrap_or("");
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
            .args(["-tvzf", &canon_str])
            .output()
            .await
            .map_err(|e| format!("Gagal memeriksa isi arsip tar: {}", e))?;
        if !inspect.status.success() {
            return Err(String::from_utf8_lossy(&inspect.stderr).trim().to_string());
        }
        validate_tar_listing(&String::from_utf8_lossy(&inspect.stdout))?;

        Command::new("tar")
            .args(["-xzf", &canon_str, "-C", &parent_str])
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
}
