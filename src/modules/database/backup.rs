use super::{detect_mysqldump_bin, import_sql_file, is_valid_db_ident, mysql_base_args, BackupFile};
use chrono::Utc;
use flate2::{write::GzEncoder, Compression};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use tokio::io::AsyncReadExt;
use tokio::process::Command;

fn backup_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("backups").join("db")
}

pub fn list_backups(data_dir: &Path) -> Vec<BackupFile> {
    let dir = backup_dir(data_dir);
    let Ok(rd) = fs::read_dir(&dir) else {
        return vec![];
    };
    let mut out = Vec::new();
    for entry in rd.flatten() {
        let Ok(meta) = entry.metadata() else { continue };
        if !meta.is_file() {
            continue;
        }
        let created = meta
            .modified()
            .ok()
            .map(|t| {
                let dt: chrono::DateTime<Utc> = t.into();
                dt.format("%Y-%m-%d %H:%M:%S").to_string()
            })
            .unwrap_or_else(|| "-".to_string());
        out.push(BackupFile {
            name: entry.file_name().to_string_lossy().to_string(),
            size_bytes: meta.len(),
            created,
        });
    }
    out.sort_by(|a, b| b.created.cmp(&a.created));
    out
}


pub async fn backup_database(data_dir: &Path, db_name: &str) -> Result<BackupFile, String> {
    if !is_valid_db_ident(db_name) {
        return Err("Nama database tidak valid".to_string());
    }
    let dump_bin = detect_mysqldump_bin().ok_or_else(|| "Binary mysqldump tidak ditemukan".to_string())?;
    let dir = backup_dir(data_dir);
    fs::create_dir_all(&dir).map_err(|e| format!("Gagal membuat folder backup: {}", e))?;

    let mut args = mysql_base_args();
    args.extend([
        "--single-transaction".to_string(),
        "--routines".to_string(),
        "--triggers".to_string(),
        db_name.to_string(),
    ]);
    let ts = Utc::now().format("%Y%m%d_%H%M%S");
    let filename = format!("{}_{}.sql.gz", db_name, ts);
    let full_path = dir.join(&filename);
    let temp_path = dir.join(format!(".{}.tmp", filename));

    let mut child = Command::new(&dump_bin)
        .args(&args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("Gagal menjalankan mysqldump: {}", e))?;

    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| "Gagal membuka stdout mysqldump".to_string())?;

    let file = fs::File::create(&temp_path).map_err(|e| format!("Gagal membuat file backup: {}", e))?;
    let mut encoder = GzEncoder::new(file, Compression::default());
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = stdout
            .read(&mut buf)
            .await
            .map_err(|e| {
                let _ = fs::remove_file(&temp_path);
                format!("Gagal membaca stream mysqldump: {}", e)
            })?;
        if n == 0 {
            break;
        }
        encoder.write_all(&buf[..n]).map_err(|e| {
            let _ = fs::remove_file(&temp_path);
            format!("Gagal mengompresi backup: {}", e)
        })?;
    }
    encoder.finish().map_err(|e| {
        let _ = fs::remove_file(&temp_path);
        format!("Gagal menyelesaikan gzip backup: {}", e)
    })?;

    let out = child.wait_with_output().await.map_err(|e| {
        let _ = fs::remove_file(&temp_path);
        e.to_string()
    })?;
    if !out.status.success() {
        let _ = fs::remove_file(&temp_path);
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }

    fs::rename(&temp_path, &full_path).map_err(|e| {
        let _ = fs::remove_file(&temp_path);
        format!("Gagal menyimpan file backup: {}", e)
    })?;

    let size_bytes = fs::metadata(&full_path).map(|m| m.len()).unwrap_or(0);
    Ok(BackupFile {
        name: filename,
        size_bytes,
        created: Utc::now().format("%Y-%m-%d %H:%M:%S").to_string(),
    })
}

pub fn delete_backup(data_dir: &Path, filename: &str) -> Result<(), String> {
    if filename.contains('/') || filename.contains('\\') || filename.contains("..") || !filename.ends_with(".sql.gz") {
        return Err("Nama file backup tidak valid".to_string());
    }
    let target = backup_dir(data_dir).join(filename);
    fs::remove_file(&target).map_err(|e| format!("Gagal menghapus backup: {}", e))
}

pub fn prepare_backup_file(data_dir: &Path, filename: &str) -> Result<(PathBuf, String, u64), String> {
    if filename.contains('/') || filename.contains('\\') || filename.contains("..") || !filename.ends_with(".sql.gz") {
        return Err("Nama file backup tidak valid".to_string());
    }
    let target = backup_dir(data_dir).join(filename);
    let meta = fs::metadata(&target).map_err(|e| format!("Backup tidak ditemukan: {}", e))?;
    if !meta.is_file() {
        return Err("Target backup bukan file".to_string());
    }
    let safe_name = crate::modules::files::sanitize_download_filename(filename);
    Ok((target, safe_name, meta.len()))
}

pub async fn restore_backup(data_dir: &Path, filename: &str, target_db: &str) -> Result<String, String> {
    let (target, _, _) = prepare_backup_file(data_dir, filename)?;
    import_sql_file(target_db, filename, &target).await
}

