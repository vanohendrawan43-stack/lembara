use serde::Serialize;
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
#[cfg(target_os = "linux")]
use tokio::process::Command;

#[derive(Debug, Clone, Serialize)]
pub struct LogResponse {
    pub source: String,
    pub lines: usize,
    pub content: String,
}

#[allow(dead_code)]
fn read_tail_lines(path: &Path, max_lines: usize, filter: &str) -> Result<String, String> {
    if !path.is_file() {
        return Err(format!("File log tidak ditemukan: {}", path.display()));
    }
    let mut file = fs::File::open(path).map_err(|e| format!("Gagal membuka log: {}", e))?;
    let len = file.metadata().map_err(|e| e.to_string())?.len();
    let max_bytes: u64 = 256 * 1024;
    let start = len.saturating_sub(max_bytes);
    file.seek(SeekFrom::Start(start)).map_err(|e| e.to_string())?;
    let mut buf = Vec::with_capacity((len - start) as usize);
    file.read_to_end(&mut buf).map_err(|e| e.to_string())?;

    let text = String::from_utf8_lossy(&buf);
    let q = filter.trim().to_lowercase();
    let mut matched: Vec<&str> = text
        .lines()
        .filter(|l| q.is_empty() || l.to_lowercase().contains(&q))
        .collect();
    if matched.len() > max_lines {
        matched = matched.split_off(matched.len() - max_lines);
    }
    Ok(matched.join("\n"))
}

pub async fn fetch_logs(source: &str, lines: usize, filter: &str) -> Result<LogResponse, String> {
    let count = lines.clamp(20, 500);

    #[cfg(not(target_os = "linux"))]
    {
        let _ = filter;
        return Ok(LogResponse {
            source: source.to_string(),
            lines: count,
            content: format!(
                "[dev-mode] System Log Explorer ({}) hanya tersedia di Linux Ubuntu/Debian.",
                source
            ),
        });
    }

    #[cfg(target_os = "linux")]
    {
        let content = match source {
            "auth" => read_tail_lines(Path::new("/var/log/auth.log"), count, filter)?,
            "syslog" => read_tail_lines(Path::new("/var/log/syslog"), count, filter)?,
            "nginx_error" => {
                let p = if Path::new("/www/wwwlogs/nginx_error.log").is_file() {
                    Path::new("/www/wwwlogs/nginx_error.log")
                } else {
                    Path::new("/var/log/nginx/error.log")
                };
                read_tail_lines(p, count, filter)?
            }
            "nginx_access" => read_tail_lines(Path::new("/var/log/nginx/access.log"), count, filter)?,
            "lembara" => run_journalctl(&["-u", "lembara.service", "-n", &count.to_string(), "--no-pager", "--output=short-iso"], filter).await?,
            "journal_err" => run_journalctl(&["-p", "err", "-n", &count.to_string(), "--no-pager", "--output=short-iso"], filter).await?,
            "journal_warn" => run_journalctl(&["-p", "warning", "-n", &count.to_string(), "--no-pager", "--output=short-iso"], filter).await?,
            "kernel" => run_journalctl(&["-k", "-n", &count.to_string(), "--no-pager", "--output=short-iso"], filter).await?,
            _ => return Err("Sumber log tidak dikenal".to_string()),
        };

        Ok(LogResponse {
            source: source.to_string(),
            lines: content.lines().count(),
            content,
        })
    }
}

#[cfg(target_os = "linux")]
async fn run_journalctl(args: &[&str], filter: &str) -> Result<String, String> {
    let out = Command::new("journalctl")
        .args(args)
        .output()
        .await
        .map_err(|e| format!("Gagal menjalankan journalctl: {}", e))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    let raw = String::from_utf8_lossy(&out.stdout);
    let q = filter.trim().to_lowercase();
    if q.is_empty() {
        Ok(raw.to_string())
    } else {
        Ok(raw
            .lines()
            .filter(|l| l.to_lowercase().contains(&q))
            .collect::<Vec<_>>()
            .join("\n"))
    }
}
