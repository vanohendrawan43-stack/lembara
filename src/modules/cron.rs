use crate::db::Database;
use chrono::{DateTime, Datelike, Timelike, Utc};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::process::Command;

#[derive(Debug, Clone, Serialize)]
pub struct CronJob {
    pub id: i64,
    pub name: String,
    pub schedule: String,
    pub command: String,
    pub enabled: bool,
    pub last_run: String,
    pub last_status: String,
    pub last_output: String,
    pub created_at: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateCronRequest {
    pub name: String,
    pub schedule: String,
    pub command: String,
}

pub fn validate_cron_expr(expr: &str) -> bool {
    let parts: Vec<&str> = expr.split_whitespace().collect();
    if parts.len() != 5 {
        return false;
    }
    let bounds = [(0, 59), (0, 23), (1, 31), (1, 12), (0, 7)];
    parts
        .iter()
        .zip(bounds.iter())
        .all(|(p, &(min, max))| validate_field(p, min, max))
}

fn validate_field(field: &str, min: u32, max: u32) -> bool {
    for part in field.split(',') {
        let (range_part, step_opt) = match part.split_once('/') {
            Some((r, s)) => (r, Some(s)),
            None => (part, None),
        };
        if let Some(s) = step_opt {
            let Ok(step) = s.parse::<u32>() else { return false };
            if step == 0 || step > max {
                return false;
            }
        }
        if range_part == "*" {
            continue;
        }
        if let Some((a, b)) = range_part.split_once('-') {
            let (Ok(va), Ok(vb)) = (a.parse::<u32>(), b.parse::<u32>()) else {
                return false;
            };
            if va < min || vb > max || va > vb {
                return false;
            }
        } else {
            let Ok(v) = range_part.parse::<u32>() else {
                return false;
            };
            if v < min || v > max {
                return false;
            }
        }
    }
    true
}

fn field_matches(field: &str, value: u32) -> bool {
    for part in field.split(',') {
        let (range_part, step) = match part.split_once('/') {
            Some((r, s)) => (r, s.parse::<u32>().unwrap_or(1).max(1)),
            None => (part, 1),
        };
        if range_part == "*" {
            if value % step == 0 {
                return true;
            }
            continue;
        }
        if let Some((a, b)) = range_part.split_once('-') {
            if let (Ok(va), Ok(vb)) = (a.parse::<u32>(), b.parse::<u32>()) {
                if value >= va && value <= vb && (value - va) % step == 0 {
                    return true;
                }
            }
        } else if let Ok(v) = range_part.parse::<u32>() {
            if v == value {
                return true;
            }
        }
    }
    false
}

pub fn cron_matches(expr: &str, dt: DateTime<Utc>) -> bool {
    let parts: Vec<&str> = expr.split_whitespace().collect();
    if parts.len() != 5 {
        return false;
    }
    let dow = dt.weekday().num_days_from_sunday(); // 0=Sun..6=Sat
    let dow_match = field_matches(parts[4], dow) || (dow == 0 && field_matches(parts[4], 7));
    field_matches(parts[0], dt.minute())
        && field_matches(parts[1], dt.hour())
        && field_matches(parts[2], dt.day())
        && field_matches(parts[3], dt.month())
        && dow_match
}

pub fn list_jobs(db: &Database) -> Result<Vec<CronJob>, String> {
    db.with_conn(|conn| {
        let mut stmt = conn
            .prepare(
                "SELECT id, name, schedule, command, enabled, last_run, last_status, last_output, created_at \
                 FROM cron_jobs ORDER BY id DESC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| {
                Ok(CronJob {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    schedule: r.get(2)?,
                    command: r.get(3)?,
                    enabled: r.get::<_, i64>(4)? != 0,
                    last_run: r.get(5)?,
                    last_status: r.get(6)?,
                    last_output: r.get(7)?,
                    created_at: r.get(8)?,
                })
            })
            .map_err(|e| e.to_string())?;
        Ok(rows.flatten().collect())
    })
}

pub fn get_job(db: &Database, id: i64) -> Result<Option<CronJob>, String> {
    Ok(list_jobs(db)?.into_iter().find(|j| j.id == id))
}

pub fn create_job(db: &Database, req: CreateCronRequest) -> Result<CronJob, String> {
    let name = req.name.trim();
    let schedule = req.schedule.trim();
    let command = req.command.trim();
    if name.is_empty() || name.len() > 80 {
        return Err("Nama cron job tidak valid".to_string());
    }
    if !validate_cron_expr(schedule) {
        return Err("Format cron harus 5 field valid (contoh: '0 2 * * *' atau '*/15 * * * *')".to_string());
    }
    if command.is_empty() || command.len() > 1024 {
        return Err("Perintah cron tidak valid".to_string());
    }
    let now = Utc::now().to_rfc3339();
    let id = db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO cron_jobs (name, schedule, command, enabled, created_at) VALUES (?1, ?2, ?3, 1, ?4)",
            params![name, schedule, command, now],
        )
        .map_err(|e| format!("Gagal membuat cron job: {}", e))?;
        Ok(conn.last_insert_rowid())
    })?;
    get_job(db, id)?.ok_or_else(|| "Cron job tidak ditemukan".to_string())
}

pub fn toggle_job(db: &Database, id: i64, enabled: bool) -> Result<(), String> {
    db.with_conn(|conn| {
        conn.execute(
            "UPDATE cron_jobs SET enabled = ?1 WHERE id = ?2",
            params![if enabled { 1 } else { 0 }, id],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    })
}

pub fn delete_job(db: &Database, id: i64) -> Result<(), String> {
    db.with_conn(|conn| {
        conn.execute("DELETE FROM cron_jobs WHERE id = ?1", params![id])
            .map_err(|e| e.to_string())?;
        Ok(())
    })
}

pub async fn execute_job(db: &Database, job: &CronJob) -> Result<CronJob, String> {
    #[cfg(target_os = "linux")]
    let fut = Command::new("/bin/sh").args(["-c", &job.command]).output();

    #[cfg(not(target_os = "linux"))]
    let fut = Command::new("powershell")
        .args(["-NoProfile", "-Command", &job.command])
        .output();

    let (status, output) = match tokio::time::timeout(Duration::from_secs(300), fut).await {
        Ok(Ok(out)) => {
            let mut text = String::from_utf8_lossy(&out.stdout).to_string();
            let err = String::from_utf8_lossy(&out.stderr);
            if !err.is_empty() {
                if !text.is_empty() {
                    text.push('\n');
                }
                text.push_str(&err);
            }
            if text.len() > 16384 {
                let mut cut = 16384;
                while cut > 0 && !text.is_char_boundary(cut) {
                    cut -= 1;
                }
                text.truncate(cut);
                text.push_str("\n...[output terpotong]");
            }
            (
                if out.status.success() { "OK" } else { "FAILED" }.to_string(),
                text,
            )
        }
        Ok(Err(e)) => ("FAILED".to_string(), format!("Gagal eksekusi: {}", e)),
        Err(_) => ("TIMEOUT".to_string(), "Melebihi batas waktu 300 detik".to_string()),
    };

    let now = Utc::now().to_rfc3339();
    let _ = db.with_conn(|conn| {
        conn.execute(
            "UPDATE cron_jobs SET last_run = ?1, last_status = ?2, last_output = ?3 WHERE id = ?4",
            params![now, status, output, job.id],
        )
        .map_err(|e| e.to_string())
    });

    get_job(db, job.id)?.ok_or_else(|| "Job tidak ditemukan".to_string())
}

pub fn spawn_cron_scheduler(db: Database) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(20));
        let mut last_minute: Option<(i32, u32, u32, u32, u32)> = None;
        interval.tick().await; // skip immediate tick
        loop {
            interval.tick().await;
            let now = Utc::now();
            let key = (now.year(), now.month(), now.day(), now.hour(), now.minute());
            if last_minute == Some(key) {
                continue;
            }
            last_minute = Some(key);
            if let Ok(jobs) = list_jobs(&db) {
                for job in jobs {
                    if job.enabled && cron_matches(&job.schedule, now) {
                        let db_clone = db.clone();
                        tokio::spawn(async move {
                            let _ = execute_job(&db_clone, &job).await;
                        });
                    }
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn test_cron_validation_and_matching() {
        assert!(validate_cron_expr("*/5 * * * *"));
        assert!(validate_cron_expr("0 2 * * 1-5"));
        assert!(!validate_cron_expr("60 * * * *"));
        assert!(!validate_cron_expr("* * *"));

        let dt = Utc.with_ymd_and_hms(2026, 12, 23, 2, 15, 0).unwrap();
        assert!(cron_matches("*/15 2 * * *", dt));
        assert!(cron_matches("15 2 * * *", dt));
        assert!(!cron_matches("0 2 * * *", dt));
    }
}
