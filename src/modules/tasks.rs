use crate::db::Database;
use chrono::Utc;
use rusqlite::params;
use serde::Serialize;

const MAX_TASK_OUTPUT_BYTES: usize = 32 * 1024; // 32 KB

#[derive(Debug, Clone, Serialize)]
pub struct BackgroundTask {
    pub id: String,
    pub kind: String,
    pub title: String,
    pub status: String, // running | ok | failed
    pub progress: i64,
    pub output: String,
    pub started_by: String,
    pub started_at: String,
    pub finished_at: String,
}

fn truncate_utf8_tail(mut text: String, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text;
    }
    let mut start = text.len() - max_bytes;
    while start < text.len() && !text.is_char_boundary(start) {
        start += 1;
    }
    text = text.split_off(start);
    format!("...[log awal dipotong]\n{}", text)
}

pub fn create_task(
    db: &Database,
    kind: &str,
    title: &str,
    started_by: &str,
) -> Result<String, String> {
    let id = format!(
        "tsk_{}_{:08x}",
        Utc::now().timestamp_millis(),
        rand::random::<u32>()
    );
    let now = Utc::now().to_rfc3339();
    db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO background_tasks (id, kind, title, status, progress, output, started_by, started_at, finished_at) \
             VALUES (?1, ?2, ?3, 'running', 0, '', ?4, ?5, '')",
            params![id, kind, title, started_by, now],
        )
        .map_err(|e| format!("Gagal membuat background task: {}", e))?;
        Ok(())
    })?;
    Ok(id)
}

pub fn update_progress(db: &Database, id: &str, progress: i64, append_line: &str) {
    let pct = progress.clamp(0, 100);
    let _ = db.with_conn(|conn| {
        let existing: String = conn
            .query_row(
                "SELECT output FROM background_tasks WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .unwrap_or_default();
        let mut combined = existing;
        if !append_line.is_empty() {
            if !combined.is_empty() {
                combined.push('\n');
            }
            combined.push_str(append_line);
        }
        let capped = truncate_utf8_tail(combined, MAX_TASK_OUTPUT_BYTES);
        conn.execute(
            "UPDATE background_tasks SET progress = ?1, output = ?2 WHERE id = ?3",
            params![pct, capped, id],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    });
}

pub fn finish_task(db: &Database, id: &str, ok: bool, final_line: &str) {
    let status = if ok { "ok" } else { "failed" };
    let now = Utc::now().to_rfc3339();
    let _ = db.with_conn(|conn| {
        let existing: String = conn
            .query_row(
                "SELECT output FROM background_tasks WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .unwrap_or_default();
        let mut combined = existing;
        if !final_line.is_empty() {
            if !combined.is_empty() {
                combined.push('\n');
            }
            combined.push_str(final_line);
        }
        let capped = truncate_utf8_tail(combined, MAX_TASK_OUTPUT_BYTES);
        conn.execute(
            "UPDATE background_tasks SET status = ?1, progress = 100, output = ?2, finished_at = ?3 WHERE id = ?4",
            params![status, capped, now, id],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    });
}

pub fn list_tasks(db: &Database, limit: usize) -> Result<Vec<BackgroundTask>, String> {
    let lim = limit.clamp(1, 200) as i64;
    db.with_conn(|conn| {
        let mut stmt = conn
            .prepare(
                "SELECT id, kind, title, status, progress, output, started_by, started_at, finished_at \
                 FROM background_tasks ORDER BY started_at DESC LIMIT ?1",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![lim], |r| {
                Ok(BackgroundTask {
                    id: r.get(0)?,
                    kind: r.get(1)?,
                    title: r.get(2)?,
                    status: r.get(3)?,
                    progress: r.get(4)?,
                    output: r.get(5)?,
                    started_by: r.get(6)?,
                    started_at: r.get(7)?,
                    finished_at: r.get(8)?,
                })
            })
            .map_err(|e| e.to_string())?;
        Ok(rows.flatten().collect())
    })
}

pub fn get_task(db: &Database, id: &str) -> Result<Option<BackgroundTask>, String> {
    db.with_conn(|conn| {
        let mut stmt = conn
            .prepare(
                "SELECT id, kind, title, status, progress, output, started_by, started_at, finished_at \
                 FROM background_tasks WHERE id = ?1",
            )
            .map_err(|e| e.to_string())?;
        let mut rows = stmt
            .query_map(params![id], |r| {
                Ok(BackgroundTask {
                    id: r.get(0)?,
                    kind: r.get(1)?,
                    title: r.get(2)?,
                    status: r.get(3)?,
                    progress: r.get(4)?,
                    output: r.get(5)?,
                    started_by: r.get(6)?,
                    started_at: r.get(7)?,
                    finished_at: r.get(8)?,
                })
            })
            .map_err(|e| e.to_string())?;
        match rows.next() {
            Some(Ok(t)) => Ok(Some(t)),
            Some(Err(e)) => Err(e.to_string()),
            None => Ok(None),
        }
    })
}

pub fn clear_finished_tasks(db: &Database) -> Result<usize, String> {
    db.with_conn(|conn| {
        conn.execute("DELETE FROM background_tasks WHERE status != 'running'", [])
            .map_err(|e| e.to_string())
    })
}

pub fn mark_interrupted_tasks(db: &Database) -> Result<usize, String> {
    let now = Utc::now().to_rfc3339();
    db.with_conn(|conn| {
        conn.execute(
            "UPDATE background_tasks \
             SET status = 'failed', finished_at = ?1, \
                 output = CASE WHEN output = '' THEN 'Terhenti karena restart server' \
                               ELSE output || char(10) || 'Terhenti karena restart server' END \
             WHERE status = 'running'",
            params![now],
        )
        .map_err(|e| e.to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_task_lifecycle_and_interrupted_cleanup() {
        let base = std::env::temp_dir().join(format!("lembara_tasks_test_{}", rand::random::<u64>()));
        std::fs::create_dir_all(&base).unwrap();
        let db = Database::open(&base.join("tasks.db")).unwrap();

        let id1 = create_task(&db, "cloud_upload", "Upload backup.sql.gz", "admin").unwrap();
        update_progress(&db, &id1, 50, "Mengunggah 50%...");
        let t1 = get_task(&db, &id1).unwrap().unwrap();
        assert_eq!(t1.status, "running");
        assert_eq!(t1.progress, 50);

        finish_task(&db, &id1, true, "Selesai!");
        let t1_done = get_task(&db, &id1).unwrap().unwrap();
        assert_eq!(t1_done.status, "ok");
        assert_eq!(t1_done.progress, 100);
        assert!(t1_done.output.contains("Selesai!"));

        // Simulate a zombie running task interrupted by restart
        let id2 = create_task(&db, "backup", "Zombie task", "admin").unwrap();
        let marked = mark_interrupted_tasks(&db).unwrap();
        assert_eq!(marked, 1);
        let t2 = get_task(&db, &id2).unwrap().unwrap();
        assert_eq!(t2.status, "failed");
        assert!(t2.output.contains("Terhenti karena restart server"));

        let cleared = clear_finished_tasks(&db).unwrap();
        assert_eq!(cleared, 2);
        assert!(list_tasks(&db, 30).unwrap().is_empty());

        let _ = std::fs::remove_dir_all(&base);
    }
}
