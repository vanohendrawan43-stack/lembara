use chrono::Utc;
use rusqlite::{params, Connection};
use serde::Serialize;
use std::path::Path;
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub struct Database {
    conn: Arc<Mutex<Connection>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditLogEntry {
    pub id: i64,
    pub timestamp: String,
    pub username: String,
    pub ip: String,
    pub action: String,
    pub target: String,
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct UserRecord {
    #[allow(dead_code)]
    pub id: i64,
    pub username: String,
    pub password_hash: String,
    pub role: String,
    pub totp_secret: String,
    pub totp_enabled: bool,
    pub totp_last_step: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PublicUser {
    pub id: i64,
    pub username: String,
    pub role: String,
    pub totp_enabled: bool,
    pub created_at: String,
}

impl Database {
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Gagal membuat direktori DB: {}", e))?;
        }
        let conn = Connection::open(path).map_err(|e| format!("Gagal membuka SQLite: {}", e))?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;

            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'admin',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                username TEXT NOT NULL,
                ip TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL,
                status TEXT NOT NULL,
                detail TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_audit_logs_ts ON audit_logs(timestamp DESC);

            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS deploy_projects (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                repo_path TEXT NOT NULL,
                branch TEXT NOT NULL DEFAULT 'main',
                build_preset TEXT NOT NULL DEFAULT 'none',
                service_unit TEXT NOT NULL DEFAULT '',
                webhook_token TEXT NOT NULL,
                last_commit TEXT NOT NULL DEFAULT '',
                prev_commit TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS deploy_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                status TEXT NOT NULL,
                commit_hash TEXT NOT NULL DEFAULT '',
                triggered_by TEXT NOT NULL,
                output TEXT NOT NULL,
                started_at TEXT NOT NULL,
                finished_at TEXT NOT NULL,
                FOREIGN KEY(project_id) REFERENCES deploy_projects(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS cluster_nodes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                endpoint TEXT NOT NULL,
                node_token TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS cron_jobs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                schedule TEXT NOT NULL,
                command TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                last_run TEXT NOT NULL DEFAULT '',
                last_status TEXT NOT NULL DEFAULT '',
                last_output TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS db_credentials (
                db_name TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                password_enc TEXT NOT NULL,
                host TEXT NOT NULL DEFAULT '127.0.0.1',
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS file_trash (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                original_path TEXT NOT NULL,
                trash_path TEXT NOT NULL,
                is_dir INTEGER NOT NULL,
                size_bytes INTEGER NOT NULL DEFAULT 0,
                deleted_by TEXT NOT NULL,
                deleted_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS website_profiles (
                domain TEXT PRIMARY KEY,
                vhost_file TEXT NOT NULL,
                site_type TEXT NOT NULL DEFAULT 'proxy',
                root_path TEXT NOT NULL DEFAULT '',
                upstream TEXT NOT NULL DEFAULT '',
                php_version TEXT NOT NULL DEFAULT '',
                rewrite_preset TEXT NOT NULL DEFAULT 'none',
                force_https INTEGER NOT NULL DEFAULT 0,
                gzip_enabled INTEGER NOT NULL DEFAULT 1,
                anti_hotlink INTEGER NOT NULL DEFAULT 0,
                basic_auth_enabled INTEGER NOT NULL DEFAULT 0,
                client_max_body_mb INTEGER NOT NULL DEFAULT 50,
                proxy_read_timeout_secs INTEGER NOT NULL DEFAULT 120,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS metric_samples (
                ts INTEGER PRIMARY KEY,
                cpu_pct REAL NOT NULL,
                mem_pct REAL NOT NULL,
                load_1m REAL NOT NULL,
                disk_pct REAL NOT NULL,
                net_rx_bps INTEGER NOT NULL DEFAULT 0,
                net_tx_bps INTEGER NOT NULL DEFAULT 0,
                disk_read_bps INTEGER NOT NULL DEFAULT 0,
                disk_write_bps INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS background_tasks (
                id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                title TEXT NOT NULL,
                status TEXT NOT NULL,
                progress INTEGER NOT NULL DEFAULT 0,
                output TEXT NOT NULL DEFAULT '',
                started_by TEXT NOT NULL,
                started_at TEXT NOT NULL,
                finished_at TEXT NOT NULL DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS tamper_rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                root_path TEXT NOT NULL UNIQUE,
                whitelist_subdirs TEXT NOT NULL DEFAULT 'uploads,storage,cache,tmp',
                locked INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sftp_accounts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                root_dir TEXT NOT NULL,
                readonly INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            );
            ",
        )
        .map_err(|e| format!("Gagal inisialisasi skema SQLite: {}", e))?;

        // Safe idempotent migrations for 2FA TOTP, cluster TLS fingerprint & cron presets on existing databases
        let _ = conn.execute("ALTER TABLE users ADD COLUMN totp_secret TEXT NOT NULL DEFAULT ''", []);
        let _ = conn.execute("ALTER TABLE users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0", []);
        let _ = conn.execute("ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0", []);
        let _ = conn.execute(
            "ALTER TABLE cluster_nodes ADD COLUMN tls_fingerprint TEXT NOT NULL DEFAULT ''",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE cron_jobs ADD COLUMN job_type TEXT NOT NULL DEFAULT 'shell'",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE cron_jobs ADD COLUMN preset_config TEXT NOT NULL DEFAULT '{}'",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE cron_jobs ADD COLUMN retention_count INTEGER NOT NULL DEFAULT 7",
            [],
        );

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn has_any_user(&self) -> Result<bool, String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        Ok(count > 0)
    }

    pub fn create_user(&self, username: &str, password_hash: &str, role: &str) -> Result<(), String> {
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        conn.execute(
            "INSERT INTO users (username, password_hash, role, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![username, password_hash, role, now, now],
        )
        .map_err(|e| format!("Gagal membuat user: {}", e))?;
        Ok(())
    }

    pub fn update_password(&self, username: &str, password_hash: &str) -> Result<bool, String> {
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        let rows = conn
            .execute(
                "UPDATE users SET password_hash = ?1, updated_at = ?2 WHERE username = ?3",
                params![password_hash, now, username],
            )
            .map_err(|e| format!("Gagal update password: {}", e))?;
        Ok(rows > 0)
    }

    pub fn find_user(&self, username: &str) -> Result<Option<UserRecord>, String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        let mut stmt = conn
            .prepare("SELECT id, username, password_hash, role, totp_secret, totp_enabled, totp_last_step FROM users WHERE username = ?1")
            .map_err(|e| e.to_string())?;
        let mut rows = stmt
            .query_map(params![username], |row| {
                Ok(UserRecord {
                    id: row.get(0)?,
                    username: row.get(1)?,
                    password_hash: row.get(2)?,
                    role: row.get(3)?,
                    totp_secret: row.get(4)?,
                    totp_enabled: row.get::<_, i64>(5)? != 0,
                    totp_last_step: row.get::<_, i64>(6).unwrap_or(0),
                })
            })
            .map_err(|e| e.to_string())?;

        match rows.next() {
            Some(Ok(user)) => Ok(Some(user)),
            Some(Err(e)) => Err(e.to_string()),
            None => Ok(None),
        }
    }

    pub fn list_users(&self) -> Result<Vec<PublicUser>, String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        let mut stmt = conn
            .prepare("SELECT id, username, role, totp_enabled, created_at FROM users ORDER BY id ASC")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |row| {
                Ok(PublicUser {
                    id: row.get(0)?,
                    username: row.get(1)?,
                    role: row.get(2)?,
                    totp_enabled: row.get::<_, i64>(3)? != 0,
                    created_at: row.get(4)?,
                })
            })
            .map_err(|e| e.to_string())?;
        Ok(rows.flatten().collect())
    }

    pub fn delete_user(&self, id: i64) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        conn.execute("DELETE FROM users WHERE id = ?1", params![id])
            .map_err(|e| format!("Gagal menghapus user: {}", e))?;
        Ok(())
    }

    pub fn set_totp(&self, username: &str, secret: &str, enabled: bool) -> Result<(), String> {
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        conn.execute(
            "UPDATE users SET totp_secret = ?1, totp_enabled = ?2, updated_at = ?3 WHERE username = ?4",
            params![secret, if enabled { 1 } else { 0 }, now, username],
        )
        .map_err(|e| format!("Gagal update TOTP: {}", e))?;
        Ok(())
    }

    pub fn update_totp_last_step(&self, username: &str, step: i64) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        conn.execute(
            "UPDATE users SET totp_last_step = ?1 WHERE username = ?2",
            params![step, username],
        )
        .map_err(|e| format!("Gagal update totp_last_step: {}", e))?;
        Ok(())
    }

    pub fn log_audit(
        &self,
        username: &str,
        ip: &str,
        action: &str,
        target: &str,
        status: &str,
        detail: &str,
    ) {
        let now = Utc::now().to_rfc3339();
        if let Ok(conn) = self.conn.lock() {
            let _ = conn.execute(
                "INSERT INTO audit_logs (timestamp, username, ip, action, target, status, detail) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![now, username, ip, action, target, status, detail],
            );
        }
    }

    pub fn list_audit_logs(&self, limit: usize) -> Result<Vec<AuditLogEntry>, String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT id, timestamp, username, ip, action, target, status, detail FROM audit_logs ORDER BY id DESC LIMIT ?1",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![limit as i64], |row| {
                Ok(AuditLogEntry {
                    id: row.get(0)?,
                    timestamp: row.get(1)?,
                    username: row.get(2)?,
                    ip: row.get(3)?,
                    action: row.get(4)?,
                    target: row.get(5)?,
                    status: row.get(6)?,
                    detail: row.get(7)?,
                })
            })
            .map_err(|e| e.to_string())?;

        let mut list = Vec::new();
        for item in rows {
            if let Ok(entry) = item {
                list.push(entry);
            }
        }
        Ok(list)
    }

    pub fn get_setting(&self, key: &str) -> Result<Option<String>, String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        let mut stmt = conn
            .prepare("SELECT value FROM settings WHERE key = ?1")
            .map_err(|e| e.to_string())?;
        let mut rows = stmt
            .query_map(params![key], |row| row.get::<_, String>(0))
            .map_err(|e| e.to_string())?;
        match rows.next() {
            Some(Ok(v)) => Ok(Some(v)),
            Some(Err(e)) => Err(e.to_string()),
            None => Ok(None),
        }
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<(), String> {
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        conn.execute(
            "INSERT INTO settings (key, value, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            params![key, value, now],
        )
        .map_err(|e| format!("Gagal menyimpan setting: {}", e))?;
        Ok(())
    }

    pub fn with_conn<F, T>(&self, f: F) -> Result<T, String>
    where
        F: FnOnce(&Connection) -> Result<T, String>,
    {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        f(&conn)
    }

    pub fn wal_checkpoint_passive(&self) -> Result<(i64, i64, i64), String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        conn.query_row("PRAGMA wal_checkpoint(PASSIVE);", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .map_err(|e| format!("WAL checkpoint gagal: {}", e))
    }
}

pub fn spawn_wal_maintenance(db: Database) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(6 * 3600));
        // Skip immediate startup tick
        interval.tick().await;
        loop {
            interval.tick().await;
            let db_clone = db.clone();
            match tokio::task::spawn_blocking(move || db_clone.wal_checkpoint_passive()).await {
                Ok(Ok((busy, log_frames, checkpointed))) => {
                    tracing::debug!(
                        "SQLite WAL checkpoint(PASSIVE): busy={}, log={}, checkpointed={}",
                        busy,
                        log_frames,
                        checkpointed
                    );
                }
                Ok(Err(e)) => tracing::warn!("SQLite WAL maintenance error: {}", e),
                Err(e) => tracing::warn!("SQLite WAL maintenance task error: {}", e),
            }
        }
    });
}
