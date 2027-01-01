mod backup;
mod ddl;
mod explorer;

pub use backup::*;
pub use ddl::*;
pub use explorer::*;

use crate::db::Database;
use chrono::Utc;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

#[derive(Debug, Clone, Serialize)]
pub struct DbInfo {
    pub name: String,
    pub tables: u64,
    pub size_bytes: u64,
    pub username: Option<String>,
    pub host: Option<String>,
    pub has_saved_password: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct BackupFile {
    pub name: String,
    pub size_bytes: u64,
    pub created: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DatabaseOverview {
    pub supported: bool,
    pub mysql_bin: Option<String>,
    pub has_root_password: bool,
    pub databases: Vec<DbInfo>,
    pub backups: Vec<BackupFile>,
    pub message: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CreateDbRequest {
    pub name: String,
    pub username: String,
    pub password: String,
    #[serde(default = "default_host")]
    pub host: String,
}

fn default_host() -> String {
    "127.0.0.1".to_string()
}

#[derive(Debug, Deserialize)]
pub struct UpdateDbCredRequest {
    pub db_name: String,
    pub username: String,
    pub password: String,
    #[serde(default = "default_host")]
    pub host: String,
    #[serde(default = "default_true")]
    pub apply_to_mysql: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize)]
pub struct TableInfo {
    pub name: String,
    pub engine: String,
    pub rows: u64,
    pub size_bytes: u64,
    pub collation: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ColumnInfo {
    pub field: String,
    pub col_type: String,
    pub nullable: String,
    pub key: String,
    pub default_val: String,
    pub extra: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct IndexInfo {
    pub key_name: String,
    pub column_name: String,
    pub non_unique: String,
    pub index_type: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct TableStructure {
    pub columns: Vec<ColumnInfo>,
    pub indexes: Vec<IndexInfo>,
    pub create_sql: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct BrowseResult {
    pub columns: Vec<String>,
    pub primary_key: Option<String>,
    pub rows: Vec<Vec<String>>,
    pub total_rows: u64,
    pub page: usize,
    pub limit: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct QueryResult {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<String>>,
    pub row_count: usize,
    pub duration_ms: u128,
}

#[derive(Debug, Deserialize)]
pub struct RowMutationRequest {
    pub db: String,
    pub table: String,
    pub pk_col: Option<String>,
    pub pk_val: Option<String>,
    pub values: HashMap<String, Option<String>>,
}

#[derive(Debug, Deserialize)]
pub struct DeleteRowRequest {
    pub db: String,
    pub table: String,
    pub pk_col: String,
    pub pk_val: String,
}

#[derive(Debug, Deserialize)]
pub struct AddColumnRequest {
    pub db: String,
    pub table: String,
    pub name: String,
    pub col_type: String,
    #[serde(default)]
    pub nullable: bool,
    #[serde(default)]
    pub default_val: String,
}

#[derive(Debug, Deserialize)]
pub struct DropColumnRequest {
    pub db: String,
    pub table: String,
    pub column: String,
}

#[derive(Debug, Deserialize)]
pub struct IndexActionRequest {
    pub db: String,
    pub table: String,
    pub index_name: String,
    #[serde(default)]
    pub column: String,
    #[serde(default)]
    pub unique: bool,
}

#[derive(Debug, Deserialize)]
pub struct TableOpRequest {
    pub db: String,
    pub table: String,
    pub op: String, // truncate | optimize | drop | rename
    #[serde(default)]
    pub new_name: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateTableColumn {
    pub name: String,
    pub col_type: String,
    #[serde(default)]
    pub nullable: bool,
    #[serde(default)]
    pub primary: bool,
    #[serde(default)]
    pub auto_increment: bool,
}

#[derive(Debug, Deserialize)]
pub struct CreateTableRequest {
    pub db: String,
    pub table: String,
    pub columns: Vec<CreateTableColumn>,
}

pub fn is_valid_db_ident(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

pub(super) fn is_system_schema(s: &str) -> bool {
    matches!(
        s.to_ascii_lowercase().as_str(),
        "mysql" | "information_schema" | "performance_schema" | "sys"
    )
}

pub(super) fn is_valid_db_password(p: &str, min_len: usize) -> bool {
    p.len() >= min_len
        && !p.contains('\'')
        && !p.contains('\\')
        && !p.contains('\n')
        && !p.contains('\r')
        && !p.contains('\0')
}

pub(super) fn is_valid_host(h: &str) -> bool {
    let h = h.trim();
    matches!(h, "127.0.0.1" | "localhost" | "%")
        || h.parse::<std::net::IpAddr>().is_ok()
        || (h.len() <= 64 && h.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '%' | '-')))
}

pub(super) fn sql_escape_val(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        match ch {
            '\'' => out.push_str("\\'"),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\0' => out.push_str("\\0"),
            _ => out.push(ch),
        }
    }
    out.push('\'');
    out
}

fn is_safe_enum_or_set_args(args: &str) -> bool {
    let trimmed = args.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return false;
    }
    let mut chars = trimmed.chars().peekable();
    let mut count = 0usize;
    loop {
        while matches!(chars.peek(), Some(' ' | '\t')) {
            chars.next();
        }
        if chars.next() != Some('\'') {
            return false;
        }
        let mut opt_len = 0usize;
        let mut closed = false;
        for c in chars.by_ref() {
            if c == '\'' {
                closed = true;
                break;
            }
            if !(c.is_ascii_alphanumeric() || matches!(c, ' ' | '_' | '-' | '.' | '/' | ':' | '+' | '@')) {
                return false;
            }
            opt_len += 1;
            if opt_len > 64 {
                return false;
            }
        }
        if !closed || opt_len == 0 {
            return false;
        }
        count += 1;
        while matches!(chars.peek(), Some(' ' | '\t')) {
            chars.next();
        }
        match chars.peek() {
            None => break,
            Some(',') => {
                chars.next();
            }
            _ => return false,
        }
    }
    count > 0
}

fn is_positive_int_list(args: &str, max_parts: usize) -> bool {
    let parts: Vec<&str> = args.split(',').map(str::trim).collect();
    if parts.is_empty() || parts.len() > max_parts {
        return false;
    }
    parts
        .iter()
        .all(|p| !p.is_empty() && p.len() <= 5 && p.chars().all(|c| c.is_ascii_digit()))
}

pub fn is_safe_col_type(t: &str) -> bool {
    let s = t.trim();
    if s.is_empty() || s.len() > 280 {
        return false;
    }

    // Parse: <BASE_TYPE> [ '(' <ARGS> ')' ] [ <MODIFIERS> ]
    let mut base_end = 0usize;
    for (i, c) in s.char_indices() {
        if c.is_ascii_alphabetic() {
            base_end = i + c.len_utf8();
        } else {
            break;
        }
    }
    if base_end == 0 {
        return false;
    }
    let base = s[..base_end].to_ascii_uppercase();
    let rest = s[base_end..].trim_start();

    let (args_opt, after_args) = if let Some(after_open) = rest.strip_prefix('(') {
        let Some(close_idx) = after_open.find(')') else {
            return false;
        };
        let inner = &after_open[..close_idx];
        let rem = after_open[close_idx + 1..].trim();
        (Some(inner), rem)
    } else {
        (None, rest)
    };

    match base.as_str() {
        "INT" | "INTEGER" | "BIGINT" | "MEDIUMINT" | "SMALLINT" | "TINYINT" => {
            if let Some(a) = args_opt {
                if !is_positive_int_list(a, 1) {
                    return false;
                }
            }
            after_args
                .split_whitespace()
                .all(|m| matches!(m.to_ascii_uppercase().as_str(), "UNSIGNED" | "ZEROFILL"))
        }
        "DECIMAL" | "NUMERIC" | "FLOAT" | "DOUBLE" => {
            if let Some(a) = args_opt {
                if !is_positive_int_list(a, 2) {
                    return false;
                }
            }
            after_args
                .split_whitespace()
                .all(|m| matches!(m.to_ascii_uppercase().as_str(), "UNSIGNED" | "ZEROFILL"))
        }
        "VARCHAR" | "CHAR" | "VARBINARY" | "BINARY" | "BIT" => {
            if !after_args.is_empty() {
                return false;
            }
            match args_opt {
                Some(a) => is_positive_int_list(a, 1),
                None => matches!(base.as_str(), "CHAR" | "BINARY" | "BIT"),
            }
        }
        "TEXT" | "TINYTEXT" | "MEDIUMTEXT" | "LONGTEXT" | "BLOB" | "TINYBLOB" | "MEDIUMBLOB"
        | "LONGBLOB" | "BOOLEAN" | "BOOL" | "DATE" | "JSON" | "UUID" => {
            args_opt.is_none() && after_args.is_empty()
        }
        "DATETIME" | "TIMESTAMP" | "TIME" | "YEAR" => {
            if !after_args.is_empty() {
                return false;
            }
            match args_opt {
                None => true,
                Some(a) => is_positive_int_list(a, 1),
            }
        }
        "ENUM" | "SET" => {
            if !after_args.is_empty() {
                return false;
            }
            args_opt.map(is_safe_enum_or_set_args).unwrap_or(false)
        }
        _ => false,
    }
}

pub fn save_db_credential(
    db: &Database,
    vault_key: &str,
    db_name: &str,
    username: &str,
    password: &str,
    host: &str,
) -> Result<(), String> {
    let enc = crate::crypto::encrypt_secret(password, vault_key);
    let now = Utc::now().to_rfc3339();
    db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO db_credentials (db_name, username, password_enc, host, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5) \
             ON CONFLICT(db_name) DO UPDATE SET username=excluded.username, password_enc=excluded.password_enc, host=excluded.host, updated_at=excluded.updated_at",
            params![db_name, username, enc, host, now],
        )
        .map_err(|e| format!("Gagal menyimpan kredensial DB: {}", e))?;
        Ok(())
    })
}

pub fn get_db_credential(
    db: &Database,
    primary_vault_key: &str,
    fallback_jwt_secret: &str,
    db_name: &str,
) -> Result<Option<(String, String, String)>, String> {
    let record = db.with_conn(|conn| {
        let mut stmt = conn
            .prepare("SELECT username, password_enc, host FROM db_credentials WHERE db_name = ?1")
            .map_err(|e| e.to_string())?;
        let mut rows = stmt
            .query_map(params![db_name], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(|e| e.to_string())?;
        match rows.next() {
            Some(Ok(tuple)) => Ok(Some(tuple)),
            Some(Err(e)) => Err(e.to_string()),
            None => Ok(None),
        }
    })?;

    let Some((u, enc, h)) = record else {
        return Ok(None);
    };

    if let Some((plain, needs_migration)) =
        crate::crypto::decrypt_secret_with_fallback(&enc, primary_vault_key, fallback_jwt_secret)
    {
        if needs_migration {
            let _ = save_db_credential(db, primary_vault_key, db_name, &u, &plain, &h);
        }
        Ok(Some((u, plain, h)))
    } else {
        Ok(Some((u, String::new(), h)))
    }
}

fn list_saved_creds(db: &Database) -> HashMap<String, (String, String)> {
    db.with_conn(|conn| {
        let mut stmt = conn
            .prepare("SELECT db_name, username, host FROM db_credentials")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(|e| e.to_string())?;
        let mut map = HashMap::new();
        for item in rows.flatten() {
            map.insert(item.0, (item.1, item.2));
        }
        Ok(map)
    })
    .unwrap_or_default()
}

pub fn read_root_password() -> Option<String> {
    let raw = fs::read_to_string("/root/.my.cnf").ok()?;
    for line in raw.lines() {
        let l = line.trim();
        if let Some(rest) = l.strip_prefix("password") {
            if let Some(val) = rest.trim().strip_prefix('=') {
                return Some(val.trim().trim_matches('"').trim_matches('\'').to_string());
            }
        }
    }
    None
}

pub(super) async fn run_mysql_stdin(mysql_bin: &str, db_opt: Option<&str>, sql: &str) -> Result<String, String> {
    let mut args = mysql_base_args();
    if let Some(db) = db_opt {
        args.push(db.to_string());
    }
    let mut child = Command::new(mysql_bin)
        .args(&args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("Gagal menjalankan mysql: {}", e))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(sql.as_bytes())
            .await
            .map_err(|e| format!("Gagal mengirim SQL ke stdin: {}", e))?;
    }
    let out = child
        .wait_with_output()
        .await
        .map_err(|e| format!("Gagal menunggu mysql: {}", e))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

pub async fn change_root_password(new_password: &str) -> Result<String, String> {
    if !is_valid_db_password(new_password, 8) {
        return Err("Password root minimal 8 karakter dan tanpa kutip tunggal, backslash, atau newline".to_string());
    }
    let mysql_bin = detect_mysql_bin().ok_or_else(|| "Binary mysql/MariaDB tidak ditemukan".to_string())?;
    let sql = format!(
        "ALTER USER 'root'@'localhost' IDENTIFIED BY '{p}';\n\
         ALTER USER IF EXISTS 'root'@'127.0.0.1' IDENTIFIED BY '{p}';\n\
         FLUSH PRIVILEGES;\n",
        p = new_password
    );
    run_mysql_stdin(&mysql_bin, None, &sql).await?;

    let sock = detect_mysql_socket().unwrap_or_else(|| "/run/mysqld/mysqld.sock".to_string());
    let escaped_pw = new_password.replace('\\', "\\\\").replace('"', "\\\"");
    let cnf = format!("[client]\nuser=root\npassword=\"{}\"\nsocket={}\n", escaped_pw, sock);
    fs::write("/root/.my.cnf", cnf).map_err(|e| format!("Password diubah di MariaDB, tapi gagal tulis /root/.my.cnf: {}", e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions("/root/.my.cnf", fs::Permissions::from_mode(0o600));
    }
    Ok("Password global root MariaDB & /root/.my.cnf berhasil diperbarui.".to_string())
}

pub(super) fn detect_mysql_bin() -> Option<String> {
    for c in ["/www/server/mysql/bin/mysql", "/usr/bin/mysql", "/usr/local/bin/mysql"] {
        if Path::new(c).exists() {
            return Some(c.to_string());
        }
    }
    None
}

pub(super) fn detect_mysqldump_bin() -> Option<String> {
    for c in ["/www/server/mysql/bin/mysqldump", "/usr/bin/mysqldump", "/usr/local/bin/mysqldump"] {
        if Path::new(c).exists() {
            return Some(c.to_string());
        }
    }
    None
}

fn detect_mysql_socket() -> Option<String> {
    for c in ["/run/mysqld/mysqld.sock", "/var/run/mysqld/mysqld.sock", "/tmp/mysql.sock"] {
        if Path::new(c).exists() {
            return Some(c.to_string());
        }
    }
    None
}

pub(super) fn mysql_base_args() -> Vec<String> {
    if let Some(sock) = detect_mysql_socket() {
        vec![format!("--socket={}", sock)]
    } else {
        vec![]
    }
}

pub async fn get_overview(data_dir: &Path, db: &Database) -> DatabaseOverview {
    let backups = list_backups(data_dir);
    let has_root_password = read_root_password().is_some();
    let Some(mysql_bin) = detect_mysql_bin() else {
        return DatabaseOverview {
            supported: false,
            mysql_bin: None,
            has_root_password,
            databases: vec![],
            backups,
            message: Some(
                "Binary mysql/MariaDB tidak ditemukan (mode lokal Windows atau MariaDB belum terpasang)."
                    .to_string(),
            ),
        };
    };

    let sql = "SELECT s.SCHEMA_NAME, COUNT(t.TABLE_NAME), COALESCE(SUM(t.DATA_LENGTH + t.INDEX_LENGTH), 0) \
               FROM information_schema.SCHEMATA s \
               LEFT JOIN information_schema.TABLES t ON s.SCHEMA_NAME = t.TABLE_SCHEMA \
               WHERE s.SCHEMA_NAME NOT IN ('information_schema', 'performance_schema', 'mysql', 'sys') \
               GROUP BY s.SCHEMA_NAME ORDER BY s.SCHEMA_NAME;";

    let mut args = mysql_base_args();
    args.extend(["-N".to_string(), "-B".to_string(), "-e".to_string(), sql.to_string()]);
    let out = Command::new(&mysql_bin).args(&args).output().await;
    let saved = list_saved_creds(db);

    match out {
        Ok(res) if res.status.success() => {
            let stdout = String::from_utf8_lossy(&res.stdout);
            let mut databases = Vec::new();
            for line in stdout.lines() {
                let cols: Vec<&str> = line.split('\t').collect();
                if cols.len() >= 3 {
                    let name = cols[0].to_string();
                    let cred = saved.get(&name);
                    databases.push(DbInfo {
                        name,
                        tables: cols[1].parse().unwrap_or(0),
                        size_bytes: cols[2].parse().unwrap_or(0),
                        username: cred.map(|c| c.0.clone()),
                        host: cred.map(|c| c.1.clone()),
                        has_saved_password: cred.is_some(),
                    });
                }
            }
            DatabaseOverview {
                supported: true,
                mysql_bin: Some(mysql_bin),
                has_root_password,
                databases,
                backups,
                message: None,
            }
        }
        Ok(res) => DatabaseOverview {
            supported: false,
            mysql_bin: Some(mysql_bin),
            has_root_password,
            databases: vec![],
            backups,
            message: Some(format!(
                "Gagal query MariaDB (pastikan socket auth root / ~/.my.cnf aktif): {}",
                String::from_utf8_lossy(&res.stderr).trim()
            )),
        },
        Err(e) => DatabaseOverview {
            supported: false,
            mysql_bin: Some(mysql_bin),
            has_root_password,
            databases: vec![],
            backups,
            message: Some(format!("Gagal menjalankan mysql: {}", e)),
        },
    }
}

pub async fn update_db_credential(
    db: &Database,
    jwt_secret: &str,
    req: UpdateDbCredRequest,
) -> Result<String, String> {
    if !is_valid_db_ident(&req.db_name) || is_system_schema(&req.db_name) || !is_valid_db_ident(&req.username) {
        return Err("Nama database atau username tidak valid".to_string());
    }
    if !is_valid_host(&req.host) {
        return Err("Host akses tidak valid".to_string());
    }
    if !is_valid_db_password(&req.password, 1) {
        return Err("Password tidak boleh kosong atau mengandung kutip tunggal, backslash, atau newline".to_string());
    }

    if req.apply_to_mysql {
        let mysql_bin = detect_mysql_bin().ok_or_else(|| "Binary mysql tidak ditemukan".to_string())?;
        let host = req.host.trim();
        let sql = format!(
            "CREATE USER IF NOT EXISTS '{u}'@'{h}' IDENTIFIED BY '{p}';\n\
             ALTER USER '{u}'@'{h}' IDENTIFIED BY '{p}';\n\
             GRANT ALL PRIVILEGES ON `{d}`.* TO '{u}'@'{h}';\n\
             FLUSH PRIVILEGES;\n",
            u = req.username,
            h = host,
            p = req.password,
            d = req.db_name
        );
        run_mysql_stdin(&mysql_bin, None, &sql).await?;
    }

    save_db_credential(db, jwt_secret, &req.db_name, &req.username, &req.password, req.host.trim())?;
    Ok(format!("Kredensial database '{}' berhasil diperbarui.", req.db_name))
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_db_ident_and_system_schema_guards() {
        assert!(is_valid_db_ident("app_prod"));
        assert!(!is_valid_db_ident("--all-databases"));
        assert!(!is_valid_db_ident("-x"));
        assert!(is_system_schema("mysql"));
        assert!(is_system_schema("INFORMATION_SCHEMA"));
        assert!(!is_system_schema("app_prod"));
    }

    #[test]
    fn test_ddl_column_type_whitelist() {
        assert!(is_safe_col_type("VARCHAR(255)"));
        assert!(is_safe_col_type("INT"));
        assert!(is_safe_col_type("BIGINT UNSIGNED"));
        assert!(is_safe_col_type("DECIMAL(10,2)"));
        assert!(is_safe_col_type("DATETIME(6)"));
        assert!(is_safe_col_type("TEXT"));
        assert!(is_safe_col_type("JSON"));
        assert!(is_safe_col_type("UUID"));
        assert!(is_safe_col_type("ENUM('active','inactive')"));
        assert!(is_safe_col_type("SET('read', 'write', 'admin-role')"));

        // Injection / invalid attempts
        assert!(!is_safe_col_type("INT; DROP TABLE users--"));
        assert!(!is_safe_col_type("ENUM('a') OR 1=1"));
        assert!(!is_safe_col_type("ENUM('a'','b')"));
        assert!(!is_safe_col_type("ENUM()"));
        assert!(!is_safe_col_type("VARCHAR(255) DEFAULT 'x'"));
        assert!(!is_safe_col_type("CUSTOMTYPE(10)"));
        assert!(!is_safe_col_type(""));
    }
}
