use crate::modules::database::is_valid_db_ident;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

// =========================================================================
// PART 1: POSTGRESQL MANAGER (CLI-based via psql & pg_dump)
// =========================================================================

#[derive(Debug, Clone, Serialize)]
pub struct PgDatabaseInfo {
    pub name: String,
    pub owner: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PgBackupFile {
    pub name: String,
    pub size_bytes: u64,
    pub created: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PgOverview {
    pub supported: bool,
    pub version: Option<String>,
    pub databases: Vec<PgDatabaseInfo>,
    pub roles: Vec<String>,
    pub backups: Vec<PgBackupFile>,
    pub message: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct PgCreateDbRequest {
    pub name: String,
    pub owner: String,
    pub password: String,
}

#[derive(Debug, Deserialize)]
pub struct PgQueryRequest {
    pub database: String,
    pub sql: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PgQueryResult {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<String>>,
    pub duration_ms: u64,
}

pub fn is_protected_pg_db(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "postgres" | "template0" | "template1"
    )
}

#[cfg(target_os = "linux")]
async fn run_psql(db: &str, sql: &str) -> Result<String, String> {
    use tokio::process::Command;
    let mut child = Command::new("su")
        .args([
            "-",
            "postgres",
            "-c",
            &format!("psql -X -d {} -A -F '\t' -v ON_ERROR_STOP=1", db),
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("Gagal menjalankan psql: {}", e))?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(sql.as_bytes()).await;
        let _ = stdin.write_all(b"\n").await;
    }
    let out = child.wait_with_output().await.map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

pub async fn pg_overview(data_dir: &Path) -> PgOverview {
    let mut backups = Vec::new();
    let bk_dir = data_dir.join("backups").join("pg");
    if let Ok(rd) = std::fs::read_dir(&bk_dir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name.ends_with(".sql.gz") && e.path().is_file() {
                if let Ok(meta) = e.metadata() {
                    let created = meta
                        .modified()
                        .ok()
                        .map(|t| chrono::DateTime::<chrono::Utc>::from(t).format("%Y-%m-%d %H:%M:%S").to_string())
                        .unwrap_or_default();
                    backups.push(PgBackupFile {
                        name,
                        size_bytes: meta.len(),
                        created,
                    });
                }
            }
        }
    }
    backups.sort_by(|a, b| b.name.cmp(&a.name));

    #[cfg(not(target_os = "linux"))]
    {
        PgOverview {
            supported: false,
            version: None,
            databases: vec![],
            roles: vec![],
            backups,
            message: Some("PostgreSQL Manager hanya tersedia di server Linux.".to_string()),
        }
    }

    #[cfg(target_os = "linux")]
    {
        if !Path::new("/usr/bin/psql").exists() {
            return PgOverview {
                supported: false,
                version: None,
                databases: vec![],
                roles: vec![],
                backups,
                message: Some("PostgreSQL (psql) belum terpasang di server ini.".to_string()),
            };
        }

        let version = run_psql("postgres", "SELECT version();")
            .await
            .ok()
            .and_then(|s| s.lines().nth(1).map(|l| l.trim().to_string()));

        let mut databases = Vec::new();
        if let Ok(out) = run_psql(
            "postgres",
            "SELECT d.datname, pg_catalog.pg_get_userbyid(d.datdba), pg_database_size(d.datname) \
             FROM pg_catalog.pg_database d WHERE d.datistemplate = false ORDER BY d.datname;",
        )
        .await
        {
            for line in out.lines().skip(1) {
                let parts: Vec<&str> = line.split('\t').collect();
                if parts.len() >= 3 && !line.starts_with('(') {
                    databases.push(PgDatabaseInfo {
                        name: parts[0].trim().to_string(),
                        owner: parts[1].trim().to_string(),
                        size_bytes: parts[2].trim().parse().unwrap_or(0),
                    });
                }
            }
        }

        let mut roles = Vec::new();
        if let Ok(out) = run_psql("postgres", "SELECT rolname FROM pg_roles WHERE rolcanlogin = true ORDER BY rolname;").await {
            for line in out.lines().skip(1) {
                let l = line.trim();
                if !l.is_empty() && !l.starts_with('(') {
                    roles.push(l.to_string());
                }
            }
        }

        PgOverview {
            supported: true,
            version,
            databases,
            roles,
            backups,
            message: None,
        }
    }
}

pub fn validate_pg_password(password: &str) -> Result<(), String> {
    if password.len() < 8
        || password.contains('\n')
        || password.contains('\r')
        || password.contains('\0')
        || password.contains("$$")
    {
        return Err(
            "Password PostgreSQL minimal 8 karakter, tanpa newline/null, dan tidak boleh mengandung '$$'"
                .to_string(),
        );
    }
    Ok(())
}

pub async fn pg_create_database(req: PgCreateDbRequest) -> Result<String, String> {
    let db_name = req.name.trim();
    let owner = req.owner.trim();
    if !is_valid_db_ident(db_name) || is_protected_pg_db(db_name) {
        return Err(format!("Nama database PostgreSQL tidak valid: '{}'", db_name));
    }
    if !is_valid_db_ident(owner) {
        return Err(format!("Nama role/owner PostgreSQL tidak valid: '{}'", owner));
    }
    validate_pg_password(&req.password)?;

    #[cfg(not(target_os = "linux"))]
    {
        Err("Pembuatan database PostgreSQL hanya tersedia di server Linux".to_string())
    }

    #[cfg(target_os = "linux")]
    {
        let escaped_pw = req.password.replace('\'', "''");
        let tag = format!("$lmb_{:08x}$", rand::random::<u32>());
        let sql = format!(
            "DO {tag} BEGIN \
               IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = '{owner}') THEN \
                 CREATE ROLE \"{owner}\" LOGIN PASSWORD '{escaped_pw}'; \
               ELSE \
                 ALTER ROLE \"{owner}\" WITH PASSWORD '{escaped_pw}'; \
               END IF; \
             END {tag};\n\
             CREATE DATABASE \"{db_name}\" OWNER \"{owner}\";\n"
        );
        run_psql("postgres", &sql).await?;
        Ok(format!("Database PostgreSQL '{}' (owner '{}') berhasil dibuat.", db_name, owner))
    }
}

pub async fn pg_drop_database(name: &str) -> Result<String, String> {
    let db_name = name.trim();
    if !is_valid_db_ident(db_name) || is_protected_pg_db(db_name) {
        return Err(format!("Database PostgreSQL '{}' dilindungi atau tidak valid", db_name));
    }

    #[cfg(not(target_os = "linux"))]
    {
        Err("Penghapusan database PostgreSQL hanya tersedia di server Linux".to_string())
    }

    #[cfg(target_os = "linux")]
    {
        let sql = format!("DROP DATABASE IF EXISTS \"{}\";", db_name);
        run_psql("postgres", &sql).await?;
        Ok(format!("Database PostgreSQL '{}' dihapus.", db_name))
    }
}

pub async fn pg_backup_database(data_dir: &Path, name: &str) -> Result<PgBackupFile, String> {
    let db_name = name.trim();
    if !is_valid_db_ident(db_name) {
        return Err("Nama database PostgreSQL tidak valid".to_string());
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = data_dir;
        Err("Backup PostgreSQL hanya tersedia di server Linux".to_string())
    }

    #[cfg(target_os = "linux")]
    {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use std::io::Write;
        use tokio::process::Command;

        let bk_dir = data_dir.join("backups").join("pg");
        std::fs::create_dir_all(&bk_dir).map_err(|e| e.to_string())?;
        let ts = chrono::Utc::now().format("%Y%m%d_%H%M%S");
        let filename = format!("{}_{}.sql.gz", db_name, ts);
        let out_path = bk_dir.join(&filename);

        let mut child = Command::new("su")
            .args(["-", "postgres", "-c", &format!("pg_dump {}", db_name)])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| format!("Gagal menjalankan pg_dump: {}", e))?;

        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| "Gagal membuka stdout pg_dump".to_string())?;

        let file = std::fs::File::create(&out_path).map_err(|e| e.to_string())?;
        let mut gz = GzEncoder::new(file, Compression::default());
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = stdout
                .read(&mut buf)
                .await
                .map_err(|e| format!("Gagal membaca stream pg_dump: {}", e))?;
            if n == 0 {
                break;
            }
            gz.write_all(&buf[..n]).map_err(|e| e.to_string())?;
        }
        gz.finish().map_err(|e| e.to_string())?;

        let status_out = child.wait_with_output().await.map_err(|e| e.to_string())?;
        if !status_out.status.success() {
            let _ = std::fs::remove_file(&out_path);
            return Err(String::from_utf8_lossy(&status_out.stderr).trim().to_string());
        }

        let size_bytes = std::fs::metadata(&out_path).map(|m| m.len()).unwrap_or(0);
        Ok(PgBackupFile {
            name: filename,
            size_bytes,
            created: chrono::Utc::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        })
    }
}

pub fn is_psql_row_count_footer(line: &str) -> bool {
    let l = line.trim();
    l.starts_with('(') && (l.ends_with(" row)") || l.ends_with(" rows)"))
}

pub async fn pg_run_query(req: PgQueryRequest) -> Result<PgQueryResult, String> {
    let db_name = req.database.trim();
    if !is_valid_db_ident(db_name) {
        return Err("Nama database PostgreSQL tidak valid".to_string());
    }
    if req.sql.trim().is_empty() || req.sql.len() > 64 * 1024 {
        return Err("Query SQL wajib diisi (maks 64 KB)".to_string());
    }

    #[cfg(not(target_os = "linux"))]
    {
        Err("Eksekusi query PostgreSQL hanya tersedia di server Linux".to_string())
    }

    #[cfg(target_os = "linux")]
    {
        let start = std::time::Instant::now();
        let out = run_psql(db_name, &req.sql).await?;
        let duration_ms = start.elapsed().as_millis() as u64;
        let mut lines = out.lines();
        let columns: Vec<String> = lines
            .next()
            .map(|h| h.split('\t').map(|s| s.to_string()).collect())
            .unwrap_or_default();
        let mut rows = Vec::new();
        for l in lines {
            if is_psql_row_count_footer(l) {
                continue;
            }
            if !l.is_empty() {
                rows.push(l.split('\t').map(|s| s.to_string()).collect());
            }
        }
        Ok(PgQueryResult {
            columns,
            rows,
            duration_ms,
        })
    }
}

// =========================================================================
// PART 2: NATIVE LIGHTWEIGHT TCP RESP REDIS EXPLORER (0 external crates)
// =========================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RespValue {
    SimpleString(String),
    Error(String),
    Integer(i64),
    BulkString(String),
    Null,
    Array(Vec<RespValue>),
}

impl RespValue {
    pub fn as_text(&self) -> String {
        match self {
            RespValue::SimpleString(s) | RespValue::BulkString(s) => s.clone(),
            RespValue::Integer(n) => n.to_string(),
            RespValue::Error(e) => format!("ERR: {}", e),
            RespValue::Null => "(nil)".to_string(),
            RespValue::Array(items) => items
                .iter()
                .map(|i| i.as_text())
                .collect::<Vec<_>>()
                .join("\n"),
        }
    }
}

pub fn encode_resp_command(args: &[&str]) -> Vec<u8> {
    let mut out = format!("*{}\r\n", args.len()).into_bytes();
    for a in args {
        out.extend_from_slice(format!("${}\r\n", a.len()).as_bytes());
        out.extend_from_slice(a.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out
}

pub const MAX_RESP_BULK_BYTES: usize = 16 * 1024 * 1024; // 16 MB anti-OOM limit
pub const MAX_RESP_ARRAY_LEN: usize = 10_000;

#[cfg_attr(not(test), allow(dead_code))]
pub fn parse_resp_value(buf: &[u8]) -> Result<(RespValue, usize), String> {
    if buf.is_empty() {
        return Err("Buffer RESP kosong".to_string());
    }
    let find_crlf = |slice: &[u8]| -> Option<usize> {
        slice.windows(2).position(|w| w == b"\r\n")
    };

    match buf[0] {
        b'+' => {
            let end = find_crlf(&buf[1..]).ok_or("RESP SimpleString tidak lengkap")?;
            let s = String::from_utf8_lossy(&buf[1..1 + end]).to_string();
            Ok((RespValue::SimpleString(s), 1 + end + 2))
        }
        b'-' => {
            let end = find_crlf(&buf[1..]).ok_or("RESP Error tidak lengkap")?;
            let s = String::from_utf8_lossy(&buf[1..1 + end]).to_string();
            Ok((RespValue::Error(s), 1 + end + 2))
        }
        b':' => {
            let end = find_crlf(&buf[1..]).ok_or("RESP Integer tidak lengkap")?;
            let s = std::str::from_utf8(&buf[1..1 + end]).map_err(|e| e.to_string())?;
            let n: i64 = s.parse().map_err(|_| format!("RESP Integer tidak valid: {}", s))?;
            Ok((RespValue::Integer(n), 1 + end + 2))
        }
        b'$' => {
            let end = find_crlf(&buf[1..]).ok_or("RESP BulkString header tidak lengkap")?;
            let len_str = std::str::from_utf8(&buf[1..1 + end]).map_err(|e| e.to_string())?;
            let len: isize = len_str.parse().map_err(|_| "RESP BulkString len tidak valid")?;
            let data_start = 1 + end + 2;
            if len < 0 {
                return Ok((RespValue::Null, data_start));
            }
            let ulen = len as usize;
            if ulen > MAX_RESP_BULK_BYTES {
                return Err(format!("RESP BulkString terlalu besar ({} > 16 MB)", ulen));
            }
            if buf.len() < data_start + ulen + 2 {
                return Err("RESP BulkString payload tidak lengkap".to_string());
            }
            let s = String::from_utf8_lossy(&buf[data_start..data_start + ulen]).to_string();
            Ok((RespValue::BulkString(s), data_start + ulen + 2))
        }
        b'*' => {
            let end = find_crlf(&buf[1..]).ok_or("RESP Array header tidak lengkap")?;
            let count_str = std::str::from_utf8(&buf[1..1 + end]).map_err(|e| e.to_string())?;
            let count: isize = count_str.parse().map_err(|_| "RESP Array len tidak valid")?;
            let mut offset = 1 + end + 2;
            if count < 0 {
                return Ok((RespValue::Null, offset));
            }
            if (count as usize) > MAX_RESP_ARRAY_LEN {
                return Err(format!("RESP Array terlalu besar ({} > 10000)", count));
            }
            let mut items = Vec::with_capacity(count as usize);
            for _ in 0..count {
                let (v, consumed) = parse_resp_value(&buf[offset..])?;
                items.push(v);
                offset += consumed;
            }
            Ok((RespValue::Array(items), offset))
        }
        other => Err(format!("Prefix RESP tidak dikenali: 0x{:02x}", other)),
    }
}

const MAX_RESP_LINE_BYTES: usize = 64 * 1024;
const MAX_RESP_DEPTH: usize = 16;

async fn read_resp_from_stream<R: AsyncBufReadExt + AsyncReadExt + Unpin>(
    reader: &mut R,
) -> Result<RespValue, String> {
    read_resp_with_depth(reader, 0).await
}

async fn read_resp_with_depth<R: AsyncBufReadExt + AsyncReadExt + Unpin>(
    reader: &mut R,
    depth: usize,
) -> Result<RespValue, String> {
    if depth > MAX_RESP_DEPTH {
        return Err("Kedalaman array RESP melebihi batas aman".to_string());
    }
    let mut raw_line = Vec::new();
    let n = reader
        .take((MAX_RESP_LINE_BYTES + 1) as u64)
        .read_until(b'\n', &mut raw_line)
        .await
        .map_err(|e| e.to_string())?;
    if n == 0 {
        return Err("Koneksi Redis terputus".to_string());
    }
    if raw_line.len() > MAX_RESP_LINE_BYTES {
        return Err("Baris header RESP melebihi batas 64 KB".to_string());
    }
    let line = String::from_utf8_lossy(&raw_line);
    let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
    if trimmed.is_empty() {
        return Err("Respons Redis kosong".to_string());
    }
    let bytes = trimmed.as_bytes();
    match bytes[0] {
        b'+' => Ok(RespValue::SimpleString(trimmed[1..].to_string())),
        b'-' => Ok(RespValue::Error(trimmed[1..].to_string())),
        b':' => {
            let v: i64 = trimmed[1..].parse().map_err(|_| "RESP integer tidak valid")?;
            Ok(RespValue::Integer(v))
        }
        b'$' => {
            let len: isize = trimmed[1..].parse().map_err(|_| "RESP bulk len tidak valid")?;
            if len < 0 {
                return Ok(RespValue::Null);
            }
            if (len as usize) > MAX_RESP_BULK_BYTES {
                return Err(format!("RESP BulkString terlalu besar ({} > 16 MB)", len));
            }
            let mut buf = vec![0u8; len as usize + 2];
            reader.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
            buf.truncate(len as usize);
            Ok(RespValue::BulkString(String::from_utf8_lossy(&buf).to_string()))
        }
        b'*' => {
            let count: isize = trimmed[1..].parse().map_err(|_| "RESP array len tidak valid")?;
            if count < 0 {
                return Ok(RespValue::Null);
            }
            if (count as usize) > MAX_RESP_ARRAY_LEN {
                return Err(format!("RESP Array terlalu besar ({} > 10000)", count));
            }
            let mut items = Vec::with_capacity(count as usize);
            for _ in 0..count {
                let item = Box::pin(read_resp_with_depth(reader, depth + 1)).await?;
                items.push(item);
            }
            Ok(RespValue::Array(items))
        }
        _ => Err(format!("Respons Redis tidak dikenal: {}", trimmed)),
    }
}

struct RedisClient {
    reader: BufReader<tokio::net::tcp::OwnedReadHalf>,
    writer: tokio::net::tcp::OwnedWriteHalf,
}

impl RedisClient {
    async fn connect(port: u16, password: Option<&str>) -> Result<Self, String> {
        if port == 0 {
            return Err("Port Redis tidak valid".to_string());
        }
        let addr = format!("127.0.0.1:{}", port);
        let stream = tokio::time::timeout(Duration::from_secs(4), TcpStream::connect(&addr))
            .await
            .map_err(|_| format!("Timeout menghubungkan ke Redis {}", addr))?
            .map_err(|e| format!("Gagal terhubung ke Redis {}: {}", addr, e))?;
        let (rh, wh) = stream.into_split();
        let mut client = Self {
            reader: BufReader::new(rh),
            writer: wh,
        };

        let auto_pass = password
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty())
            .or_else(read_local_redis_requirepass);

        if let Some(pw) = auto_pass {
            let res = client.cmd(&["AUTH", &pw]).await?;
            if let RespValue::Error(e) = res {
                return Err(format!("Redis AUTH gagal: {}", e));
            }
        }
        Ok(client)
    }

    async fn cmd(&mut self, args: &[&str]) -> Result<RespValue, String> {
        let encoded = encode_resp_command(args);
        self.writer
            .write_all(&encoded)
            .await
            .map_err(|e| format!("Gagal kirim perintah Redis: {}", e))?;
        let resp = tokio::time::timeout(Duration::from_secs(5), read_resp_from_stream(&mut self.reader))
            .await
            .map_err(|_| "Timeout membaca respons Redis".to_string())??;
        if let RespValue::Error(e) = resp {
            return Err(format!("Redis error: {}", e));
        }
        Ok(resp)
    }
}

fn read_local_redis_requirepass() -> Option<String> {
    for conf_path in ["/etc/redis/redis.conf", "/www/server/redis/redis.conf"] {
        let Ok(content) = std::fs::read_to_string(conf_path) else {
            continue;
        };
        for line in content.lines() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("requirepass ") {
                let pw = rest.trim().trim_matches('"').trim_matches('\'');
                if !pw.is_empty() {
                    return Some(pw.to_string());
                }
            }
        }
    }
    None
}

#[derive(Debug, Clone, Serialize)]
pub struct RedisOverview {
    pub connected: bool,
    pub port: u16,
    pub version: String,
    pub used_memory_human: String,
    pub connected_clients: u64,
    pub uptime_secs: u64,
    pub db_size: i64,
    pub keyspace: Vec<String>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RedisKeyItem {
    pub key: String,
    pub key_type: String,
    pub ttl: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RedisKeyValue {
    pub key: String,
    pub key_type: String,
    pub ttl: i64,
    pub value: serde_json::Value,
}

pub async fn redis_overview(port: u16, password: Option<&str>) -> RedisOverview {
    let mut client = match RedisClient::connect(port, password).await {
        Ok(c) => c,
        Err(e) => {
            return RedisOverview {
                connected: false,
                port,
                version: String::new(),
                used_memory_human: String::new(),
                connected_clients: 0,
                uptime_secs: 0,
                db_size: 0,
                keyspace: vec![],
                message: Some(e),
            };
        }
    };

    let info_srv = client.cmd(&["INFO", "server"]).await.map(|v| v.as_text()).unwrap_or_default();
    let info_mem = client.cmd(&["INFO", "memory"]).await.map(|v| v.as_text()).unwrap_or_default();
    let info_cli = client.cmd(&["INFO", "clients"]).await.map(|v| v.as_text()).unwrap_or_default();
    let info_ks = client.cmd(&["INFO", "keyspace"]).await.map(|v| v.as_text()).unwrap_or_default();
    let db_size = match client.cmd(&["DBSIZE"]).await {
        Ok(RespValue::Integer(n)) => n,
        _ => 0,
    };

    let extract = |txt: &str, k: &str| -> String {
        txt.lines()
            .find_map(|l| l.strip_prefix(&format!("{}:", k)).map(|v| v.trim().to_string()))
            .unwrap_or_default()
    };

    let keyspace: Vec<String> = info_ks
        .lines()
        .filter(|l| l.starts_with("db"))
        .map(|l| l.trim().to_string())
        .collect();

    RedisOverview {
        connected: true,
        port,
        version: extract(&info_srv, "redis_version"),
        used_memory_human: extract(&info_mem, "used_memory_human"),
        connected_clients: extract(&info_cli, "connected_clients").parse().unwrap_or(0),
        uptime_secs: extract(&info_srv, "uptime_in_seconds").parse().unwrap_or(0),
        db_size,
        keyspace,
        message: None,
    }
}

pub async fn redis_scan_keys(
    port: u16,
    password: Option<&str>,
    db_index: u8,
    pattern: &str,
    count: usize,
) -> Result<Vec<RedisKeyItem>, String> {
    let mut client = RedisClient::connect(port, password).await?;
    let db_str = db_index.min(15).to_string();
    client.cmd(&["SELECT", &db_str]).await?;
    let pat = if pattern.trim().is_empty() { "*" } else { pattern.trim() };
    let max_results = count.clamp(1, 100);

    // Loop SCAN cursor until cursor == "0", max_results collected, or 50 iterations (BUG-05)
    let mut cursor = "0".to_string();
    let mut raw_key_names: Vec<String> = Vec::new();
    let mut seen = std::collections::HashSet::new();

    for _iter in 0..50 {
        let res = client
            .cmd(&["SCAN", &cursor, "MATCH", pat, "COUNT", "200"])
            .await?;
        let RespValue::Array(arr) = res else {
            break;
        };
        let next_cursor = arr.first().map(|v| v.as_text()).unwrap_or_else(|| "0".to_string());
        if let Some(RespValue::Array(batch)) = arr.get(1) {
            for k in batch {
                let name = k.as_text();
                if seen.insert(name.clone()) {
                    raw_key_names.push(name);
                    if raw_key_names.len() >= max_results {
                        break;
                    }
                }
            }
        }
        cursor = next_cursor;
        if cursor == "0" || raw_key_names.len() >= max_results {
            break;
        }
    }

    let mut keys = Vec::with_capacity(raw_key_names.len());
    for key_name in raw_key_names {
        let kt = client
            .cmd(&["TYPE", &key_name])
            .await
            .map(|v| v.as_text())
            .unwrap_or_else(|_| "unknown".to_string());
        let ttl = match client.cmd(&["TTL", &key_name]).await {
            Ok(RespValue::Integer(t)) => t,
            _ => -1,
        };
        keys.push(RedisKeyItem {
            key: key_name,
            key_type: kt,
            ttl,
        });
    }
    keys.sort_by(|a, b| a.key.cmp(&b.key));
    Ok(keys)
}

pub async fn redis_get_key(
    port: u16,
    password: Option<&str>,
    db_index: u8,
    key: &str,
) -> Result<RedisKeyValue, String> {
    let mut client = RedisClient::connect(port, password).await?;
    let db_str = db_index.min(15).to_string();
    client.cmd(&["SELECT", &db_str]).await?;
    let kt = client.cmd(&["TYPE", key]).await?.as_text();
    let ttl = match client.cmd(&["TTL", key]).await {
        Ok(RespValue::Integer(t)) => t,
        _ => -1,
    };

    let value = match kt.as_str() {
        "string" => serde_json::Value::String(client.cmd(&["GET", key]).await?.as_text()),
        "list" => {
            let v = client.cmd(&["LRANGE", key, "0", "50"]).await?;
            match v {
                RespValue::Array(arr) => serde_json::json!(arr.iter().map(|i| i.as_text()).collect::<Vec<_>>()),
                _ => serde_json::json!([]),
            }
        }
        "set" => {
            let v = client.cmd(&["SMEMBERS", key]).await?;
            match v {
                RespValue::Array(arr) => serde_json::json!(arr.iter().map(|i| i.as_text()).collect::<Vec<_>>()),
                _ => serde_json::json!([]),
            }
        }
        "hash" => {
            let v = client.cmd(&["HGETALL", key]).await?;
            let mut map = serde_json::Map::new();
            if let RespValue::Array(arr) = v {
                for pair in arr.chunks(2) {
                    if pair.len() == 2 {
                        map.insert(pair[0].as_text(), serde_json::Value::String(pair[1].as_text()));
                    }
                }
            }
            serde_json::Value::Object(map)
        }
        "zset" => {
            let v = client.cmd(&["ZRANGE", key, "0", "50", "WITHSCORES"]).await?;
            let mut list = Vec::new();
            if let RespValue::Array(arr) = v {
                for pair in arr.chunks(2) {
                    if pair.len() == 2 {
                        list.push(serde_json::json!({ "member": pair[0].as_text(), "score": pair[1].as_text() }));
                    }
                }
            }
            serde_json::Value::Array(list)
        }
        "none" => return Err(format!("Key '{}' tidak ditemukan", key)),
        _ => serde_json::Value::String(format!("(tipe '{}' tidak didukung untuk preview)", kt)),
    };

    Ok(RedisKeyValue {
        key: key.to_string(),
        key_type: kt,
        ttl,
        value,
    })
}

pub async fn redis_delete_key(
    port: u16,
    password: Option<&str>,
    db_index: u8,
    key: &str,
) -> Result<i64, String> {
    let mut client = RedisClient::connect(port, password).await?;
    let db_str = db_index.min(15).to_string();
    client.cmd(&["SELECT", &db_str]).await?;
    match client.cmd(&["DEL", key]).await? {
        RespValue::Integer(n) => Ok(n),
        _ => Ok(0),
    }
}

pub async fn redis_flush_db(port: u16, password: Option<&str>, db_index: u8) -> Result<String, String> {
    let mut client = RedisClient::connect(port, password).await?;
    let db_str = db_index.min(15).to_string();
    client.cmd(&["SELECT", &db_str]).await?;
    client.cmd(&["FLUSHDB"]).await?;
    Ok(format!("Redis DB {} (port {}) berhasil dikosongkan (FLUSHDB).", db_index.min(15), port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resp_encoder_and_decoder() {
        let cmd = encode_resp_command(&["SET", "mykey", "hello"]);
        assert_eq!(cmd, b"*3\r\n$3\r\nSET\r\n$5\r\nmykey\r\n$5\r\nhello\r\n");

        assert_eq!(parse_resp_value(b"+OK\r\n").unwrap().0, RespValue::SimpleString("OK".into()));
        assert_eq!(parse_resp_value(b":42\r\n").unwrap().0, RespValue::Integer(42));
        assert_eq!(parse_resp_value(b"$-1\r\n").unwrap().0, RespValue::Null);
        assert_eq!(parse_resp_value(b"$5\r\nworld\r\n").unwrap().0, RespValue::BulkString("world".into()));
        assert_eq!(
            parse_resp_value(b"*2\r\n$3\r\nfoo\r\n:7\r\n").unwrap().0,
            RespValue::Array(vec![RespValue::BulkString("foo".into()), RespValue::Integer(7)])
        );

        // Anti-OOM guards (> 16 MB bulk string & > 10000 array items)
        assert!(parse_resp_value(b"$16777217\r\n").is_err());
        assert!(parse_resp_value(b"*10001\r\n").is_err());
    }

    #[test]
    fn test_pg_protected_databases() {
        assert!(is_protected_pg_db("postgres"));
        assert!(is_protected_pg_db("template0"));
        assert!(is_protected_pg_db("template1"));
        assert!(!is_protected_pg_db("app_prod"));
    }

    #[test]
    fn test_pg_password_dollar_quote_rejected() {
        assert!(validate_pg_password("StrongPass123!").is_ok());
        assert!(validate_pg_password("Pass$$2026").is_err());
        assert!(validate_pg_password("x$$; DROP DATABASE prod; --").is_err());
        assert!(validate_pg_password("short").is_err());
    }

    #[test]
    fn test_psql_row_count_footer_precedence() {
        assert!(is_psql_row_count_footer("(1 row)"));
        assert!(is_psql_row_count_footer("(42 rows)"));
        assert!(!is_psql_row_count_footer("user data ending with rows)"));
        assert!(!is_psql_row_count_footer("regular_col\tvalue"));
    }
}
