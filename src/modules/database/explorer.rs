use super::{
    detect_mysql_bin, detect_mysqldump_bin, is_system_schema, is_valid_db_ident, mysql_base_args,
    sql_escape_val, BrowseResult, ColumnInfo, DeleteRowRequest, IndexInfo, QueryResult,
    RowMutationRequest, TableInfo, TableStructure,
};
use flate2::read::GzDecoder;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::time::Instant;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

pub async fn list_tables(db_name: &str) -> Result<Vec<TableInfo>, String> {
    if !is_valid_db_ident(db_name) || is_system_schema(db_name) {
        return Err("Nama database tidak valid atau schema sistem dilindungi".to_string());
    }
    let mysql_bin = detect_mysql_bin().ok_or_else(|| "Binary mysql tidak ditemukan".to_string())?;
    let sql = format!(
        "SELECT TABLE_NAME, COALESCE(ENGINE,'-'), COALESCE(TABLE_ROWS,0), \
         COALESCE(DATA_LENGTH + INDEX_LENGTH, 0), COALESCE(TABLE_COLLATION,'-') \
         FROM information_schema.TABLES WHERE TABLE_SCHEMA = '{}' ORDER BY TABLE_NAME;",
        db_name
    );
    let mut args = mysql_base_args();
    args.extend(["-N".to_string(), "-B".to_string(), "-e".to_string(), sql]);
    let out = Command::new(&mysql_bin).args(&args).output().await.map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    let mut list = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() >= 5 {
            list.push(TableInfo {
                name: cols[0].to_string(),
                engine: cols[1].to_string(),
                rows: cols[2].parse().unwrap_or(0),
                size_bytes: cols[3].parse().unwrap_or(0),
                collation: cols[4].to_string(),
            });
        }
    }
    Ok(list)
}

pub async fn get_table_structure(db_name: &str, table: &str) -> Result<TableStructure, String> {
    if !is_valid_db_ident(db_name) || is_system_schema(db_name) || !is_valid_db_ident(table) {
        return Err("Nama database/tabel tidak valid".to_string());
    }
    let mysql_bin = detect_mysql_bin().ok_or_else(|| "Binary mysql tidak ditemukan".to_string())?;

    // Columns
    let mut args = mysql_base_args();
    args.extend(["-N".to_string(), "-B".to_string(), db_name.to_string(), "-e".to_string(), format!("SHOW COLUMNS FROM `{}`;", table)]);
    let col_out = Command::new(&mysql_bin).args(&args).output().await.map_err(|e| e.to_string())?;
    if !col_out.status.success() {
        return Err(String::from_utf8_lossy(&col_out.stderr).trim().to_string());
    }
    let mut columns = Vec::new();
    for line in String::from_utf8_lossy(&col_out.stdout).lines() {
        let p: Vec<&str> = line.split('\t').collect();
        if p.len() >= 6 {
            columns.push(ColumnInfo {
                field: p[0].to_string(),
                col_type: p[1].to_string(),
                nullable: p[2].to_string(),
                key: p[3].to_string(),
                default_val: p[4].to_string(),
                extra: p[5].to_string(),
            });
        }
    }

    // Indexes
    let mut idx_args = mysql_base_args();
    idx_args.extend(["-N".to_string(), "-B".to_string(), db_name.to_string(), "-e".to_string(), format!("SHOW INDEX FROM `{}`;", table)]);
    let idx_out = Command::new(&mysql_bin).args(&idx_args).output().await.ok();
    let mut indexes = Vec::new();
    if let Some(res) = idx_out {
        if res.status.success() {
            for line in String::from_utf8_lossy(&res.stdout).lines() {
                let p: Vec<&str> = line.split('\t').collect();
                if p.len() >= 11 {
                    indexes.push(IndexInfo {
                        non_unique: p[1].to_string(),
                        key_name: p[2].to_string(),
                        column_name: p[4].to_string(),
                        index_type: p[10].to_string(),
                    });
                }
            }
        }
    }

    // Create DDL
    let mut ddl_args = mysql_base_args();
    ddl_args.extend(["-N".to_string(), "-B".to_string(), db_name.to_string(), "-e".to_string(), format!("SHOW CREATE TABLE `{}`;", table)]);
    let create_sql = Command::new(&mysql_bin)
        .args(&ddl_args)
        .output()
        .await
        .ok()
        .filter(|o| o.status.success())
        .map(|o| {
            let s = String::from_utf8_lossy(&o.stdout);
            s.split_once('\t')
                .map(|(_, ddl)| ddl.replace("\\n", "\n"))
                .unwrap_or_default()
        })
        .unwrap_or_default();

    Ok(TableStructure {
        columns,
        indexes,
        create_sql,
    })
}

pub async fn browse_table(
    db_name: &str,
    table: &str,
    page: usize,
    limit: usize,
    sort_col: Option<&str>,
    sort_dir: Option<&str>,
    search: Option<&str>,
) -> Result<BrowseResult, String> {
    if !is_valid_db_ident(db_name) || !is_valid_db_ident(table) {
        return Err("Nama database/tabel tidak valid".to_string());
    }
    let mysql_bin = detect_mysql_bin().ok_or_else(|| "Binary mysql tidak ditemukan".to_string())?;
    let structure = get_table_structure(db_name, table).await?;
    let pri_cols: Vec<&str> = structure
        .columns
        .iter()
        .filter(|c| c.key == "PRI")
        .map(|c| c.field.as_str())
        .collect();
    let primary_key = if pri_cols.len() == 1 {
        Some(pri_cols[0].to_string())
    } else {
        None
    };

    let per_page = limit.clamp(10, 200);
    let page_num = page.max(1);
    let offset = (page_num - 1) * per_page;

    let where_clause = match search.map(str::trim).filter(|s| !s.is_empty()) {
        Some(q) if !structure.columns.is_empty() => {
            let escaped = sql_escape_val(&format!("%{}%", q));
            let conds: Vec<String> = structure
                .columns
                .iter()
                .take(12)
                .map(|c| format!("CAST(`{}` AS CHAR) LIKE {}", c.field, escaped))
                .collect();
            format!(" WHERE {}", conds.join(" OR "))
        }
        _ => String::new(),
    };

    let order_clause = match sort_col.filter(|c| is_valid_db_ident(c)) {
        Some(col) => {
            let dir = if sort_dir.map(|d| d.eq_ignore_ascii_case("DESC")).unwrap_or(false) {
                "DESC"
            } else {
                "ASC"
            };
            format!(" ORDER BY `{}` {}", col, dir)
        }
        None => String::new(),
    };

    // Total count
    let mut cnt_args = mysql_base_args();
    cnt_args.extend([
        "-N".to_string(),
        "-B".to_string(),
        db_name.to_string(),
        "-e".to_string(),
        format!("SELECT COUNT(*) FROM `{}`{};", table, where_clause),
    ]);
    let total_rows = Command::new(&mysql_bin)
        .args(&cnt_args)
        .output()
        .await
        .ok()
        .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<u64>().ok())
        .unwrap_or(0);

    // Fetch page
    let sql = format!(
        "SELECT * FROM `{}`{}{} LIMIT {} OFFSET {};",
        table, where_clause, order_clause, per_page, offset
    );
    let qres = run_sql_query(db_name, &sql).await?;
    let columns = if qres.columns.is_empty() {
        structure.columns.into_iter().map(|c| c.field).collect()
    } else {
        qres.columns
    };

    Ok(BrowseResult {
        columns,
        primary_key,
        rows: qres.rows,
        total_rows,
        page: page_num,
        limit: per_page,
    })
}

pub async fn insert_row(req: RowMutationRequest) -> Result<String, String> {
    if !is_valid_db_ident(&req.db) || !is_valid_db_ident(&req.table) {
        return Err("Nama database/tabel tidak valid".to_string());
    }
    if req.values.is_empty() {
        return Err("Data baris kosong".to_string());
    }
    let mut cols = Vec::new();
    let mut vals = Vec::new();
    for (k, v) in &req.values {
        if !is_valid_db_ident(k) {
            return Err(format!("Nama kolom tidak valid: {}", k));
        }
        cols.push(format!("`{}`", k));
        match v {
            Some(s) => vals.push(sql_escape_val(s)),
            None => vals.push("NULL".to_string()),
        }
    }
    let sql = format!(
        "INSERT INTO `{}` ({}) VALUES ({});",
        req.table,
        cols.join(", "),
        vals.join(", ")
    );
    run_sql_query(&req.db, &sql).await?;
    Ok("Baris baru berhasil ditambahkan.".to_string())
}

pub async fn update_row(req: RowMutationRequest) -> Result<String, String> {
    if !is_valid_db_ident(&req.db) || !is_valid_db_ident(&req.table) {
        return Err("Nama database/tabel tidak valid".to_string());
    }
    let pk_col = req.pk_col.as_deref().ok_or("Primary key kolom wajib ada untuk edit")?;
    let pk_val = req.pk_val.as_deref().ok_or("Nilai primary key wajib ada")?;
    if !is_valid_db_ident(pk_col) {
        return Err("Nama primary key tidak valid".to_string());
    }
    let mut sets = Vec::new();
    for (k, v) in &req.values {
        if !is_valid_db_ident(k) {
            return Err(format!("Nama kolom tidak valid: {}", k));
        }
        match v {
            Some(s) => sets.push(format!("`{}` = {}", k, sql_escape_val(s))),
            None => sets.push(format!("`{}` = NULL", k)),
        }
    }
    if sets.is_empty() {
        return Err("Tidak ada kolom yang diubah".to_string());
    }
    let sql = format!(
        "UPDATE `{}` SET {} WHERE `{}` = {} LIMIT 1;",
        req.table,
        sets.join(", "),
        pk_col,
        sql_escape_val(pk_val)
    );
    run_sql_query(&req.db, &sql).await?;
    Ok("Baris berhasil diperbarui.".to_string())
}

pub async fn delete_row(req: DeleteRowRequest) -> Result<String, String> {
    if !is_valid_db_ident(&req.db) || !is_valid_db_ident(&req.table) || !is_valid_db_ident(&req.pk_col) {
        return Err("Identifier database/tabel/PK tidak valid".to_string());
    }
    let sql = format!(
        "DELETE FROM `{}` WHERE `{}` = {} LIMIT 1;",
        req.table,
        req.pk_col,
        sql_escape_val(&req.pk_val)
    );
    run_sql_query(&req.db, &sql).await?;
    Ok("Baris berhasil dihapus.".to_string())
}


pub async fn export_table_sql(db_name: &str, table: &str) -> Result<Vec<u8>, String> {
    if !is_valid_db_ident(db_name) || !is_valid_db_ident(table) {
        return Err("Nama database/tabel tidak valid".to_string());
    }
    let dump_bin = detect_mysqldump_bin().ok_or_else(|| "Binary mysqldump tidak ditemukan".to_string())?;
    let mut args = mysql_base_args();
    args.extend(["--single-transaction".to_string(), db_name.to_string(), table.to_string()]);
    let out = Command::new(&dump_bin)
        .args(&args)
        .output()
        .await
        .map_err(|e| format!("Gagal mysqldump: {}", e))?;
    if out.status.success() {
        Ok(out.stdout)
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

pub async fn import_sql_file(db_name: &str, filename: &str, file_path: &Path) -> Result<String, String> {
    const MAX_SQL_IMPORT_BYTES: u64 = 128 * 1024 * 1024;
    if !is_valid_db_ident(db_name) || is_system_schema(db_name) {
        return Err("Nama database target tidak valid atau schema sistem dilindungi".to_string());
    }
    let mysql_bin = detect_mysql_bin().ok_or_else(|| "Binary mysql tidak ditemukan".to_string())?;
    let is_gz = filename.to_lowercase().ends_with(".gz");

    let mut args = mysql_base_args();
    args.push(db_name.to_string());
    let mut child = Command::new(&mysql_bin)
        .args(&args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("Gagal menjalankan mysql import: {}", e))?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| "Gagal membuka stdin mysql".to_string())?;

    if is_gz {
        let path_owned = file_path.to_path_buf();
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<Vec<u8>, String>>(8);
        let decomp_handle = tokio::task::spawn_blocking(move || {
            let f = match fs::File::open(&path_owned) {
                Ok(f) => f,
                Err(e) => {
                    let _ = tx.blocking_send(Err(format!("Gagal membuka file .gz: {}", e)));
                    return;
                }
            };
            let mut decoder = GzDecoder::new(f).take(MAX_SQL_IMPORT_BYTES + 1);
            let mut total: u64 = 0;
            let mut buf = [0u8; 64 * 1024];
            loop {
                match decoder.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        total += n as u64;
                        if total > MAX_SQL_IMPORT_BYTES {
                            let _ = tx.blocking_send(Err(
                                "Ukuran SQL hasil dekompresi melebihi batas aman 128 MB".to_string(),
                            ));
                            return;
                        }
                        if tx.blocking_send(Ok(buf[..n].to_vec())).is_err() {
                            return;
                        }
                    }
                    Err(e) => {
                        let _ = tx.blocking_send(Err(format!("Gagal dekompresi .gz: {}", e)));
                        return;
                    }
                }
            }
        });

        let mut stream_err: Option<String> = None;
        while let Some(chunk_res) = rx.recv().await {
            match chunk_res {
                Ok(chunk) => {
                    if let Err(e) = stdin.write_all(&chunk).await {
                        stream_err = Some(format!("Gagal menulis stream SQL: {}", e));
                        break;
                    }
                }
                Err(e) => {
                    stream_err = Some(e);
                    break;
                }
            }
        }
        drop(stdin);
        let _ = decomp_handle.await;
        if let Some(e) = stream_err {
            let _ = child.kill().await;
            return Err(e);
        }
    } else {
        use tokio::io::AsyncReadExt;
        let mut f = tokio::fs::File::open(file_path)
            .await
            .map_err(|e| format!("Gagal membuka file SQL: {}", e))?;
        let mut total: u64 = 0;
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = f
                .read(&mut buf)
                .await
                .map_err(|e| format!("Gagal membaca file SQL: {}", e))?;
            if n == 0 {
                break;
            }
            total += n as u64;
            if total > MAX_SQL_IMPORT_BYTES {
                drop(stdin);
                let _ = child.kill().await;
                return Err("Ukuran file SQL melebihi batas aman 128 MB".to_string());
            }
            stdin
                .write_all(&buf[..n])
                .await
                .map_err(|e| format!("Gagal menulis stream SQL: {}", e))?;
        }
        drop(stdin);
    }

    let out = child.wait_with_output().await.map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(format!("File '{}' berhasil diimpor ke database '{}'.", filename, db_name))
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}


fn unescape_mysql_field(raw: &str) -> String {
    if !raw.contains('\\') {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('0') => out.push('\0'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

pub async fn run_sql_query(db_name: &str, sql: &str) -> Result<QueryResult, String> {
    if !is_valid_db_ident(db_name) {
        return Err("Nama database tidak valid".to_string());
    }
    let clean_sql = sql.trim();
    if clean_sql.is_empty() || clean_sql.len() > 32768 {
        return Err("Query SQL kosong atau melebihi 32 KB".to_string());
    }
    let mysql_bin = detect_mysql_bin().ok_or_else(|| "Binary mysql/MariaDB tidak ditemukan".to_string())?;
    let start = Instant::now();

    let mut args = mysql_base_args();
    args.extend(["-B".to_string(), db_name.to_string(), "-e".to_string(), clean_sql.to_string()]);
    let out = Command::new(&mysql_bin)
        .args(&args)
        .output()
        .await
        .map_err(|e| format!("Gagal menjalankan query: {}", e))?;

    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }

    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut lines = stdout.lines();
    let Some(header) = lines.next() else {
        return Ok(QueryResult {
            columns: vec![],
            rows: vec![],
            row_count: 0,
            duration_ms: start.elapsed().as_millis(),
        });
    };
    let columns: Vec<String> = header.split('\t').map(|s| s.to_string()).collect();
    let mut rows = Vec::new();
    for line in lines.take(250) {
        rows.push(line.split('\t').map(unescape_mysql_field).collect());
    }
    let row_count = rows.len();
    Ok(QueryResult {
        columns,
        rows,
        row_count,
        duration_ms: start.elapsed().as_millis(),
    })
}

