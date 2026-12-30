use super::{
    detect_mysql_bin, is_safe_col_type, is_system_schema, is_valid_db_ident, is_valid_db_password,
    is_valid_host, mysql_base_args, run_mysql_stdin, run_sql_query, save_db_credential,
    sql_escape_val, AddColumnRequest, CreateDbRequest, CreateTableRequest, DropColumnRequest,
    IndexActionRequest, QueryResult, TableOpRequest,
};
use crate::db::Database;
use rusqlite::params;
use tokio::process::Command;

pub async fn create_database(
    db: &Database,
    jwt_secret: &str,
    req: CreateDbRequest,
) -> Result<String, String> {
    if !is_valid_db_ident(&req.name) || is_system_schema(&req.name) || !is_valid_db_ident(&req.username) {
        return Err("Nama database & username tidak valid atau merupakan schema sistem".to_string());
    }
    if !is_valid_host(&req.host) {
        return Err("Host akses tidak valid (gunakan 127.0.0.1, localhost, IP, atau %)".to_string());
    }
    if !is_valid_db_password(&req.password, 8) {
        return Err("Password minimal 8 karakter dan tanpa kutip tunggal, backslash, atau newline".to_string());
    }
    let mysql_bin = detect_mysql_bin().ok_or_else(|| "Binary mysql/MariaDB tidak ditemukan".to_string())?;
    let host = req.host.trim();

    let sql = format!(
        "CREATE DATABASE IF NOT EXISTS `{db}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;\n\
         CREATE USER IF NOT EXISTS '{user}'@'{host}' IDENTIFIED BY '{pass}';\n\
         ALTER USER '{user}'@'{host}' IDENTIFIED BY '{pass}';\n\
         GRANT ALL PRIVILEGES ON `{db}`.* TO '{user}'@'{host}';\n\
         FLUSH PRIVILEGES;\n",
        db = req.name,
        user = req.username,
        host = host,
        pass = req.password,
    );

    run_mysql_stdin(&mysql_bin, None, &sql).await?;
    let _ = save_db_credential(db, jwt_secret, &req.name, &req.username, &req.password, host);
    Ok(format!(
        "Database '{}' & user '{}'@'{}' berhasil dibuat & disimpan ke vault.",
        req.name, req.username, host
    ))
}


pub async fn drop_database(db: &Database, db_name: &str) -> Result<String, String> {
    if !is_valid_db_ident(db_name) || is_system_schema(db_name) {
        return Err("Nama database tidak valid atau schema sistem dilindungi".to_string());
    }
    let mysql_bin = detect_mysql_bin().ok_or_else(|| "Binary mysql tidak ditemukan".to_string())?;
    let mut args = mysql_base_args();
    args.extend(["-e".to_string(), format!("DROP DATABASE `{}`;", db_name)]);
    let out = Command::new(&mysql_bin)
        .args(&args)
        .output()
        .await
        .map_err(|e| format!("Gagal drop database: {}", e))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    let _ = db.with_conn(|c| {
        let _ = c.execute("DELETE FROM db_credentials WHERE db_name = ?1", params![db_name]);
        Ok(())
    });
    Ok(format!("Database '{}' berhasil dihapus.", db_name))
}

// --- Built-in phpMyAdmin Explorer Functions ---


pub async fn create_table(req: CreateTableRequest) -> Result<String, String> {
    if !is_valid_db_ident(&req.db) || !is_valid_db_ident(&req.table) {
        return Err("Nama database/tabel tidak valid".to_string());
    }
    if req.columns.is_empty() {
        return Err("Minimal 1 kolom wajib diisi".to_string());
    }
    let mut defs = Vec::new();
    let mut pks = Vec::new();
    for c in &req.columns {
        if !is_valid_db_ident(&c.name) || !is_safe_col_type(&c.col_type) {
            return Err(format!("Definisi kolom '{}' tidak valid", c.name));
        }
        let null_sql = if c.nullable { "NULL" } else { "NOT NULL" };
        let ai_sql = if c.auto_increment { " AUTO_INCREMENT" } else { "" };
        defs.push(format!("`{}` {} {}{}", c.name, c.col_type.trim(), null_sql, ai_sql));
        if c.primary {
            pks.push(format!("`{}`", c.name));
        }
    }
    if !pks.is_empty() {
        defs.push(format!("PRIMARY KEY ({})", pks.join(", ")));
    }
    let sql = format!(
        "CREATE TABLE `{}` ({}) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;",
        req.table,
        defs.join(", ")
    );
    run_sql_query(&req.db, &sql).await?;
    Ok(format!("Tabel '{}' berhasil dibuat.", req.table))
}

pub async fn add_column(req: AddColumnRequest) -> Result<String, String> {
    if !is_valid_db_ident(&req.db) || !is_valid_db_ident(&req.table) || !is_valid_db_ident(&req.name) {
        return Err("Identifier tidak valid".to_string());
    }
    if !is_safe_col_type(&req.col_type) {
        return Err("Tipe kolom tidak valid".to_string());
    }
    let null_sql = if req.nullable { "NULL" } else { "NOT NULL" };
    let def_sql = if !req.default_val.trim().is_empty() {
        format!(" DEFAULT {}", sql_escape_val(req.default_val.trim()))
    } else {
        String::new()
    };
    let sql = format!(
        "ALTER TABLE `{}` ADD COLUMN `{}` {} {}{};",
        req.table,
        req.name,
        req.col_type.trim(),
        null_sql,
        def_sql
    );
    run_sql_query(&req.db, &sql).await?;
    Ok(format!("Kolom '{}' ditambahkan ke '{}'.", req.name, req.table))
}

pub async fn drop_column(req: DropColumnRequest) -> Result<String, String> {
    if !is_valid_db_ident(&req.db) || !is_valid_db_ident(&req.table) || !is_valid_db_ident(&req.column) {
        return Err("Identifier tidak valid".to_string());
    }
    let sql = format!("ALTER TABLE `{}` DROP COLUMN `{}`;", req.table, req.column);
    run_sql_query(&req.db, &sql).await?;
    Ok(format!("Kolom '{}' dihapus.", req.column))
}

pub async fn add_index(req: IndexActionRequest) -> Result<String, String> {
    if !is_valid_db_ident(&req.db) || !is_valid_db_ident(&req.table) || !is_valid_db_ident(&req.index_name) || !is_valid_db_ident(&req.column) {
        return Err("Identifier index tidak valid".to_string());
    }
    let kind = if req.unique { "UNIQUE INDEX" } else { "INDEX" };
    let sql = format!(
        "ALTER TABLE `{}` ADD {} `{}` (`{}`);",
        req.table, kind, req.index_name, req.column
    );
    run_sql_query(&req.db, &sql).await?;
    Ok(format!("Index '{}' ditambahkan.", req.index_name))
}

pub async fn drop_index(req: IndexActionRequest) -> Result<String, String> {
    if !is_valid_db_ident(&req.db) || !is_valid_db_ident(&req.table) || !is_valid_db_ident(&req.index_name) {
        return Err("Identifier index tidak valid".to_string());
    }
    let sql = format!("ALTER TABLE `{}` DROP INDEX `{}`;", req.table, req.index_name);
    run_sql_query(&req.db, &sql).await?;
    Ok(format!("Index '{}' dihapus.", req.index_name))
}

pub async fn table_operation(req: TableOpRequest) -> Result<String, String> {
    if !is_valid_db_ident(&req.db) || !is_valid_db_ident(&req.table) {
        return Err("Nama database/tabel tidak valid".to_string());
    }
    let sql = match req.op.as_str() {
        "truncate" => format!("TRUNCATE TABLE `{}`;", req.table),
        "optimize" => format!("OPTIMIZE TABLE `{}`;", req.table),
        "drop" => format!("DROP TABLE `{}`;", req.table),
        "rename" => {
            if !is_valid_db_ident(&req.new_name) {
                return Err("Nama tabel baru tidak valid".to_string());
            }
            format!("RENAME TABLE `{}` TO `{}`;", req.table, req.new_name)
        }
        _ => return Err("Operasi tabel tidak valid".to_string()),
    };
    run_sql_query(&req.db, &sql).await?;
    Ok(format!("Operasi '{}' pada tabel '{}' berhasil.", req.op, req.table))
}


pub async fn get_processlist() -> Result<QueryResult, String> {
    run_sql_query("information_schema", "SHOW FULL PROCESSLIST;").await
}

pub async fn kill_query(id: u64) -> Result<String, String> {
    run_sql_query("information_schema", &format!("KILL {};", id)).await?;
    Ok(format!("Query ID {} dihentikan.", id))
}

// --- Backup & Query Runner ---

