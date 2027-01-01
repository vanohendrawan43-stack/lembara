use crate::db::Database;
use chrono::Utc;
use rusqlite::params;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize)]
pub struct SftpAccount {
    pub id: i64,
    pub username: String,
    pub root_dir: String,
    pub readonly: bool,
    pub created_at: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateSftpRequest {
    pub username: String,
    pub password: String,
    pub root_dir: String,
    #[serde(default)]
    pub readonly: bool,
}

#[derive(Debug, Deserialize)]
pub struct UpdateSftpPasswordRequest {
    pub password: String,
}

const RESERVED_USERS: &[&str] = &[
    "root", "admin", "www-data", "ubuntu", "debian", "armbian", "nginx", "mysql", "mariadb",
    "redis", "postgres", "sshd", "nobody", "daemon", "bin", "sys", "sync", "www", "lembara",
];

pub fn validate_sftp_username(raw: &str) -> Result<String, String> {
    let u = raw.trim().to_ascii_lowercase();
    if u.len() < 3 || u.len() > 29 {
        return Err("Username SFTP harus 3..29 karakter".to_string());
    }
    if RESERVED_USERS.contains(&u.as_str()) {
        return Err(format!("Username sistem '{}' tidak boleh digunakan untuk SFTP", u));
    }
    let first_ok = u.chars().next().is_some_and(|c| c.is_ascii_lowercase());
    let all_ok = u
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-');
    if !first_ok || !all_ok {
        return Err("Username SFTP harus diawali huruf kecil [a-z] dan hanya boleh [a-z0-9_-]".to_string());
    }
    Ok(u)
}

pub fn validate_sftp_root_dir(raw: &str) -> Result<String, String> {
    crate::modules::security_pro::validate_tamper_root_path(raw)
        .map_err(|_| format!("Root dir SFTP harus subdirektori di bawah /www/wwwroot/, /var/www/, atau /opt/ (ditolak: '{}')", raw))
}

pub fn generate_sshd_sftp_conf(accounts: &[SftpAccount]) -> String {
    let mut out = String::from("# Managed by LEMBARA SFTP Chroot Manager\n");
    for acc in accounts {
        let force_cmd = if acc.readonly {
            "internal-sftp -R"
        } else {
            "internal-sftp"
        };
        out.push_str(&format!(
            "\nMatch User {}\n\
             \x20   ChrootDirectory {}\n\
             \x20   ForceCommand {}\n\
             \x20   AllowTcpForwarding no\n\
             \x20   X11Forwarding no\n\
             \x20   PasswordAuthentication yes\n",
            acc.username, acc.root_dir, force_cmd
        ));
    }
    out
}

pub fn list_accounts(db: &Database) -> Result<Vec<SftpAccount>, String> {
    db.with_conn(|conn| {
        let mut stmt = conn
            .prepare(
                "SELECT id, username, root_dir, readonly, created_at \
                 FROM sftp_accounts ORDER BY id DESC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| {
                Ok(SftpAccount {
                    id: r.get(0)?,
                    username: r.get(1)?,
                    root_dir: r.get(2)?,
                    readonly: r.get::<_, i64>(3)? != 0,
                    created_at: r.get(4)?,
                })
            })
            .map_err(|e| e.to_string())?;
        Ok(rows.flatten().collect())
    })
}

#[cfg(target_os = "linux")]
fn check_sshd_include_dir() -> Result<(), String> {
    let Ok(cfg) = std::fs::read_to_string("/etc/ssh/sshd_config") else {
        return Ok(());
    };
    let has_inc = cfg.lines().any(|raw| {
        let l = raw.trim();
        !l.starts_with('#')
            && l.to_ascii_lowercase().starts_with("include ")
            && l.contains("sshd_config.d")
    });
    if !has_inc {
        return Err(
            "File /etc/ssh/sshd_config belum memuat 'Include /etc/ssh/sshd_config.d/*.conf'. Tambahkan baris tersebut terlebih dahulu."
                .to_string(),
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn check_chroot_parent_ownership(root_dir: &str) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;
    let mut cur = Path::new(root_dir).parent();
    while let Some(p) = cur {
        if let Ok(meta) = std::fs::metadata(p) {
            if meta.uid() != 0 || (meta.mode() & 0o022) != 0 {
                return Err(format!(
                    "Syarat OpenSSH ChrootDirectory tidak terpenuhi: direktori induk '{}' harus dimiliki root:root dan tidak boleh group/world-writable (mode saat ini {:o}, uid={}).",
                    p.display(),
                    meta.mode() & 0o777,
                    meta.uid()
                ));
            }
        }
        cur = p.parent();
    }
    Ok(())
}

#[cfg(target_os = "linux")]
async fn write_and_reload_sshd(accounts: &[SftpAccount]) -> Result<(), String> {
    use tokio::process::Command;
    check_sshd_include_dir()?;
    let conf_path = "/etc/ssh/sshd_config.d/lembara-sftp.conf";
    let old = std::fs::read_to_string(conf_path).ok();
    let _ = std::fs::create_dir_all("/etc/ssh/sshd_config.d");
    let content = generate_sshd_sftp_conf(accounts);
    std::fs::write(conf_path, &content)
        .map_err(|e| format!("Gagal menulis {}: {}", conf_path, e))?;

    let test = Command::new("sshd")
        .arg("-t")
        .output()
        .await
        .map_err(|e| format!("Gagal menjalankan sshd -t: {}", e))?;
    if !test.status.success() {
        match old {
            Some(c) => {
                let _ = std::fs::write(conf_path, c);
            }
            None => {
                let _ = std::fs::remove_file(conf_path);
            }
        }
        return Err(format!(
            "sshd -t gagal (rollback otomatis): {}",
            String::from_utf8_lossy(&test.stderr).trim()
        ));
    }

    for svc in ["ssh", "sshd"] {
        if let Ok(o) = Command::new("systemctl").args(["reload", svc]).output().await {
            if o.status.success() {
                break;
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
async fn set_linux_password(username: &str, password: &str) -> Result<(), String> {
    use tokio::io::AsyncWriteExt;
    use tokio::process::Command;
    let mut child = Command::new("chpasswd")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("Gagal menjalankan chpasswd: {}", e))?;
    if let Some(mut stdin) = child.stdin.take() {
        let line = format!("{}:{}\n", username, password);
        stdin
            .write_all(line.as_bytes())
            .await
            .map_err(|e| format!("Gagal menulis password ke chpasswd: {}", e))?;
    }
    let out = child.wait_with_output().await.map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(())
}

pub async fn create_account(db: &Database, req: CreateSftpRequest) -> Result<SftpAccount, String> {
    let username = validate_sftp_username(&req.username)?;
    let root_dir = validate_sftp_root_dir(&req.root_dir)?;
    if req.password.len() < 8 || req.password.contains('\n') || req.password.contains('\r') {
        return Err("Password SFTP minimal 8 karakter dan tanpa newline".to_string());
    }

    #[cfg(target_os = "linux")]
    {
        use tokio::process::Command;
        check_sshd_include_dir()?;
        let _ = std::fs::create_dir_all(&root_dir);
        let canon = std::fs::canonicalize(&root_dir)
            .map_err(|e| format!("Gagal memverifikasi root_dir '{}': {}", root_dir, e))?;
        let canon_str = canon.to_string_lossy().to_string();
        let _ = validate_sftp_root_dir(&canon_str)?;
        check_chroot_parent_ownership(&canon_str)?;

        // Reject if Linux user already exists so we never overwrite an existing system/user password (BUG-06)
        if let Ok(id_out) = Command::new("id").arg(&username).output().await {
            if id_out.status.success() {
                return Err(format!("User Linux '{}' sudah ada di sistem", username));
            }
        }

        // OpenSSH ChrootDirectory requires root ownership & no group/other write on chroot root
        let _ = Command::new("chown").args(["root:root", &canon_str]).output().await;
        let _ = Command::new("chmod").args(["755", &canon_str]).output().await;

        let add = Command::new("useradd")
            .args(["-M", "-s", "/usr/sbin/nologin", "-d", "/", &username])
            .output()
            .await
            .map_err(|e| format!("Gagal menjalankan useradd: {}", e))?;
        if !add.status.success() {
            let err = String::from_utf8_lossy(&add.stderr).trim().to_string();
            return Err(format!("useradd gagal: {}", err));
        }
        set_linux_password(&username, &req.password).await?;

        // For non-readonly SFTP accounts, ensure a writable subfolder inside the root-owned ChrootDirectory
        if !req.readonly {
            let uploads_dir = format!("{}/uploads", canon_str.trim_end_matches('/'));
            let _ = std::fs::create_dir_all(&uploads_dir);
            let owner = format!("{}:{}", username, username);
            let _ = Command::new("chown").args([&owner, &uploads_dir]).output().await;
            let _ = Command::new("chmod").args(["755", &uploads_dir]).output().await;
        }
    }

    let now = Utc::now().to_rfc3339();
    db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO sftp_accounts (username, root_dir, readonly, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![username, root_dir, if req.readonly { 1 } else { 0 }, now],
        )
        .map_err(|e| format!("Gagal menyimpan akun SFTP (mungkin username sudah ada): {}", e))?;
        Ok(())
    })?;

    #[cfg(target_os = "linux")]
    {
        let all = list_accounts(db)?;
        if let Err(e) = write_and_reload_sshd(&all).await {
            let _ = db.with_conn(|conn| {
                let _ = conn.execute("DELETE FROM sftp_accounts WHERE username = ?1", params![username]);
                Ok(())
            });
            return Err(e);
        }
    }

    list_accounts(db)?
        .into_iter()
        .find(|a| a.username == username)
        .ok_or_else(|| "Akun SFTP tidak ditemukan".to_string())
}

pub async fn update_password(db: &Database, id: i64, password: &str) -> Result<String, String> {
    if password.len() < 8 || password.contains('\n') || password.contains('\r') {
        return Err("Password SFTP minimal 8 karakter dan tanpa newline".to_string());
    }
    let acc = list_accounts(db)?
        .into_iter()
        .find(|a| a.id == id)
        .ok_or_else(|| "Akun SFTP tidak ditemukan".to_string())?;

    #[cfg(target_os = "linux")]
    {
        set_linux_password(&acc.username, password).await?;
    }
    Ok(format!("Password akun SFTP '{}' berhasil diperbarui.", acc.username))
}

pub async fn delete_account(db: &Database, id: i64) -> Result<String, String> {
    let acc = list_accounts(db)?
        .into_iter()
        .find(|a| a.id == id)
        .ok_or_else(|| "Akun SFTP tidak ditemukan".to_string())?;

    #[cfg(target_os = "linux")]
    {
        use tokio::process::Command;
        let _ = Command::new("pkill").args(["-u", &acc.username]).output().await;
        let del_out = Command::new("userdel")
            .arg(&acc.username)
            .output()
            .await
            .map_err(|e| format!("Gagal menjalankan userdel: {}", e))?;
        // Exit code 6 means user does not exist in /etc/passwd — safe to continue
        if !del_out.status.success() && del_out.status.code() != Some(6) {
            return Err(format!(
                "userdel gagal untuk '{}': {}",
                acc.username,
                String::from_utf8_lossy(&del_out.stderr).trim()
            ));
        }
    }

    db.with_conn(|conn| {
        conn.execute("DELETE FROM sftp_accounts WHERE id = ?1", params![id])
            .map_err(|e| e.to_string())?;
        Ok(())
    })?;

    #[cfg(target_os = "linux")]
    {
        let all = list_accounts(db)?;
        write_and_reload_sshd(&all).await?;
    }

    Ok(format!("Akun SFTP '{}' berhasil dihapus.", acc.username))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sftp_validation_and_sshd_conf_generation() {
        assert_eq!(validate_sftp_username("sftp_deploy").unwrap(), "sftp_deploy");
        assert!(validate_sftp_username("root").is_err());
        assert!(validate_sftp_username("www-data").is_err());
        assert!(validate_sftp_username("1bad").is_err());
        assert!(validate_sftp_username("a;rm").is_err());

        assert_eq!(
            validate_sftp_root_dir("/www/wwwroot/site1").unwrap(),
            "/www/wwwroot/site1"
        );
        assert!(validate_sftp_root_dir("/etc").is_err());
        assert!(validate_sftp_root_dir("/").is_err());

        let conf = generate_sshd_sftp_conf(&[
            SftpAccount {
                id: 1,
                username: "sftp_web".to_string(),
                root_dir: "/www/wwwroot/site1".to_string(),
                readonly: false,
                created_at: String::new(),
            },
            SftpAccount {
                id: 2,
                username: "sftp_ro".to_string(),
                root_dir: "/var/www/static".to_string(),
                readonly: true,
                created_at: String::new(),
            },
        ]);
        assert!(conf.contains("Match User sftp_web"));
        assert!(conf.contains("ChrootDirectory /www/wwwroot/site1"));
        assert!(conf.contains("ForceCommand internal-sftp\n"));
        assert!(conf.contains("ForceCommand internal-sftp -R\n"));
    }
}
