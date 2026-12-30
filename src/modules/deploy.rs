use crate::config::random_hex;
use crate::db::Database;
use crate::modules::systemd;
use chrono::Utc;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::path::Path;
use tokio::process::Command;

#[derive(Debug, Clone, Serialize)]
pub struct DeployProject {
    pub id: i64,
    pub name: String,
    pub repo_path: String,
    pub branch: String,
    pub build_preset: String,
    pub service_unit: String,
    pub webhook_token: String,
    pub last_commit: String,
    pub prev_commit: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeployRun {
    pub id: i64,
    pub project_id: i64,
    pub status: String,
    pub commit_hash: String,
    pub triggered_by: String,
    pub output: String,
    pub started_at: String,
    pub finished_at: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateProjectRequest {
    pub name: String,
    pub repo_path: String,
    #[serde(default = "default_branch")]
    pub branch: String,
    #[serde(default = "default_preset")]
    pub build_preset: String,
    #[serde(default)]
    pub service_unit: String,
}

fn default_branch() -> String {
    "main".to_string()
}
fn default_preset() -> String {
    "none".to_string()
}

fn is_valid_branch(b: &str) -> bool {
    !b.is_empty()
        && b.len() <= 64
        && !b.starts_with('-')
        && !b.contains("..")
        && b.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '.'))
}

pub fn list_projects(db: &Database) -> Result<Vec<DeployProject>, String> {
    db.with_conn(|conn| {
        let mut stmt = conn
            .prepare(
                "SELECT id, name, repo_path, branch, build_preset, service_unit, webhook_token, last_commit, prev_commit, created_at \
                 FROM deploy_projects ORDER BY id DESC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| {
                Ok(DeployProject {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    repo_path: r.get(2)?,
                    branch: r.get(3)?,
                    build_preset: r.get(4)?,
                    service_unit: r.get(5)?,
                    webhook_token: r.get(6)?,
                    last_commit: r.get(7)?,
                    prev_commit: r.get(8)?,
                    created_at: r.get(9)?,
                })
            })
            .map_err(|e| e.to_string())?;
        Ok(rows.flatten().collect())
    })
}

pub fn get_project(db: &Database, id: i64) -> Result<Option<DeployProject>, String> {
    db.with_conn(|conn| {
        let mut stmt = conn
            .prepare(
                "SELECT id, name, repo_path, branch, build_preset, service_unit, webhook_token, last_commit, prev_commit, created_at \
                 FROM deploy_projects WHERE id = ?1",
            )
            .map_err(|e| e.to_string())?;
        let mut rows = stmt
            .query_map(params![id], |r| {
                Ok(DeployProject {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    repo_path: r.get(2)?,
                    branch: r.get(3)?,
                    build_preset: r.get(4)?,
                    service_unit: r.get(5)?,
                    webhook_token: r.get(6)?,
                    last_commit: r.get(7)?,
                    prev_commit: r.get(8)?,
                    created_at: r.get(9)?,
                })
            })
            .map_err(|e| e.to_string())?;
        match rows.next() {
            Some(Ok(p)) => Ok(Some(p)),
            Some(Err(e)) => Err(e.to_string()),
            None => Ok(None),
        }
    })
}

pub fn create_project(db: &Database, req: CreateProjectRequest) -> Result<DeployProject, String> {
    let name = req.name.trim();
    if name.is_empty() || name.len() > 64 {
        return Err("Nama project tidak valid".to_string());
    }
    let repo_path = req.repo_path.trim();
    if repo_path.is_empty() {
        return Err("Path repositori wajib diisi".to_string());
    }
    if !is_valid_branch(req.branch.trim()) {
        return Err("Nama branch tidak valid".to_string());
    }
    let preset = req.build_preset.trim();
    if !matches!(preset, "none" | "cargo-release" | "go-build" | "npm-build") {
        return Err("Build preset harus none, cargo-release, go-build, atau npm-build".to_string());
    }
    let unit = req.service_unit.trim();
    if !unit.is_empty() && !systemd::is_valid_unit_name(unit) {
        return Err("Nama systemd unit tidak valid (harus berakhiran .service)".to_string());
    }

    let token = random_hex(20);
    let now = Utc::now().to_rfc3339();
    let id = db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO deploy_projects (name, repo_path, branch, build_preset, service_unit, webhook_token, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![name, repo_path, req.branch.trim(), preset, unit, token, now],
        )
        .map_err(|e| format!("Gagal membuat deploy project: {}", e))?;
        Ok(conn.last_insert_rowid())
    })?;

    get_project(db, id)?.ok_or_else(|| "Project tidak ditemukan setelah dibuat".to_string())
}

pub fn delete_project(db: &Database, id: i64) -> Result<(), String> {
    db.with_conn(|conn| {
        conn.execute("DELETE FROM deploy_projects WHERE id = ?1", params![id])
            .map_err(|e| e.to_string())?;
        Ok(())
    })
}

pub fn list_runs(db: &Database, project_id: i64, limit: usize) -> Result<Vec<DeployRun>, String> {
    db.with_conn(|conn| {
        let mut stmt = conn
            .prepare(
                "SELECT id, project_id, status, commit_hash, triggered_by, output, started_at, finished_at \
                 FROM deploy_runs WHERE project_id = ?1 ORDER BY id DESC LIMIT ?2",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![project_id, limit as i64], |r| {
                Ok(DeployRun {
                    id: r.get(0)?,
                    project_id: r.get(1)?,
                    status: r.get(2)?,
                    commit_hash: r.get(3)?,
                    triggered_by: r.get(4)?,
                    output: r.get(5)?,
                    started_at: r.get(6)?,
                    finished_at: r.get(7)?,
                })
            })
            .map_err(|e| e.to_string())?;
        Ok(rows.flatten().collect())
    })
}

async fn run_cmd(dir: &Path, bin: &str, args: &[&str], log: &mut String) -> Result<String, String> {
    log.push_str(&format!("$ {} {}\n", bin, args.join(" ")));
    let out = Command::new(bin)
        .args(args)
        .current_dir(dir)
        .output()
        .await
        .map_err(|e| format!("Gagal menjalankan {}: {}", bin, e))?;

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !stdout.is_empty() {
        log.push_str(&stdout);
        if !stdout.ends_with('\n') {
            log.push('\n');
        }
    }
    if !stderr.is_empty() {
        log.push_str(&stderr);
        if !stderr.ends_with('\n') {
            log.push('\n');
        }
    }
    if out.status.success() {
        Ok(stdout.trim().to_string())
    } else {
        Err(format!("Perintah `{}` gagal (exit {:?})", bin, out.status.code()))
    }
}

async fn run_build_and_restart(
    project: &DeployProject,
    dir: &Path,
    log: &mut String,
) -> Result<(), String> {
    match project.build_preset.as_str() {
        "cargo-release" => {
            run_cmd(dir, "cargo", &["build", "--release"], log).await?;
        }
        "go-build" => {
            run_cmd(dir, "go", &["build", "./..."], log).await?;
        }
        "npm-build" => {
            run_cmd(dir, "npm", &["run", "build"], log).await?;
        }
        _ => {}
    }

    if !project.service_unit.is_empty() {
        log.push_str(&format!("$ systemctl restart {}\n", project.service_unit));
        let msg = systemd::control_service(&project.service_unit, systemd::ServiceAction::Restart).await?;
        log.push_str(&format!("{}\n", msg));
    }
    Ok(())
}

pub async fn trigger_deploy(
    db: &Database,
    project: &DeployProject,
    triggered_by: &str,
    rollback: bool,
) -> Result<DeployRun, String> {
    let started_at = Utc::now().to_rfc3339();
    let dir = Path::new(&project.repo_path);
    if !dir.is_dir() {
        return Err(format!("Direktori repo tidak ditemukan: {}", project.repo_path));
    }

    let mut log = String::new();
    let mut final_commit = project.last_commit.clone();

    let result: Result<(), String> = async {
        let current = run_cmd(dir, "git", &["-c", "safe.directory=*", "rev-parse", "--short", "HEAD"], &mut log)
            .await
            .unwrap_or_default();

        if rollback {
            if project.prev_commit.is_empty() {
                return Err("Belum ada prev_commit untuk rollback".to_string());
            }
            run_cmd(dir, "git", &["-c", "safe.directory=*", "reset", "--hard", &project.prev_commit], &mut log).await?;
            final_commit = project.prev_commit.clone();
            let _ = db.with_conn(|conn| {
                conn.execute(
                    "UPDATE deploy_projects SET last_commit = ?1 WHERE id = ?2",
                    params![final_commit, project.id],
                )
                .map_err(|e| e.to_string())
            });
        } else {
            run_cmd(dir, "git", &["-c", "safe.directory=*", "pull", "--ff-only", "origin", &project.branch], &mut log).await?;
            final_commit = run_cmd(dir, "git", &["-c", "safe.directory=*", "rev-parse", "--short", "HEAD"], &mut log)
                .await
                .unwrap_or(current.clone());
            if !current.is_empty() && current != final_commit {
                let _ = db.with_conn(|conn| {
                    conn.execute(
                        "UPDATE deploy_projects SET prev_commit = ?1, last_commit = ?2 WHERE id = ?3",
                        params![current, final_commit, project.id],
                    )
                    .map_err(|e| e.to_string())
                });
            } else {
                let _ = db.with_conn(|conn| {
                    conn.execute(
                        "UPDATE deploy_projects SET last_commit = ?1 WHERE id = ?2",
                        params![final_commit, project.id],
                    )
                    .map_err(|e| e.to_string())
                });
            }
        }

        run_build_and_restart(project, dir, &mut log).await?;
        Ok(())
    }
    .await;

    let finished_at = Utc::now().to_rfc3339();
    let status = match &result {
        Ok(()) => "OK".to_string(),
        Err(e) => {
            log.push_str(&format!("\nERROR: {}\n", e));
            "FAILED".to_string()
        }
    };

    let run_id = db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO deploy_runs (project_id, status, commit_hash, triggered_by, output, started_at, finished_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![project.id, status, final_commit, triggered_by, log, started_at, finished_at],
        )
        .map_err(|e| e.to_string())?;
        Ok(conn.last_insert_rowid())
    })?;

    Ok(DeployRun {
        id: run_id,
        project_id: project.id,
        status,
        commit_hash: final_commit,
        triggered_by: triggered_by.to_string(),
        output: log,
        started_at,
        finished_at,
    })
}
