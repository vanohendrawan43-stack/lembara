mod api;
mod auth;
mod config;
mod crypto;
mod db;
mod embedded_ui;
mod modules;
mod state;
mod tls;

use axum::{
    extract::{ConnectInfo, Request, State},
    http::{header, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::Response,
    routing::get,
    Router,
};
use axum_server::tls_rustls::RustlsConfig;
use clap::{Parser, Subcommand};
use config::{random_password, LembaraConfig};
use db::Database;
use state::AppState;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use tower_http::{compression::CompressionLayer, set_header::SetResponseHeaderLayer};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(name = "lembara", version, about = "LEMBARA - Rust-Native Server Control Panel")]
struct Cli {
    #[arg(long, default_value = "./data/lembara.toml")]
    config: PathBuf,

    #[arg(long, default_value = "./data")]
    data_dir: PathBuf,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Jalankan server LEMBARA
    Serve {
        /// Jalankan tanpa TLS (HTTP saja, mis. di belakang reverse proxy)
        #[arg(long)]
        http: bool,
        /// Override port listen
        #[arg(long)]
        port: Option<u16>,
    },
    /// Inisialisasi config dan akun admin awal
    Init {
        #[arg(long, default_value = "admin")]
        username: String,
        #[arg(long)]
        password: Option<String>,
    },
    /// Reset password akun admin
    ResetPassword {
        #[arg(long, default_value = "admin")]
        username: String,
        #[arg(long)]
        password: Option<String>,
    },
    /// Tampilkan informasi akses panel
    Info,
    /// Cek atau perbarui binary LEMBARA dari GitHub Releases (dengan verifikasi SHA-256)
    Update {
        /// Hanya cek versi terbaru tanpa mengunduh/mengganti binary
        #[arg(long)]
        check: bool,
        /// Override GitHub repo (format: owner/repo)
        #[arg(long)]
        repo: Option<String>,
        /// Override GitHub token (khusus repo Private)
        #[arg(long)]
        token: Option<String>,
    },
}

#[tokio::main]
async fn main() {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();

    match cli.command.unwrap_or(Commands::Serve {
        http: false,
        port: None,
    }) {
        Commands::Init { username, password } => {
            if let Err(e) = cmd_init(&cli.config, cli.data_dir, &username, password) {
                eprintln!("Error: {}", e);
                std::process::exit(1);
            }
        }
        Commands::ResetPassword { username, password } => {
            if let Err(e) = cmd_reset_password(&cli.config, cli.data_dir, &username, password) {
                eprintln!("Error: {}", e);
                std::process::exit(1);
            }
        }
        Commands::Info => {
            if let Err(e) = cmd_info(&cli.config, cli.data_dir) {
                eprintln!("Error: {}", e);
                std::process::exit(1);
            }
        }
        Commands::Update { check, repo, token } => {
            if let Err(e) = cmd_update(&cli.config, cli.data_dir, check, repo, token).await {
                eprintln!("Error: {}", e);
                std::process::exit(1);
            }
        }
        Commands::Serve { http, port } => {
            if let Err(e) = cmd_serve(&cli.config, cli.data_dir, http, port).await {
                eprintln!("Error: {}", e);
                std::process::exit(1);
            }
        }
    }
}

fn ensure_admin_user(
    db: &Database,
    username: &str,
    password: Option<String>,
) -> Result<Option<(String, String)>, String> {
    if db.has_any_user()? {
        return Ok(None);
    }
    let raw_pass = password.unwrap_or_else(|| random_password(16));
    let hash = auth::hash_password(&raw_pass)?;
    db.create_user(username, &hash, "admin")?;
    Ok(Some((username.to_string(), raw_pass)))
}

fn cmd_init(
    config_path: &Path,
    data_dir: PathBuf,
    username: &str,
    password: Option<String>,
) -> Result<(), String> {
    let (cfg, created_cfg) = LembaraConfig::load_or_create(config_path, data_dir)?;
    let db = Database::open(&cfg.db_path())?;
    let created_user = ensure_admin_user(&db, username, password)?;
    let created_cert = if cfg.tls_enabled {
        tls::ensure_self_signed_cert(&cfg.tls_cert, &cfg.tls_key)?
    } else {
        false
    };

    println!("=== LEMBARA INIT ===");
    println!("Config    : {:?} ({})", config_path, if created_cfg { "baru" } else { "sudah ada" });
    println!("Database  : {:?}", cfg.db_path());
    println!("TLS Cert  : {:?} ({})", cfg.tls_cert, if created_cert { "baru" } else { "tersedia" });
    println!(
        "URL Panel : {}://{}:{}{}",
        if cfg.tls_enabled { "https" } else { "http" },
        cfg.bind,
        cfg.port,
        cfg.normalized_entrance()
    );
    if let Some((u, p)) = created_user {
        println!("Username  : {}", u);
        println!("Password  : {}   <-- simpan sekarang, tidak ditampilkan lagi!", p);
    } else {
        println!("Akun admin sudah ada. Gunakan `lembara reset-password` untuk reset.");
    }
    Ok(())
}

fn cmd_reset_password(
    config_path: &Path,
    data_dir: PathBuf,
    username: &str,
    password: Option<String>,
) -> Result<(), String> {
    let (cfg, _) = LembaraConfig::load_or_create(config_path, data_dir)?;
    let db = Database::open(&cfg.db_path())?;
    let new_pass = password.unwrap_or_else(|| random_password(16));
    let hash = auth::hash_password(&new_pass)?;
    if db.update_password(username, &hash)? {
        db.log_audit(username, "local-cli", "CLI_RESET_PASSWORD", username, "OK", "Reset via CLI");
        println!("Password untuk '{}' berhasil direset.", username);
        println!("Password baru: {}", new_pass);
    } else {
        db.create_user(username, &hash, "admin")?;
        println!("User '{}' dibuat sebagai admin.", username);
        println!("Password: {}", new_pass);
    }
    Ok(())
}

fn cmd_info(config_path: &Path, data_dir: PathBuf) -> Result<(), String> {
    let (cfg, _) = LembaraConfig::load_or_create(config_path, data_dir)?;
    let scheme = if cfg.tls_enabled { "https" } else { "http" };
    println!("=== LEMBARA INFO ===");
    println!("Version   : {}", env!("CARGO_PKG_VERSION"));
    println!("URL Panel : {}://{}:{}{}", scheme, cfg.bind, cfg.port, cfg.normalized_entrance());
    println!("Allow IPs : {:?}", cfg.allow_ips);
    println!("Database  : {:?}", cfg.db_path());
    Ok(())
}

async fn cmd_update(
    config_path: &Path,
    data_dir: PathBuf,
    check_only: bool,
    repo: Option<String>,
    token: Option<String>,
) -> Result<(), String> {
    let (cfg, _) = LembaraConfig::load_or_create(config_path, data_dir)?;
    let db = Database::open(&cfg.db_path())?;
    let primary_key = cfg.effective_vault_key();

    if check_only {
        let info = modules::updater::check_for_update(
            &db,
            primary_key,
            &cfg.jwt_secret,
            repo.as_deref(),
            token.as_deref(),
        )
        .await?;
        println!("=== LEMBARA UPDATE CHECK ===");
        println!("Repo      : {}", info.repo);
        println!("Arch      : {} ({})", info.arch, info.asset_name);
        println!("Terpasang : v{}", info.current_version);
        println!("Terbaru   : {}", info.latest_version);
        println!(
            "Status    : {}",
            if info.update_available {
                "UPDATE TERSEDIA"
            } else {
                "Sudah versi terbaru"
            }
        );
        return Ok(());
    }

    println!("Mengunduh & memverifikasi SHA-256 rilis terbaru LEMBARA...");
    let res = modules::updater::apply_self_update(
        &db,
        primary_key,
        &cfg.jwt_secret,
        repo.as_deref(),
        token.as_deref(),
        None,
    )
    .await?;
    println!(
        "Update berhasil: v{} -> {} ({})",
        res.from_version, res.to_version, res.binary_path
    );
    println!("SHA-256 : {}", res.sha256);
    db.log_audit(
        "local-cli",
        "local-cli",
        "CLI_SELF_UPDATE",
        &res.to_version,
        "OK",
        &res.sha256,
    );

    #[cfg(target_os = "linux")]
    {
        println!("Merestart service lembara...");
        let _ = tokio::process::Command::new("systemctl")
            .args(["restart", "lembara"])
            .status()
            .await;
    }
    Ok(())
}

async fn ip_allowlist_middleware(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    req: Request,
    next: Next,
) -> Response {
    let xff = req
        .headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok());
    let client_ip = state.config.effective_client_ip(addr.ip(), xff);
    if !state.config.is_ip_allowed(client_ip) {
        return Response::builder()
            .status(StatusCode::FORBIDDEN)
            .body(axum::body::Body::from("Forbidden"))
            .unwrap();
    }
    next.run(req).await
}

async fn cmd_serve(
    config_path: &Path,
    data_dir: PathBuf,
    force_http: bool,
    port_override: Option<u16>,
) -> Result<(), String> {
    let (mut cfg, _) = LembaraConfig::load_or_create(config_path, data_dir)?;
    if force_http {
        cfg.tls_enabled = false;
    }
    if let Some(p) = port_override {
        cfg.port = p;
    }

    let db = Database::open(&cfg.db_path())?;
    if let Some((u, p)) = ensure_admin_user(&db, "admin", None)? {
        println!("=======================================================");
        println!("  LEMBARA FIRST-RUN CREDENTIALS (SIMPAN SEKARANG!)");
        println!("  Username : {}", u);
        println!("  Password : {}", p);
        println!("=======================================================");
    }

    let entrance = cfg.normalized_entrance();
    let bind_addr: SocketAddr = format!("{}:{}", cfg.bind, cfg.port)
        .parse()
        .map_err(|e| format!("Alamat bind tidak valid: {}", e))?;

    let state = AppState::new(cfg.clone(), db);
    let _ = modules::tasks::mark_interrupted_tasks(&state.db);
    modules::monitor::spawn_telemetry_broadcaster(state.clone());
    modules::monitor::spawn_metrics_recorder(state.clone());
    modules::notify::spawn_alert_monitor(state.clone());
    modules::cron::spawn_cron_scheduler(state.db.clone(), state.config.clone());
    db::spawn_wal_maintenance(state.db.clone());

    let panel_routes = Router::new()
        .nest("/api", api::api_router())
        .route("/{*path}", get(embedded_ui::serve_static))
        .fallback(get(embedded_ui::serve_index));

    let mut app = if entrance == "/" {
        panel_routes
    } else {
        Router::new()
            .route(&format!("{}/", entrance), get(embedded_ui::serve_index))
            .nest(&entrance, panel_routes)
    }
    .layer(middleware::from_fn_with_state(
        state.clone(),
        ip_allowlist_middleware,
    ))
    .layer(SetResponseHeaderLayer::if_not_present(
        header::X_FRAME_OPTIONS,
        HeaderValue::from_static("DENY"),
    ))
    .layer(SetResponseHeaderLayer::overriding(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    ))
    .layer(SetResponseHeaderLayer::overriding(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    ))
    .layer(SetResponseHeaderLayer::if_not_present(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self' ws: wss:; font-src 'self' data:; frame-ancestors 'none'; base-uri 'self'",
        ),
    ))
    .layer(SetResponseHeaderLayer::overriding(
        header::HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    ));

    if cfg.tls_enabled {
        app = app.layer(SetResponseHeaderLayer::overriding(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        ));
    }

    let app = app.layer(CompressionLayer::new()).with_state(state);

    let scheme = if cfg.tls_enabled { "https" } else { "http" };
    tracing::info!(
        "LEMBARA v{} berjalan di {}://{}{}",
        env!("CARGO_PKG_VERSION"),
        scheme,
        bind_addr,
        entrance
    );

    if cfg.tls_enabled {
        tls::ensure_self_signed_cert(&cfg.tls_cert, &cfg.tls_key)?;
        let tls_config = RustlsConfig::from_pem_file(&cfg.tls_cert, &cfg.tls_key)
            .await
            .map_err(|e| format!("Gagal memuat TLS cert/key: {}", e))?;
        axum_server::bind_rustls(bind_addr, tls_config)
            .serve(app.into_make_service_with_connect_info::<SocketAddr>())
            .await
            .map_err(|e| format!("Server TLS error: {}", e))?;
    } else {
        axum_server::bind(bind_addr)
            .serve(app.into_make_service_with_connect_info::<SocketAddr>())
            .await
            .map_err(|e| format!("Server HTTP error: {}", e))?;
    }

    Ok(())
}
