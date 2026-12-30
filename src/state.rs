use crate::auth::LoginRateLimiter;
use crate::config::LembaraConfig;
use crate::db::Database;
use crate::modules::monitor::{SystemSnapshot, TelemetryCache};
use std::sync::{Arc, Mutex};
use sysinfo::{Disks, Networks, System};
use tokio::sync::{broadcast, Notify};

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<LembaraConfig>,
    pub db: Database,
    pub rate_limiter: LoginRateLimiter,
    pub sys: Arc<Mutex<System>>,
    pub disks: Arc<Mutex<Disks>>,
    pub networks: Arc<Mutex<Networks>>,
    pub telemetry_tx: broadcast::Sender<Arc<SystemSnapshot>>,
    pub telemetry_notify: Arc<Notify>,
    pub telemetry_cache: Arc<Mutex<TelemetryCache>>,
}

impl AppState {
    pub fn new(config: LembaraConfig, db: Database) -> Self {
        let mut sys = System::new();
        sys.refresh_cpu_usage();
        sys.refresh_memory();
        let disks = Disks::new_with_refreshed_list();
        let networks = Networks::new_with_refreshed_list();
        let (telemetry_tx, _) = broadcast::channel(16);

        Self {
            config: Arc::new(config),
            db,
            rate_limiter: LoginRateLimiter::default(),
            sys: Arc::new(Mutex::new(sys)),
            disks: Arc::new(Mutex::new(disks)),
            networks: Arc::new(Mutex::new(networks)),
            telemetry_tx,
            telemetry_notify: Arc::new(Notify::new()),
            telemetry_cache: Arc::new(Mutex::new(TelemetryCache::default())),
        }
    }
}
