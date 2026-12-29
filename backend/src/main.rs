mod agents;
mod bootstrap;
mod config;
mod copilot;
mod export;
mod llm;
mod meko;
mod models;
mod routes;
mod web3;

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use axum::http::{header, HeaderName, HeaderValue, Method};
use sqlx::postgres::PgPoolOptions;
use tokio::sync::{Mutex, RwLock};
use tower_http::cors::{AllowOrigin, CorsLayer};
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

use crate::config::AppConfig;
use crate::llm::RuntimeLlmState;
use crate::meko::MekoClient;
use crate::routes::{build_router, AppState};

fn build_cors_layer(allowed_origins: &str, warn_if_permissive: bool) -> CorsLayer {
    let trimmed_cfg = allowed_origins.trim();
    if trimmed_cfg.is_empty() {
        if warn_if_permissive {
            tracing::warn!(
                "ALLOWED_ORIGINS is empty while running in guarded/cloud mode; falling back to permissive CORS. Set ALLOWED_ORIGINS in production."
            );
        } else {
            tracing::info!("CORS configured in permissive mode (set ALLOWED_ORIGINS in production).");
        }
        return CorsLayer::permissive();
    }

    let origins: Vec<HeaderValue> = trimmed_cfg
        .split(',')
        .map(|s| s.trim().trim_end_matches('/'))
        .filter(|s| !s.is_empty())
        .filter_map(|s| HeaderValue::from_str(s).ok())
        .collect();

    if origins.is_empty() {
        tracing::error!("ALLOWED_ORIGINS contained no valid HeaderValue entries; failing closed on CORS.");
        return CorsLayer::new()
            .allow_methods([Method::GET, Method::POST, Method::OPTIONS]);
    }

    tracing::info!("CORS restricted to {} allowed origin(s).", origins.len());
    CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins))
        .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
        .allow_headers([
            header::CONTENT_TYPE,
            header::AUTHORIZATION,
            HeaderName::from_static("x-admin-key"),
        ])
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cfg = AppConfig::from_env()?;
    let db = PgPoolOptions::new()
        .max_connections(15)
        .acquire_timeout(Duration::from_secs(10))
        .connect(&cfg.database_url)
        .await?;

    bootstrap::ensure_schema_ready(&db).await?;
    let fallback_sandbox_id = format!(
        "sandbox_live_{}",
        &Uuid::new_v4().simple().to_string()[..8]
    );
    let (initial_sandbox_run_id, initial_wt_signals, initial_wt_patterns) =
        bootstrap::load_or_init_sandbox_session(&db, &fallback_sandbox_id).await;
    let (initial_sandbox_convs, initial_hitl_patterns, initial_hitl_signals) = tokio::join!(
        bootstrap::load_sandbox_convs_meta(&db),
        bootstrap::load_hitl_patterns_meta(&db),
        bootstrap::load_hitl_signals_meta(&db),
    );

    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(20))
        .connect_timeout(Duration::from_secs(8))
        .pool_idle_timeout(Duration::from_secs(90))
        .tcp_nodelay(true)
        .user_agent("aegis-meko-backend/1.0")
        .build()?;
    let meko = MekoClient::new(&cfg, http.clone());

    let llm = RwLock::new(RuntimeLlmState::from_config(&cfg));
    let state = Arc::new(AppState {
        db,
        llm,
        meko,
        http,
        admin_api_key: cfg.admin_api_key.clone(),
        allow_local_llm_endpoints: cfg.allow_local_llm_endpoints,
        benchmark_lock: Arc::new(Mutex::new(())),
        rate_limiter: StdMutex::new(VecDeque::new()),
        admin_rate_limiter: StdMutex::new(VecDeque::new()),
        overview_meko_cache: RwLock::new(None),
        deep_health_cache: RwLock::new(None),
        trace_meko_cache: RwLock::new(HashMap::new()),
        telemetry_cache: RwLock::new(None),
        audit_bundle_cache: RwLock::new(HashMap::new()),
        telemetry_convs: RwLock::new(None),
        copilot_pat_conv: RwLock::new(None),
        hitl_patterns: RwLock::new(initial_hitl_patterns),
        hitl_signals: RwLock::new(initial_hitl_signals),
        sandbox_run_id: RwLock::new(initial_sandbox_run_id),
        sandbox_convs: RwLock::new(initial_sandbox_convs),
        sandbox_write_through: RwLock::new((initial_wt_signals, initial_wt_patterns)),
    });

    if state.admin_api_key.is_empty() {
        tracing::info!("ADMIN_API_KEY unset (open local/demo mode; set ADMIN_API_KEY before public hosting).");
    } else {
        tracing::info!("ADMIN_API_KEY guard enabled for mutating/cost endpoints.");
    }

    let warn_permissive_cors = !cfg.admin_api_key.is_empty() || std::env::var("RENDER").is_ok();
    let app = build_router(state).layer(build_cors_layer(&cfg.allowed_origins, warn_permissive_cors));
    let addr: SocketAddr = format!("{}:{}", cfg.host, cfg.port).parse()?;
    tracing::info!("AEGIS-MEKO backend listening on http://{addr}");

    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}
