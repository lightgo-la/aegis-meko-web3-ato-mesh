use std::collections::{HashMap, HashSet, VecDeque};
use std::convert::Infallible;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use axum::extract::rejection::JsonRejection;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64_encode_helper::encode_base64;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{PgPool, Postgres, QueryBuilder};
use tokio::sync::{mpsc, Mutex, RwLock};
use tokio_stream::wrappers::ReceiverStream;
use uuid::Uuid;

use crate::agents::{
    build_siem_alert_payload, evaluate_live_sandbox_event, evaluate_rpc_preflight_dry_run,
    evaluate_with_meko, evaluate_without_meko, extract_event_web3_intent, extract_safe_ip_subnet,
    format_subnet_cidr, init_agent_conversations, resolve_countermeasure_calldata,
    sanitize_signal_token, AgentConversations, MekoEvalEnv, SandboxEvalDeps,
};
use crate::copilot::{assistant_chat, assistant_memorize};
use crate::export::{
    render_export, AuditExportBundle, ExportFormat, ExportScope, ExportSummary,
};
use crate::llm::{
    default_base_url_for, default_model_for, is_local_endpoint, normalize_provider_id,
    ping_provider, same_origin_host, validate_base_url_with_policy, validate_model_id,
    ResolvedLlmTarget, RuntimeLlmState,
};
use crate::meko::{MekoClient, MemoryWriteRequest};
use crate::models::{
    AgentDecision, AttackCaseComparison, BenchmarkRun, LiveEvaluateRequest, LiveGuardrailRequest,
    LiveSandboxAccount, LiveSandboxEvent, LiveStepUpResolveRequest, RunBenchmarkRequest,
    SecurityEvent, UserProfile, Web3RpcFirewallContext,
};
use crate::web3::{decode_eip712_typed_data, decode_evm_calldata, DecodedWeb3Intent};

mod base64_encode_helper {
    pub fn encode_base64(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
            let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(n & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }
}

const MEKO_CACHE_TTL: Duration = Duration::from_secs(20);
const MAX_EXPENSIVE_RPM: usize = 60;

pub type CachedMekoMetricPair = (Option<Value>, Option<Value>);
pub type OverviewMekoCache = RwLock<Option<(Instant, CachedMekoMetricPair)>>;
pub type SandboxWriteThroughCache = RwLock<(Vec<String>, Vec<(String, String)>)>;

pub struct AppState {
    pub db: PgPool,
    pub llm: RwLock<RuntimeLlmState>,
    pub meko: MekoClient,
    pub http: reqwest::Client,
    pub admin_api_key: String,
    pub allow_local_llm_endpoints: bool,
    pub benchmark_lock: Arc<Mutex<()>>,
    pub rate_limiter: StdMutex<VecDeque<Instant>>,
    pub admin_rate_limiter: StdMutex<VecDeque<Instant>>,
    pub overview_meko_cache: OverviewMekoCache,
    pub deep_health_cache: OverviewMekoCache,
    pub trace_meko_cache: RwLock<HashMap<String, Option<Value>>>,
    pub telemetry_cache: RwLock<Option<(Instant, Value)>>,
    pub audit_bundle_cache: RwLock<HashMap<String, (Instant, AuditExportBundle)>>,
    pub telemetry_convs: RwLock<Option<(String, String)>>,
    pub copilot_pat_conv: RwLock<Option<String>>,
    pub hitl_patterns: RwLock<Vec<(String, String)>>,
    pub hitl_signals: RwLock<Vec<String>>,
    pub sandbox_run_id: RwLock<String>,
    pub sandbox_convs: RwLock<Option<AgentConversations>>,
    pub sandbox_write_through: SandboxWriteThroughCache,
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn require_admin_auth(expected_key: &str, headers: &HeaderMap) -> Option<Response> {
    if expected_key.is_empty() {
        return None;
    }
    let supplied = headers
        .get("x-admin-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .or_else(|| {
            headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.strip_prefix("Bearer "))
                .map(str::trim)
        });

    if let Some(tok) = supplied {
        if constant_time_eq(tok.as_bytes(), expected_key.as_bytes()) {
            return None;
        }
    }

    Some(
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "error": "Admin API key required for this operation (provide X-Admin-Key header)."
            })),
        )
            .into_response(),
    )
}

pub fn check_expensive_rate_limit(
    limiter: &StdMutex<VecDeque<Instant>>,
    max_per_min: usize,
) -> Option<Response> {
    let now = Instant::now();
    let window = Duration::from_secs(60);
    let mut guard = limiter.lock().unwrap_or_else(|e| e.into_inner());
    while let Some(front) = guard.front() {
        if now.duration_since(*front) > window {
            guard.pop_front();
        } else {
            break;
        }
    }
    if guard.len() >= max_per_min {
        return Some(
            (
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({
                    "error": "Rate limit exceeded for live LLM/Meko calls. Please retry in a few seconds."
                })),
            )
                .into_response(),
        );
    }
    guard.push_back(now);
    None
}

pub async fn invalidate_meko_caches(state: &AppState) {
    *state.overview_meko_cache.write().await = None;
    *state.deep_health_cache.write().await = None;
    *state.telemetry_cache.write().await = None;
    state.audit_bundle_cache.write().await.clear();
    state.trace_meko_cache.write().await.clear();
}

async fn get_cached_overview_metrics(state: &AppState) -> (Option<Value>, Option<Value>) {
    {
        let cache = state.overview_meko_cache.read().await;
        if let Some((ts, ref pair)) = *cache {
            if ts.elapsed() < MEKO_CACHE_TTL {
                return pair.clone();
            }
        }
    }

    let sig_path = format!(
        "/api/v1/datapacks/{}/metrics",
        state.meko.signal_datapack_id
    );
    let pat_path = format!(
        "/api/v1/datapacks/{}/metrics",
        state.meko.pattern_datapack_id
    );
    let (sig_res, pat_res) = tokio::join!(
        state.meko.rest_get(&sig_path),
        state.meko.rest_get(&pat_path)
    );
    let pair = (sig_res.ok(), pat_res.ok());
    *state.overview_meko_cache.write().await = Some((Instant::now(), pair.clone()));
    pair
}

pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/api/health", get(health))
        .route("/api/overview", get(overview))
        .route("/api/llm/config", get(get_llm_config).post(update_llm_config))
        .route("/api/llm/test", post(test_llm_connection))
        .route("/api/meko/telemetry", get(meko_telemetry))
        .route("/api/meko/selflearning/verify", post(verify_meko_selflearning))
        .route("/api/events", get(list_events))
        .route("/api/runs", get(list_runs))
        .route("/api/runs/benchmark", post(run_benchmark))
        .route("/api/runs/benchmark/stream", post(run_benchmark_stream))
        .route("/api/runs/:run_id/decisions", get(list_decisions))
        .route("/api/cases", get(compare_cases))
        .route("/api/traces/:decision_id", get(get_trace_detail))
        .route("/api/export", get(export_results))
        .route("/api/artifacts/export", post(export_audit_artifact))
        .route("/api/assistant/chat", post(assistant_chat))
        .route("/api/assistant/memorize", post(assistant_memorize))
        .route("/api/live/state", get(get_live_sandbox_state))
        .route("/api/live/evaluate", post(evaluate_live_event))
        .route("/api/live/stepup-resolve", post(resolve_live_stepup))
        .route("/api/live/guardrail", post(teach_live_guardrail))
        .route("/api/live/reset", post(reset_live_sandbox))
        .route("/api/web3/intercept", post(intercept_web3_rpc))
        .layer(DefaultBodyLimit::max(512 * 1024))
        .with_state(state)
}

#[derive(Deserialize)]
struct HealthQuery {
    deep: Option<bool>,
}

async fn health(
    State(state): State<Arc<AppState>>,
    Query(q): Query<HealthQuery>,
) -> impl IntoResponse {
    let db_count = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM events")
        .fetch_one(&state.db)
        .await;

    let Ok(events_count) = db_count else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "status": "unhealthy",
                "error": "PostgreSQL unavailable",
            })),
        )
            .into_response();
    };

    if q.deep.unwrap_or(false) {
        let pair = {
            let cached = state.deep_health_cache.read().await;
            if let Some((ts, ref p)) = *cached {
                if ts.elapsed() < MEKO_CACHE_TTL {
                    Some(p.clone())
                } else {
                    None
                }
            } else {
                None
            }
        };
        let (meko_sig, meko_pat) = if let Some(p) = pair {
            p
        } else {
            let sig_path = format!(
                "/api/v1/datapacks/{}/status",
                state.meko.signal_datapack_id
            );
            let pat_path = format!(
                "/api/v1/datapacks/{}/status",
                state.meko.pattern_datapack_id
            );
            let (ms, mp) = tokio::join!(
                state.meko.rest_get(&sig_path),
                state.meko.rest_get(&pat_path)
            );
            let fetched = (ms.ok(), mp.ok());
            *state.deep_health_cache.write().await = Some((Instant::now(), fetched.clone()));
            fetched
        };
        return Json(json!({
            "status": "ok",
            "postgres_events_count": events_count,
            "meko_signal_datapack": meko_sig,
            "meko_pattern_datapack": meko_pat,
        }))
        .into_response();
    }

    Json(json!({
        "status": "ok",
        "postgres_events_count": events_count,
        "admin_auth_required": !state.admin_api_key.is_empty(),
    }))
    .into_response()
}

async fn overview(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let counts_fut = sqlx::query_as::<_, (i64, i64, i64)>(
        "SELECT
            (SELECT COUNT(*) FROM users),
            COUNT(*),
            COUNT(*) FILTER (WHERE is_attack_ground_truth)
        FROM events",
    )
    .fetch_one(&state.db);

    let latest_with_fut = sqlx::query_as::<_, BenchmarkRun>(
        "SELECT * FROM benchmark_runs WHERE mode = 'with_meko' AND total_events > 0 ORDER BY created_at DESC LIMIT 1",
    )
    .fetch_optional(&state.db);

    let (counts_res, with_res, (signal_metrics, pattern_metrics)) = tokio::join!(
        counts_fut,
        latest_with_fut,
        get_cached_overview_metrics(&state)
    );

    let (total_users, total_events, total_attack_events) = counts_res.unwrap_or((0, 0, 0));
    let latest_with = with_res.ok().flatten();
    let target_event_count = latest_with.as_ref().map(|r| r.total_events).unwrap_or(2000);
    let with_run_id_ref = latest_with
        .as_ref()
        .map(|r| r.run_id.as_str())
        .unwrap_or("");

    let (without_res, step_up_res) = tokio::join!(
        sqlx::query_as::<_, BenchmarkRun>(
            "SELECT * FROM benchmark_runs
             WHERE mode = 'without_meko' AND total_events > 0
             ORDER BY (total_events = $1) DESC, created_at DESC
             LIMIT 1",
        )
        .bind(target_event_count)
        .fetch_optional(&state.db),
        async {
            if with_run_id_ref.is_empty() {
                Ok(0i64)
            } else {
                sqlx::query_scalar::<_, i64>(
                    "SELECT COUNT(*)
                     FROM agent_decisions d
                     JOIN events e ON e.event_id = d.event_id
                     WHERE d.run_id = $1
                       AND e.is_attack_ground_truth = FALSE
                       AND d.decision = 'STEP_UP'",
                )
                .bind(with_run_id_ref)
                .fetch_one(&state.db)
                .await
            }
        }
    );

    let latest_without = without_res.ok().flatten();
    let benign_step_up_challenges = step_up_res.unwrap_or(0);

    let llm_status = state
        .llm
        .read()
        .await
        .to_public_status(!state.admin_api_key.is_empty(), state.allow_local_llm_endpoints);

    Json(json!({
        "total_users": total_users,
        "total_events": total_events,
        "total_attack_events": total_attack_events,
        "benign_step_up_challenges": benign_step_up_challenges,
        "latest_with_meko": latest_with,
        "latest_without_meko": latest_without,
        "meko_signal_metrics": signal_metrics,
        "meko_pattern_metrics": pattern_metrics,
        "llm_provider": llm_status.active_provider,
        "llm_model": llm_status.active_model,
        "llm_enabled": llm_status.llm_enabled,
        "admin_auth_required": llm_status.admin_auth_required,
    }))
}

async fn get_llm_config(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let status = state
        .llm
        .read()
        .await
        .to_public_status(!state.admin_api_key.is_empty(), state.allow_local_llm_endpoints);
    Json(status)
}

#[derive(Deserialize)]
struct UpdateLlmConfigRequest {
    provider: String,
    model: Option<String>,
    base_url: Option<String>,
    api_key: Option<String>,
}

async fn update_llm_config(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<UpdateLlmConfigRequest>,
) -> impl IntoResponse {
    if let Some(resp) = require_admin_auth(&state.admin_api_key, &headers) {
        return resp;
    }
    let Some(provider_id) = normalize_provider_id(&req.provider) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Unsupported provider. Choose anthropic, opencode, openai, gemini, or heuristic." })),
        )
            .into_response();
    };

    if let Some(ref raw_m) = req.model {
        let trimmed_m = raw_m.trim();
        if !trimmed_m.is_empty() && validate_model_id(trimmed_m).is_err() {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "Invalid model identifier format" })),
            )
                .into_response();
        }
    }

    let supplied_new_key = req
        .api_key
        .as_deref()
        .map(str::trim)
        .filter(|k| !k.is_empty());

    let mut guard = state.llm.write().await;

    if let Some(ref raw_url) = req.base_url {
        let trimmed = raw_url.trim();
        if !trimmed.is_empty() && provider_id != "heuristic" {
            match validate_base_url_with_policy(trimmed, state.allow_local_llm_endpoints) {
                Ok(clean) => {
                    if provider_id == "gemini"
                        && !same_origin_host(&clean, default_base_url_for("gemini"))
                    {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(json!({ "error": "Custom base_url overrides are not allowed for Gemini" })),
                        )
                            .into_response();
                    }
                    if let Some(entry) = guard.providers.get_mut(provider_id) {
                        let host_changed = !same_origin_host(&clean, &entry.base_url);
                        if host_changed && !entry.api_key.trim().is_empty() && supplied_new_key.is_none()
                        {
                            if provider_id == "opencode" && is_local_endpoint(&clean) {
                                entry.api_key.clear();
                            } else {
                                return (
                                    StatusCode::BAD_REQUEST,
                                    Json(json!({
                                        "error": "Provide an explicit api_key when changing base_url to a different host"
                                    })),
                                )
                                    .into_response();
                            }
                        }
                        entry.base_url = clean;
                    }
                }
                Err(msg) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(json!({ "error": msg })),
                    )
                        .into_response();
                }
            }
        }
    }

    if let Some(trimmed_key) = supplied_new_key {
        if provider_id != "heuristic" {
            if let Some(entry) = guard.providers.get_mut(provider_id) {
                entry.api_key = trimmed_key.to_string();
            }
        }
    }

    let next_model = req
        .model
        .as_deref()
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            guard
                .providers
                .get(provider_id)
                .map(|e| e.default_model.clone())
                .unwrap_or_else(|| default_model_for(provider_id).to_string())
        });

    if let Some(entry) = guard.providers.get_mut(provider_id) {
        entry.default_model = next_model.clone();
    }
    guard.active_provider = provider_id.to_string();
    guard.active_model = next_model;

    Json(guard.to_public_status(!state.admin_api_key.is_empty(), state.allow_local_llm_endpoints))
        .into_response()
}

#[derive(Deserialize, Default)]
struct TestLlmConnectionRequest {
    provider: Option<String>,
    model: Option<String>,
    base_url: Option<String>,
    api_key: Option<String>,
}

async fn test_llm_connection(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Option<Json<TestLlmConnectionRequest>>,
) -> impl IntoResponse {
    if let Some(resp) = require_admin_auth(&state.admin_api_key, &headers) {
        return resp;
    }
    let req = body.map(|b| b.0).unwrap_or_default();
    if let Some(ref raw_m) = req.model {
        let trimmed_m = raw_m.trim();
        if !trimmed_m.is_empty() && validate_model_id(trimmed_m).is_err() {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": "Invalid model identifier format" })),
            )
                .into_response();
        }
    }
    let guard = state.llm.read().await;
    let (provider, mut model, mut api_key, mut base_url) = guard
        .resolved_target(req.provider.as_deref(), req.model.as_deref());
    drop(guard);

    let supplied_key = req
        .api_key
        .as_deref()
        .map(str::trim)
        .filter(|k| !k.is_empty());

    if let Some(ref raw_url) = req.base_url {
        let trimmed = raw_url.trim();
        if !trimmed.is_empty() && provider != "heuristic" {
            match validate_base_url_with_policy(trimmed, state.allow_local_llm_endpoints) {
                Ok(clean) => {
                    if provider == "gemini"
                        && !same_origin_host(&clean, default_base_url_for("gemini"))
                    {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(json!({ "ok": false, "error": "Custom base_url overrides are not allowed for Gemini" })),
                        )
                            .into_response();
                    }
                    if !same_origin_host(&clean, &base_url) && supplied_key.is_none() {
                        if provider == "opencode" && is_local_endpoint(&clean) {
                            api_key.clear();
                        } else if !api_key.trim().is_empty() {
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(json!({
                                    "ok": false,
                                    "error": "Provide an explicit api_key when testing a custom base_url host"
                                })),
                            )
                                .into_response();
                        }
                    }
                    base_url = clean;
                }
                Err(msg) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(json!({ "ok": false, "error": msg })),
                    )
                        .into_response();
                }
            }
        }
    }
    if let Some(resp) = check_expensive_rate_limit(&state.admin_rate_limiter, MAX_EXPENSIVE_RPM) {
        return resp;
    }
    if let Some(trimmed) = supplied_key {
        api_key = trimmed.to_string();
    }
    if model.trim().is_empty() {
        model = default_model_for(&provider).to_string();
    }

    let (ok, latency_ms, reply, error) = ping_provider(
        &state.http,
        &provider,
        &model,
        &api_key,
        &base_url,
        state.allow_local_llm_endpoints,
    )
    .await;

    Json(json!({
        "ok": ok,
        "provider": provider,
        "model": model,
        "base_url": base_url,
        "latency_ms": latency_ms,
        "reply": reply,
        "error": error,
    }))
    .into_response()
}

async fn ensure_telemetry_conversations(state: &AppState) -> (Option<String>, Option<String>) {
    if let Some((ref sc, ref pc)) = *state.telemetry_convs.read().await {
        return (Some(sc.clone()), Some(pc.clone()));
    }
    let (sig_conv, pat_conv) = tokio::join!(
        state.meko.create_conversation(
            &state.meko.signal_datapack_id,
            "telemetry_inspector",
            "Self-Learning Status Probe",
        ),
        state.meko.create_conversation(
            &state.meko.pattern_datapack_id,
            "telemetry_inspector",
            "Pattern Self-Learning Probe",
        )
    );
    let (sc_opt, pc_opt) = (sig_conv.ok(), pat_conv.ok());
    if let (Some(ref sc), Some(ref pc)) = (&sc_opt, &pc_opt) {
        *state.telemetry_convs.write().await = Some((sc.clone(), pc.clone()));
    }
    (sc_opt, pc_opt)
}

async fn meko_telemetry(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    {
        let cache = state.telemetry_cache.read().await;
        if let Some((ts, ref cached)) = *cache {
            if ts.elapsed() < MEKO_CACHE_TTL {
                return Json(cached.clone()).into_response();
            }
        }
    }

    let (sig_conv, pat_conv) = ensure_telemetry_conversations(&state).await;

    let savings_path = format!(
        "/api/v1/datapacks/{}/token-savings",
        state.meko.signal_datapack_id
    );
    let metrics_path = format!(
        "/api/v1/datapacks/{}/metrics",
        state.meko.pattern_datapack_id
    );
    let pg_counts_fut = sqlx::query_as::<_, (i64, i64)>(
        "SELECT
            COUNT(*) FILTER (WHERE account_status = 'BLOCKED'),
            COUNT(*) FILTER (WHERE account_status = 'STEP_UP')
        FROM users",
    )
    .fetch_one(&state.db);

    let (sig_savings, pat_metrics, sig_sl, pat_sl, sig_qlog, pg_counts) = tokio::join!(
        state.meko.rest_get(&savings_path),
        state.meko.rest_get(&metrics_path),
        async {
            if let Some(ref c) = sig_conv {
                state
                    .meko
                    .selflearning_status(&state.meko.signal_datapack_id, c)
                    .await
                    .ok()
            } else {
                None
            }
        },
        async {
            if let Some(ref c) = pat_conv {
                state
                    .meko
                    .selflearning_status(&state.meko.pattern_datapack_id, c)
                    .await
                    .ok()
            } else {
                None
            }
        },
        async {
            if let Some(ref c) = sig_conv {
                state
                    .meko
                    .selflearning_query_log(&state.meko.signal_datapack_id, c, 1)
                    .await
                    .ok()
            } else {
                None
            }
        },
        pg_counts_fut
    );

    let (blocked_accounts_in_pg, step_up_accounts_in_pg) = pg_counts.unwrap_or((0, 0));

    let payload = json!({
        "signal_token_savings": sig_savings.ok(),
        "pattern_metrics": pat_metrics.ok(),
        "signal_self_learning": sig_sl,
        "pattern_self_learning": pat_sl,
        "signal_query_log": sig_qlog,
        "postgres_account_states": {
            "blocked": blocked_accounts_in_pg,
            "step_up": step_up_accounts_in_pg,
        }
    });
    *state.telemetry_cache.write().await = Some((Instant::now(), payload.clone()));
    Json(payload).into_response()
}

#[derive(Deserialize)]
struct VerifySelfLearningRequest {
    log_id: Option<String>,
}

async fn verify_meko_selflearning(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Option<Json<VerifySelfLearningRequest>>,
) -> impl IntoResponse {
    if let Some(resp) = require_admin_auth(&state.admin_api_key, &headers) {
        return resp;
    }
    if let Some(resp) = check_expensive_rate_limit(&state.admin_rate_limiter, MAX_EXPENSIVE_RPM) {
        return resp;
    }
    let sig_conv = match state
        .meko
        .create_conversation(
            &state.meko.signal_datapack_id,
            "telemetry_inspector",
            "Self-Learning Replay Verification",
        )
        .await
    {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("Failed creating self-learning verify conversation: {e}");
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({ "error": "Failed to connect to Meko Cloud" })),
            )
                .into_response();
        }
    };

    let mut target_log_ids: Vec<String> = Vec::new();
    if let Some(Json(req)) = body {
        if let Some(lid) = req.log_id.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
            target_log_ids.push(lid);
        }
    }

    if target_log_ids.is_empty() {
        if let Ok(sf) = state
            .meko
            .selflearning_shortfalls(&state.meko.signal_datapack_id, &sig_conv, "add_context", 1)
            .await
        {
            if let Some(arr) = sf.get("searches").and_then(|s| s.as_array()) {
                for item in arr.iter().take(3) {
                    if let Some(lid) = item.get("log_id").and_then(|v| v.as_str()) {
                        target_log_ids.push(lid.to_string());
                    }
                }
            }
        }
    }

    async fn verify_one_opt(state: &AppState, conv: &str, lid: Option<&str>) -> Option<Value> {
        let id = lid?;
        state
            .meko
            .selflearning_verify(&state.meko.signal_datapack_id, conv, id)
            .await
            .ok()
    }

    let (r0, r1, r2, updated_status) = tokio::join!(
        verify_one_opt(&state, &sig_conv, target_log_ids.first().map(String::as_str)),
        verify_one_opt(&state, &sig_conv, target_log_ids.get(1).map(String::as_str)),
        verify_one_opt(&state, &sig_conv, target_log_ids.get(2).map(String::as_str)),
        async {
            state
                .meko
                .selflearning_status(&state.meko.signal_datapack_id, &sig_conv)
                .await
                .ok()
        }
    );

    let verifications: Vec<Value> = [r0, r1, r2].into_iter().flatten().collect();
    invalidate_meko_caches(&state).await;

    Json(json!({
        "datapack_id": state.meko.signal_datapack_id,
        "verified_count": verifications.len(),
        "verifications": verifications,
        "updated_status": updated_status,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct EventsQuery {
    limit: Option<i64>,
    offset: Option<i64>,
    attacks_only: Option<bool>,
    scenario: Option<String>,
}

async fn list_events(
    State(state): State<Arc<AppState>>,
    Query(q): Query<EventsQuery>,
) -> impl IntoResponse {
    let limit = q.limit.unwrap_or(100).clamp(0, 500);
    let offset = q.offset.unwrap_or(0).clamp(0, 100_000);
    let events = if q.attacks_only.unwrap_or(false) {
        sqlx::query_as::<_, SecurityEvent>(
            "SELECT * FROM events WHERE is_attack_ground_truth = TRUE ORDER BY seq_no ASC LIMIT $1 OFFSET $2",
        )
        .bind(limit)
        .bind(offset)
        .fetch_all(&state.db)
        .await
    } else if let Some(sc) = q.scenario {
        sqlx::query_as::<_, SecurityEvent>(
            "SELECT * FROM events WHERE scenario_tag = $1 ORDER BY seq_no ASC LIMIT $2 OFFSET $3",
        )
        .bind(sc)
        .bind(limit)
        .bind(offset)
        .fetch_all(&state.db)
        .await
    } else {
        sqlx::query_as::<_, SecurityEvent>(
            "SELECT * FROM events ORDER BY seq_no ASC LIMIT $1 OFFSET $2",
        )
        .bind(limit)
        .bind(offset)
        .fetch_all(&state.db)
        .await
    };

    match events {
        Ok(rows) => Json(json!({ "events": rows })).into_response(),
        Err(e) => {
            tracing::error!("list_events query error: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "Failed to query events" })),
            )
                .into_response()
        }
    }
}

async fn list_runs(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    match sqlx::query_as::<_, BenchmarkRun>(
        "SELECT * FROM benchmark_runs ORDER BY created_at DESC LIMIT 20",
    )
    .fetch_all(&state.db)
    .await
    {
        Ok(runs) => Json(json!({ "runs": runs })).into_response(),
        Err(e) => {
            tracing::error!("list_runs query error: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "Failed to query benchmark runs" })),
            )
                .into_response()
        }
    }
}

#[derive(Deserialize)]
struct DecisionsQuery {
    attacks_or_flagged_only: Option<bool>,
    limit: Option<i64>,
}

async fn list_decisions(
    State(state): State<Arc<AppState>>,
    Path(run_id): Path<String>,
    Query(q): Query<DecisionsQuery>,
) -> impl IntoResponse {
    let limit = q.limit.unwrap_or(200).clamp(0, 2000);
    let rows = if q.attacks_or_flagged_only.unwrap_or(false) {
        sqlx::query_as::<_, AgentDecision>(
            "SELECT * FROM agent_decisions WHERE run_id = $1 AND (decision != 'ALLOW' OR signal_saved = TRUE OR reason LIKE '%Travel%' OR reason LIKE '%hardware%') ORDER BY seq_no ASC LIMIT $2",
        )
        .bind(&run_id)
        .bind(limit)
        .fetch_all(&state.db)
        .await
    } else {
        sqlx::query_as::<_, AgentDecision>(
            "SELECT * FROM agent_decisions WHERE run_id = $1 ORDER BY seq_no ASC LIMIT $2",
        )
        .bind(&run_id)
        .bind(limit)
        .fetch_all(&state.db)
        .await
    };

    match rows {
        Ok(decisions) => Json(json!({ "decisions": decisions })).into_response(),
        Err(e) => {
            tracing::error!("list_decisions query error: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "Failed to query decisions" })),
            )
                .into_response()
        }
    }
}

struct PendingDecisionRow<'a> {
    decision_id: String,
    run_id: &'a str,
    mode: &'a str,
    event_id: &'a str,
    seq_no: i32,
    user_id: &'a str,
    channel: &'a str,
    agent_name: &'static str,
    decision: &'static str,
    risk_score: i32,
    reason: String,
    signal_saved: bool,
    meko_conversation_id: Option<String>,
    meko_message_id: Option<String>,
    meko_memory_ids: Value,
    meko_retrievals: Value,
    postgres_context: Value,
    steps_before_takeover: Option<i32>,
    latency_ms: i32,
    tokens_used: i32,
}

async fn execute_single_mode(
    state: &AppState,
    llm_target: &ResolvedLlmTarget,
    mode: &str,
    users_map: &HashMap<String, UserProfile>,
    events: &[SecurityEvent],
    persistent_learning: bool,
    progress_tx: Option<&mpsc::Sender<Value>>,
) -> anyhow::Result<BenchmarkRun> {
    let run_id = format!("run_{}_{}", mode, &Uuid::new_v4().simple().to_string()[..8]);

    let convs = if mode == "with_meko" {
        Some(init_agent_conversations(&state.meko, &run_id).await?)
    } else {
        None
    };

    let mut blocked_cases: HashMap<&str, i32> = HashMap::new();
    let mut case_total_steps: HashMap<&str, i32> = HashMap::new();
    let mut false_positive_users: HashSet<&str> = HashSet::new();
    let mut attack_victim_users: HashSet<&str> = HashSet::new();
    for ev in events {
        if ev.is_attack_ground_truth {
            attack_victim_users.insert(ev.user_id.as_str());
        }
        if let Some(cid) = ev.attack_case_id.as_deref() {
            if let Some(ts) = ev.attack_total_steps {
                case_total_steps.entry(cid).or_insert(ts);
            } else {
                case_total_steps.entry(cid).or_insert(0);
            }
        }
    }

    let mut benign_count = 0i32;
    let mut total_tokens = 0i64;
    let mut total_latency = 0i64;
    let mut signals_saved = 0i32;

    let mut blocked_users: HashSet<String> = HashSet::new();
    let mut step_up_users: HashSet<String> = HashSet::new();
    let mut promoted_ring_signatures: HashSet<String> = HashSet::new();
    let mut write_through_patterns: Vec<(String, String)> =
        state.hitl_patterns.read().await.clone();
    let mut pending_rows: Vec<PendingDecisionRow<'_>> = Vec::with_capacity(events.len());

    let eval_env = convs.as_ref().map(|c| MekoEvalEnv {
        run_id: &run_id,
        db: &state.db,
        llm: llm_target,
        meko: &state.meko,
        http: &state.http,
        convs: c,
        persistent_learning,
    });

    for (idx, ev) in events.iter().enumerate() {
        if let Some(tx) = progress_tx {
            if tx.is_closed() {
                anyhow::bail!("Benchmark stream cancelled by client disconnect");
            }
        }
        if idx % 500 == 0 {
            tracing::info!("Run {run_id} ({mode}): processed {idx}/{} events", events.len());
        }
        let Some(raw_user) = users_map.get(&ev.user_id) else {
            continue;
        };
        let mut clean_user = raw_user.clone();
        clean_user.account_status = if blocked_users.contains(&ev.user_id) {
            "BLOCKED".to_string()
        } else if step_up_users.contains(&ev.user_id) {
            "STEP_UP".to_string()
        } else {
            "NORMAL".to_string()
        };
        let user = &clean_user;

        let eval = if let Some(ref env) = eval_env {
            evaluate_with_meko(
                env,
                user,
                ev,
                &mut blocked_users,
                &mut step_up_users,
                &mut promoted_ring_signatures,
                &mut write_through_patterns,
            )
            .await
        } else {
            evaluate_without_meko(user, ev)
        };

        total_tokens += eval.tokens_used as i64;
        total_latency += eval.latency_ms as i64;
        if eval.signal_saved {
            signals_saved += 1;
        }

        let mut steps_before_takeover = None;
        if ev.is_attack_ground_truth {
            if let (Some(case_id), Some(step), Some(total_steps)) = (
                ev.attack_case_id.as_deref(),
                ev.attack_step_index,
                ev.attack_total_steps,
            ) {
                if eval.decision == "BLOCK" && !blocked_cases.contains_key(case_id) {
                    let early = (total_steps - step).max(0);
                    blocked_cases.insert(case_id, step);
                    steps_before_takeover = Some(early);
                }
            }
        } else {
            benign_count += 1;
            if eval.decision == "BLOCK" && !attack_victim_users.contains(ev.user_id.as_str()) {
                false_positive_users.insert(ev.user_id.as_str());
            }
        }

        let dec_id = format!("dec_{}", &Uuid::new_v4().simple().to_string()[..12]);
        pending_rows.push(PendingDecisionRow {
            decision_id: dec_id,
            run_id: &run_id,
            mode,
            event_id: &ev.event_id,
            seq_no: ev.seq_no,
            user_id: &ev.user_id,
            channel: &ev.channel,
            agent_name: eval.agent_name,
            decision: eval.decision,
            risk_score: eval.risk_score,
            reason: eval.reason,
            signal_saved: eval.signal_saved,
            meko_conversation_id: eval.meko_conversation_id,
            meko_message_id: eval.meko_message_id,
            meko_memory_ids: json!(eval.meko_memory_ids),
            meko_retrievals: json!(eval.meko_retrievals),
            postgres_context: json!(eval.postgres_context),
            steps_before_takeover,
            latency_ms: eval.latency_ms,
            tokens_used: eval.tokens_used,
        });

        if let Some(tx) = progress_tx {
            let processed = idx + 1;
            if processed % 100 == 0 || processed == events.len() {
                let _ = tx
                    .send(json!({
                        "type": "progress",
                        "mode": mode,
                        "run_id": run_id,
                        "processed": processed,
                        "total": events.len(),
                        "caught_early": blocked_cases.len(),
                        "total_attacks": case_total_steps.len(),
                        "signals_saved": signals_saved,
                    }))
                    .await;
            }
        }
    }

    let total_attacks = case_total_steps.len() as i32;
    let mut caught_early_count = 0i32;
    let mut sum_steps_early = 0i32;
    for (case_id, blocked_step) in &blocked_cases {
        let total_steps = case_total_steps
            .get(case_id)
            .copied()
            .filter(|ts| *ts > 0)
            .unwrap_or(*blocked_step);
        if *blocked_step < total_steps {
            caught_early_count += 1;
            sum_steps_early += total_steps - *blocked_step;
        }
    }

    let avg_steps_early = if caught_early_count > 0 {
        sum_steps_early as f64 / caught_early_count as f64
    } else {
        0.0
    };
    let avg_latency = if !events.is_empty() {
        total_latency as f64 / events.len() as f64
    } else {
        0.0
    };
    let missed = total_attacks - caught_early_count;

    let clamped_total_tokens = total_tokens.clamp(0, i32::MAX as i64) as i32;

    let mut tx = state.db.begin().await?;
    if mode == "with_meko" {
        sqlx::query("UPDATE users SET account_status = 'NORMAL'")
            .execute(&mut *tx)
            .await?;
        if !step_up_users.is_empty() {
            let step_vec: Vec<String> = step_up_users.into_iter().collect();
            sqlx::query("UPDATE users SET account_status = 'STEP_UP' WHERE user_id = ANY($1)")
                .bind(&step_vec)
                .execute(&mut *tx)
                .await?;
        }
        if !blocked_users.is_empty() {
            let blk_vec: Vec<String> = blocked_users.into_iter().collect();
            sqlx::query("UPDATE users SET account_status = 'BLOCKED' WHERE user_id = ANY($1)")
                .bind(&blk_vec)
                .execute(&mut *tx)
                .await?;
        }
    }
    let run = sqlx::query_as::<_, BenchmarkRun>(
        "INSERT INTO benchmark_runs (
            run_id, mode, total_events, total_attacks, caught_before_takeover,
            missed_takeovers, false_positives, benign_evaluated, avg_steps_early,
            total_tokens, avg_latency_ms, signals_saved_to_meko
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
        RETURNING *",
    )
    .bind(&run_id)
    .bind(mode)
    .bind(events.len() as i32)
    .bind(total_attacks)
    .bind(caught_early_count)
    .bind(missed)
    .bind(false_positive_users.len() as i32)
    .bind(benign_count)
    .bind(avg_steps_early)
    .bind(clamped_total_tokens)
    .bind(avg_latency)
    .bind(signals_saved)
    .fetch_one(&mut *tx)
    .await?;

    for chunk in pending_rows.chunks(200) {
        let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
            "INSERT INTO agent_decisions (
                decision_id, run_id, mode, event_id, seq_no, user_id, channel, agent_name,
                decision, risk_score, reason, signal_saved, meko_conversation_id, meko_message_id,
                meko_memory_ids, meko_retrievals, postgres_context, steps_before_takeover, latency_ms, tokens_used
            ) ",
        );
        qb.push_values(chunk, |mut b, row| {
            b.push_bind(&row.decision_id)
                .push_bind(row.run_id)
                .push_bind(row.mode)
                .push_bind(row.event_id)
                .push_bind(row.seq_no)
                .push_bind(row.user_id)
                .push_bind(row.channel)
                .push_bind(row.agent_name)
                .push_bind(row.decision)
                .push_bind(row.risk_score)
                .push_bind(&row.reason)
                .push_bind(row.signal_saved)
                .push_bind(&row.meko_conversation_id)
                .push_bind(&row.meko_message_id)
                .push_bind(&row.meko_memory_ids)
                .push_bind(&row.meko_retrievals)
                .push_bind(&row.postgres_context)
                .push_bind(row.steps_before_takeover)
                .push_bind(row.latency_ms)
                .push_bind(row.tokens_used);
        });
        qb.build().execute(&mut *tx).await?;
    }

    tx.commit().await?;

    Ok(run)
}

async fn run_benchmark(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<RunBenchmarkRequest>,
) -> impl IntoResponse {
    if let Some(resp) = require_admin_auth(&state.admin_api_key, &headers) {
        return resp;
    }
    let mode = req.mode.unwrap_or_else(|| "both".to_string());
    if !matches!(mode.as_str(), "both" | "with_meko" | "without_meko") {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Unsupported benchmark mode. Choose both, with_meko, or without_meko." })),
        )
            .into_response();
    }
    if let Some(ref prov) = req.provider {
        if !prov.trim().is_empty() && normalize_provider_id(prov).is_none() {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "Unsupported LLM provider in benchmark request." })),
            )
                .into_response();
        }
    }
    if let Some(ref mdl) = req.model {
        let trimmed_m = mdl.trim();
        if !trimmed_m.is_empty() && validate_model_id(trimmed_m).is_err() {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "Invalid model identifier format in benchmark request." })),
            )
                .into_response();
        }
    }
    let Ok(_bench_guard) = state.benchmark_lock.try_lock() else {
        return (
            StatusCode::CONFLICT,
            Json(json!({
                "error": "A benchmark evaluation is already in progress. Please wait for completion."
            })),
        )
            .into_response();
    };
    if let Some(resp) = check_expensive_rate_limit(&state.admin_rate_limiter, MAX_EXPENSIVE_RPM) {
        return resp;
    }
    let users = match sqlx::query_as::<_, UserProfile>("SELECT * FROM users")
        .fetch_all(&state.db)
        .await
    {
        Ok(u) => u,
        Err(e) => {
            tracing::error!("run_benchmark users query error: {e}");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "Failed to load user profiles for benchmark" })),
            )
                .into_response();
        }
    };
    let users_map: HashMap<String, UserProfile> =
        users.into_iter().map(|u| (u.user_id.clone(), u)).collect();

    let limit = req.max_events.unwrap_or(2000).clamp(10, 2000) as i64;
    let events = match sqlx::query_as::<_, SecurityEvent>(
        "SELECT * FROM events ORDER BY seq_no ASC LIMIT $1",
    )
    .bind(limit)
    .fetch_all(&state.db)
    .await
    {
        Ok(ev) => ev,
        Err(e) => {
            tracing::error!("run_benchmark events query error: {e}");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "Failed to load event stream for benchmark" })),
            )
                .into_response();
        }
    };

    let llm_target = state
        .llm
        .read()
        .await
        .resolve_target(req.provider.as_deref(), req.model.as_deref());

    let mut results = Vec::new();
    let persistent_learning = req.persistent_learning.unwrap_or(false);

    if mode == "both" || mode == "without_meko" {
        match execute_single_mode(
            &state,
            &llm_target,
            "without_meko",
            &users_map,
            &events,
            persistent_learning,
            None,
        )
        .await
        {
            Ok(r) => results.push(r),
            Err(e) => {
                tracing::error!("run_benchmark (without_meko) execution error: {e}");
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": "Benchmark execution failed (without_meko)" })),
                )
                    .into_response();
            }
        }
    }
    if mode == "both" || mode == "with_meko" {
        match execute_single_mode(
            &state,
            &llm_target,
            "with_meko",
            &users_map,
            &events,
            persistent_learning,
            None,
        )
        .await
        {
            Ok(r) => results.push(r),
            Err(e) => {
                tracing::error!("run_benchmark (with_meko) execution error: {e}");
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": "Benchmark execution failed (with_meko)" })),
                )
                    .into_response();
            }
        }
    }

    invalidate_meko_caches(&state).await;
    Json(json!({ "runs": results })).into_response()
}

async fn run_benchmark_stream(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<RunBenchmarkRequest>,
) -> Response {
    if let Some(resp) = require_admin_auth(&state.admin_api_key, &headers) {
        return resp;
    }
    let req_mode = req.mode.as_deref().unwrap_or("both");
    if !matches!(req_mode, "both" | "with_meko" | "without_meko") {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Unsupported benchmark mode. Choose both, with_meko, or without_meko." })),
        )
            .into_response();
    }
    if let Some(ref prov) = req.provider {
        if !prov.trim().is_empty() && normalize_provider_id(prov).is_none() {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "Unsupported LLM provider in benchmark stream request." })),
            )
                .into_response();
        }
    }
    if let Some(ref mdl) = req.model {
        let trimmed_m = mdl.trim();
        if !trimmed_m.is_empty() && validate_model_id(trimmed_m).is_err() {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "Invalid model identifier format in benchmark stream request." })),
            )
                .into_response();
        }
    }
    let Ok(bench_guard) = state.benchmark_lock.clone().try_lock_owned() else {
        return (
            StatusCode::CONFLICT,
            Json(json!({
                "error": "A benchmark evaluation is already in progress. Please wait for completion."
            })),
        )
            .into_response();
    };
    if let Some(resp) = check_expensive_rate_limit(&state.admin_rate_limiter, MAX_EXPENSIVE_RPM) {
        return resp;
    }

    let (tx, rx) = mpsc::channel::<Result<Event, Infallible>>(32);
    let state_clone = state.clone();

    tokio::spawn(async move {
        let _guard = bench_guard;
        let (prog_tx, mut prog_rx) = mpsc::channel::<Value>(32);
        let tx_forward = tx.clone();

        let forwarder = tokio::spawn(async move {
            while let Some(msg) = prog_rx.recv().await {
                let evt = Event::default().data(msg.to_string());
                if tx_forward.send(Ok(evt)).await.is_err() {
                    break;
                }
            }
        });

        let users_res = sqlx::query_as::<_, UserProfile>("SELECT * FROM users")
            .fetch_all(&state_clone.db)
            .await;
        let limit = req.max_events.unwrap_or(2000).clamp(10, 2000) as i64;
        let events_res = sqlx::query_as::<_, SecurityEvent>(
            "SELECT * FROM events ORDER BY seq_no ASC LIMIT $1",
        )
        .bind(limit)
        .fetch_all(&state_clone.db)
        .await;

        match (users_res, events_res) {
            (Ok(users), Ok(events)) => {
                let users_map: HashMap<String, UserProfile> =
                    users.into_iter().map(|u| (u.user_id.clone(), u)).collect();
                let mode = req.mode.unwrap_or_else(|| "both".to_string());
                let llm_target = state_clone
                    .llm
                    .read()
                    .await
                    .resolve_target(req.provider.as_deref(), req.model.as_deref());
                let persistent_learning = req.persistent_learning.unwrap_or(false);
                let mut results = Vec::new();
                let mut err_msg: Option<String> = None;

                if mode == "both" || mode == "without_meko" {
                    match execute_single_mode(
                        &state_clone,
                        &llm_target,
                        "without_meko",
                        &users_map,
                        &events,
                        persistent_learning,
                        Some(&prog_tx),
                    )
                    .await
                    {
                        Ok(r) => results.push(r),
                        Err(e) => err_msg = Some(format!("without_meko failed: {e}")),
                    }
                }
                if err_msg.is_none() && (mode == "both" || mode == "with_meko") {
                    match execute_single_mode(
                        &state_clone,
                        &llm_target,
                        "with_meko",
                        &users_map,
                        &events,
                        persistent_learning,
                        Some(&prog_tx),
                    )
                    .await
                    {
                        Ok(r) => results.push(r),
                        Err(e) => err_msg = Some(format!("with_meko failed: {e}")),
                    }
                }

                drop(prog_tx);
                let _ = forwarder.await;
                invalidate_meko_caches(&state_clone).await;

                let final_payload = match err_msg {
                    Some(e) => json!({ "type": "error", "error": e }),
                    None => json!({ "type": "complete", "runs": results }),
                };
                let _ = tx
                    .send(Ok(Event::default().data(final_payload.to_string())))
                    .await;
            }
            _ => {
                drop(prog_tx);
                let _ = forwarder.await;
                let _ = tx
                    .send(Ok(Event::default().data(
                        json!({ "type": "error", "error": "Failed loading users or events" })
                            .to_string(),
                    )))
                    .await;
            }
        }
    });

    Sse::new(ReceiverStream::new(rx))
        .keep_alive(KeepAlive::default())
        .into_response()
}

async fn get_cached_audit_bundle(state: &AppState, scope: ExportScope) -> AuditExportBundle {
    let key = scope.as_str();
    {
        let cache = state.audit_bundle_cache.read().await;
        if let Some((ts, bundle)) = cache.get(key) {
            if ts.elapsed() < MEKO_CACHE_TTL {
                return bundle.clone();
            }
        }
    }
    let built = build_audit_bundle(&state.db, scope).await;
    state
        .audit_bundle_cache
        .write()
        .await
        .insert(key.to_string(), (Instant::now(), built.clone()));
    built
}

async fn build_audit_bundle(db: &PgPool, scope: ExportScope) -> AuditExportBundle {
    let need_cases = matches!(scope, ExportScope::Full | ExportScope::Cases);
    let need_decisions = matches!(scope, ExportScope::Full | ExportScope::Decisions);

    let latest_with = sqlx::query_as::<_, BenchmarkRun>(
        "SELECT * FROM benchmark_runs WHERE mode = 'with_meko' AND total_events > 0 ORDER BY created_at DESC LIMIT 1",
    )
    .fetch_optional(db)
    .await
    .ok()
    .flatten();

    let target_event_count = latest_with.as_ref().map(|r| r.total_events).unwrap_or(2000);
    let without_fut = sqlx::query_as::<_, BenchmarkRun>(
        "SELECT * FROM benchmark_runs
         WHERE mode = 'without_meko' AND total_events > 0
         ORDER BY (total_events = $1) DESC, created_at DESC
         LIMIT 1",
    )
    .bind(target_event_count)
    .fetch_optional(db);

    let without_res = without_fut.await;
    let latest_without = without_res.ok().flatten();
    let with_run_id = latest_with
        .as_ref()
        .map(|r| r.run_id.clone())
        .unwrap_or_default();
    let without_run_id = latest_without
        .as_ref()
        .map(|r| r.run_id.clone())
        .unwrap_or_default();

    let (cases_data, decisions_vec) = tokio::join!(
        async {
            if !need_cases {
                return None;
            }
            let (atk_res, users_res, w_dec_res, wo_dec_res) = tokio::join!(
                sqlx::query_as::<_, SecurityEvent>(
                    "SELECT * FROM events WHERE is_attack_ground_truth = TRUE ORDER BY seq_no ASC",
                )
                .fetch_all(db),
                sqlx::query_as::<_, UserProfile>("SELECT * FROM users").fetch_all(db),
                sqlx::query_as::<_, AgentDecision>(
                    "SELECT * FROM agent_decisions WHERE run_id = $1 ORDER BY seq_no ASC",
                )
                .bind(&with_run_id)
                .fetch_all(db),
                sqlx::query_as::<_, AgentDecision>(
                    "SELECT * FROM agent_decisions WHERE run_id = $1 ORDER BY seq_no ASC",
                )
                .bind(&without_run_id)
                .fetch_all(db)
            );
            Some((
                atk_res.unwrap_or_default(),
                users_res.unwrap_or_default(),
                w_dec_res.unwrap_or_default(),
                wo_dec_res.unwrap_or_default(),
            ))
        },
        async {
            if !need_decisions || with_run_id.is_empty() {
                return Vec::new();
            }
            sqlx::query_as::<_, AgentDecision>(
                "SELECT * FROM agent_decisions WHERE run_id = $1 AND (decision != 'ALLOW' OR signal_saved = TRUE OR reason LIKE '%Travel%' OR reason LIKE '%hardware%') ORDER BY seq_no ASC LIMIT 500",
            )
            .bind(&with_run_id)
            .fetch_all(db)
            .await
            .unwrap_or_default()
        }
    );

    let cases_vec = if let Some((attack_events, users, with_decisions, without_decisions)) =
        cases_data
    {
        let mut full_case_meta: HashMap<String, (i32, f64)> = HashMap::new();
        for ev in &attack_events {
            if let Some(ref cid) = ev.attack_case_id {
                let entry = full_case_meta
                    .entry(cid.clone())
                    .or_insert_with(|| (ev.attack_total_steps.unwrap_or(1), 0.0));
                if let Some(ts) = ev.attack_total_steps {
                    entry.0 = entry.0.max(ts);
                }
                if let Some(amt) = ev.tx_amount_usd {
                    if ev.attack_step_index == ev.attack_total_steps || amt > entry.1 {
                        entry.1 = amt;
                    }
                }
            }
        }

        let max_evaluated_seq = if latest_with
            .as_ref()
            .map(|r| r.total_events < 2000)
            .unwrap_or(false)
            && !with_decisions.is_empty()
        {
            with_decisions.iter().map(|d| d.seq_no).max().unwrap_or(i32::MAX)
        } else {
            i32::MAX
        };
        let users_map: HashMap<&str, &str> = users
            .iter()
            .map(|u| (u.user_id.as_str(), u.handle.as_str()))
            .collect();
        let with_by_ev: HashMap<&str, &AgentDecision> = with_decisions
            .iter()
            .map(|d| (d.event_id.as_str(), d))
            .collect();
        let without_by_ev: HashMap<&str, &AgentDecision> = without_decisions
            .iter()
            .map(|d| (d.event_id.as_str(), d))
            .collect();

        let mut grouped: HashMap<String, Vec<SecurityEvent>> = HashMap::new();
        for ev in attack_events {
            if ev.seq_no > max_evaluated_seq {
                continue;
            }
            if let Some(cid) = ev.attack_case_id.clone() {
                grouped.entry(cid).or_default().push(ev);
            }
        }

        let mut keys: Vec<String> = grouped.keys().cloned().collect();
        keys.sort();
        let mut cases = Vec::with_capacity(keys.len());

        for cid in keys {
            let evs = &grouped[&cid];
            let first = &evs[0];
            let last = &evs[evs.len() - 1];
            let (full_steps, full_at_risk) = full_case_meta
                .get(&cid)
                .copied()
                .unwrap_or_else(|| {
                    (
                        first.attack_total_steps.unwrap_or(evs.len() as i32),
                        last.tx_amount_usd.unwrap_or(0.0),
                    )
                });
            let total_steps = full_steps;
            let at_risk = if full_at_risk > 0.0 {
                full_at_risk
            } else {
                last.tx_amount_usd.unwrap_or(0.0)
            };
            let victim_handle = users_map
                .get(first.user_id.as_str())
                .copied()
                .unwrap_or(&first.user_id)
                .to_string();

            let mut wo_block_step = None;
            let mut wo_dec = "ALLOW";
            for e in evs {
                if let Some(d) = without_by_ev.get(e.event_id.as_str()) {
                    if d.decision == "BLOCK" && wo_block_step.is_none() {
                        wo_block_step = e.attack_step_index;
                        wo_dec = "BLOCK";
                    } else if wo_block_step.is_none() && d.decision == "STEP_UP" {
                        wo_dec = "STEP_UP";
                    }
                }
            }

            let mut w_block_step = None;
            let mut w_dec = "ALLOW";
            for e in evs {
                if let Some(d) = with_by_ev.get(e.event_id.as_str()) {
                    if d.decision == "BLOCK" && w_block_step.is_none() {
                        w_block_step = e.attack_step_index;
                        w_dec = "BLOCK";
                    } else if w_block_step.is_none() && d.decision == "STEP_UP" {
                        w_dec = "STEP_UP";
                    }
                }
            }

            let wo_eff = wo_block_step.unwrap_or(total_steps);
            let w_eff = w_block_step.unwrap_or(total_steps);
            let earlier = (wo_eff - w_eff).max(0);
            let saved = if w_block_step.map(|s| s < total_steps).unwrap_or(false) {
                at_risk
            } else {
                0.0
            };

            cases.push(AttackCaseComparison {
                attack_case_id: cid,
                scenario_tag: first.scenario_tag.clone(),
                victim_user_id: first.user_id.clone(),
                victim_handle,
                total_steps,
                at_risk_usd: at_risk,
                without_meko_decision: wo_dec.to_string(),
                without_meko_step: wo_block_step,
                with_meko_decision: w_dec.to_string(),
                with_meko_step: w_block_step,
                steps_earlier_with_meko: earlier,
                saved_usd: saved,
            });
        }
        cases
    } else {
        Vec::new()
    };

    let total_saved_usd: f64 = cases_vec.iter().map(|c| c.saved_usd).sum();

    AuditExportBundle {
        title: "AEGIS-MEKO Web3 ATO Multi-Agent Audit Report".to_string(),
        generated_at: chrono::Utc::now().to_rfc3339(),
        scope: scope.as_str().to_string(),
        summary: if scope == ExportScope::Full {
            Some(ExportSummary {
                with_meko: latest_with,
                without_meko: latest_without,
                total_saved_usd,
            })
        } else {
            None
        },
        cases: if need_cases { Some(cases_vec) } else { None },
        decisions: if need_decisions {
            Some(decisions_vec)
        } else {
            None
        },
    }
}

async fn compare_cases(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let bundle = get_cached_audit_bundle(&state, ExportScope::Cases).await;
    Json(json!({ "cases": bundle.cases.unwrap_or_default() })).into_response()
}

async fn get_trace_detail(
    State(state): State<Arc<AppState>>,
    Path(decision_id): Path<String>,
) -> impl IntoResponse {
    let dec = match sqlx::query_as::<_, AgentDecision>(
        "SELECT * FROM agent_decisions WHERE decision_id = $1",
    )
    .bind(&decision_id)
    .fetch_optional(&state.db)
    .await
    {
        Ok(Some(d)) => d,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "Decision not found" })),
            )
                .into_response()
        }
        Err(e) => {
            tracing::error!("get_trace_detail query error: {e}");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "Failed to query decision trace" })),
            )
                .into_response();
        }
    };

    let (ev_res, user_res, meko_live_trace, timeline_res) = tokio::join!(
        sqlx::query_as::<_, SecurityEvent>("SELECT * FROM events WHERE event_id = $1")
            .bind(&dec.event_id)
            .fetch_optional(&state.db),
        sqlx::query_as::<_, UserProfile>("SELECT * FROM users WHERE user_id = $1")
            .bind(&dec.user_id)
            .fetch_optional(&state.db),
        async {
            if let (Some(cid), Some(mid)) = (
                dec.meko_conversation_id.as_ref(),
                dec.meko_message_id.as_ref(),
            ) {
                let cache_key = format!("{cid}:{mid}");
                if let Some(cached) = state.trace_meko_cache.read().await.get(&cache_key) {
                    return cached.clone();
                }
                let fetched = state
                    .meko
                    .rest_get(&format!(
                        "/api/v1/datapacks/{}/conversations/{}/messages/{}/decision-trace",
                        state.meko.signal_datapack_id, cid, mid
                    ))
                    .await
                    .ok();
                if let Some(ref trace_val) = fetched {
                    let mut guard = state.trace_meko_cache.write().await;
                    if guard.len() >= 256 {
                        guard.clear();
                    }
                    guard.insert(cache_key, Some(trace_val.clone()));
                }
                fetched
            } else {
                None
            }
        },
        sqlx::query_as::<_, AgentDecision>(
            "SELECT * FROM agent_decisions WHERE run_id = $1 AND user_id = $2 ORDER BY seq_no ASC",
        )
        .bind(&dec.run_id)
        .bind(&dec.user_id)
        .fetch_all(&state.db)
    );
    let event = ev_res.ok().flatten();
    let user = user_res.ok().flatten();
    let timeline_decisions = timeline_res.unwrap_or_default();

    let revoke_calldata = if dec.decision == "BLOCK" {
        let decoded_ev = event.as_ref().and_then(extract_event_web3_intent);
        resolve_countermeasure_calldata(
            decoded_ev.as_ref(),
            event
                .as_ref()
                .and_then(|e| e.contract_action.as_deref()),
            event
                .as_ref()
                .and_then(|e| e.destination_address.as_deref()),
        )
    } else {
        None
    };
    let siem_payload = if dec.decision == "BLOCK" {
        Some(build_siem_alert_payload(
            &dec.user_id,
            user.as_ref()
                .map(|u| u.handle.as_str())
                .unwrap_or(&dec.user_id),
            &dec.agent_name,
            dec.risk_score,
            &dec.reason,
            revoke_calldata.as_deref(),
            &dec.meko_memory_ids,
        ))
    } else {
        None
    };

    Json(json!({
        "decision": dec,
        "event": event,
        "user": user,
        "user_timeline": timeline_decisions,
        "meko_live_decision_trace": meko_live_trace,
        "revoke_calldata": revoke_calldata,
        "siem_payload": siem_payload,
    }))
    .into_response()
}

async fn get_live_sandbox_state(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let (acc_res, ev_res) = tokio::join!(
        sqlx::query_as::<_, LiveSandboxAccount>(
            "SELECT user_id, handle, wallet_address, home_country, home_city, baseline_device_hash, baseline_ip_prefix, avg_tx_usd, account_balance_usd, whitelisted_addresses, account_status FROM live_sandbox_accounts ORDER BY user_id ASC",
        )
        .fetch_all(&state.db),
        sqlx::query_as::<_, LiveSandboxEvent>(
            "SELECT * FROM live_sandbox_events ORDER BY seq_no DESC LIMIT 50",
        )
        .fetch_all(&state.db)
    );

    Json(json!({
        "accounts": acc_res.unwrap_or_default(),
        "events": ev_res.unwrap_or_default(),
    }))
}

async fn ensure_sandbox_conversations(
    state: &AppState,
    sandbox_run_id: &str,
) -> Option<AgentConversations> {
    if let Some(existing) = state.sandbox_convs.read().await.clone() {
        return Some(existing);
    }
    if let Some(restored) = crate::bootstrap::load_sandbox_convs_meta(&state.db).await {
        let mut guard = state.sandbox_convs.write().await;
        if let Some(ref race_existing) = *guard {
            return Some(race_existing.clone());
        }
        *guard = Some(restored.clone());
        return Some(restored);
    }
    let created = init_agent_conversations(&state.meko, sandbox_run_id).await.ok()?;
    let mut guard = state.sandbox_convs.write().await;
    if let Some(ref race_existing) = *guard {
        return Some(race_existing.clone());
    }
    *guard = Some(created.clone());
    drop(guard);
    crate::bootstrap::save_sandbox_convs_meta(&state.db, &created).await;
    Some(created)
}

async fn evaluate_live_event(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<LiveEvaluateRequest>,
) -> impl IntoResponse {
    if let Some(resp) = require_admin_auth(&state.admin_api_key, &headers) {
        return resp;
    }
    if let Some(resp) = check_expensive_rate_limit(&state.admin_rate_limiter, MAX_EXPENSIVE_RPM) {
        return resp;
    }
    let llm_target = state.llm.read().await.resolve_target(None, None);
    let sandbox_run_id = state.sandbox_run_id.read().await.clone();
    let session_convs = ensure_sandbox_conversations(&state, &sandbox_run_id).await;
    let (mut wt_signals, mut wt_patterns) = state.sandbox_write_through.read().await.clone();
    wt_signals.extend(state.hitl_signals.read().await.iter().cloned());
    wt_patterns.extend(state.hitl_patterns.read().await.iter().cloned());
    let deps = SandboxEvalDeps {
        db: &state.db,
        llm: &llm_target,
        meko: &state.meko,
        http: &state.http,
        sandbox_run_id: &sandbox_run_id,
        session_convs: session_convs.as_ref(),
        write_through_signals: &wt_signals,
        write_through_patterns: &wt_patterns,
    };
    match evaluate_live_sandbox_event(&deps, req).await {
        Ok(outcome) => {
            if outcome.new_signal.is_some() || outcome.new_pattern.is_some() {
                let mut wt = state.sandbox_write_through.write().await;
                if let Some(sig) = outcome.new_signal {
                    wt.0.push(sig);
                }
                if let Some(pat) = outcome.new_pattern {
                    wt.1.push(pat);
                }
            }
            invalidate_meko_caches(&state).await;
            Json(json!({ "evaluation": outcome.event })).into_response()
        }
        Err(e) => {
            tracing::error!("Live sandbox evaluation failed: {e}");
            let raw = e.to_string();
            let client_msg = if raw.starts_with("Unknown sandbox account") {
                raw
            } else {
                "Live sandbox evaluation failed".to_string()
            };
            (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": client_msg })),
            )
                .into_response()
        }
    }
}

pub struct ExtractedRpcIntent {
    pub decoded: Option<DecodedWeb3Intent>,
    pub destination: Option<String>,
    pub calldata: Option<String>,
    pub eip712_typed_data: Option<Value>,
    pub inferred_value_usd: Option<f64>,
}

fn parse_wei_hex_to_est_usd(raw_val: &str) -> Option<f64> {
    let trimmed = raw_val.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))?;
    if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let nz = hex.trim_start_matches('0');
    if nz.is_empty() {
        return Some(0.0);
    }
    if nz.len() > 30 {
        return Some(1_000_000_000.0);
    }
    let wei = u128::from_str_radix(nz, 16).ok()?;
    let eth = (wei as f64) / 1e18_f64;
    Some(((eth * 3200.0) * 100.0).round() / 100.0)
}

pub fn extract_rpc_firewall_intent(
    method: &str,
    params: &[Value],
) -> Result<ExtractedRpcIntent, &'static str> {
    match method {
        "eth_sendTransaction" | "eth_signTransaction" => {
            let tx_obj = params
                .first()
                .and_then(|v| v.as_object())
                .ok_or("eth_sendTransaction requires transaction object in params[0]")?;
            let to_addr = tx_obj
                .get("to")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let data_raw = tx_obj
                .get("data")
                .or_else(|| tx_obj.get("input"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());

            let (decoded, data_hex) = match data_raw {
                None | Some("0x") | Some("0X") => (None, None),
                Some(raw_hex) => {
                    let dec = decode_evm_calldata(raw_hex)
                        .ok_or("Invalid hex calldata in transaction data field")?;
                    (Some(dec), Some(raw_hex.to_string()))
                }
            };

            let inferred_value_usd = tx_obj
                .get("value")
                .and_then(|v| v.as_str())
                .and_then(parse_wei_hex_to_est_usd);

            let destination = decoded
                .as_ref()
                .and_then(|d| d.spender_or_target.clone())
                .or(to_addr);
            Ok(ExtractedRpcIntent {
                decoded,
                destination,
                calldata: data_hex,
                eip712_typed_data: None,
                inferred_value_usd,
            })
        }
        "eth_signTypedData_v4" | "eth_signTypedData_v3" | "eth_signTypedData" => {
            let looks_like_td = |v: &Value| {
                v.is_object()
                    || v.as_str()
                        .map(|s| s.trim_start().starts_with('{'))
                        .unwrap_or(false)
            };
            let td_val = if params.len() >= 2 {
                if looks_like_td(&params[1]) {
                    &params[1]
                } else if looks_like_td(&params[0]) {
                    &params[0]
                } else {
                    &params[1]
                }
            } else if let Some(first) = params.first() {
                first
            } else {
                return Err("eth_signTypedData requires typed-data payload in params");
            };
            let decoded = decode_eip712_typed_data(td_val)
                .ok_or("Invalid or unsupported EIP-712 typed-data payload")?;
            let destination = decoded.spender_or_target.clone();
            Ok(ExtractedRpcIntent {
                decoded: Some(decoded),
                destination,
                calldata: None,
                eip712_typed_data: Some(td_val.clone()),
                inferred_value_usd: None,
            })
        }
        _ => Err("Unsupported RPC method. Supported: eth_sendTransaction, eth_signTransaction, eth_signTypedData_v4, eth_signTypedData_v3, eth_signTypedData"),
    }
}

async fn intercept_web3_rpc(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    raw_body: Result<Json<Value>, JsonRejection>,
) -> impl IntoResponse {
    let Json(rpc_val) = match raw_body {
        Ok(v) => v,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": "Invalid JSON-RPC payload" }
                })),
            )
                .into_response();
        }
    };
    let Some(rpc_obj) = rpc_val.as_object() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32600, "message": "Invalid Request: expected JSON-RPC object" }
            })),
        )
            .into_response();
    };

    let rpc_id = rpc_obj.get("id").cloned().unwrap_or(Value::Null);
    let jsonrpc_ver = rpc_obj
        .get("jsonrpc")
        .and_then(|v| v.as_str())
        .unwrap_or("2.0")
        .to_string();
    let Some(method_str) = rpc_obj.get("method").and_then(|v| v.as_str()) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "jsonrpc": jsonrpc_ver,
                "id": rpc_id,
                "error": { "code": -32600, "message": "Missing string 'method' field" }
            })),
        )
            .into_response();
    };
    let params: Vec<Value> = match rpc_obj.get("params") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(arr)) => arr.clone(),
        Some(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "jsonrpc": jsonrpc_ver,
                    "id": rpc_id,
                    "error": { "code": -32602, "message": "JSON-RPC 'params' must be an array" }
                })),
            )
                .into_response();
        }
    };
    let is_dry_run = rpc_obj
        .get("dry_run")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    if !is_dry_run && require_admin_auth(&state.admin_api_key, &headers).is_some() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "jsonrpc": jsonrpc_ver,
                "id": rpc_id,
                "error": {
                    "code": -32003,
                    "message": "Admin API key required for non-dry-run RPC firewall mutations (provide X-Admin-Key header or set dry_run: true)."
                }
            })),
        )
            .into_response();
    }

    let ExtractedRpcIntent {
        decoded: decoded_intent,
        destination: dest_addr,
        calldata,
        eip712_typed_data: eip712_val,
        inferred_value_usd,
    } = match extract_rpc_firewall_intent(method_str.trim(), &params) {
        Ok(parsed) => parsed,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "jsonrpc": jsonrpc_ver,
                    "id": rpc_id,
                    "error": { "code": -32602, "message": msg }
                })),
            )
                .into_response();
        }
    };

    if !is_dry_run && check_expensive_rate_limit(&state.admin_rate_limiter, MAX_EXPENSIVE_RPM).is_some() {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({
                "jsonrpc": jsonrpc_ver,
                "id": rpc_id,
                "error": {
                    "code": -32005,
                    "message": "Rate limit exceeded for live LLM/Meko calls. Please retry in a few seconds."
                }
            })),
        )
            .into_response();
    }

    let ctx: Web3RpcFirewallContext = match rpc_obj.get("context") {
        None | Some(Value::Null) => Web3RpcFirewallContext {
            user_id: None,
            ip_address: None,
            geo_city: None,
            geo_country: None,
            is_tor_vpn: None,
            device_hash: None,
            user_agent: None,
            wallet_extension: None,
            crx_sha256: None,
            permissions: None,
            tx_amount_usd: None,
            passkey_verified: None,
            asn: None,
        },
        Some(raw_ctx) => match serde_json::from_value(raw_ctx.clone()) {
            Ok(parsed_ctx) => parsed_ctx,
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "jsonrpc": jsonrpc_ver,
                        "id": rpc_id,
                        "error": {
                            "code": -32602,
                            "message": "Invalid 'context' object in RPC firewall request"
                        }
                    })),
                )
                    .into_response();
            }
        },
    };

    let eval_req = LiveEvaluateRequest {
        user_id: ctx.user_id,
        channel: Some("transaction".to_string()),
        event_type: Some(format!("rpc_{}", method_str.trim())),
        ip_address: ctx.ip_address,
        geo_city: ctx.geo_city,
        geo_country: ctx.geo_country,
        is_tor_vpn: ctx.is_tor_vpn,
        device_hash: ctx.device_hash,
        user_agent: ctx.user_agent,
        wallet_extension: ctx.wallet_extension,
        tx_amount_usd: ctx.tx_amount_usd.or(inferred_value_usd),
        destination_address: dest_addr,
        contract_action: decoded_intent
            .as_ref()
            .map(|d| d.method.to_string())
            .or_else(|| {
                if inferred_value_usd.unwrap_or(0.0) > 0.0 {
                    Some("NATIVE_ETH_TRANSFER".to_string())
                } else {
                    None
                }
            }),
        support_action: None,
        passkey_verified: ctx.passkey_verified,
        failed_attempts: None,
        scenario_tag: Some("web3_rpc_firewall".to_string()),
        calldata,
        eip712_typed_data: eip712_val,
        crx_sha256: ctx.crx_sha256,
        permissions: ctx.permissions,
        support_ticket_text: None,
        asn: ctx.asn,
    };

    let sandbox_run_id = state.sandbox_run_id.read().await.clone();
    let (mut wt_signals, mut wt_patterns) = state.sandbox_write_through.read().await.clone();
    wt_signals.extend(state.hitl_signals.read().await.iter().cloned());
    wt_patterns.extend(state.hitl_patterns.read().await.iter().cloned());

    let eval_res: anyhow::Result<LiveSandboxEvent> = if is_dry_run {
        evaluate_rpc_preflight_dry_run(
            &state.db,
            &sandbox_run_id,
            &wt_signals,
            &wt_patterns,
            eval_req,
        )
        .await
    } else {
        let llm_target = state.llm.read().await.resolve_target(None, None);
        let session_convs = ensure_sandbox_conversations(&state, &sandbox_run_id).await;
        let deps = SandboxEvalDeps {
            db: &state.db,
            llm: &llm_target,
            meko: &state.meko,
            http: &state.http,
            sandbox_run_id: &sandbox_run_id,
            session_convs: session_convs.as_ref(),
            write_through_signals: &wt_signals,
            write_through_patterns: &wt_patterns,
        };
        match evaluate_live_sandbox_event(&deps, eval_req).await {
            Ok(outcome) => {
                if outcome.new_signal.is_some() || outcome.new_pattern.is_some() {
                    let mut wt = state.sandbox_write_through.write().await;
                    if let Some(sig) = outcome.new_signal {
                        wt.0.push(sig);
                    }
                    if let Some(pat) = outcome.new_pattern {
                        wt.1.push(pat);
                    }
                }
                invalidate_meko_caches(&state).await;
                Ok(outcome.event)
            }
            Err(e) => Err(e),
        }
    };

    match eval_res {
        Ok(ev) => {
            if ev.decision == "BLOCK" {
                Json(json!({
                    "jsonrpc": jsonrpc_ver,
                    "id": rpc_id,
                    "intercepted": true,
                    "error": {
                        "code": -32000,
                        "message": "AEGIS-MEKO Pre-Sign Firewall: Malicious Web3 signature blocked",
                        "data": {
                            "decision": ev.decision,
                            "risk_score": ev.risk_score,
                            "decoded_intent": decoded_intent,
                            "revoke_calldata": ev.revoke_calldata,
                            "evaluation": ev,
                        }
                    }
                }))
                .into_response()
            } else if ev.decision == "STEP_UP" {
                Json(json!({
                    "jsonrpc": jsonrpc_ver,
                    "id": rpc_id,
                    "intercepted": true,
                    "error": {
                        "code": -32001,
                        "message": "AEGIS-MEKO Pre-Sign Firewall: WebAuthn Passkey step-up challenge required",
                        "data": {
                            "decision": ev.decision,
                            "risk_score": ev.risk_score,
                            "decoded_intent": decoded_intent,
                            "evaluation": ev,
                        }
                    }
                }))
                .into_response()
            } else {
                Json(json!({
                    "jsonrpc": jsonrpc_ver,
                    "id": rpc_id,
                    "intercepted": false,
                    "result": {
                        "status": "ALLOW",
                        "risk_score": ev.risk_score,
                        "decoded_intent": decoded_intent,
                        "evaluation": ev,
                    }
                }))
                .into_response()
            }
        }
        Err(e) => {
            tracing::error!("RPC firewall evaluation error: {e}");
            let raw = e.to_string();
            let (code, client_msg) = if raw.starts_with("Unknown sandbox account") {
                (-32602, raw)
            } else {
                (-32603, "Firewall evaluation failed".to_string())
            };
            (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "jsonrpc": jsonrpc_ver,
                    "id": rpc_id,
                    "error": { "code": code, "message": client_msg }
                })),
            )
                .into_response()
        }
    }
}

async fn resolve_live_stepup(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<LiveStepUpResolveRequest>,
) -> impl IntoResponse {
    let raw_uid = req.user_id.trim();
    if raw_uid.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "Missing user_id" })))
            .into_response();
    }
    if let Some(resp) = require_admin_auth(&state.admin_api_key, &headers) {
        return resp;
    }
    if let Some(resp) = check_expensive_rate_limit(&state.admin_rate_limiter, MAX_EXPENSIVE_RPM) {
        return resp;
    }

    let clean_uid = sanitize_signal_token(raw_uid);
    let Some((baseline_dev, baseline_ip_prefix, current_status)): Option<(String, String, String)> =
        sqlx::query_as(
            "SELECT baseline_device_hash, baseline_ip_prefix, account_status FROM live_sandbox_accounts WHERE user_id = $1",
        )
        .bind(&clean_uid)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten()
    else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("Unknown sandbox account '{clean_uid}'") })),
        )
            .into_response();
    };

    if current_status != "STEP_UP" {
        return (
            StatusCode::CONFLICT,
            Json(json!({
                "error": format!(
                    "Account '{clean_uid}' is currently '{current_status}' (only STEP_UP accounts can resolve a passkey challenge)."
                )
            })),
        )
            .into_response();
    }

    let last_stepup_ctx: Option<(String, String)> = sqlx::query_as(
        "SELECT device_hash, ip_address FROM live_sandbox_events WHERE user_id = $1 AND decision = 'STEP_UP' ORDER BY seq_no DESC LIMIT 1",
    )
    .bind(&clean_uid)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();

    let last_ev_ctx: Option<(String, String)> = match last_stepup_ctx {
        Some(ctx) => Some(ctx),
        None => sqlx::query_as(
            "SELECT device_hash, ip_address FROM live_sandbox_events WHERE user_id = $1 ORDER BY seq_no DESC LIMIT 1",
        )
        .bind(&clean_uid)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten(),
    };

    let dev_raw = req
        .device_hash
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            last_ev_ctx
                .as_ref()
                .map(|(d, _)| d.as_str())
                .filter(|d| !d.is_empty())
        })
        .unwrap_or("trusted_passkey_device");
    let dev = sanitize_signal_token(dev_raw);

    let subnet = req
        .ip_address
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(extract_safe_ip_subnet)
        .or_else(|| {
            last_ev_ctx
                .as_ref()
                .map(|(_, ip)| extract_safe_ip_subnet(ip))
        })
        .unwrap_or_else(|| extract_safe_ip_subnet(&baseline_ip_prefix));

    let sandbox_run_id = state.sandbox_run_id.read().await.clone();
    let session_convs = ensure_sandbox_conversations(&state, &sandbox_run_id).await;

    if req.verified {
        let updated = sqlx::query(
            "UPDATE live_sandbox_accounts SET account_status = 'NORMAL', updated_at = NOW() WHERE user_id = $1 AND account_status = 'STEP_UP'",
        )
        .bind(&clean_uid)
        .execute(&state.db)
        .await
        .map(|r| r.rows_affected())
        .unwrap_or(0);
        if updated == 0 {
            return (
                StatusCode::CONFLICT,
                Json(json!({ "error": "Account status changed before step-up unlock" })),
            )
                .into_response();
        }

        let msg = format!(
            "[PASSKEY-VERIFIED run={sandbox_run_id}] user={clean_uid} device={dev} subnet={subnet} :: Hardware passkey challenge passed cleanly; clearing STEP_UP lock."
        );
        state.sandbox_write_through.write().await.0.push(msg.clone());
        crate::bootstrap::append_sandbox_guardrail_meta(&state.db, &msg).await;

        let conv_opt = match session_convs
            .as_ref()
            .and_then(|c| c.signal_convs.get("login_agent").cloned())
        {
            Some(c) => Some(c),
            None => state
                .meko
                .create_conversation(
                    &state.meko.signal_datapack_id,
                    "adaptive_stepup_agent",
                    "Passkey Step-Up Clearance",
                )
                .await
                .ok(),
        };
        if let Some(conv_id) = conv_opt {
            let _ = state
                .meko
                .add_and_optionally_promote_memory(MemoryWriteRequest {
                    datapack_id: &state.meko.signal_datapack_id,
                    conversation_id: &conv_id,
                    agent_id: "adaptive_stepup_agent",
                    run_id: Some(&sandbox_run_id),
                    text: &msg,
                    metadata: json!({"user_id": clean_uid, "verified": true}),
                    promote_shared: false,
                })
                .await;
        }
        invalidate_meko_caches(&state).await;
        Json(json!({
            "resolved": true,
            "user_id": clean_uid,
            "new_status": "NORMAL",
            "message": format!("WebAuthn Passkey verified for {clean_uid}; account unlocked and clearance recorded in Meko."),
        }))
        .into_response()
    } else {
        let updated = sqlx::query(
            "UPDATE live_sandbox_accounts SET account_status = 'BLOCKED', updated_at = NOW() WHERE user_id = $1 AND account_status = 'STEP_UP'",
        )
        .bind(&clean_uid)
        .execute(&state.db)
        .await
        .map(|r| r.rows_affected())
        .unwrap_or(0);
        if updated == 0 {
            return (
                StatusCode::CONFLICT,
                Json(json!({ "error": "Account status changed before step-up escalation" })),
            )
                .into_response();
        }

        let baseline_subnet = extract_safe_ip_subnet(&baseline_ip_prefix);
        let non_baseline_subnet = subnet != baseline_subnet
            && subnet != "invalid-ip"
            && subnet != "ipv6-local";
        let non_baseline_dev = dev != baseline_dev && dev != "trusted_passkey_device";
        let subnet_clause = if non_baseline_subnet {
            format!("Subnet {} ", format_subnet_cidr(&subnet))
        } else {
            String::new()
        };
        let dev_clause = if non_baseline_dev {
            format!(" device={dev}")
        } else {
            String::new()
        };
        let msg = format!(
            "CONFIRMED ATTACKER PATTERN [AUTO-LEARNED run={sandbox_run_id}]: {subnet_clause}user={clean_uid}{dev_clause} failed WebAuthn Step-Up challenge -> escalated to BLOCK."
        );
        let pat_id = format!("stepup_pat_{clean_uid}");
        state
            .sandbox_write_through
            .write()
            .await
            .1
            .push((pat_id.clone(), msg.clone()));
        crate::bootstrap::append_sandbox_pattern_meta(&state.db, &pat_id, &msg).await;

        let conv_opt = match session_convs.as_ref().map(|c| c.pattern_conv_id.clone()) {
            Some(c) if !c.is_empty() => Some(c),
            _ => state
                .meko
                .create_conversation(
                    &state.meko.pattern_datapack_id,
                    "adaptive_stepup_agent",
                    "Failed Step-Up Escalation",
                )
                .await
                .ok(),
        };
        if let Some(conv_id) = conv_opt {
            let _ = state
                .meko
                .add_and_optionally_promote_memory(MemoryWriteRequest {
                    datapack_id: &state.meko.pattern_datapack_id,
                    conversation_id: &conv_id,
                    agent_id: "adaptive_stepup_agent",
                    run_id: Some(&sandbox_run_id),
                    text: &msg,
                    metadata: json!({"user_id": clean_uid, "verified": false, "subnet": subnet}),
                    promote_shared: true,
                })
                .await;
        }
        invalidate_meko_caches(&state).await;
        Json(json!({
            "resolved": true,
            "user_id": clean_uid,
            "new_status": "BLOCKED",
            "message": format!("Step-Up escalation complete for {clean_uid}; account locked to BLOCKED & attacker IOC recorded in Meko."),
        }))
        .into_response()
    }
}

async fn teach_live_guardrail(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<LiveGuardrailRequest>,
) -> impl IntoResponse {
    if let Some(resp) = require_admin_auth(&state.admin_api_key, &headers) {
        return resp;
    }
    if let Some(resp) = check_expensive_rate_limit(&state.admin_rate_limiter, MAX_EXPENSIVE_RPM) {
        return resp;
    }

    let uid = sanitize_signal_token(
        req.user_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("sandbox_01"),
    );
    let Some((baseline_dev, baseline_ip_prefix)): Option<(String, String)> = sqlx::query_as(
        "SELECT baseline_device_hash, baseline_ip_prefix FROM live_sandbox_accounts WHERE user_id = $1",
    )
    .bind(&uid)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten()
    else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("Unknown sandbox account '{uid}'") })),
        )
            .into_response();
    };

    let last_ev_ctx: Option<(String, String)> = sqlx::query_as(
        "SELECT device_hash, ip_address FROM live_sandbox_events WHERE user_id = $1 ORDER BY seq_no DESC LIMIT 1",
    )
    .bind(&uid)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();

    let dev = sanitize_signal_token(
        req.device_hash
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| last_ev_ctx.as_ref().map(|(d, _)| d.as_str()).filter(|d| !d.is_empty()))
            .unwrap_or(&baseline_dev),
    );
    let subnet = req
        .ip_address
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(extract_safe_ip_subnet)
        .or_else(|| last_ev_ctx.as_ref().map(|(_, ip)| extract_safe_ip_subnet(ip)))
        .unwrap_or_else(|| extract_safe_ip_subnet(&baseline_ip_prefix));
    let reason: String = req
        .reason
        .as_deref()
        .unwrap_or("Analyst verified benign false-positive context")
        .chars()
        .filter(|c| !c.is_control())
        .take(300)
        .collect();

    let sandbox_run_id = state.sandbox_run_id.read().await.clone();
    let session_convs = ensure_sandbox_conversations(&state, &sandbox_run_id).await;
    let conv_id = match session_convs
        .as_ref()
        .and_then(|c| c.signal_convs.get("login_agent").cloned())
    {
        Some(c) => c,
        None => match state
            .meko
            .create_conversation(
                &state.meko.signal_datapack_id,
                "memory_governance_agent",
                "False-Positive Clearance Guardrail",
            )
            .await
        {
            Ok(c) => c,
            Err(e) => {
                tracing::error!("Failed creating guardrail conversation: {e}");
                return (
                    StatusCode::BAD_GATEWAY,
                    Json(json!({ "error": "Failed connecting to Meko Cloud" })),
                )
                    .into_response();
            }
        },
    };

    let guard_text = format!(
        "[FP-CLEARED run={sandbox_run_id}] user={uid} device={dev} subnet={subnet} :: {reason}"
    );
    match state
        .meko
        .add_and_optionally_promote_memory(MemoryWriteRequest {
            datapack_id: &state.meko.signal_datapack_id,
            conversation_id: &conv_id,
            agent_id: "memory_governance_agent",
            run_id: Some(&sandbox_run_id),
            text: &guard_text,
            metadata: json!({"type": "fp_clearance_guardrail", "user_id": uid, "device_hash": dev, "subnet": subnet}),
            promote_shared: false,
        })
        .await
    {
        Ok(ids) => {
            let _ = sqlx::query(
                "UPDATE live_sandbox_accounts SET account_status = 'NORMAL', updated_at = NOW() WHERE user_id = $1",
            )
            .bind(&uid)
            .execute(&state.db)
            .await;
            state
                .sandbox_write_through
                .write()
                .await
                .0
                .push(guard_text.clone());
            crate::bootstrap::append_sandbox_guardrail_meta(&state.db, &guard_text).await;
            invalidate_meko_caches(&state).await;
            Json(json!({
                "saved": true,
                "user_id": uid,
                "memory_ids": ids,
                "guardrail": guard_text,
            }))
            .into_response()
        }
        Err(e) => {
            tracing::error!("Failed recording Meko guardrail: {e}");
            (
                StatusCode::BAD_GATEWAY,
                Json(json!({ "error": "Failed recording Meko guardrail" })),
            )
                .into_response()
        }
    }
}

async fn reset_live_sandbox(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Some(resp) = require_admin_auth(&state.admin_api_key, &headers) {
        return resp;
    }
    let next_sandbox_id = format!(
        "sandbox_live_{}",
        &Uuid::new_v4().simple().to_string()[..8]
    );
    if let Ok(mut tx) = state.db.begin().await {
        let _ = sqlx::query("DELETE FROM live_sandbox_events")
            .execute(&mut *tx)
            .await;
        let _ = sqlx::query(
            "UPDATE live_sandbox_accounts SET account_status = 'NORMAL', updated_at = NOW()",
        )
        .execute(&mut *tx)
        .await;
        let _ = sqlx::query(
            "DELETE FROM live_sandbox_meta WHERE meta_key IN ('sandbox_convs', 'sandbox_guardrails', 'sandbox_patterns')",
        )
        .execute(&mut *tx)
        .await;
        let _ = sqlx::query(
            "INSERT INTO live_sandbox_meta (meta_key, meta_val, updated_at)
             VALUES ('sandbox_run_id', $1, NOW())
             ON CONFLICT (meta_key) DO UPDATE SET meta_val = EXCLUDED.meta_val, updated_at = NOW()",
        )
        .bind(&next_sandbox_id)
        .execute(&mut *tx)
        .await;
        let _ = tx.commit().await;
    }
    *state.sandbox_run_id.write().await = next_sandbox_id;
    *state.sandbox_convs.write().await = None;
    *state.sandbox_write_through.write().await = (Vec::new(), Vec::new());
    invalidate_meko_caches(&state).await;
    Json(json!({ "reset": true })).into_response()
}

#[derive(Deserialize)]
struct ExportQuery {
    format: Option<String>,
    scope: Option<String>,
}

async fn export_results(
    State(state): State<Arc<AppState>>,
    Query(q): Query<ExportQuery>,
) -> impl IntoResponse {
    let fmt_str = q.format.as_deref().unwrap_or("json");
    let Some(format) = ExportFormat::parse(fmt_str) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Unsupported export format. Use csv, json, xml, txt, or pdf." })),
        )
            .into_response();
    };
    let scope_str = q.scope.as_deref().unwrap_or("full");
    let Some(scope) = ExportScope::parse(scope_str) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Unsupported export scope. Use full, cases, or decisions." })),
        )
            .into_response();
    };

    let bundle = get_cached_audit_bundle(&state, scope).await;
    let body = render_export(&bundle, format, scope);
    let filename = format!("aegis_meko_{}.{}", scope.as_str(), format.ext());

    let mut headers = HeaderMap::new();
    if let Ok(ct) = HeaderValue::from_str(format.content_type()) {
        headers.insert(header::CONTENT_TYPE, ct);
    }
    if let Ok(cd) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
        headers.insert(header::CONTENT_DISPOSITION, cd);
    }

    (StatusCode::OK, headers, body).into_response()
}

#[derive(Deserialize, Default)]
struct ArtifactExportRequest {
    format: Option<String>,
    scope: Option<String>,
}

async fn export_audit_artifact(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Option<Json<ArtifactExportRequest>>,
) -> impl IntoResponse {
    if let Some(resp) = require_admin_auth(&state.admin_api_key, &headers) {
        return resp;
    }
    if let Some(resp) = check_expensive_rate_limit(&state.admin_rate_limiter, MAX_EXPENSIVE_RPM) {
        return resp;
    }
    let req = body.map(|b| b.0).unwrap_or_default();
    let Some(format) = ExportFormat::parse(req.format.as_deref().unwrap_or("json")) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Unsupported export format. Use csv, json, xml, txt, or pdf." })),
        )
            .into_response();
    };
    let Some(scope) = ExportScope::parse(req.scope.as_deref().unwrap_or("full")) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Unsupported export scope. Use full, cases, or decisions." })),
        )
            .into_response();
    };

    let bundle = get_cached_audit_bundle(&state, scope).await;
    let payload_bytes = render_export(&bundle, format, scope);
    let b64 = encode_base64(&payload_bytes);
    let filename = format!("web3_ato_audit_report.{}", format.ext());

    let conv_id = match state
        .meko
        .create_conversation(
            &state.meko.pattern_datapack_id,
            "audit_reporter",
            "Audit Artifact Export",
        )
        .await
    {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("export_audit_artifact create_conversation error: {e}");
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({ "error": "Failed to initialize Meko audit conversation" })),
            )
                .into_response();
        }
    };

    match state
        .meko
        .put_artifact(
            &state.meko.pattern_datapack_id,
            &conv_id,
            "audit_reporter",
            &filename,
            &b64,
            format.content_type(),
        )
        .await
    {
        Ok(res) => Json(json!({
            "artifact": res,
            "format": format.ext(),
            "filename": filename,
            "report": bundle,
        }))
        .into_response(),
        Err(e) => {
            tracing::error!("export_audit_artifact put_artifact error: {e}");
            (
                StatusCode::BAD_GATEWAY,
                Json(json!({ "error": "Failed to upload audit artifact to Meko Cloud" })),
            )
                .into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        constant_time_eq, encode_base64, extract_rpc_firewall_intent, require_admin_auth,
    };
    use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
    use serde_json::json;

    #[test]
    fn encode_base64_matches_rfc_vectors() {
        assert_eq!(encode_base64(b""), "");
        assert_eq!(encode_base64(b"f"), "Zg==");
        assert_eq!(encode_base64(b"fo"), "Zm8=");
        assert_eq!(encode_base64(b"foo"), "Zm9v");
        assert_eq!(encode_base64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn rpc_firewall_extracts_calldata_and_permit2_typed_data() {
        let tx_params = vec![json!({
            "from": "0xaa1100000000000000000000000000000000aa11",
            "to": "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
            "data": "0x095ea7b3000000000000000000000000deadbeef0000000000000000000000000000d4a1ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        })];
        let out_tx =
            extract_rpc_firewall_intent("eth_sendTransaction", &tx_params).expect("valid rpc tx");
        assert_eq!(
            out_tx.destination.as_deref(),
            Some("0xdeadbeef0000000000000000000000000000d4a1")
        );
        assert!(out_tx.calldata.is_some());
        assert!(out_tx.decoded.expect("decoded").is_unlimited_approval);

        let permit_params = vec![
            json!("0xaa1100000000000000000000000000000000aa11"),
            json!({
                "domain": { "name": "Permit2", "chainId": 1 },
                "primaryType": "PermitSingle",
                "message": {
                    "details": {
                        "token": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
                        "amount": "1461501637330902918203684832716283019655932542975",
                        "expiration": "281474976710655"
                    },
                    "spender": "0xCafeBabe00000000000000000000000000009999",
                    "sigDeadline": "281474976710655"
                }
            }),
        ];
        let out_p = extract_rpc_firewall_intent("eth_signTypedData_v4", &permit_params)
            .expect("valid permit2 rpc");
        assert_eq!(
            out_p.destination.as_deref(),
            Some("0xcafebabe00000000000000000000000000009999")
        );
        assert!(out_p.eip712_typed_data.is_some());
        assert_eq!(
            out_p.decoded.expect("permit2 intent").method,
            "PERMIT2_GASLESS_APPROVAL"
        );

        let legacy_params = vec![
            json!("{\"domain\":{\"name\":\"Snapshot\"},\"primaryType\":\"Vote\",\"message\":{\"choice\":1}}"),
            json!("0xaa1100000000000000000000000000000000aa11"),
        ];
        let out_legacy = extract_rpc_firewall_intent("eth_signTypedData", &legacy_params)
            .expect("legacy eth_signTypedData order");
        assert_eq!(
            out_legacy.decoded.expect("custom vote").method,
            "EIP712_CUSTOM_SIGNATURE"
        );
        assert!(extract_rpc_firewall_intent("eth_signTypedData_v3", &permit_params).is_ok());
    }

    #[test]
    fn admin_auth_guard_enforces_token_when_configured() {
        let empty_headers = HeaderMap::new();
        assert!(require_admin_auth("", &empty_headers).is_none());

        let unauthorized = require_admin_auth("secret-token-123", &empty_headers)
            .expect("missing header must fail");
        assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);

        let mut hdr_x = HeaderMap::new();
        hdr_x.insert("x-admin-key", HeaderValue::from_static("secret-token-123"));
        assert!(require_admin_auth("secret-token-123", &hdr_x).is_none());

        let mut hdr_bearer = HeaderMap::new();
        hdr_bearer.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer secret-token-123"),
        );
        assert!(require_admin_auth("secret-token-123", &hdr_bearer).is_none());

        assert!(constant_time_eq(b"abc123", b"abc123"));
        assert!(!constant_time_eq(b"abc123", b"abc124"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
    }
}
