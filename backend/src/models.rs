use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::FromRow;

#[derive(Clone, Debug, Serialize, Deserialize, FromRow)]
pub struct UserProfile {
    pub user_id: String,
    pub handle: String,
    pub wallet_address: String,
    pub home_country: String,
    pub home_city: String,
    pub baseline_device_hash: String,
    pub baseline_ip_prefix: String,
    pub avg_tx_usd: f64,
    pub account_balance_usd: f64,
    pub whitelisted_addresses: Value,
    pub account_status: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, FromRow)]
pub struct SecurityEvent {
    pub event_id: String,
    pub seq_no: i32,
    pub event_time: DateTime<Utc>,
    pub user_id: String,
    pub channel: String,
    pub event_type: String,
    pub ip_address: String,
    pub geo_country: String,
    pub geo_city: String,
    pub is_tor_vpn: bool,
    pub device_hash: String,
    pub user_agent: String,
    pub wallet_extension: String,
    pub tx_amount_usd: Option<f64>,
    pub tx_asset: Option<String>,
    pub destination_address: Option<String>,
    pub contract_action: Option<String>,
    pub support_action: Option<String>,
    pub raw_payload: Value,
    pub scenario_tag: String,
    pub is_attack_ground_truth: bool,
    pub attack_case_id: Option<String>,
    pub attack_step_index: Option<i32>,
    pub attack_total_steps: Option<i32>,
}

#[derive(Clone, Debug, Serialize, Deserialize, FromRow)]
pub struct BenchmarkRun {
    pub run_id: String,
    pub mode: String,
    pub total_events: i32,
    pub total_attacks: i32,
    pub caught_before_takeover: i32,
    pub missed_takeovers: i32,
    pub false_positives: i32,
    pub benign_evaluated: i32,
    pub avg_steps_early: f64,
    pub total_tokens: i32,
    pub avg_latency_ms: f64,
    pub signals_saved_to_meko: i32,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize, FromRow)]
pub struct AgentDecision {
    pub decision_id: String,
    pub run_id: String,
    pub mode: String,
    pub event_id: String,
    pub seq_no: i32,
    pub user_id: String,
    pub channel: String,
    pub agent_name: String,
    pub decision: String,
    pub risk_score: i32,
    pub reason: String,
    pub signal_saved: bool,
    pub meko_conversation_id: Option<String>,
    pub meko_message_id: Option<String>,
    pub meko_memory_ids: Value,
    pub meko_retrievals: Value,
    pub postgres_context: Value,
    pub steps_before_takeover: Option<i32>,
    pub latency_ms: i32,
    pub tokens_used: i32,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PostgresContextTelemetry {
    pub user_account_status: String,
    pub recent_user_events_window: i64,
    pub subnet_distinct_users: i64,
    pub extension_distinct_users: i64,
    pub tx_vs_baseline_ratio: Option<f64>,
    pub sql_velocity_boost: i32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RetrievalItem {
    pub source_datapack: String,
    pub retrieval_type: String,
    pub snippet: String,
    pub score: Option<f64>,
    pub memory_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct RunBenchmarkRequest {
    pub mode: Option<String>,
    pub max_events: Option<i32>,
    pub provider: Option<String>,
    pub model: Option<String>,
    pub persistent_learning: Option<bool>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct LiveEvaluateRequest {
    pub user_id: Option<String>,
    pub channel: Option<String>,
    pub event_type: Option<String>,
    pub ip_address: Option<String>,
    pub geo_city: Option<String>,
    pub geo_country: Option<String>,
    pub is_tor_vpn: Option<bool>,
    pub device_hash: Option<String>,
    pub user_agent: Option<String>,
    pub wallet_extension: Option<String>,
    pub tx_amount_usd: Option<f64>,
    pub destination_address: Option<String>,
    pub contract_action: Option<String>,
    pub support_action: Option<String>,
    pub passkey_verified: Option<bool>,
    pub failed_attempts: Option<i32>,
    pub scenario_tag: Option<String>,
    pub calldata: Option<String>,
    pub eip712_typed_data: Option<Value>,
    pub crx_sha256: Option<String>,
    pub permissions: Option<Vec<String>>,
    pub support_ticket_text: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Web3RpcFirewallContext {
    pub user_id: Option<String>,
    pub ip_address: Option<String>,
    pub geo_city: Option<String>,
    pub geo_country: Option<String>,
    pub is_tor_vpn: Option<bool>,
    pub device_hash: Option<String>,
    pub user_agent: Option<String>,
    pub wallet_extension: Option<String>,
    pub crx_sha256: Option<String>,
    pub tx_amount_usd: Option<f64>,
    pub passkey_verified: Option<bool>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Web3RpcInterceptRequest {
    pub jsonrpc: Option<String>,
    pub id: Option<Value>,
    pub method: String,
    pub params: Option<Vec<Value>>,
    pub context: Option<Web3RpcFirewallContext>,
    pub dry_run: Option<bool>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct LiveStepUpResolveRequest {
    pub user_id: String,
    pub verified: bool,
    pub device_hash: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct LiveGuardrailRequest {
    pub user_id: Option<String>,
    pub device_hash: Option<String>,
    pub ip_address: Option<String>,
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Serialize, FromRow)]
pub struct LiveSandboxAccount {
    pub user_id: String,
    pub handle: String,
    pub wallet_address: String,
    pub home_country: String,
    pub home_city: String,
    pub baseline_device_hash: String,
    pub baseline_ip_prefix: String,
    pub avg_tx_usd: f64,
    pub account_balance_usd: f64,
    pub whitelisted_addresses: Value,
    pub account_status: String,
}

#[derive(Clone, Debug, Serialize, FromRow)]
pub struct LiveSandboxEvent {
    pub eval_id: String,
    pub seq_no: i32,
    pub user_id: String,
    pub handle: String,
    pub channel: String,
    pub event_type: String,
    pub ip_address: String,
    pub geo_city: String,
    pub geo_country: String,
    pub is_tor_vpn: bool,
    pub device_hash: String,
    pub wallet_extension: String,
    pub tx_amount_usd: Option<f64>,
    pub destination_address: Option<String>,
    pub contract_action: Option<String>,
    pub passkey_verified: bool,
    pub agent_name: String,
    pub decision: String,
    pub risk_score: i32,
    pub reason: String,
    pub signal_saved: bool,
    pub auto_promoted: bool,
    pub meko_retrievals: Value,
    pub postgres_context: Value,
    pub revoke_calldata: Option<String>,
    pub siem_payload: Value,
    pub latency_ms: i32,
    pub tokens_used: i32,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize)]
pub struct AttackCaseComparison {
    pub attack_case_id: String,
    pub scenario_tag: String,
    pub victim_user_id: String,
    pub victim_handle: String,
    pub total_steps: i32,
    pub at_risk_usd: f64,
    pub without_meko_decision: String,
    pub without_meko_step: Option<i32>,
    pub with_meko_decision: String,
    pub with_meko_step: Option<i32>,
    pub steps_earlier_with_meko: i32,
    pub saved_usd: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AssistantHistoryMessage {
    pub role: String,
    pub content: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct AssistantChatRequest {
    pub message: String,
    pub conversation_id: Option<String>,
    pub history: Option<Vec<AssistantHistoryMessage>>,
    pub focus_decision_id: Option<String>,
    pub focus_case_id: Option<String>,
    pub focus_user_id: Option<String>,
    pub provider: Option<String>,
    pub model: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct AssistantChatResponse {
    pub answer: String,
    pub meko_conversation_id: Option<String>,
    pub meko_message_id: Option<String>,
    pub focused_entity: Option<String>,
    pub sources: Vec<RetrievalItem>,
    pub postgres_facts: Value,
    pub provider: String,
    pub model: String,
    pub tokens_used: i32,
    pub latency_ms: i32,
    pub suggested_followups: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct AssistantMemorizeRequest {
    pub note: String,
    pub target_datapack: Option<String>,
    pub focus_entity: Option<String>,
}
