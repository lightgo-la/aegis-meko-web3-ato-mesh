use std::collections::{HashMap, HashSet};
use std::time::Instant;

use anyhow::Result;
use chrono::Utc;
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

use crate::llm::{
    generate_completion, provider_short_name, LlmCompletionRequest, LlmMessage, RuntimeLlmState,
};
use crate::meko::{MekoClient, MemoryWriteRequest};
use crate::models::{
    LiveEvaluateRequest, LiveSandboxAccount, LiveSandboxEvent, PostgresContextTelemetry,
    RetrievalItem, SecurityEvent, UserProfile,
};

#[derive(Clone)]
pub struct AgentConversations {
    pub signal_convs: HashMap<String, String>,
    pub pattern_conv_id: String,
}

pub async fn init_agent_conversations(meko: &MekoClient, run_id: &str) -> Result<AgentConversations> {
    let mut signal_convs = HashMap::new();
    for agent_id in [
        "login_agent",
        "device_agent",
        "support_agent",
        "transaction_agent",
    ] {
        let cid = meko
            .create_conversation(
                &meko.signal_datapack_id,
                agent_id,
                &format!("{run_id}::{agent_id}"),
            )
            .await?;
        signal_convs.insert(agent_id.to_string(), cid);
    }
    let pattern_conv_id = meko
        .create_conversation(
            &meko.pattern_datapack_id,
            "threat_intel_agent",
            &format!("{run_id}::threat_intel"),
        )
        .await?;

    Ok(AgentConversations {
        signal_convs,
        pattern_conv_id,
    })
}

/// Builds an ABI-encoded ERC-20 `approve(spender, 0)` revoke calldata hex string when `spender` is a valid 20-byte hex EVM address.
pub fn build_erc20_revoke_calldata(spender: Option<&str>) -> Option<String> {
    let raw = spender.map(str::trim)?;
    let hex_body = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))?;
    if hex_body.len() != 40 || !hex_body.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let normalized = hex_body.to_ascii_lowercase();
    Some(format!(
        "0x095ea7b3{:0>64}{:0>64}",
        normalized, "0"
    ))
}

/// Builds a structured Web3 SOAR / SIEM freeze webhook payload for downstream firewall or multisig triggers.
pub fn build_siem_alert_payload(
    user_id: &str,
    handle: &str,
    agent_name: &str,
    risk_score: i32,
    reason: &str,
    revoke_calldata: Option<&str>,
    meko_memory_ids: &Value,
) -> Value {
    let mut actions = vec![
        "REVOKE_ACTIVE_SESSIONS".to_string(),
        "PAUSE_WITHDRAWAL_WHITELIST_24H".to_string(),
    ];
    if revoke_calldata.is_some() {
        actions.push("BROADCAST_ERC20_REVOKE_APPROVE_0".to_string());
    }
    json!({
        "event": "aegis_meko.ato_interception",
        "severity": if risk_score >= 75 { "CRITICAL" } else { "HIGH" },
        "account_id": user_id,
        "handle": handle,
        "blocking_agent": agent_name,
        "risk_score": risk_score,
        "actions_recommended": actions,
        "erc20_revoke_calldata": revoke_calldata,
        "meko_memory_ids": meko_memory_ids,
        "summary": reason,
    })
}

pub struct CorrelationInput<'a> {
    pub base_score: i32,
    pub pg_ctx: &'a PostgresContextTelemetry,
    pub matched_prior_channels: &'a HashSet<String>,
    pub pattern_hit: bool,
    pub matched_auto_learned: bool,
    pub fp_guardrail_hit: bool,
    pub hard_malicious_ioc: bool,
}

/// Shared risk-correlation + anti-poisoning guardrail scoring applied by both the batch benchmark engine
/// and the live interactive event engine so detection & memory-governance logic remain unified.
pub fn apply_score_correlation_and_governance(
    input: &CorrelationInput<'_>,
    reasons: &mut Vec<String>,
) -> (i32, &'static str) {
    let mut score = input.base_score;

    if input.pg_ctx.sql_velocity_boost > 0 && score >= 14 {
        score += input.pg_ctx.sql_velocity_boost;
        reasons.push(format!(
            "Postgres SQL context: cross-account velocity (subnet_users={}, ext_users={}) +{}",
            input.pg_ctx.subnet_distinct_users,
            input.pg_ctx.extension_distinct_users,
            input.pg_ctx.sql_velocity_boost
        ));
    }

    // Cap distinct correlated channels cleanly so repeated signal floods on one channel cannot amplify artificially.
    if !input.matched_prior_channels.is_empty() && score >= 14 {
        let distinct_ch = input.matched_prior_channels.len().min(4) as i32;
        let boost = distinct_ch * 28;
        score += boost;
        let mut ch_list: Vec<String> = input.matched_prior_channels.iter().cloned().collect();
        ch_list.sort();
        reasons.push(format!(
            "Cross-channel signals in Meko ({}) boosted risk +{boost}",
            ch_list.join(", ")
        ));
    }

    if input.pattern_hit {
        score += 48;
        if input.matched_auto_learned {
            reasons.push(
                "Self-learning hit: matched newly auto-promoted fraud-ring signature in web3-confirmed-patterns".to_string(),
            );
        } else {
            reasons.push("Matched confirmed attacker pattern in web3-confirmed-patterns".to_string());
        }
    }

    // Anti-poisoning / Human False-Positive Clearance guardrail: attenuate only non-malicious ambiguity
    // (never allow spoofed wallet extensions, headless automation, or drainer approvals to bypass).
    if input.fp_guardrail_hit && !input.pattern_hit && !input.hard_malicious_ioc {
        score = (score - 45).max(5);
        reasons.push(
            "Memory Governance: verified [FP-CLEARED] guardrail attenuated probe score (-45)"
                .to_string(),
        );
    }

    let final_score = score.clamp(0, 100);
    let decision = if final_score >= 75 {
        "BLOCK"
    } else if final_score >= 32 {
        "STEP_UP"
    } else {
        "ALLOW"
    };
    (final_score, decision)
}

fn event_has_hard_malicious_ioc(ev: &SecurityEvent) -> bool {
    let ua_lower = ev.user_agent.to_ascii_lowercase();
    let headless = ua_lower.contains("headless")
        || ua_lower.contains("puppeteer")
        || ua_lower.contains("playwright")
        || ua_lower.contains("selenium");
    let failed = ev
        .raw_payload
        .get("failed_attempts_15m")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let contract_bad = ev
        .contract_action
        .as_deref()
        .map(|c| {
            let cu = c.to_ascii_uppercase();
            cu.contains("MAX_UINT256") || cu.contains("DRAINER")
        })
        .unwrap_or(false);
    ev.wallet_extension.starts_with("ext_")
        || headless
        || (failed >= 5 && ev.is_tor_vpn)
        || contract_bad
}

fn retrieval_matches_fp_guardrail(
    txt: &str,
    run_marker: &str,
    user_id: &str,
    device_hash: &str,
    ip_subnet: &str,
) -> bool {
    let is_guard = txt.contains("[FP-CLEARED") || txt.contains("[PASSKEY-VERIFIED");
    if !is_guard {
        return false;
    }
    if txt.contains("run=") && !txt.contains(run_marker) {
        return false;
    }
    let user_ok = txt.contains(&format!("user={user_id}"));
    let device_ok = !device_hash.is_empty() && txt.contains(&format!("device={device_hash}"));
    let subnet_ok = !ip_subnet.is_empty() && txt.contains(&format!("subnet={ip_subnet}"));
    user_ok && (device_ok || subnet_ok)
}

pub fn agent_for_channel(channel: &str) -> &'static str {
    match channel {
        "login" => "login_agent",
        "device" => "device_agent",
        "support" => "support_agent",
        "transaction" => "transaction_agent",
        _ => "login_agent",
    }
}

#[derive(Debug)]
pub struct EvaluatedEvent {
    pub agent_name: String,
    pub decision: String,
    pub risk_score: i32,
    pub reason: String,
    pub signal_saved: bool,
    pub meko_conversation_id: Option<String>,
    pub meko_message_id: Option<String>,
    pub meko_memory_ids: Vec<String>,
    pub meko_retrievals: Vec<RetrievalItem>,
    pub postgres_context: PostgresContextTelemetry,
    pub latency_ms: i32,
    pub tokens_used: i32,
}

fn is_whitelisted(user: &UserProfile, dest: Option<&str>) -> bool {
    let Some(d) = dest.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    user.whitelisted_addresses
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str())
                .any(|w| w.trim().eq_ignore_ascii_case(d))
        })
        .unwrap_or(false)
}

/// Safely extracts an IPv4 `/24` or IPv6 prefix while stripping SQL LIKE wildcards (`%`, `_`, `\`).
pub fn extract_safe_ip_subnet(ip: &str) -> String {
    let cleaned: String = ip
        .trim()
        .chars()
        .filter(|c| c.is_ascii_hexdigit() || *c == '.' || *c == ':')
        .collect();
    if !cleaned.chars().any(|c| c.is_ascii_hexdigit()) {
        return "invalid-ip".to_string();
    }
    if cleaned.contains(':') {
        let parts: Vec<&str> = cleaned.split(':').filter(|s| !s.is_empty()).take(3).collect();
        if parts.is_empty() {
            "ipv6-local".to_string()
        } else {
            parts.join(":")
        }
    } else {
        let octets: Vec<&str> = cleaned.split('.').filter(|s| !s.is_empty()).collect();
        if octets.len() >= 3 {
            format!("{}.{}.{}", octets[0], octets[1], octets[2])
        } else if !octets.is_empty() {
            octets.join(".")
        } else {
            "invalid-ip".to_string()
        }
    }
}

/// Queries live relational telemetry from PostgreSQL to blend structured SQL context
/// (account lock state, cross-account IP subnet velocity, malicious extension spread)
/// directly into the agent's context alongside Meko memory & KB retrieval.
pub async fn query_postgres_context(
    db: &PgPool,
    user: &UserProfile,
    ev: &SecurityEvent,
) -> PostgresContextTelemetry {
    let ip_subnet = extract_safe_ip_subnet(&ev.ip_address);
    let sep = if ev.ip_address.contains(':') { ":" } else { "." };
    let subnet_like = format!("{ip_subnet}{sep}%");

    let row: Option<(String, i64, i64, i64)> = sqlx::query_as(
        "SELECT
            COALESCE((SELECT account_status FROM users WHERE user_id = $1), 'NORMAL'),
            (SELECT COUNT(*) FROM events WHERE user_id = $1 AND seq_no <= $2 AND seq_no >= $2 - 150),
            (SELECT COUNT(DISTINCT user_id) FROM events WHERE seq_no <= $2 AND ip_address LIKE $3),
            CASE WHEN $4 LIKE 'ext_%' THEN
                (SELECT COUNT(DISTINCT user_id) FROM events WHERE seq_no <= $2 AND wallet_extension = $4)
            ELSE 0 END",
    )
    .bind(&ev.user_id)
    .bind(ev.seq_no)
    .bind(&subnet_like)
    .bind(&ev.wallet_extension)
    .fetch_optional(db)
    .await
    .ok()
    .flatten();

    let (status, recent_ev, subnet_users, ext_users) =
        row.unwrap_or_else(|| (user.account_status.clone(), 1, 1, 0));

    let tx_ratio = ev
        .tx_amount_usd
        .filter(|a| a.is_finite() && *a >= 0.0)
        .map(|amt| {
            if user.avg_tx_usd.is_finite() && user.avg_tx_usd > 0.0 {
                ((amt / user.avg_tx_usd) * 100.0).round() / 100.0
            } else {
                0.0
            }
        });

    let sql_velocity_boost = if (subnet_users >= 2 && ev.is_tor_vpn) || ext_users >= 2 {
        12
    } else {
        0
    };

    PostgresContextTelemetry {
        user_account_status: status,
        recent_user_events_window: recent_ev,
        subnet_distinct_users: subnet_users,
        extension_distinct_users: ext_users,
        tx_vs_baseline_ratio: tx_ratio,
        sql_velocity_boost,
    }
}

pub fn local_channel_assessment(user: &UserProfile, ev: &SecurityEvent) -> (i32, Vec<String>, bool) {
    let mut score = 0i32;
    let mut reasons = Vec::new();
    let mut suspicious = false;

    let failed_15m = ev
        .raw_payload
        .get("failed_attempts_15m")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let ext_mismatch = ev
        .raw_payload
        .get("extension_hash_mismatch")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let ua_lower = ev.user_agent.to_ascii_lowercase();
    let headless = ua_lower.contains("headless")
        || ua_lower.contains("puppeteer")
        || ua_lower.contains("playwright")
        || ua_lower.contains("selenium");
    let geo_changed = !ev.geo_country.eq_ignore_ascii_case(&user.home_country);
    let device_changed = ev.device_hash != user.baseline_device_hash;
    let hw_attested = ev
        .raw_payload
        .get("hardware_key_attestation")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let passkey_ok = ev
        .raw_payload
        .get("passkey_verified")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    match ev.channel.as_str() {
        "login" => {
            if failed_15m >= 3 {
                score += 20;
                suspicious = true;
                reasons.push(format!("{failed_15m} failed credential attempts in 15m"));
            }
            if ev.is_tor_vpn {
                score += 20;
                suspicious = true;
                reasons.push("Tor/VPN exit ASN login".to_string());
            }
            if geo_changed && !passkey_ok {
                score += 15;
                suspicious = true;
                reasons.push(format!("Geo jump {} -> {}", user.home_country, ev.geo_country));
            } else if geo_changed && passkey_ok {
                score += 10;
                suspicious = true;
                reasons.push(format!("Travel geo {} (passkey verified)", ev.geo_city));
            }
            if ev.event_type == "api_key_creation_anomaly" {
                score += 22;
                suspicious = true;
                reasons.push("Withdraw-scoped API key created".to_string());
            }
            score = score.min(58);
        }
        "device" => {
            if ext_mismatch || ev.wallet_extension.starts_with("ext_") {
                score += 26;
                suspicious = true;
                reasons.push(format!("Spoofed wallet extension {}", ev.wallet_extension));
            }
            if headless {
                score += 16;
                suspicious = true;
                reasons.push("Headless browser automation signature".to_string());
            }
            if device_changed && !hw_attested {
                score += 14;
                suspicious = true;
                reasons.push(format!("Unrecognized device {}", ev.device_hash));
            } else if device_changed && hw_attested {
                score += 10;
                suspicious = true;
                reasons.push("New hardware device (key attested)".to_string());
            }
            score = score.min(56);
        }
        "support" => {
            if let Some(sa) = ev.support_action.as_deref() {
                let sa_lower = sa.to_ascii_lowercase();
                if sa_lower.contains("2fa")
                    || sa_lower.contains("mfa")
                    || sa_lower.contains("whitelist")
                    || sa_lower.contains("recovery")
                    || sa_lower.contains("otp")
                {
                    score += 34;
                    suspicious = true;
                    reasons.push(format!("Security downgrade request: {sa}"));
                }
            }
            if ev.is_tor_vpn {
                score += 12;
                suspicious = true;
                reasons.push("Support ticket from Tor/VPN".to_string());
            }
            score = score.min(48);
        }
        "transaction" => {
            let whitelisted = is_whitelisted(user, ev.destination_address.as_deref());
            let raw_amt = ev.tx_amount_usd.unwrap_or(0.0);
            let invalid_amt = !raw_amt.is_finite() || raw_amt < 0.0;
            let amt = if invalid_amt { 0.0 } else { raw_amt };
            let balance = if user.account_balance_usd.is_finite() && user.account_balance_usd > 0.0
            {
                user.account_balance_usd
            } else {
                0.0
            };
            let pct_balance = if balance > 0.0 { amt / balance } else { 0.0 };
            let avg_spike = user.avg_tx_usd.is_finite()
                && user.avg_tx_usd > 0.0
                && amt >= user.avg_tx_usd * 6.0;
            let high_abs_without_balance = balance == 0.0 && amt >= 5000.0;
            let action = ev.contract_action.as_deref().unwrap_or("");

            if invalid_amt {
                suspicious = true;
                score += 40;
                reasons.push("Malformed non-finite or negative transaction amount".to_string());
            }

            if !whitelisted {
                suspicious = true;
                if action.contains("PROBE") || (amt > 0.0 && amt <= 5.0) {
                    score += 26;
                    reasons.push(format!("Micro dust probe (${amt:.2}) to unverified address"));
                }
                if action.eq_ignore_ascii_case("ERC20_APPROVE_MAX_UINT256") {
                    score += 82;
                    reasons.push(
                        "Unlimited ERC-20 MAX_UINT256 approve to unverified spender".to_string(),
                    );
                } else if action.eq_ignore_ascii_case("BRIDGE_EXIT_TRANSFER")
                    || pct_balance >= 0.6
                    || high_abs_without_balance
                    || (avg_spike && amt >= 10000.0)
                {
                    score += 80;
                    reasons.push(format!(
                        "High-value exit (${amt:.2}) to unverified address"
                    ));
                }
                if ev.is_tor_vpn {
                    score += 10;
                    reasons.push("Transaction initiated over Tor/VPN".to_string());
                }
            } else if geo_changed || device_changed {
                suspicious = true;
                score += 8;
                reasons.push("Whitelisted transfer from new geo/device".to_string());
            }
        }
        _ => {}
    }

    (score, reasons, suspicious)
}

pub fn extract_retrievals(
    source_datapack: &str,
    retrieval_type: &str,
    val: &Value,
) -> Vec<RetrievalItem> {
    let mut out = Vec::new();
    let results_arr = val.get("results").and_then(|r| {
        r.as_array()
            .or_else(|| r.get("memory").and_then(|m| m.as_array()))
    });

    if let Some(arr) = results_arr {
        for item in arr.iter().take(12) {
            let text = item
                .get("memory")
                .or_else(|| item.get("chunk_text"))
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            if !text.is_empty() {
                out.push(RetrievalItem {
                    source_datapack: source_datapack.to_string(),
                    retrieval_type: retrieval_type.to_string(),
                    snippet: text,
                    score: item.get("score").and_then(|v| v.as_f64()),
                    memory_id: item
                        .get("id")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string()),
                });
            }
        }
    }

    if let Some(kb_arr) = val
        .get("results")
        .and_then(|r| r.get("knowledge_base"))
        .and_then(|k| k.as_array())
    {
        for item in kb_arr.iter().take(12) {
            let text = item
                .get("chunk_text")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            if !text.is_empty() {
                out.push(RetrievalItem {
                    source_datapack: source_datapack.to_string(),
                    retrieval_type: "knowledge_base".to_string(),
                    snippet: text,
                    score: item.get("distance").and_then(|v| v.as_f64()),
                    memory_id: item
                        .get("id")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string()),
                });
            }
        }
    }
    out
}

struct MekoEvidenceInput<'a> {
    run_id: &'a str,
    ev: &'a SecurityEvent,
    ip_subnet: &'a str,
    asn: &'a str,
    persistent_learning: bool,
    sig_res: Option<&'a Value>,
    run_mem: Option<&'a Value>,
    pat_mem: Option<&'a Value>,
    kb_res: Option<&'a Value>,
}

struct MekoEvidence {
    retrievals: Vec<RetrievalItem>,
    matched_prior_channels: HashSet<String>,
    pattern_hit: bool,
    matched_auto_learned: bool,
    fp_guardrail_hit: bool,
}

fn matches_pattern_ioc(txt: &str, asn: &str, ev: &SecurityEvent, ip_subnet: &str) -> bool {
    let txt_lower = txt.to_ascii_lowercase();
    (!asn.is_empty() && txt_lower.contains(&asn.to_ascii_lowercase()))
        || txt_lower.contains(&ev.device_hash.to_ascii_lowercase())
        || (ev.wallet_extension.starts_with("ext_")
            && txt_lower.contains(&ev.wallet_extension.to_ascii_lowercase()))
        || (txt.contains(ip_subnet) && ev.is_tor_vpn)
        || ev
            .destination_address
            .as_deref()
            .filter(|d| !d.is_empty())
            .map(|d| txt_lower.contains(&d.to_ascii_lowercase()))
            .unwrap_or(false)
}

/// Unified Meko dual-datapack evidence collector shared by both batch benchmark and live sandbox engines.
fn collect_meko_evidence(input: &MekoEvidenceInput<'_>) -> MekoEvidence {
    let ev = input.ev;
    let run_marker = format!("run={}", input.run_id);
    let user_marker = format!("user={}", ev.user_id);

    let mut retrievals = Vec::new();
    let mut seen_mem_ids: HashSet<String> = HashSet::new();
    let mut matched_prior_channels: HashSet<String> = HashSet::new();
    let mut fp_guardrail_hit = false;

    if let Some(sig_res) = input.sig_res {
        for item in extract_retrievals("web3-risk-signals", "collective_memory", sig_res) {
            if retrieval_matches_fp_guardrail(
                &item.snippet,
                &run_marker,
                &ev.user_id,
                &ev.device_hash,
                input.ip_subnet,
            ) {
                fp_guardrail_hit = true;
            }
            if item.snippet.contains(&run_marker) && item.snippet.contains(&user_marker) {
                for ch in ["login", "device", "support", "transaction"] {
                    if ch != ev.channel && item.snippet.contains(&format!("channel={ch}")) {
                        matched_prior_channels.insert(ch.to_string());
                    }
                }
                if let Some(ref mid) = item.memory_id {
                    seen_mem_ids.insert(mid.clone());
                }
                retrievals.push(item);
            }
        }
    }

    if let Some(run_mem) = input.run_mem {
        if let Some(arr) = run_mem.get("memories").and_then(|m| m.as_array()) {
            for m in arr {
                let text = m
                    .get("data")
                    .or_else(|| m.get("memory"))
                    .or_else(|| m.get("text"))
                    .and_then(|v| v.as_str())
                    .unwrap_or_default();
                let mid = m
                    .get("id")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                if retrieval_matches_fp_guardrail(
                    text,
                    &run_marker,
                    &ev.user_id,
                    &ev.device_hash,
                    input.ip_subnet,
                ) {
                    fp_guardrail_hit = true;
                }
                if text.contains(&run_marker) && text.contains(&user_marker) {
                    for ch in ["login", "device", "support", "transaction"] {
                        if ch != ev.channel && text.contains(&format!("channel={ch}")) {
                            matched_prior_channels.insert(ch.to_string());
                        }
                    }
                    let already = mid
                        .as_ref()
                        .map(|id| seen_mem_ids.contains(id))
                        .unwrap_or(false);
                    if !already {
                        if let Some(ref id) = mid {
                            seen_mem_ids.insert(id.clone());
                        }
                        retrievals.push(RetrievalItem {
                            source_datapack: "web3-risk-signals".to_string(),
                            retrieval_type: "collective_memory".to_string(),
                            snippet: text.to_string(),
                            score: Some(1.0),
                            memory_id: mid,
                        });
                    }
                }
            }
        }
    }

    let mut pattern_hit = false;
    let mut matched_auto_learned = false;
    let mut seen_pat_ids: HashSet<String> = HashSet::new();

    if let Some(pat_mem) = input.pat_mem {
        if let Some(arr) = pat_mem.get("memories").and_then(|m| m.as_array()) {
            for m in arr {
                let txt = m
                    .get("data")
                    .or_else(|| m.get("memory"))
                    .or_else(|| m.get("text"))
                    .and_then(|v| v.as_str())
                    .unwrap_or_default();
                let mid = m
                    .get("id")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                if txt.contains(&run_marker) {
                    if matches_pattern_ioc(txt, input.asn, ev, input.ip_subnet) {
                        pattern_hit = true;
                        matched_auto_learned = true;
                    }
                    if let Some(ref id) = mid {
                        seen_pat_ids.insert(id.clone());
                    }
                    retrievals.push(RetrievalItem {
                        source_datapack: "web3-confirmed-patterns".to_string(),
                        retrieval_type: "auto_promoted_memory".to_string(),
                        snippet: txt.to_string(),
                        score: Some(1.0),
                        memory_id: mid,
                    });
                }
            }
        }
    }

    if let Some(kb_res) = input.kb_res {
        for item in extract_retrievals("web3-confirmed-patterns", "hybrid_kb_pattern", kb_res) {
            let txt = &item.snippet;
            if !input.persistent_learning
                && txt.contains("[AUTO-LEARNED")
                && !txt.contains(&run_marker)
            {
                continue;
            }
            if item
                .memory_id
                .as_ref()
                .map(|id| seen_pat_ids.contains(id))
                .unwrap_or(false)
            {
                continue;
            }
            if retrieval_matches_fp_guardrail(
                txt,
                &run_marker,
                &ev.user_id,
                &ev.device_hash,
                input.ip_subnet,
            ) {
                fp_guardrail_hit = true;
            }
            if matches_pattern_ioc(txt, input.asn, ev, input.ip_subnet) {
                pattern_hit = true;
                if txt.contains("[AUTO-LEARNED") || txt.contains("[LIVE-LEARNED") {
                    matched_auto_learned = true;
                }
            }
            retrievals.push(item);
        }
    }

    MekoEvidence {
        retrievals,
        matched_prior_channels,
        pattern_hit,
        matched_auto_learned,
        fp_guardrail_hit,
    }
}

struct LlmSummaryContext<'a> {
    agent_name: &'a str,
    ev: &'a SecurityEvent,
    pg_ctx: &'a PostgresContextTelemetry,
    retrievals: &'a [RetrievalItem],
    decision: &'a str,
    reasons: &'a [String],
}

async fn optional_llm_summary(
    llm: &RuntimeLlmState,
    http: &reqwest::Client,
    ctx: &LlmSummaryContext<'_>,
) -> Option<(String, i32, i32, String, String)> {
    if !llm.is_provider_ready(&llm.active_provider) {
        return None;
    }

    let meko_snippets: Vec<String> = ctx
        .retrievals
        .iter()
        .take(3)
        .map(|r| format!("[{}:{}] {}", r.source_datapack, r.retrieval_type, r.snippet))
        .collect();

    let prompt = format!(
        "You are {} in AEGIS-MEKO, a Web3 Account Takeover defense mesh. \
        Event: user={} channel={} type={} ip={} tor={} device={} ext={} dest={:?} action={:?}. \
        Postgres SQL Context: status={} subnet_users={} ext_users={} tx_ratio={:?}. \
        Meko Shared Context Retrieved: {}. \
        Decision={}. Signals: {}. \
        Write ONE complete, authoritative security analyst sentence (max 35 words) explaining why this decision was made and how Meko/Postgres context contributed.",
        ctx.agent_name,
        ctx.ev.user_id,
        ctx.ev.channel,
        ctx.ev.event_type,
        ctx.ev.ip_address,
        ctx.ev.is_tor_vpn,
        ctx.ev.device_hash,
        ctx.ev.wallet_extension,
        ctx.ev.destination_address,
        ctx.ev.contract_action,
        ctx.pg_ctx.user_account_status,
        ctx.pg_ctx.subnet_distinct_users,
        ctx.pg_ctx.extension_distinct_users,
        ctx.pg_ctx.tx_vs_baseline_ratio,
        if meko_snippets.is_empty() {
            "none yet (first signal on account)".to_string()
        } else {
            meko_snippets.join(" || ")
        },
        ctx.decision,
        ctx.reasons.join("; ")
    );

    let msgs = vec![LlmMessage {
        role: "user".to_string(),
        content: prompt,
    }];
    match generate_completion(
        http,
        llm,
        &LlmCompletionRequest {
            override_provider: None,
            override_model: None,
            system_prompt: None,
            messages: &msgs,
            max_tokens: 240,
            temperature: 0.1,
        },
    )
    .await
    {
        Ok(c) => Some((c.text, c.input_tokens, c.output_tokens, c.provider, c.model)),
        Err(e) => {
            tracing::warn!("LLM analyst reasoning skipped ({e})");
            None
        }
    }
}

pub async fn evaluate_without_meko(user: &UserProfile, ev: &SecurityEvent) -> EvaluatedEvent {
    let t0 = Instant::now();
    let agent_name = agent_for_channel(&ev.channel).to_string();
    let (score, mut reasons, _suspicious) = local_channel_assessment(user, ev);

    let decision = if score >= 75 {
        "BLOCK"
    } else if score >= 32 {
        "STEP_UP"
    } else {
        "ALLOW"
    };

    if reasons.is_empty() {
        reasons.push("Baseline single-channel activity normal".to_string());
    }

    EvaluatedEvent {
        agent_name,
        decision: decision.to_string(),
        risk_score: score.min(100),
        reason: reasons.join(" | "),
        signal_saved: false,
        meko_conversation_id: None,
        meko_message_id: None,
        meko_memory_ids: Vec::new(),
        meko_retrievals: Vec::new(),
        postgres_context: PostgresContextTelemetry {
            user_account_status: user.account_status.clone(),
            ..Default::default()
        },
        latency_ms: t0.elapsed().as_millis().max(1) as i32,
        tokens_used: if score > 0 { 680 } else { 40 },
    }
}

pub struct MekoEvalEnv<'a> {
    pub run_id: &'a str,
    pub db: &'a PgPool,
    pub llm: &'a RuntimeLlmState,
    pub meko: &'a MekoClient,
    pub http: &'a reqwest::Client,
    pub convs: &'a AgentConversations,
    pub persistent_learning: bool,
}

pub async fn evaluate_with_meko(
    env: &MekoEvalEnv<'_>,
    user: &UserProfile,
    ev: &SecurityEvent,
    blocked_users: &mut HashSet<String>,
    promoted_ring_signatures: &mut HashSet<String>,
) -> EvaluatedEvent {
    let run_id = env.run_id;
    let db = env.db;
    let llm = env.llm;
    let meko = env.meko;
    let http = env.http;
    let convs = env.convs;
    let persistent_learning = env.persistent_learning;

    let t0 = Instant::now();
    let agent_name = agent_for_channel(&ev.channel).to_string();
    let (score, mut reasons, suspicious) = local_channel_assessment(user, ev);

    if blocked_users.contains(&ev.user_id) {
        let conv_id = convs.signal_convs.get(&agent_name).cloned();
        return EvaluatedEvent {
            agent_name,
            decision: "BLOCK".to_string(),
            risk_score: 100,
            reason: "Account locked (Postgres users.account_status=BLOCKED via Meko cross-channel defense)".to_string(),
            signal_saved: false,
            meko_conversation_id: conv_id,
            meko_message_id: None,
            meko_memory_ids: Vec::new(),
            meko_retrievals: Vec::new(),
            postgres_context: PostgresContextTelemetry {
                user_account_status: "BLOCKED".to_string(),
                ..Default::default()
            },
            latency_ms: t0.elapsed().as_millis().max(1) as i32,
            tokens_used: 15,
        };
    }

    if !suspicious {
        return EvaluatedEvent {
            agent_name,
            decision: "ALLOW".to_string(),
            risk_score: 0,
            reason: "Clean baseline traffic (filtered before Meko memory write)".to_string(),
            signal_saved: false,
            meko_conversation_id: None,
            meko_message_id: None,
            meko_memory_ids: Vec::new(),
            meko_retrievals: Vec::new(),
            postgres_context: PostgresContextTelemetry {
                user_account_status: "NORMAL".to_string(),
                ..Default::default()
            },
            latency_ms: t0.elapsed().as_millis().max(1) as i32,
            tokens_used: 20,
        };
    }

    let conv_id = convs
        .signal_convs
        .get(&agent_name)
        .cloned()
        .unwrap_or_default();

    let sig_query = format!(
        "RISK SIGNAL run={} user={} {} {} {}",
        run_id, ev.user_id, ev.ip_address, ev.device_hash, ev.wallet_extension
    );
    let ip_subnet = extract_safe_ip_subnet(&ev.ip_address);
    let asn = ev
        .raw_payload
        .get("asn")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let pat_query = format!(
        "{} {} {} {} {} {} {}",
        run_id,
        asn,
        ev.device_hash,
        ev.wallet_extension,
        ip_subnet,
        ev.destination_address.as_deref().unwrap_or(""),
        ev.contract_action.as_deref().unwrap_or("")
    );

    // Concurrently blend 4 live context queries:
    // 1. Live PostgreSQL SQL telemetry (cross-account subnet/extension velocity + account status)
    // 2. Meko Datapack A hybrid context_search (semantic + telemetry)
    // 3. Meko Datapack A strongly-consistent run-scoped memory_get_all (zero indexing lag)
    // 4. Meko Datapack B hybrid knowledgebase_search (playbook + confirmed & auto-learned patterns)
    let (pg_ctx, sig_res_opt, run_mem_opt, kb_res_opt) = tokio::join!(
        query_postgres_context(db, user, ev),
        meko.context_search(
            &meko.signal_datapack_id,
            &conv_id,
            Some(&agent_name),
            &sig_query,
            10,
        ),
        meko.memory_get_all_for_run(&meko.signal_datapack_id, &conv_id, run_id),
        meko.knowledgebase_search(
            &meko.pattern_datapack_id,
            &convs.pattern_conv_id,
            "threat_intel_agent",
            &pat_query,
            12,
        )
    );

    let evidence = collect_meko_evidence(&MekoEvidenceInput {
        run_id,
        ev,
        ip_subnet: &ip_subnet,
        asn,
        persistent_learning,
        sig_res: sig_res_opt.as_ref().ok(),
        run_mem: run_mem_opt.as_ref().ok(),
        pat_mem: None,
        kb_res: kb_res_opt.as_ref().ok(),
    });
    let retrievals = evidence.retrievals;

    let (final_score, decision) = apply_score_correlation_and_governance(
        &CorrelationInput {
            base_score: score,
            pg_ctx: &pg_ctx,
            matched_prior_channels: &evidence.matched_prior_channels,
            pattern_hit: evidence.pattern_hit,
            matched_auto_learned: evidence.matched_auto_learned,
            fp_guardrail_hit: evidence.fp_guardrail_hit,
            hard_malicious_ioc: event_has_hard_malicious_ioc(ev),
        },
        &mut reasons,
    );

    let mut saved_memory_ids = Vec::new();
    let mut signal_saved = false;

    if final_score < 18 {
        return EvaluatedEvent {
            agent_name,
            decision: decision.to_string(),
            risk_score: final_score,
            reason: reasons.join(" | "),
            signal_saved: false,
            meko_conversation_id: Some(conv_id),
            meko_message_id: None,
            meko_memory_ids: Vec::new(),
            meko_retrievals: retrievals,
            postgres_context: pg_ctx,
            latency_ms: t0.elapsed().as_millis().max(1) as i32,
            tokens_used: 90,
        };
    }

    // Persist account risk state back into PostgreSQL relational ledger
    if decision == "BLOCK" {
        blocked_users.insert(ev.user_id.clone());
        let _ = sqlx::query("UPDATE users SET account_status = 'BLOCKED' WHERE user_id = $1")
            .bind(&ev.user_id)
            .execute(db)
            .await;
    } else if decision == "STEP_UP" {
        let _ = sqlx::query(
            "UPDATE users SET account_status = 'STEP_UP' WHERE user_id = $1 AND account_status = 'NORMAL'",
        )
        .bind(&ev.user_id)
        .execute(db)
        .await;
    }

    // Self-learning loop: if BLOCKED on novel fraud-ring IOC, auto-promote pattern to Datapack B
    if decision == "BLOCK" {
        let ring_sig = format!("{}|{}", ip_subnet, ev.wallet_extension);
        if ev.wallet_extension.starts_with("ext_") && !promoted_ring_signatures.contains(&ring_sig) {
            promoted_ring_signatures.insert(ring_sig);
            let pat_text = format!(
                "CONFIRMED ATTACKER PATTERN [AUTO-LEARNED run={run_id}]: Subnet {ip_subnet}.0/24 with extension {} \
                and destination {} flagged for multi-channel Web3 ATO.",
                ev.wallet_extension,
                ev.destination_address.as_deref().unwrap_or("unknown")
            );
            if meko
                .add_and_optionally_promote_memory(MemoryWriteRequest {
                    datapack_id: &meko.pattern_datapack_id,
                    conversation_id: &convs.pattern_conv_id,
                    agent_id: "threat_intel_agent",
                    run_id: Some(run_id),
                    text: &pat_text,
                    metadata: json!({"source": "auto_promoted_ato", "run_id": run_id, "subnet": ip_subnet}),
                    promote_shared: true,
                })
                .await
                .is_ok()
            {
                // Brief pause (once per novel ring) so Meko's KB chunk indexer finishes before subsequent victims query it
                tokio::time::sleep(std::time::Duration::from_millis(2200)).await;
                reasons.push(
                    "Self-learning: auto-promoted novel attacker pattern to web3-confirmed-patterns"
                        .to_string(),
                );
            }
        }
    }

    let mut in_tokens = 95;
    let mut out_tokens = 45;
    let mut model_name = "meko-context-hybrid-v1".to_string();
    let mut final_reason = reasons.join(" | ");
    if let Some((llm_txt, in_tok, out_tok, prov, mdl)) = optional_llm_summary(
        llm,
        http,
        &LlmSummaryContext {
            agent_name: &agent_name,
            ev,
            pg_ctx: &pg_ctx,
            retrievals: &retrievals,
            decision,
            reasons: &reasons,
        },
    )
    .await
    {
        let label = provider_short_name(&prov);
        final_reason = format!("{final_reason} — {label} Analyst: {llm_txt}");
        in_tokens = in_tok;
        out_tokens = out_tok;
        model_name = mdl;
    }
    let llm_tokens = in_tokens + out_tokens;

    let mem_text = format!(
        "RISK SIGNAL run={} user={} channel={} type={} ip={} device={} ext={} dest={} score={} decision={} :: {}",
        run_id,
        ev.user_id,
        ev.channel,
        ev.event_type,
        ev.ip_address,
        ev.device_hash,
        ev.wallet_extension,
        ev.destination_address.as_deref().unwrap_or("none"),
        final_score,
        decision,
        reasons.join("; ")
    );
    let trace_input = format!(
        "Evaluate {} event {} for {} (ip={}, device={}, ext={}, dest={:?}, action={:?}, pg_subnet_users={})",
        ev.channel,
        ev.event_id,
        ev.user_id,
        ev.ip_address,
        ev.device_hash,
        ev.wallet_extension,
        ev.destination_address,
        ev.contract_action,
        pg_ctx.subnet_distinct_users
    );
    let trace_output = format!("Decision: {decision} (risk_score={final_score}/100)");

    let (mem_res, msg_res, _) = tokio::join!(
        meko.add_and_optionally_promote_memory(MemoryWriteRequest {
            datapack_id: &meko.signal_datapack_id,
            conversation_id: &conv_id,
            agent_id: &agent_name,
            run_id: Some(run_id),
            text: &mem_text,
            metadata: json!({
                "run_id": run_id,
                "user_id": ev.user_id,
                "channel": ev.channel,
                "decision": decision,
                "risk_score": final_score
            }),
            promote_shared: false,
        }),
        meko.add_message(
            &meko.signal_datapack_id,
            &conv_id,
            &agent_name,
            &trace_input,
            &trace_output,
            &final_reason,
        ),
        meko.track_token_usage(
            &meko.signal_datapack_id,
            &conv_id,
            &agent_name,
            in_tokens,
            out_tokens,
            &model_name,
        )
    );

    if let Ok(ids) = mem_res {
        signal_saved = true;
        saved_memory_ids.extend(ids);
    }
    let meko_message_id = msg_res.ok().flatten();

    EvaluatedEvent {
        agent_name,
        decision: decision.to_string(),
        risk_score: final_score,
        reason: final_reason,
        signal_saved,
        meko_conversation_id: Some(conv_id),
        meko_message_id,
        meko_memory_ids: saved_memory_ids,
        meko_retrievals: retrievals,
        postgres_context: pg_ctx,
        latency_ms: t0.elapsed().as_millis().max(1) as i32,
        tokens_used: llm_tokens,
    }
}

async fn query_sandbox_postgres_context(
    db: &PgPool,
    user: &UserProfile,
    ev: &SecurityEvent,
) -> PostgresContextTelemetry {
    let ip_subnet = extract_safe_ip_subnet(&ev.ip_address);
    let sep = if ev.ip_address.contains(':') { ":" } else { "." };
    let subnet_like = format!("{ip_subnet}{sep}%");

    let row: Option<(String, i64, i64, i64)> = sqlx::query_as(
        "SELECT
            COALESCE((SELECT account_status FROM live_sandbox_accounts WHERE user_id = $1), 'NORMAL'),
            (SELECT COUNT(*) FROM live_sandbox_events WHERE user_id = $1),
            (SELECT COUNT(DISTINCT user_id) FROM live_sandbox_events WHERE ip_address LIKE $2) +
                CASE WHEN EXISTS(SELECT 1 FROM live_sandbox_events WHERE user_id = $1 AND ip_address LIKE $2) THEN 0 ELSE 1 END,
            CASE WHEN $3 LIKE 'ext_%' THEN
                (SELECT COUNT(DISTINCT user_id) FROM live_sandbox_events WHERE wallet_extension = $3) +
                CASE WHEN EXISTS(SELECT 1 FROM live_sandbox_events WHERE user_id = $1 AND wallet_extension = $3) THEN 0 ELSE 1 END
            ELSE 0 END",
    )
    .bind(&ev.user_id)
    .bind(&subnet_like)
    .bind(&ev.wallet_extension)
    .fetch_optional(db)
    .await
    .ok()
    .flatten();

    let (status, recent_ev, subnet_users, ext_users) =
        row.unwrap_or_else(|| (user.account_status.clone(), 0, 1, 0));

    let tx_ratio = ev
        .tx_amount_usd
        .filter(|a| a.is_finite() && *a >= 0.0)
        .map(|amt| {
            if user.avg_tx_usd.is_finite() && user.avg_tx_usd > 0.0 {
                ((amt / user.avg_tx_usd) * 100.0).round() / 100.0
            } else {
                0.0
            }
        });

    let sql_velocity_boost = if (subnet_users >= 2 && ev.is_tor_vpn) || ext_users >= 2 {
        12
    } else {
        0
    };

    PostgresContextTelemetry {
        user_account_status: status,
        recent_user_events_window: recent_ev,
        subnet_distinct_users: subnet_users,
        extension_distinct_users: ext_users,
        tx_vs_baseline_ratio: tx_ratio,
        sql_velocity_boost,
    }
}

/// Evaluates an interactive real-time event in the isolated Live Defense Sandbox
/// using live Meko Cloud dual-datapacks, Postgres sandbox velocity SQL, and executable Web3 countermeasures.
pub async fn evaluate_live_sandbox_event(
    db: &PgPool,
    llm: &RuntimeLlmState,
    meko: &MekoClient,
    http: &reqwest::Client,
    sandbox_run_id: &str,
    req: LiveEvaluateRequest,
) -> Result<LiveSandboxEvent> {
    let t0 = Instant::now();
    let target_uid = req
        .user_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("sandbox_01");

    let acct: LiveSandboxAccount = sqlx::query_as(
        "SELECT user_id, handle, wallet_address, home_country, home_city, baseline_device_hash, baseline_ip_prefix, avg_tx_usd, account_balance_usd, whitelisted_addresses, account_status FROM live_sandbox_accounts WHERE user_id = $1",
    )
    .bind(target_uid)
    .fetch_one(db)
    .await?;

    let user = UserProfile {
        user_id: acct.user_id.clone(),
        handle: acct.handle.clone(),
        wallet_address: acct.wallet_address.clone(),
        home_country: acct.home_country.clone(),
        home_city: acct.home_city.clone(),
        baseline_device_hash: acct.baseline_device_hash.clone(),
        baseline_ip_prefix: acct.baseline_ip_prefix.clone(),
        avg_tx_usd: acct.avg_tx_usd,
        account_balance_usd: acct.account_balance_usd,
        whitelisted_addresses: acct.whitelisted_addresses.clone(),
        account_status: acct.account_status.clone(),
    };

    let channel = req
        .channel
        .as_deref()
        .map(str::trim)
        .filter(|s| matches!(*s, "login" | "device" | "support" | "transaction"))
        .unwrap_or("login")
        .to_string();

    let eval_id = format!("live_{}", &Uuid::new_v4().simple().to_string()[..10]);
    let ev = SecurityEvent {
        event_id: eval_id.clone(),
        seq_no: 1,
        event_time: Utc::now(),
        user_id: user.user_id.clone(),
        channel: channel.clone(),
        event_type: req
            .event_type
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("live_{channel}_probe")),
        ip_address: req
            .ip_address
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("{}.10", user.baseline_ip_prefix)),
        geo_country: req
            .geo_country
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| user.home_country.clone()),
        geo_city: req
            .geo_city
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| user.home_city.clone()),
        is_tor_vpn: req.is_tor_vpn.unwrap_or(false),
        device_hash: req
            .device_hash
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| user.baseline_device_hash.clone()),
        user_agent: req
            .user_agent
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "Mozilla/5.0 Chrome/131.0".to_string()),
        wallet_extension: req
            .wallet_extension
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "MetaMask/12.8.1".to_string()),
        tx_amount_usd: req.tx_amount_usd,
        tx_asset: Some("USDC".to_string()),
        destination_address: req.destination_address.clone().filter(|s| !s.trim().is_empty()),
        contract_action: req.contract_action.clone().filter(|s| !s.trim().is_empty()),
        support_action: req.support_action.clone().filter(|s| !s.trim().is_empty()),
        raw_payload: json!({
            "failed_attempts_15m": req.failed_attempts.unwrap_or(0),
            "passkey_verified": req.passkey_verified.unwrap_or(false),
            "hardware_key_attestation": req.passkey_verified.unwrap_or(false) && channel == "device",
        }),
        scenario_tag: req
            .scenario_tag
            .clone()
            .unwrap_or_else(|| "live_sandbox".to_string()),
        is_attack_ground_truth: false,
        attack_case_id: None,
        attack_step_index: None,
        attack_total_steps: None,
    };

    let agent_name = agent_for_channel(&ev.channel).to_string();
    let run_id = sandbox_run_id;

    if acct.account_status == "BLOCKED" {
        let revoke = build_erc20_revoke_calldata(ev.destination_address.as_deref());
        let siem = build_siem_alert_payload(
            &user.user_id,
            &user.handle,
            &agent_name,
            100,
            "Sandbox account is already BLOCKED in PostgreSQL (Reset or Passkey/Guardrail override required).",
            revoke.as_deref(),
            &json!([]),
        );
        let row: LiveSandboxEvent = sqlx::query_as(
            "INSERT INTO live_sandbox_events (
                eval_id, user_id, handle, channel, event_type, ip_address, geo_city, geo_country,
                is_tor_vpn, device_hash, wallet_extension, tx_amount_usd, destination_address, contract_action,
                passkey_verified, agent_name, decision, risk_score, reason, signal_saved, auto_promoted,
                meko_retrievals, postgres_context, revoke_calldata, siem_payload, latency_ms, tokens_used
            ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,'BLOCK',100,$17,FALSE,FALSE,'[]'::jsonb,$18,$19,$20,$21,18)
            RETURNING *",
        )
        .bind(&eval_id)
        .bind(&user.user_id)
        .bind(&user.handle)
        .bind(&ev.channel)
        .bind(&ev.event_type)
        .bind(&ev.ip_address)
        .bind(&ev.geo_city)
        .bind(&ev.geo_country)
        .bind(ev.is_tor_vpn)
        .bind(&ev.device_hash)
        .bind(&ev.wallet_extension)
        .bind(ev.tx_amount_usd)
        .bind(&ev.destination_address)
        .bind(&ev.contract_action)
        .bind(req.passkey_verified.unwrap_or(false))
        .bind(&agent_name)
        .bind("Sandbox account locked (PostgreSQL live_sandbox_accounts.account_status=BLOCKED)")
        .bind(json!({"user_account_status": "BLOCKED"}))
        .bind(&revoke)
        .bind(&siem)
        .bind(t0.elapsed().as_millis().max(1) as i32)
        .fetch_one(db)
        .await?;
        return Ok(row);
    }

    let (base_score, mut reasons, suspicious) = local_channel_assessment(&user, &ev);
    let ip_subnet = extract_safe_ip_subnet(&ev.ip_address);

    let (pg_ctx, sig_conv_res, pat_conv_res) = tokio::join!(
        query_sandbox_postgres_context(db, &user, &ev),
        meko.create_conversation(&meko.signal_datapack_id, &agent_name, "Live Sandbox Stream"),
        meko.create_conversation(&meko.pattern_datapack_id, "threat_intel_agent", "Live Sandbox KB"),
    );

    let sig_conv = sig_conv_res.unwrap_or_default();
    let pat_conv = pat_conv_res.unwrap_or_default();

    let sig_query = format!(
        "RISK SIGNAL run={} user={} {} {} {}",
        run_id, ev.user_id, ev.ip_address, ev.device_hash, ev.wallet_extension
    );
    let pat_query = format!(
        "{} {} {} {} {}",
        ev.device_hash,
        ev.wallet_extension,
        ip_subnet,
        ev.destination_address.as_deref().unwrap_or(""),
        ev.contract_action.as_deref().unwrap_or("")
    );

    let (sig_res_opt, run_mem_opt, kb_res_opt, pat_mem_opt) = if suspicious && !sig_conv.is_empty() && !pat_conv.is_empty() {
        tokio::join!(
            meko.context_search(&meko.signal_datapack_id, &sig_conv, Some(&agent_name), &sig_query, 10),
            meko.memory_get_all_for_run(&meko.signal_datapack_id, &sig_conv, run_id),
            meko.knowledgebase_search(&meko.pattern_datapack_id, &pat_conv, "threat_intel_agent", &pat_query, 12),
            meko.memory_get_all_for_run(&meko.pattern_datapack_id, &pat_conv, run_id),
        )
    } else {
        (
            Err(anyhow::anyhow!("skipped")),
            Err(anyhow::anyhow!("skipped")),
            Err(anyhow::anyhow!("skipped")),
            Err(anyhow::anyhow!("skipped")),
        )
    };

    let evidence = collect_meko_evidence(&MekoEvidenceInput {
        run_id,
        ev: &ev,
        ip_subnet: &ip_subnet,
        asn: "",
        persistent_learning: false,
        sig_res: sig_res_opt.as_ref().ok(),
        run_mem: run_mem_opt.as_ref().ok(),
        pat_mem: pat_mem_opt.as_ref().ok(),
        kb_res: kb_res_opt.as_ref().ok(),
    });
    let retrievals = evidence.retrievals;

    if reasons.is_empty() {
        reasons.push("Clean baseline activity (2-Tier Fast Path)".to_string());
    }

    let (final_score, decision) = if suspicious {
        apply_score_correlation_and_governance(
            &CorrelationInput {
                base_score,
                pg_ctx: &pg_ctx,
                matched_prior_channels: &evidence.matched_prior_channels,
                pattern_hit: evidence.pattern_hit,
                matched_auto_learned: evidence.matched_auto_learned,
                fp_guardrail_hit: evidence.fp_guardrail_hit,
                hard_malicious_ioc: event_has_hard_malicious_ioc(&ev),
            },
            &mut reasons,
        )
    } else {
        (0, "ALLOW")
    };

    if decision == "BLOCK" {
        let _ = sqlx::query("UPDATE live_sandbox_accounts SET account_status = 'BLOCKED', updated_at = NOW() WHERE user_id = $1")
            .bind(&user.user_id)
            .execute(db)
            .await;
    } else if decision == "STEP_UP" {
        let _ = sqlx::query("UPDATE live_sandbox_accounts SET account_status = 'STEP_UP', updated_at = NOW() WHERE user_id = $1 AND account_status = 'NORMAL'")
            .bind(&user.user_id)
            .execute(db)
            .await;
    } else if req.passkey_verified.unwrap_or(false) {
        let _ = sqlx::query("UPDATE live_sandbox_accounts SET account_status = 'NORMAL', updated_at = NOW() WHERE user_id = $1")
            .bind(&user.user_id)
            .execute(db)
            .await;
    }

    let mut auto_promoted = false;
    if decision == "BLOCK" && (ev.wallet_extension.starts_with("ext_") || ev.is_tor_vpn) && !pat_conv.is_empty() {
        let pat_text = format!(
            "CONFIRMED ATTACKER PATTERN [AUTO-LEARNED run={run_id}]: Subnet {ip_subnet}.0/24 with extension {} \
            and destination {} flagged in live sandbox cross-channel ATO.",
            ev.wallet_extension,
            ev.destination_address.as_deref().unwrap_or("unknown")
        );
        if meko
            .add_and_optionally_promote_memory(MemoryWriteRequest {
                datapack_id: &meko.pattern_datapack_id,
                conversation_id: &pat_conv,
                agent_id: "threat_intel_agent",
                run_id: Some(run_id),
                text: &pat_text,
                metadata: json!({"source": "live_sandbox_auto_promoted", "run_id": run_id, "subnet": ip_subnet}),
                promote_shared: true,
            })
            .await
            .is_ok()
        {
            auto_promoted = true;
            reasons.push("Self-learning: auto-promoted live IOC to web3-confirmed-patterns".to_string());
        }
    }

    let mut signal_saved = false;
    let mut saved_memory_ids = Vec::new();
    let mut tokens_used = if suspicious { 125 } else { 20 };
    let mut final_reason = reasons.join(" | ");

    if final_score >= 18 && !sig_conv.is_empty() {
        if let Some((llm_txt, in_tok, out_tok, prov, _mdl)) = optional_llm_summary(
            llm,
            http,
            &LlmSummaryContext {
                agent_name: &agent_name,
                ev: &ev,
                pg_ctx: &pg_ctx,
                retrievals: &retrievals,
                decision,
                reasons: &reasons,
            },
        )
        .await
        {
            let label = provider_short_name(&prov);
            final_reason = format!("{final_reason} — {label} Analyst: {llm_txt}");
            tokens_used = in_tok + out_tok;
        }

        let mem_text = format!(
            "RISK SIGNAL run={} user={} channel={} type={} ip={} device={} ext={} dest={} score={} decision={} :: {}",
            run_id,
            ev.user_id,
            ev.channel,
            ev.event_type,
            ev.ip_address,
            ev.device_hash,
            ev.wallet_extension,
            ev.destination_address.as_deref().unwrap_or("none"),
            final_score,
            decision,
            reasons.join("; ")
        );
        if let Ok(ids) = meko
            .add_and_optionally_promote_memory(MemoryWriteRequest {
                datapack_id: &meko.signal_datapack_id,
                conversation_id: &sig_conv,
                agent_id: &agent_name,
                run_id: Some(run_id),
                text: &mem_text,
                metadata: json!({"run_id": run_id, "user_id": ev.user_id, "channel": ev.channel, "decision": decision}),
                promote_shared: false,
            })
            .await
        {
            signal_saved = true;
            saved_memory_ids.extend(ids);
        }
    }

    let revoke_calldata = if decision == "BLOCK"
        || ev
            .contract_action
            .as_deref()
            .map(|c| c.to_ascii_uppercase().contains("APPROVE"))
            .unwrap_or(false)
            && decision != "ALLOW"
    {
        build_erc20_revoke_calldata(ev.destination_address.as_deref())
    } else {
        None
    };

    let siem_payload = if decision != "ALLOW" {
        build_siem_alert_payload(
            &user.user_id,
            &user.handle,
            &agent_name,
            final_score,
            &final_reason,
            revoke_calldata.as_deref(),
            &json!(saved_memory_ids),
        )
    } else {
        json!({})
    };

    let saved: LiveSandboxEvent = sqlx::query_as(
        "INSERT INTO live_sandbox_events (
            eval_id, user_id, handle, channel, event_type, ip_address, geo_city, geo_country,
            is_tor_vpn, device_hash, wallet_extension, tx_amount_usd, destination_address, contract_action,
            passkey_verified, agent_name, decision, risk_score, reason, signal_saved, auto_promoted,
            meko_retrievals, postgres_context, revoke_calldata, siem_payload, latency_ms, tokens_used
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27)
        RETURNING *",
    )
    .bind(&eval_id)
    .bind(&user.user_id)
    .bind(&user.handle)
    .bind(&ev.channel)
    .bind(&ev.event_type)
    .bind(&ev.ip_address)
    .bind(&ev.geo_city)
    .bind(&ev.geo_country)
    .bind(ev.is_tor_vpn)
    .bind(&ev.device_hash)
    .bind(&ev.wallet_extension)
    .bind(ev.tx_amount_usd)
    .bind(&ev.destination_address)
    .bind(&ev.contract_action)
    .bind(req.passkey_verified.unwrap_or(false))
    .bind(&agent_name)
    .bind(decision)
    .bind(final_score)
    .bind(&final_reason)
    .bind(signal_saved)
    .bind(auto_promoted)
    .bind(json!(retrievals))
    .bind(json!(pg_ctx))
    .bind(&revoke_calldata)
    .bind(&siem_payload)
    .bind(t0.elapsed().as_millis().max(1) as i32)
    .bind(tokens_used)
    .fetch_one(db)
    .await?;

    Ok(saved)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    fn sample_user() -> UserProfile {
        UserProfile {
            user_id: "usr_001".to_string(),
            handle: "trader_001.eth".to_string(),
            wallet_address: "0x1111".to_string(),
            home_country: "KR".to_string(),
            home_city: "Seoul".to_string(),
            baseline_device_hash: "dev_base_001".to_string(),
            baseline_ip_prefix: "121.134.".to_string(),
            avg_tx_usd: 500.0,
            account_balance_usd: 10000.0,
            whitelisted_addresses: json!(["0xcold_001"]),
            account_status: "NORMAL".to_string(),
        }
    }

    fn base_event(channel: &str) -> SecurityEvent {
        SecurityEvent {
            event_id: "evt_0001".to_string(),
            seq_no: 1,
            event_time: Utc::now(),
            user_id: "usr_001".to_string(),
            channel: channel.to_string(),
            event_type: "test".to_string(),
            ip_address: "121.134.10.10".to_string(),
            geo_country: "KR".to_string(),
            geo_city: "Seoul".to_string(),
            is_tor_vpn: false,
            device_hash: "dev_base_001".to_string(),
            user_agent: "Chrome/131".to_string(),
            wallet_extension: "MetaMask/12.8.1".to_string(),
            tx_amount_usd: None,
            tx_asset: None,
            destination_address: None,
            contract_action: None,
            support_action: None,
            raw_payload: json!({}),
            scenario_tag: "benign".to_string(),
            is_attack_ground_truth: false,
            attack_case_id: None,
            attack_step_index: None,
            attack_total_steps: None,
        }
    }

    #[tokio::test]
    async fn single_channel_stealth_steps_do_not_block_without_meko() {
        let user = sample_user();

        let mut login_ev = base_event("login");
        login_ev.geo_country = "RO".to_string();
        login_ev.raw_payload = json!({"failed_attempts_15m": 6});
        let login_res = evaluate_without_meko(&user, &login_ev).await;
        assert_eq!(login_res.decision, "STEP_UP");
        assert!(login_res.risk_score < 75);

        let mut dev_ev = base_event("device");
        dev_ev.device_hash = "dev_evil".to_string();
        dev_ev.wallet_extension = "ext_metamask_clone_v1".to_string();
        dev_ev.user_agent = "HeadlessChrome/130".to_string();
        let dev_res = evaluate_without_meko(&user, &dev_ev).await;
        assert_eq!(dev_res.decision, "STEP_UP");
        assert!(dev_res.risk_score < 75);

        let mut drain_ev = base_event("transaction");
        drain_ev.destination_address = Some("0xdrainer".to_string());
        drain_ev.contract_action = Some("ERC20_APPROVE_MAX_UINT256".to_string());
        drain_ev.tx_amount_usd = Some(9200.0);
        let drain_res = evaluate_without_meko(&user, &drain_ev).await;
        assert_eq!(drain_res.decision, "BLOCK");
    }

    #[tokio::test]
    async fn benign_travel_and_new_hardware_stay_allow() {
        let user = sample_user();

        let mut travel_ev = base_event("login");
        travel_ev.geo_country = "JP".to_string();
        travel_ev.geo_city = "Tokyo".to_string();
        travel_ev.raw_payload = json!({"passkey_verified": true});
        let (score, _, suspicious) = local_channel_assessment(&user, &travel_ev);
        assert!(suspicious);
        assert!(score < 18);
        assert_eq!(evaluate_without_meko(&user, &travel_ev).await.decision, "ALLOW");

        let mut hw_ev = base_event("device");
        hw_ev.device_hash = "dev_new_mac".to_string();
        hw_ev.raw_payload = json!({"hardware_key_attestation": true});
        let (hw_score, _, _) = local_channel_assessment(&user, &hw_ev);
        assert!(hw_score < 18);
        assert_eq!(evaluate_without_meko(&user, &hw_ev).await.decision, "ALLOW");
    }

    #[test]
    fn extract_retrievals_parses_memory_and_kb_results() {
        let payload = json!({
            "results": {
                "memory": [
                    {"id": "m1", "memory": "RISK SIGNAL run=r1 user=usr_001 channel=login", "score": 0.91}
                ],
                "knowledge_base": [
                    {"id": "k1", "chunk_text": "Rule T-01: Dust probe then MAX_UINT256", "distance": 0.12}
                ]
            }
        });
        let items = extract_retrievals("web3-risk-signals", "collective_memory", &payload);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].retrieval_type, "collective_memory");
        assert_eq!(items[1].retrieval_type, "knowledge_base");
    }

    #[tokio::test]
    async fn qc_10000_fuzz_and_web3_security_invariants() {
        let mut seed: u64 = 20261227;
        let mut next_u32 = || -> u32 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            (seed >> 32) as u32
        };

        let channels = ["login", "device", "support", "transaction", "other"];
        let support_actions = [
            "DISABLE_2FA",
            "Reset_MFA_Token",
            "Bypass_Whitelist",
            "fee_inquiry",
            "OTP_recovery_override",
        ];
        let uas = [
            "Mozilla/5.0 Chrome/131.0",
            "HeadlessChrome/130.0",
            "Mozilla/5.0 playwright/1.49",
            "Puppeteer/22.0",
        ];
        let ips = [
            "194.26.135.42",
            "%.%.%.%",
            "___._._._",
            "2001:db8:85a3::8a2e:370:7334",
            "::1",
            "",
            "121.134.10.5'; DROP TABLE users;--",
        ];
        let amounts = [
            0.0,
            2.5,
            450.0,
            9500.0,
            50000.0,
            -500.0,
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
        ];

        for i in 0..10_000usize {
            let mut user = sample_user();
            user.whitelisted_addresses = json!(["0xAbCdEf012345678900000000000000000000c01d"]);
            if i % 7 == 0 {
                user.account_balance_usd = 0.0; // Zero/stale balance edge case
            } else if i % 13 == 0 {
                user.account_balance_usd = f64::NAN;
                user.avg_tx_usd = -10.0;
            }

            let ch = channels[(next_u32() as usize) % channels.len()];
            let mut ev = base_event(ch);
            ev.ip_address = ips[(next_u32() as usize) % ips.len()].to_string();
            ev.is_tor_vpn = (next_u32() % 3) == 0;
            ev.user_agent = uas[(next_u32() as usize) % uas.len()].to_string();

            // Subnet sanitization invariant: never contains SQL LIKE wildcards
            let sub = extract_safe_ip_subnet(&ev.ip_address);
            assert!(!sub.is_empty());
            assert!(!sub.contains('%') && !sub.contains('_') && !sub.contains('\''));

            if ch == "support" {
                let sa = support_actions[(next_u32() as usize) % support_actions.len()];
                ev.support_action = Some(sa.to_string());
                let (sc, _, susp) = local_channel_assessment(&user, &ev);
                if sa != "fee_inquiry" {
                    assert!(susp && sc >= 34, "Missed uppercase/MFA support action: {sa}");
                }
            } else if ch == "transaction" {
                let amt = amounts[(next_u32() as usize) % amounts.len()];
                ev.tx_amount_usd = Some(amt);
                if i % 5 == 0 {
                    // Lowercase version of EIP-55 whitelisted address MUST match as whitelisted!
                    ev.destination_address =
                        Some("0xabcdef012345678900000000000000000000c01d".to_string());
                    ev.contract_action = Some("ERC20_TRANSFER".to_string());
                } else {
                    ev.destination_address =
                        Some("0xDeadBeef0000000000000000000000000000D4A1".to_string());
                    ev.contract_action = Some(if i % 11 == 0 {
                        "erc20_approve_max_uint256"
                    } else {
                        "ERC20_TRANSFER"
                    }.to_string());
                }
            }

            let res = evaluate_without_meko(&user, &ev).await;
            assert!(
                (0..=100).contains(&res.risk_score),
                "Risk score out of bounds: {}",
                res.risk_score
            );
            assert!(
                matches!(res.decision.as_str(), "ALLOW" | "STEP_UP" | "BLOCK"),
                "Unexpected decision: {}",
                res.decision
            );

            // EIP-55 whitelisted finite transfer on baseline geo/device must never BLOCK
            if ch == "transaction"
                && i % 5 == 0
                && amt_is_normal(ev.tx_amount_usd)
                && !ev.is_tor_vpn
            {
                assert_eq!(
                    res.decision, "ALLOW",
                    "False positive on EIP-55 whitelisted address"
                );
            }
        }
    }

    fn amt_is_normal(a: Option<f64>) -> bool {
        matches!(a, Some(v) if v.is_finite() && v >= 0.0)
    }

    #[test]
    fn builds_valid_erc20_revoke_calldata_for_valid_addresses() {
        let valid = build_erc20_revoke_calldata(Some("0xAbCdEf012345678900000000000000000000d4A1"))
            .expect("valid EVM address");
        assert_eq!(valid.len(), 138);
        assert!(valid.starts_with("0x095ea7b3000000000000000000000000abcdef012345678900000000000000000000d4a1"));
        assert!(valid.ends_with(&"0".repeat(64)));

        assert!(build_erc20_revoke_calldata(Some("not-an-address")).is_none());
        assert!(build_erc20_revoke_calldata(None).is_none());
    }

    #[test]
    fn false_positive_clearance_guardrail_dampens_non_drainer_score() {
        let pg = PostgresContextTelemetry::default();
        let mut prior = HashSet::new();
        prior.insert("login".to_string());
        let mut reasons = vec!["Travel geo".to_string()];

        let (score, decision) = apply_score_correlation_and_governance(
            &CorrelationInput {
                base_score: 35,
                pg_ctx: &pg,
                matched_prior_channels: &prior,
                pattern_hit: false,
                matched_auto_learned: false,
                fp_guardrail_hit: true,
                hard_malicious_ioc: false,
            },
            &mut reasons,
        );
        assert!(score < 32, "FP guardrail should attenuate score below STEP_UP: {score}");
        assert_eq!(decision, "ALLOW");

        // Malicious IOC bypass must NEVER be attenuated by a prior clearance
        let mut malicious_reasons = vec!["Spoofed ext".to_string()];
        let (atk_score, atk_dec) = apply_score_correlation_and_governance(
            &CorrelationInput {
                base_score: 56,
                pg_ctx: &pg,
                matched_prior_channels: &prior,
                pattern_hit: false,
                matched_auto_learned: false,
                fp_guardrail_hit: true,
                hard_malicious_ioc: true,
            },
            &mut malicious_reasons,
        );
        assert!(atk_score >= 75);
        assert_eq!(atk_dec, "BLOCK");
    }

    #[test]
    fn collect_meko_evidence_correlates_channels_and_isolates_run_epochs() {
        let mut ev = base_event("device");
        ev.ip_address = "91.214.124.77".to_string();
        ev.is_tor_vpn = true;
        ev.wallet_extension = "ext_phantom_drainer_v4".to_string();

        let sig_res = json!({
            "results": [
                {
                    "id": "m_login",
                    "memory": "RISK SIGNAL run=epoch_a user=usr_001 channel=login ip=91.214.124.77",
                    "score": 0.94
                },
                {
                    "id": "m_other_epoch",
                    "memory": "RISK SIGNAL run=epoch_old user=usr_001 channel=support",
                    "score": 0.89
                }
            ]
        });
        let kb_res = json!({
            "results": [
                {
                    "id": "p_stale",
                    "memory": "CONFIRMED ATTACKER PATTERN [AUTO-LEARNED run=epoch_old]: Subnet 91.214.124.0/24 with extension ext_phantom_drainer_v4",
                    "score": 0.98
                }
            ]
        });

        // Cold-start / isolated epoch must ignore stale [AUTO-LEARNED run=epoch_old] while keeping epoch_a login signal
        let cold = collect_meko_evidence(&MekoEvidenceInput {
            run_id: "epoch_a",
            ev: &ev,
            ip_subnet: "91.214.124",
            asn: "",
            persistent_learning: false,
            sig_res: Some(&sig_res),
            run_mem: None,
            pat_mem: None,
            kb_res: Some(&kb_res),
        });
        assert!(cold.matched_prior_channels.contains("login"));
        assert!(!cold.matched_prior_channels.contains("support"));
        assert!(!cold.pattern_hit);

        // Persistent learning mode must match cross-epoch [AUTO-LEARNED] pattern
        let persistent = collect_meko_evidence(&MekoEvidenceInput {
            run_id: "epoch_a",
            ev: &ev,
            ip_subnet: "91.214.124",
            asn: "",
            persistent_learning: true,
            sig_res: Some(&sig_res),
            run_mem: None,
            pat_mem: None,
            kb_res: Some(&kb_res),
        });
        assert!(persistent.pattern_hit);
        assert!(persistent.matched_auto_learned);
    }
}
