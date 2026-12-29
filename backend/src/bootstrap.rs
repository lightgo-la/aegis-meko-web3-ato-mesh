use sqlx::PgPool;

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS users (
    user_id TEXT PRIMARY KEY,
    handle TEXT NOT NULL,
    wallet_address TEXT NOT NULL,
    home_country TEXT NOT NULL,
    home_city TEXT NOT NULL,
    baseline_device_hash TEXT NOT NULL,
    baseline_ip_prefix TEXT NOT NULL,
    avg_tx_usd DOUBLE PRECISION NOT NULL,
    account_balance_usd DOUBLE PRECISION NOT NULL,
    whitelisted_addresses JSONB NOT NULL DEFAULT '[]'::jsonb,
    account_status TEXT NOT NULL DEFAULT 'NORMAL',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS events (
    event_id TEXT PRIMARY KEY,
    seq_no INTEGER NOT NULL,
    event_time TIMESTAMPTZ NOT NULL,
    user_id TEXT NOT NULL REFERENCES users(user_id),
    channel TEXT NOT NULL CHECK (channel IN ('login', 'device', 'support', 'transaction')),
    event_type TEXT NOT NULL,
    ip_address TEXT NOT NULL,
    geo_country TEXT NOT NULL,
    geo_city TEXT NOT NULL,
    is_tor_vpn BOOLEAN NOT NULL DEFAULT FALSE,
    device_hash TEXT NOT NULL,
    user_agent TEXT NOT NULL,
    wallet_extension TEXT NOT NULL,
    tx_amount_usd DOUBLE PRECISION,
    tx_asset TEXT,
    destination_address TEXT,
    contract_action TEXT,
    support_action TEXT,
    raw_payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    scenario_tag TEXT NOT NULL DEFAULT 'benign',
    is_attack_ground_truth BOOLEAN NOT NULL DEFAULT FALSE,
    attack_case_id TEXT,
    attack_step_index INTEGER,
    attack_total_steps INTEGER
);

CREATE INDEX IF NOT EXISTS idx_users_status ON users(account_status);
CREATE INDEX IF NOT EXISTS idx_events_seq_no ON events(seq_no);
CREATE INDEX IF NOT EXISTS idx_events_user_time ON events(user_id, event_time);
CREATE INDEX IF NOT EXISTS idx_events_user_seq ON events(user_id, seq_no);
CREATE INDEX IF NOT EXISTS idx_events_ext_seq ON events(wallet_extension, seq_no);
CREATE INDEX IF NOT EXISTS idx_events_ip_pattern ON events(ip_address text_pattern_ops, seq_no);
CREATE INDEX IF NOT EXISTS idx_events_scenario_seq ON events(scenario_tag, seq_no);
CREATE INDEX IF NOT EXISTS idx_events_attack_case ON events(attack_case_id);

CREATE TABLE IF NOT EXISTS benchmark_runs (
    run_id TEXT PRIMARY KEY,
    mode TEXT NOT NULL CHECK (mode IN ('with_meko', 'without_meko')),
    total_events INTEGER NOT NULL DEFAULT 0,
    total_attacks INTEGER NOT NULL DEFAULT 0,
    caught_before_takeover INTEGER NOT NULL DEFAULT 0,
    missed_takeovers INTEGER NOT NULL DEFAULT 0,
    false_positives INTEGER NOT NULL DEFAULT 0,
    benign_evaluated INTEGER NOT NULL DEFAULT 0,
    avg_steps_early DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    total_tokens INTEGER NOT NULL DEFAULT 0,
    avg_latency_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    signals_saved_to_meko INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS agent_decisions (
    decision_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES benchmark_runs(run_id) ON DELETE CASCADE,
    mode TEXT NOT NULL CHECK (mode IN ('with_meko', 'without_meko')),
    event_id TEXT NOT NULL REFERENCES events(event_id),
    seq_no INTEGER NOT NULL,
    user_id TEXT NOT NULL REFERENCES users(user_id),
    channel TEXT NOT NULL,
    agent_name TEXT NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN ('ALLOW', 'STEP_UP', 'BLOCK')),
    risk_score INTEGER NOT NULL,
    reason TEXT NOT NULL,
    signal_saved BOOLEAN NOT NULL DEFAULT FALSE,
    meko_conversation_id TEXT,
    meko_message_id TEXT,
    meko_memory_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    meko_retrievals JSONB NOT NULL DEFAULT '[]'::jsonb,
    postgres_context JSONB NOT NULL DEFAULT '{}'::jsonb,
    steps_before_takeover INTEGER,
    latency_ms INTEGER NOT NULL DEFAULT 0,
    tokens_used INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_runs_mode_created ON benchmark_runs(mode, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_decisions_run_seq ON agent_decisions(run_id, seq_no);
CREATE INDEX IF NOT EXISTS idx_decisions_user ON agent_decisions(run_id, user_id);

CREATE TABLE IF NOT EXISTS live_sandbox_accounts (
    user_id TEXT PRIMARY KEY,
    handle TEXT NOT NULL,
    wallet_address TEXT NOT NULL,
    home_country TEXT NOT NULL,
    home_city TEXT NOT NULL,
    baseline_device_hash TEXT NOT NULL,
    baseline_ip_prefix TEXT NOT NULL,
    avg_tx_usd DOUBLE PRECISION NOT NULL,
    account_balance_usd DOUBLE PRECISION NOT NULL,
    whitelisted_addresses JSONB NOT NULL DEFAULT '[]'::jsonb,
    account_status TEXT NOT NULL DEFAULT 'NORMAL',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS live_sandbox_events (
    eval_id TEXT PRIMARY KEY,
    seq_no SERIAL,
    user_id TEXT NOT NULL REFERENCES live_sandbox_accounts(user_id),
    handle TEXT NOT NULL,
    channel TEXT NOT NULL,
    event_type TEXT NOT NULL,
    ip_address TEXT NOT NULL,
    geo_city TEXT NOT NULL,
    geo_country TEXT NOT NULL,
    is_tor_vpn BOOLEAN NOT NULL DEFAULT FALSE,
    device_hash TEXT NOT NULL,
    wallet_extension TEXT NOT NULL,
    tx_amount_usd DOUBLE PRECISION,
    destination_address TEXT,
    contract_action TEXT,
    passkey_verified BOOLEAN NOT NULL DEFAULT FALSE,
    agent_name TEXT NOT NULL,
    decision TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    reason TEXT NOT NULL,
    signal_saved BOOLEAN NOT NULL DEFAULT FALSE,
    auto_promoted BOOLEAN NOT NULL DEFAULT FALSE,
    meko_retrievals JSONB NOT NULL DEFAULT '[]'::jsonb,
    postgres_context JSONB NOT NULL DEFAULT '{}'::jsonb,
    revoke_calldata TEXT,
    siem_payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    latency_ms INTEGER NOT NULL DEFAULT 0,
    tokens_used INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_sandbox_events_user ON live_sandbox_events(user_id);
CREATE INDEX IF NOT EXISTS idx_sandbox_events_seq ON live_sandbox_events(seq_no DESC);

CREATE TABLE IF NOT EXISTS live_sandbox_meta (
    meta_key TEXT PRIMARY KEY,
    meta_val TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
"#;

const SANDBOX_SEED_SQL: &str = r#"
INSERT INTO live_sandbox_accounts (
    user_id, handle, wallet_address, home_country, home_city,
    baseline_device_hash, baseline_ip_prefix, avg_tx_usd, account_balance_usd,
    whitelisted_addresses, account_status
) VALUES
    ('sandbox_01', 'trader_alpha.eth', '0xAa1100000000000000000000000000000000aA11', 'KR', 'Seoul', 'dev_sandbox_alpha_mac', '211.45.12', 420.0, 28500.0, '["0xC01d000000000000000000000000000000000001"]'::jsonb, 'NORMAL'),
    ('sandbox_02', 'vault_beta.eth',   '0xBb2200000000000000000000000000000000bB22', 'US', 'Austin', 'dev_sandbox_beta_win', '76.19.88', 650.0, 54000.0, '["0xC01d000000000000000000000000000000000002"]'::jsonb, 'NORMAL'),
    ('sandbox_03', 'dao_ops.eth',      '0xCc3300000000000000000000000000000000cC33', 'SG', 'Singapore', 'dev_sandbox_dao_linux', '118.200.14', 1100.0, 92000.0, '["0xDa00000000000000000000000000000000000003"]'::jsonb, 'NORMAL')
ON CONFLICT (user_id) DO UPDATE SET
    whitelisted_addresses = EXCLUDED.whitelisted_addresses;
"#;

pub async fn ensure_schema_ready(db: &PgPool) -> anyhow::Result<()> {
    sqlx::raw_sql(SCHEMA_SQL).execute(db).await?;
    sqlx::raw_sql(SANDBOX_SEED_SQL).execute(db).await?;

    let (events_count, runs_count): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM events), (SELECT COUNT(*) FROM benchmark_runs)",
    )
    .fetch_one(db)
    .await
    .unwrap_or((0, 0));

    if events_count == 0 {
        tracing::warn!(
            "PostgreSQL 'events' table is empty; run scripts/seed_postgres.py --database-url \"$DATABASE_URL\" to load seed records."
        );
    } else if runs_count == 0 {
        tracing::warn!(
            "PostgreSQL has {events_count} events and 0 benchmark runs; call POST /api/runs/benchmark once to initialize baseline telemetry."
        );
    } else {
        tracing::info!(
            "PostgreSQL schema ready: {events_count} events, {runs_count} benchmark runs."
        );
    }

    Ok(())
}

pub async fn load_or_init_sandbox_session(
    db: &PgPool,
    fallback_run_id: &str,
) -> (String, Vec<String>, Vec<(String, String)>) {
    let run_id: String = match sqlx::query_scalar::<_, String>(
        "INSERT INTO live_sandbox_meta (meta_key, meta_val) VALUES ('sandbox_run_id', $1)
         ON CONFLICT (meta_key) DO UPDATE SET meta_val = live_sandbox_meta.meta_val
         RETURNING meta_val",
    )
    .bind(fallback_run_id)
    .fetch_one(db)
    .await
    {
        Ok(rid) if !rid.trim().is_empty() => rid,
        _ => fallback_run_id.to_string(),
    };

    let mut rows: Vec<crate::models::LiveSandboxEvent> = sqlx::query_as(
        "SELECT * FROM live_sandbox_events ORDER BY seq_no DESC LIMIT 250",
    )
    .fetch_all(db)
    .await
    .unwrap_or_default();
    rows.reverse();

    let mut signals = Vec::new();
    let mut patterns = Vec::new();
    for ev in rows {
        if ev.signal_saved || ev.risk_score >= 18 {
            let sig = format!(
                "RISK SIGNAL run={} user={} channel={} type={} ip={} device={} ext={} dest={} score={} decision={} :: {}",
                crate::agents::sanitize_signal_token(&run_id),
                crate::agents::sanitize_signal_token(&ev.user_id),
                crate::agents::sanitize_signal_token(&ev.channel),
                crate::agents::sanitize_signal_token(&ev.event_type),
                crate::agents::sanitize_signal_token(&ev.ip_address),
                crate::agents::sanitize_signal_token(&ev.device_hash),
                crate::agents::sanitize_signal_token(&ev.wallet_extension),
                ev.destination_address
                    .as_deref()
                    .map(crate::agents::sanitize_signal_token)
                    .unwrap_or_else(|| "none".to_string()),
                ev.risk_score,
                ev.decision,
                ev.reason
            );
            signals.push(sig);
        }
        if ev.auto_promoted {
            let sub = crate::agents::extract_safe_ip_subnet(&ev.ip_address);
            let cidr = crate::agents::format_subnet_cidr(&sub);
            let pat = format!(
                "CONFIRMED ATTACKER PATTERN [AUTO-LEARNED run={run_id}]: Subnet {cidr} with extension {} and destination {} :: {}",
                ev.wallet_extension,
                ev.destination_address.as_deref().unwrap_or("unknown"),
                ev.reason
            );
            patterns.push((format!("restored_pat_{}", ev.eval_id), pat));
        }
    }

    if let Ok(Some(guard_json)) = sqlx::query_scalar::<_, String>(
        "SELECT meta_val FROM live_sandbox_meta WHERE meta_key = 'sandbox_guardrails'",
    )
    .fetch_optional(db)
    .await
    {
        if let Ok(list) = serde_json::from_str::<Vec<String>>(&guard_json) {
            for item in list {
                if !signals.contains(&item) {
                    signals.push(item);
                }
            }
        }
    }

    if let Ok(Some(pat_json)) = sqlx::query_scalar::<_, String>(
        "SELECT meta_val FROM live_sandbox_meta WHERE meta_key = 'sandbox_patterns'",
    )
    .fetch_optional(db)
    .await
    {
        if let Ok(list) = serde_json::from_str::<Vec<(String, String)>>(&pat_json) {
            for (pid, ptxt) in list {
                if !patterns.iter().any(|(_, existing)| existing == &ptxt) {
                    patterns.push((pid, ptxt));
                }
            }
        }
    }

    (run_id, signals, patterns)
}

async fn append_string_list_meta(db: &PgPool, meta_key: &str, entry: &str) {
    let existing = sqlx::query_scalar::<_, String>(
        "SELECT meta_val FROM live_sandbox_meta WHERE meta_key = $1",
    )
    .bind(meta_key)
    .fetch_optional(db)
    .await
    .ok()
    .flatten();
    let mut list: Vec<String> = existing
        .as_deref()
        .and_then(|raw| serde_json::from_str(raw).ok())
        .unwrap_or_default();
    if !list.iter().any(|x| x == entry) {
        list.push(entry.to_string());
        if list.len() > 100 {
            let drop_n = list.len() - 100;
            list.drain(0..drop_n);
        }
    }
    if let Ok(serialized) = serde_json::to_string(&list) {
        let _ = sqlx::query(
            "INSERT INTO live_sandbox_meta (meta_key, meta_val, updated_at)
             VALUES ($1, $2, NOW())
             ON CONFLICT (meta_key) DO UPDATE SET meta_val = EXCLUDED.meta_val, updated_at = NOW()",
        )
        .bind(meta_key)
        .bind(&serialized)
        .execute(db)
        .await;
    }
}

async fn append_pair_list_meta(db: &PgPool, meta_key: &str, id: &str, text: &str) {
    let existing = sqlx::query_scalar::<_, String>(
        "SELECT meta_val FROM live_sandbox_meta WHERE meta_key = $1",
    )
    .bind(meta_key)
    .fetch_optional(db)
    .await
    .ok()
    .flatten();
    let mut list: Vec<(String, String)> = existing
        .as_deref()
        .and_then(|raw| serde_json::from_str(raw).ok())
        .unwrap_or_default();
    if !list.iter().any(|(_, t)| t == text) {
        list.push((id.to_string(), text.to_string()));
        if list.len() > 100 {
            let drop_n = list.len() - 100;
            list.drain(0..drop_n);
        }
    }
    if let Ok(serialized) = serde_json::to_string(&list) {
        let _ = sqlx::query(
            "INSERT INTO live_sandbox_meta (meta_key, meta_val, updated_at)
             VALUES ($1, $2, NOW())
             ON CONFLICT (meta_key) DO UPDATE SET meta_val = EXCLUDED.meta_val, updated_at = NOW()",
        )
        .bind(meta_key)
        .bind(&serialized)
        .execute(db)
        .await;
    }
}

pub async fn append_sandbox_guardrail_meta(db: &PgPool, entry: &str) {
    append_string_list_meta(db, "sandbox_guardrails", entry).await;
}

pub async fn append_sandbox_pattern_meta(db: &PgPool, id: &str, text: &str) {
    append_pair_list_meta(db, "sandbox_patterns", id, text).await;
}

pub async fn append_hitl_signal_meta(db: &PgPool, entry: &str) {
    append_string_list_meta(db, "hitl_signals", entry).await;
}

pub async fn append_hitl_pattern_meta(db: &PgPool, id: &str, text: &str) {
    append_pair_list_meta(db, "hitl_patterns", id, text).await;
}

pub async fn load_hitl_signals_meta(db: &PgPool) -> Vec<String> {
    let raw = sqlx::query_scalar::<_, String>(
        "SELECT meta_val FROM live_sandbox_meta WHERE meta_key = 'hitl_signals'",
    )
    .fetch_optional(db)
    .await
    .ok()
    .flatten();
    raw.as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default()
}

pub async fn load_hitl_patterns_meta(db: &PgPool) -> Vec<(String, String)> {
    let raw = sqlx::query_scalar::<_, String>(
        "SELECT meta_val FROM live_sandbox_meta WHERE meta_key = 'hitl_patterns'",
    )
    .fetch_optional(db)
    .await
    .ok()
    .flatten();
    raw.as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default()
}

pub async fn load_sandbox_convs_meta(db: &PgPool) -> Option<crate::agents::AgentConversations> {
    let raw = sqlx::query_scalar::<_, String>(
        "SELECT meta_val FROM live_sandbox_meta WHERE meta_key = 'sandbox_convs'",
    )
    .fetch_optional(db)
    .await
    .ok()
    .flatten()?;
    serde_json::from_str(&raw).ok()
}

pub async fn save_sandbox_convs_meta(db: &PgPool, convs: &crate::agents::AgentConversations) {
    if let Ok(serialized) = serde_json::to_string(convs) {
        let _ = sqlx::query(
            "INSERT INTO live_sandbox_meta (meta_key, meta_val, updated_at)
             VALUES ('sandbox_convs', $1, NOW())
             ON CONFLICT (meta_key) DO UPDATE SET meta_val = EXCLUDED.meta_val, updated_at = NOW()",
        )
        .bind(&serialized)
        .execute(db)
        .await;
    }
}
