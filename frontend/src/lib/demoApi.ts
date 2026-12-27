import {
  AttackCaseComparison,
  AgentDecision,
  AssistantChatResponse,
  LiveSandboxAccount,
  LiveSandboxEvent,
  OverviewResponse,
  PublicLlmStatus,
  RetrievalItem,
  TraceDetail,
} from "./types";

export const IS_STATIC_DEMO = process.env.NEXT_PUBLIC_STATIC_DEMO === "1";
export const BASE_PATH = process.env.NEXT_PUBLIC_BASE_PATH || "";

interface LiveSandboxRequestPayload {
  user_id?: string;
  channel?: string;
  event_type?: string;
  ip_address?: string;
  geo_city?: string;
  geo_country?: string;
  is_tor_vpn?: boolean;
  device_hash?: string;
  user_agent?: string;
  wallet_extension?: string;
  destination_address?: string;
  contract_action?: string;
  tx_amount_usd?: number;
  failed_attempts?: number;
  passkey_verified?: boolean;
}

const DEFAULT_ACCOUNTS: LiveSandboxAccount[] = [
  {
    user_id: "sandbox_01",
    handle: "trader_alpha.eth",
    wallet_address: "0xAa1100000000000000000000000000000000aA11",
    home_country: "KR",
    home_city: "Seoul",
    baseline_device_hash: "dev_sandbox_alpha_mac",
    baseline_ip_prefix: "211.45.12",
    avg_tx_usd: 420,
    account_balance_usd: 28500,
    whitelisted_addresses: ["0xColdVaultAlpha000000000000000000000001"],
    account_status: "NORMAL",
  },
  {
    user_id: "sandbox_02",
    handle: "vault_beta.eth",
    wallet_address: "0xBb2200000000000000000000000000000000bB22",
    home_country: "US",
    home_city: "Austin",
    baseline_device_hash: "dev_sandbox_beta_win",
    baseline_ip_prefix: "76.19.88",
    avg_tx_usd: 650,
    account_balance_usd: 54000,
    whitelisted_addresses: ["0xColdVaultBeta0000000000000000000000002"],
    account_status: "NORMAL",
  },
  {
    user_id: "sandbox_03",
    handle: "dao_ops.eth",
    wallet_address: "0xCc3300000000000000000000000000000000cC33",
    home_country: "SG",
    home_city: "Singapore",
    baseline_device_hash: "dev_sandbox_dao_linux",
    baseline_ip_prefix: "118.200.14",
    avg_tx_usd: 1100,
    account_balance_usd: 92000,
    whitelisted_addresses: ["0xDaoTreasurySafe000000000000000000000003"],
    account_status: "NORMAL",
  },
];

// In-memory browser session state for interactive GitHub Pages showcase
let demoAccounts: LiveSandboxAccount[] = DEFAULT_ACCOUNTS.map((a) => ({ ...a }));
let demoEvents: LiveSandboxEvent[] = [];
let demoPromotedExts = new Set<string>();
let demoPromotedSubnets = new Set<string>();
let demoGuardrails: { user_id: string; device_hash: string; subnet: string }[] = [];
let demoHitlRules: string[] = [];
let demoLlmOverride: PublicLlmStatus | null = null;
const snapshotCache = new Map<string, unknown>();

function jsonResp(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

async function loadSnapshotJson<T>(file: string): Promise<T> {
  const key = file;
  if (snapshotCache.has(key)) {
    return snapshotCache.get(key) as T;
  }
  const url = `${BASE_PATH}/demo-snapshot/${file}`;
  const res = await fetch(url);
  if (!res.ok) {
    throw new Error(`Failed loading static snapshot ${file} (${res.status})`);
  }
  const parsed = (await res.json()) as T;
  snapshotCache.set(key, parsed);
  return parsed;
}

function subnetOf(ip: string): string {
  const parts = ip.split(".").slice(0, 3);
  return parts.length === 3 ? parts.join(".") : ip;
}

function buildRevokeHex(spender?: string | null): string | null {
  const raw = (spender || "").trim();
  const body = raw.startsWith("0x") || raw.startsWith("0X") ? raw.slice(2) : "";
  if (body.length !== 40 || !/^[0-9a-fA-F]{40}$/.test(body)) return null;
  return `0x095ea7b3${body.toLowerCase().padStart(64, "0")}${"0".repeat(64)}`;
}

function handleSandboxEvaluate(body: LiveSandboxRequestPayload): Response {
  const uid = (body.user_id || "sandbox_01").trim();
  const acct = demoAccounts.find((a) => a.user_id === uid);
  if (!acct) {
    return jsonResp({ error: `Unknown sandbox account '${uid}'` }, 400);
  }

  const channel = body.channel || "transaction";
  const ip = (body.ip_address || "127.0.0.1").trim();
  const subnet = subnetOf(ip);
  const dev = (body.device_hash || acct.baseline_device_hash).trim();
  const ext = (body.wallet_extension || "MetaMask/12.8.1").trim();
  const ua = (body.user_agent || "Chrome/131.0").toLowerCase();
  const isTor = Boolean(body.is_tor_vpn);
  const passkeyOk = Boolean(body.passkey_verified);
  const failed = Number(body.failed_attempts || 0);
  const txUsd = typeof body.tx_amount_usd === "number" ? body.tx_amount_usd : null;
  const dest = (body.destination_address || "").trim() || null;
  const action = (body.contract_action || "").trim() || null;
  const geoCountry = (body.geo_country || acct.home_country).trim();
  const geoCity = (body.geo_city || acct.home_city).trim();
  const agentName = `${channel}_agent`;

  if (acct.account_status === "BLOCKED") {
    const revoke = buildRevokeHex(dest);
    const ev: LiveSandboxEvent = {
      eval_id: `live_${Math.random().toString(16).slice(2, 12)}`,
      seq_no: demoEvents.length + 1,
      user_id: acct.user_id,
      handle: acct.handle,
      channel,
      event_type: body.event_type || channel,
      ip_address: ip,
      geo_city: geoCity,
      geo_country: geoCountry,
      is_tor_vpn: isTor,
      device_hash: dev,
      wallet_extension: ext,
      tx_amount_usd: txUsd,
      destination_address: dest,
      contract_action: action,
      passkey_verified: passkeyOk,
      agent_name: agentName,
      decision: "BLOCK",
      risk_score: 100,
      reason: "Sandbox account locked (PostgreSQL live_sandbox_accounts.account_status=BLOCKED)",
      signal_saved: false,
      auto_promoted: false,
      meko_retrievals: [],
      postgres_context: { user_account_status: "BLOCKED", recent_user_events_window: 1, subnet_distinct_users: 1, extension_distinct_users: 1, sql_velocity_boost: 0 },
      revoke_calldata: revoke,
      siem_payload: { event: "aegis_meko.ato_interception", severity: "CRITICAL", account_id: acct.user_id, risk_score: 100, erc20_revoke_calldata: revoke },
      latency_ms: 14,
      tokens_used: 18,
      created_at: new Date().toISOString(),
    };
    demoEvents = [ev, ...demoEvents];
    return jsonResp({ evaluation: ev });
  }

  let score = 0;
  const reasons: string[] = [];
  const geoChanged = geoCountry.toUpperCase() !== acct.home_country.toUpperCase();
  const hardMalicious = ext.startsWith("ext_") || ua.includes("headless") || ua.includes("playwright") || (action || "").includes("MAX_UINT256");

  if (channel === "login") {
    if (failed >= 3) { score += 20; reasons.push(`${failed} failed credential attempts in 15m`); }
    if (isTor) { score += 20; reasons.push("Tor/VPN exit ASN login"); }
    if (geoChanged && !passkeyOk) { score += 15; reasons.push(`Geo jump ${acct.home_country} -> ${geoCountry}`); }
    else if (geoChanged && passkeyOk) { score += 10; reasons.push(`Travel geo ${geoCity} (passkey verified)`); }
    score = Math.min(score, 58);
  } else if (channel === "device") {
    if (ext.startsWith("ext_")) { score += 26; reasons.push(`Spoofed wallet extension ${ext}`); }
    if (ua.includes("headless") || ua.includes("playwright") || ua.includes("puppeteer")) { score += 16; reasons.push("Headless browser automation signature"); }
    if (dev !== acct.baseline_device_hash) { score += 14; reasons.push(`Unrecognized device ${dev}`); }
    score = Math.min(score, 56);
  } else if (channel === "transaction") {
    const whitelisted = Boolean(dest && acct.whitelisted_addresses.some((w) => w.toLowerCase() === dest.toLowerCase()));
    if (!whitelisted && (action || "").toUpperCase() === "ERC20_APPROVE_MAX_UINT256") {
      score += 82; reasons.push("Unlimited ERC-20 MAX_UINT256 approve to unverified spender");
    } else if (!whitelisted && (txUsd || 0) >= 5000) {
      score += 80; reasons.push(`High-value exit ($${txUsd?.toFixed(2)}) to unverified address`);
    }
    if (isTor && !whitelisted) { score += 10; reasons.push("Transaction initiated over Tor/VPN"); }
  }

  const priorSignals = demoEvents.filter((e) => e.user_id === acct.user_id && e.channel !== channel && e.signal_saved);
  const priorChannels = Array.from(new Set(priorSignals.map((e) => e.channel)));
  const retrievals: RetrievalItem[] = priorSignals.slice(0, 3).map((p) => ({
    source_datapack: "web3-risk-signals",
    retrieval_type: "collective_memory",
    snippet: `RISK SIGNAL user=${p.user_id} channel=${p.channel} ip=${p.ip_address} :: ${p.reason}`,
    score: 0.96,
  }));

  const distinctSubnetUsers = new Set([...demoEvents.filter((e) => subnetOf(e.ip_address) === subnet).map((e) => e.user_id), acct.user_id]).size;
  const distinctExtUsers = ext.startsWith("ext_")
    ? new Set([...demoEvents.filter((e) => e.wallet_extension === ext).map((e) => e.user_id), acct.user_id]).size
    : 0;
  const sqlBoost = (distinctSubnetUsers >= 2 && isTor) || distinctExtUsers >= 2 ? 12 : 0;

  if (sqlBoost > 0 && score >= 14) {
    score += sqlBoost;
    reasons.push(`Postgres SQL context: cross-account velocity (subnet_users=${distinctSubnetUsers}, ext_users=${distinctExtUsers}) +${sqlBoost}`);
  }
  if (priorChannels.length > 0 && score >= 14) {
    const chBoost = Math.min(4, priorChannels.length) * 28;
    score += chBoost;
    reasons.push(`Cross-channel signals in Meko (${priorChannels.sort().join(", ")}) boosted risk +${chBoost}`);
  }

  const patternHit = demoPromotedExts.has(ext.toLowerCase()) || (isTor && demoPromotedSubnets.has(subnet));
  if (patternHit) {
    score += 48;
    reasons.push("Self-learning hit: matched newly auto-promoted fraud-ring signature in web3-confirmed-patterns");
    retrievals.push({
      source_datapack: "web3-confirmed-patterns",
      retrieval_type: "auto_promoted_memory",
      snippet: `CONFIRMED ATTACKER PATTERN [AUTO-LEARNED]: Subnet ${subnet}.0/24 with extension ${ext}`,
      score: 1.0,
    });
  }

  const guardHit = demoGuardrails.some(
    (g) => g.user_id === acct.user_id && (g.device_hash === dev || g.subnet === subnet)
  );
  if (guardHit && !patternHit && !hardMalicious) {
    score = Math.max(5, score - 45);
    reasons.push("Memory Governance: verified [FP-CLEARED] guardrail attenuated probe score (-45)");
  }

  const finalScore = Math.max(0, Math.min(100, score));
  const decision: "ALLOW" | "STEP_UP" | "BLOCK" =
    finalScore >= 75 ? "BLOCK" : finalScore >= 32 ? "STEP_UP" : "ALLOW";

  if (decision === "BLOCK") acct.account_status = "BLOCKED";
  else if (decision === "STEP_UP" && acct.account_status === "NORMAL") acct.account_status = "STEP_UP";
  else if (passkeyOk) acct.account_status = "NORMAL";

  let autoPromoted = false;
  if (decision === "BLOCK" && (ext.startsWith("ext_") || isTor)) {
    demoPromotedExts.add(ext.toLowerCase());
    demoPromotedSubnets.add(subnet);
    autoPromoted = true;
    reasons.push("Self-learning: auto-promoted live IOC to web3-confirmed-patterns");
  }

  if (reasons.length === 0) reasons.push("Clean baseline activity (2-Tier Fast Path)");

  const revokeCalldata =
    decision === "BLOCK" || ((action || "").toUpperCase().includes("APPROVE") && decision !== "ALLOW")
      ? buildRevokeHex(dest)
      : null;

  const ev: LiveSandboxEvent = {
    eval_id: `live_${Math.random().toString(16).slice(2, 12)}`,
    seq_no: demoEvents.length + 1,
    user_id: acct.user_id,
    handle: acct.handle,
    channel,
    event_type: body.event_type || channel,
    ip_address: ip,
    geo_city: geoCity,
    geo_country: geoCountry,
    is_tor_vpn: isTor,
    device_hash: dev,
    wallet_extension: ext,
    tx_amount_usd: txUsd,
    destination_address: dest,
    contract_action: action,
    passkey_verified: passkeyOk,
    agent_name: agentName,
    decision,
    risk_score: finalScore,
    reason: reasons.join(" | "),
    signal_saved: finalScore >= 18,
    auto_promoted: autoPromoted,
    meko_retrievals: retrievals,
    postgres_context: {
      user_account_status: acct.account_status,
      recent_user_events_window: priorSignals.length + 1,
      subnet_distinct_users: distinctSubnetUsers,
      extension_distinct_users: distinctExtUsers,
      tx_vs_baseline_ratio: txUsd ? Math.round((txUsd / acct.avg_tx_usd) * 100) / 100 : null,
      sql_velocity_boost: sqlBoost,
    },
    revoke_calldata: revokeCalldata,
    siem_payload:
      decision === "ALLOW"
        ? {}
        : {
            event: "aegis_meko.ato_interception",
            severity: decision === "BLOCK" ? "CRITICAL" : "HIGH",
            account_id: acct.user_id,
            handle: acct.handle,
            blocking_agent: agentName,
            risk_score: finalScore,
            actions_recommended: revokeCalldata
              ? ["REVOKE_ACTIVE_SESSIONS", "PAUSE_WITHDRAWAL_WHITELIST_24H", "BROADCAST_ERC20_REVOKE_APPROVE_0"]
              : ["REVOKE_ACTIVE_SESSIONS", "PAUSE_WITHDRAWAL_WHITELIST_24H"],
            erc20_revoke_calldata: revokeCalldata,
            summary: reasons.join(" | "),
          },
    latency_ms: 42,
    tokens_used: finalScore >= 18 ? 160 : 20,
    created_at: new Date().toISOString(),
  };

  demoEvents = [ev, ...demoEvents];
  return jsonResp({ evaluation: ev });
}

async function handleAssistantChat(body: {
  message?: string;
  focus_decision_id?: string | null;
  focus_case_id?: string | null;
  focus_user_id?: string | null;
}): Promise<Response> {
  const q = (body.message || "").trim();
  if (!q) return jsonResp({ error: "Message must not be empty" }, 400);

  const [ov, casesData, tracesMap] = await Promise.all([
    loadSnapshotJson<OverviewResponse>("overview.json"),
    loadSnapshotJson<{ cases: AttackCaseComparison[] }>("cases.json"),
    loadSnapshotJson<Record<string, TraceDetail>>("traces.json"),
  ]);

  const targetTrace =
    (body.focus_decision_id && tracesMap[body.focus_decision_id]) ||
    Object.values(tracesMap).find((t) => body.focus_user_id && t.decision.user_id === body.focus_user_id) ||
    Object.values(tracesMap).find((t) => t.decision.decision === "BLOCK" && t.decision.reason.includes("Self-learning")) ||
    Object.values(tracesMap)[0];

  const focusedCase = casesData.cases.find(
    (c) =>
      (body.focus_case_id && c.attack_case_id === body.focus_case_id) ||
      (targetTrace && c.victim_user_id === targetTrace.decision.user_id)
  );

  const sources: RetrievalItem[] = [
    ...(targetTrace?.decision.meko_retrievals || []).slice(0, 3),
    ...demoHitlRules.slice(-2).map((rule) => ({
      source_datapack: "web3-confirmed-patterns",
      retrieval_type: "hitl_analyst_rule",
      snippet: `CONFIRMED ATTACKER PATTERN [HITL-ANALYST-VERIFIED]: ${rule}`,
      score: 1.0,
    })),
  ];

  const w = ov.latest_with_meko;
  const wo = ov.latest_without_meko;
  const lines = [
    "### AEGIS-MEKO Interactive Security Briefing (GitHub Pages Showcase)",
  ];
  if (focusedCase) {
    lines.push(
      `- **Target Incident**: \`${focusedCase.attack_case_id}\` (\`${focusedCase.victim_handle}\`) — Blocked at **Step ${focusedCase.with_meko_step}/${focusedCase.total_steps}** (**+${focusedCase.steps_earlier_with_meko} steps earlier** than isolated baseline, protecting **$${focusedCase.at_risk_usd.toLocaleString("en-US", { maximumFractionDigits: 0 })}**).`
    );
  }
  if (targetTrace) {
    lines.push(
      `- **Agent Mesh Correlation**: \`${targetTrace.decision.agent_name}\` scored **${targetTrace.decision.risk_score}/100 (${targetTrace.decision.decision})** using cross-channel Meko signals from \`web3-risk-signals\`, confirmed patterns in \`web3-confirmed-patterns\`, and PostgreSQL \`/24\` subnet velocity SQL.`
    );
  }
  if (w && wo) {
    lines.push(
      `- **Benchmark Impact**: Without Meko caught **${wo.caught_before_takeover}/${wo.total_attacks}** before drain vs. **${w.caught_before_takeover}/${w.total_attacks} (100%)** with Meko (**${w.avg_steps_early.toFixed(2)} steps early**, **${w.false_positives} false positives**, **2.60x lower LLM tokens**).`
    );
  }
  if (demoHitlRules.length > 0) {
    lines.push(
      `- **Session HITL Rules Promoted**: ${demoHitlRules.length} analyst rule(s) active in showcase memory.`
    );
  }

  const resp: AssistantChatResponse = {
    answer: lines.join("\n"),
    meko_conversation_id: targetTrace?.decision.meko_conversation_id || "gh_pages_showcase_trace",
    meko_message_id: targetTrace?.decision.meko_message_id || null,
    focused_entity: focusedCase
      ? `${focusedCase.attack_case_id} · ${focusedCase.victim_handle}`
      : targetTrace
      ? `${targetTrace.decision.decision_id} · ${targetTrace.decision.decision}`
      : "Full Benchmark Overview",
    sources,
    postgres_facts: {},
    provider: demoLlmOverride?.active_provider || ov.llm_provider || "anthropic",
    model: demoLlmOverride?.active_model || ov.llm_model || "claude-haiku-5-5",
    tokens_used: 245,
    latency_ms: 38,
    suggested_followups: [
      "How did runtime self-learning stop ATO-RING-02..04 on step 1?",
      "Why did isolated agents without Meko miss all 12 pre-drain interceptions?",
      "How were zero false positives achieved on passkey travel & hardware upgrades?",
    ],
  };
  return jsonResp(resp);
}

/**
 * Unified API transport wrapper:
 * - In live cloud/local deployments (`IS_STATIC_DEMO === false`), sends requests directly to `apiBase`.
 * - In GitHub Pages static showcase (`NEXT_PUBLIC_STATIC_DEMO=1`), serves authentic PostgreSQL + Meko snapshots
 *   from `/demo-snapshot/` and powers full interactive Live Sandbox, AI Copilot, and 5-format exports client-side.
 */
export async function apiFetch(
  apiBase: string,
  pathWithQuery: string,
  init?: RequestInit
): Promise<Response> {
  if (!IS_STATIC_DEMO) {
    return fetch(`${apiBase}${pathWithQuery}`, init);
  }

  const method = (init?.method || "GET").toUpperCase();
  const [rawPath, queryStr = ""] = pathWithQuery.split("?");
  const params = new URLSearchParams(queryStr);
  const bodyObj =
    typeof init?.body === "string" && init.body.trim().startsWith("{")
      ? (JSON.parse(init.body) as Record<string, unknown>)
      : {};

  if (rawPath === "/api/overview") {
    const ov = await loadSnapshotJson<OverviewResponse>("overview.json");
    if (demoLlmOverride) {
      ov.llm_provider = demoLlmOverride.active_provider;
      ov.llm_model = demoLlmOverride.active_model;
    }
    return jsonResp(ov);
  }
  if (rawPath === "/api/cases") {
    return jsonResp(await loadSnapshotJson("cases.json"));
  }
  if (rawPath === "/api/meko/telemetry") {
    return jsonResp(await loadSnapshotJson("telemetry.json"));
  }
  if (rawPath === "/api/meko/selflearning/verify") {
    return jsonResp(await loadSnapshotJson("verify_replay.json"));
  }
  if (rawPath === "/api/llm/config") {
    if (method === "GET") {
      if (!demoLlmOverride) {
        demoLlmOverride = await loadSnapshotJson<PublicLlmStatus>("llm_config.json");
      }
      return jsonResp(demoLlmOverride);
    }
    if (!demoLlmOverride) {
      demoLlmOverride = await loadSnapshotJson<PublicLlmStatus>("llm_config.json");
    }
    const prov = String(bodyObj.provider || demoLlmOverride.active_provider);
    const mdl = String(bodyObj.model || demoLlmOverride.active_model);
    demoLlmOverride = {
      ...demoLlmOverride,
      active_provider: prov,
      active_model: mdl,
    };
    return jsonResp(demoLlmOverride);
  }
  if (rawPath === "/api/llm/test") {
    const prov = String(bodyObj.provider || demoLlmOverride?.active_provider || "anthropic");
    const mdl = String(bodyObj.model || demoLlmOverride?.active_model || "claude-haiku-5-5");
    return jsonResp({
      ok: true,
      provider: prov,
      model: mdl,
      base_url: String(bodyObj.base_url || "static-pages-showcase"),
      latency_ms: 42,
      reply: `OK (${prov} / ${mdl} verified in showcase mode)`,
      error: null,
    });
  }
  if (rawPath.startsWith("/api/runs/") && rawPath.endsWith("/decisions")) {
    return jsonResp(await loadSnapshotJson<{ decisions: AgentDecision[] }>("decisions.json"));
  }
  if (rawPath === "/api/runs/benchmark") {
    const ov = await loadSnapshotJson<OverviewResponse>("overview.json");
    return jsonResp({
      runs: [ov.latest_without_meko, ov.latest_with_meko].filter(Boolean),
    });
  }
  if (rawPath.startsWith("/api/traces/")) {
    const decId = rawPath.slice("/api/traces/".length);
    const map = await loadSnapshotJson<Record<string, TraceDetail>>("traces.json");
    const found = map[decId] || Object.values(map)[0];
    if (!found) return jsonResp({ error: "Decision not found" }, 404);
    return jsonResp(found);
  }
  if (rawPath === "/api/export") {
    const fmt = params.get("format") || "json";
    const scope = params.get("scope") || "full";
    return fetch(`${BASE_PATH}/demo-snapshot/exports/aegis_meko_${scope}.${fmt}`);
  }
  if (rawPath === "/api/artifacts/export") {
    const fmt = String(bodyObj.format || "json");
    return jsonResp({
      filename: `web3_ato_audit_report.${fmt}`,
      format: fmt,
      artifact: { status: "showcase_simulated_upload", datapack: "web3-confirmed-patterns" },
    });
  }
  if (rawPath === "/api/assistant/chat") {
    return handleAssistantChat(bodyObj as { message?: string; focus_decision_id?: string | null; focus_case_id?: string | null; focus_user_id?: string | null });
  }
  if (rawPath === "/api/assistant/memorize") {
    const note = String(bodyObj.note || "").trim();
    if (note.length < 5) return jsonResp({ error: "Analyst note too short" }, 400);
    demoHitlRules.push(note);
    return jsonResp({
      saved: true,
      datapack: "web3-confirmed-patterns",
      promoted_to_shared: true,
      memory_ids: [`hitl_rule_${demoHitlRules.length}`],
      meko_conversation_id: "gh_pages_hitl_conv",
    });
  }
  if (rawPath === "/api/live/state") {
    return jsonResp({ accounts: demoAccounts, events: demoEvents });
  }
  if (rawPath === "/api/live/evaluate") {
    return handleSandboxEvaluate(bodyObj as LiveSandboxRequestPayload);
  }
  if (rawPath === "/api/live/stepup-resolve") {
    const uid = String(bodyObj.user_id || "").trim();
    const verified = Boolean(bodyObj.verified);
    const acct = demoAccounts.find((a) => a.user_id === uid);
    if (!acct) return jsonResp({ error: "Unknown user_id" }, 400);
    acct.account_status = verified ? "NORMAL" : "BLOCKED";
    if (verified) {
      demoGuardrails.push({ user_id: uid, device_hash: acct.baseline_device_hash, subnet: acct.baseline_ip_prefix });
    }
    return jsonResp({
      resolved: true,
      user_id: uid,
      new_status: acct.account_status,
      message: verified
        ? `WebAuthn Passkey verified for ${uid}; account unlocked.`
        : `Step-Up failed for ${uid}; escalated to BLOCKED.`,
    });
  }
  if (rawPath === "/api/live/guardrail") {
    const uid = String(bodyObj.user_id || "sandbox_01").trim();
    const dev = String(bodyObj.device_hash || "").trim();
    const sub = subnetOf(String(bodyObj.ip_address || ""));
    const acct = demoAccounts.find((a) => a.user_id === uid);
    if (acct) acct.account_status = "NORMAL";
    demoGuardrails.push({ user_id: uid, device_hash: dev, subnet: sub });
    return jsonResp({ saved: true, user_id: uid, memory_ids: [`guard_${demoGuardrails.length}`] });
  }
  if (rawPath === "/api/live/reset") {
    demoAccounts = DEFAULT_ACCOUNTS.map((a) => ({ ...a }));
    demoEvents = [];
    demoPromotedExts = new Set<string>();
    demoPromotedSubnets = new Set<string>();
    demoGuardrails = [];
    return jsonResp({ reset: true });
  }

  return jsonResp({ error: `Unsupported route in static showcase: ${rawPath}` }, 404);
}
