export interface BenchmarkRun {
  run_id: string;
  mode: string;
  total_events: number;
  total_attacks: number;
  caught_before_takeover: number;
  missed_takeovers: number;
  false_positives: number;
  benign_evaluated: number;
  avg_steps_early: number;
  total_tokens: number;
  avg_latency_ms: number;
  signals_saved_to_meko: number;
  created_at: string;
}

export interface AttackCaseComparison {
  attack_case_id: string;
  scenario_tag: string;
  victim_user_id: string;
  victim_handle: string;
  total_steps: number;
  at_risk_usd: number;
  without_meko_decision: string;
  without_meko_step: number | null;
  with_meko_decision: string;
  with_meko_step: number | null;
  steps_earlier_with_meko: number;
  saved_usd: number;
}

export interface RetrievalItem {
  source_datapack: string;
  retrieval_type: string;
  snippet: string;
  score?: number | null;
  memory_id?: string | null;
}

export interface PostgresContextTelemetry {
  user_account_status: string;
  recent_user_events_window: number;
  subnet_distinct_users: number;
  extension_distinct_users: number;
  tx_vs_baseline_ratio?: number | null;
  sql_velocity_boost: number;
}

export interface AgentDecision {
  decision_id: string;
  run_id: string;
  mode: string;
  event_id: string;
  seq_no: number;
  user_id: string;
  channel: string;
  agent_name: string;
  decision: "ALLOW" | "STEP_UP" | "BLOCK";
  risk_score: number;
  reason: string;
  signal_saved: boolean;
  meko_conversation_id: string | null;
  meko_message_id: string | null;
  meko_memory_ids: string[];
  meko_retrievals: RetrievalItem[];
  postgres_context?: PostgresContextTelemetry;
  steps_before_takeover: number | null;
  latency_ms: number;
  tokens_used: number;
  created_at: string;
}

export interface SecurityEvent {
  event_id: string;
  seq_no: number;
  event_time: string;
  user_id: string;
  channel: string;
  event_type: string;
  ip_address: string;
  geo_country: string;
  geo_city: string;
  is_tor_vpn: boolean;
  device_hash: string;
  user_agent: string;
  wallet_extension: string;
  tx_amount_usd: number | null;
  tx_asset: string | null;
  destination_address: string | null;
  contract_action: string | null;
  support_action: string | null;
  scenario_tag: string;
  is_attack_ground_truth: boolean;
  attack_case_id: string | null;
  attack_step_index: number | null;
  attack_total_steps: number | null;
}

export interface UserProfile {
  user_id: string;
  handle: string;
  wallet_address: string;
  home_country: string;
  home_city: string;
  baseline_device_hash: string;
  baseline_ip_prefix: string;
  avg_tx_usd: number;
  account_balance_usd: number;
  whitelisted_addresses: string[];
}

export interface TraceDetail {
  decision: AgentDecision;
  event: SecurityEvent | null;
  user: UserProfile | null;
  user_timeline: AgentDecision[];
  meko_live_decision_trace: unknown;
  revoke_calldata?: string | null;
  siem_payload?: unknown;
}

export interface LiveSandboxAccount {
  user_id: string;
  handle: string;
  wallet_address: string;
  home_country: string;
  home_city: string;
  baseline_device_hash: string;
  baseline_ip_prefix: string;
  avg_tx_usd: number;
  account_balance_usd: number;
  whitelisted_addresses: string[];
  account_status: string;
}

export interface LiveSandboxEvent {
  eval_id: string;
  seq_no: number;
  user_id: string;
  handle: string;
  channel: string;
  event_type: string;
  ip_address: string;
  geo_city: string;
  geo_country: string;
  is_tor_vpn: boolean;
  device_hash: string;
  wallet_extension: string;
  tx_amount_usd: number | null;
  destination_address: string | null;
  contract_action: string | null;
  passkey_verified: boolean;
  agent_name: string;
  decision: "ALLOW" | "STEP_UP" | "BLOCK";
  risk_score: number;
  reason: string;
  signal_saved: boolean;
  auto_promoted: boolean;
  meko_retrievals: RetrievalItem[];
  postgres_context: PostgresContextTelemetry;
  revoke_calldata: string | null;
  siem_payload: unknown;
  latency_ms: number;
  tokens_used: number;
  created_at: string;
}

export interface OverviewResponse {
  total_users: number;
  total_events: number;
  total_attack_events: number;
  benign_step_up_challenges?: number;
  latest_with_meko: BenchmarkRun | null;
  latest_without_meko: BenchmarkRun | null;
  llm_provider?: string;
  llm_model?: string;
  llm_enabled?: boolean;
  admin_auth_required?: boolean;
}

export interface DecodedWeb3Intent {
  protocol: string;
  selector: string;
  method: string;
  spender_or_target: string | null;
  raw_amount_hex: string | null;
  is_unlimited_approval: boolean;
  is_gasless_permit: boolean;
  deadline_unbounded: boolean;
  risk_summary: string;
  countermeasure_kind: string;
  countermeasure_calldata: string | null;
}

export interface Web3RpcInterceptResponse {
  jsonrpc: string;
  id: number | string;
  intercepted?: boolean;
  result?: {
    status: "ALLOW";
    risk_score: number;
    decoded_intent: DecodedWeb3Intent | null;
    evaluation: LiveSandboxEvent;
  };
  error?: {
    code: number;
    message: string;
    data?: {
      decision: "BLOCK" | "STEP_UP";
      risk_score: number;
      decoded_intent: DecodedWeb3Intent | null;
      revoke_calldata?: string | null;
      evaluation: LiveSandboxEvent;
    };
  };
}

export interface BenchmarkStreamProgress {
  mode: string;
  run_id: string;
  processed: number;
  total: number;
  caught_early: number;
  total_attacks: number;
  signals_saved: number;
}

export interface LlmProviderInfo {
  id: string;
  label: string;
  configured: boolean;
  key_hint: string;
  base_url: string;
  default_model: string;
  preset_models: string[];
}

export interface PublicLlmStatus {
  active_provider: string;
  active_model: string;
  llm_enabled: boolean;
  admin_auth_required?: boolean;
  local_endpoints_allowed?: boolean;
  providers: LlmProviderInfo[];
}

export const ADMIN_KEY_STORAGE_KEY = "aegis_meko_admin_key_v1";

export function getStoredAdminKey(): string {
  if (typeof window === "undefined") return "";
  try {
    return window.sessionStorage.getItem(ADMIN_KEY_STORAGE_KEY) || "";
  } catch {
    return "";
  }
}

export function setStoredAdminKey(value: string): void {
  if (typeof window === "undefined") return;
  try {
    const clean = value.trim();
    if (clean) window.sessionStorage.setItem(ADMIN_KEY_STORAGE_KEY, clean);
    else window.sessionStorage.removeItem(ADMIN_KEY_STORAGE_KEY);
  } catch {
    // ignore storage errors
  }
}

export function adminMutationHeaders(
  extra?: Record<string, string>
): Record<string, string> {
  const key = getStoredAdminKey();
  return {
    "Content-Type": "application/json",
    ...(extra || {}),
    ...(key ? { "X-Admin-Key": key } : {}),
  };
}

export interface TestLlmResponse {
  ok: boolean;
  provider: string;
  model: string;
  base_url: string;
  latency_ms: number;
  reply?: string | null;
  error?: string | null;
}

export interface SelfLearningTodo {
  id: string;
  group: string;
  state: string;
  title: string;
  why: string;
}

export interface SelfLearningStatusPayload {
  datapack_id?: string;
  quality?: {
    pct?: number;
    potential_pct?: number;
    searches?: number;
    high?: number;
  };
  todos?: SelfLearningTodo[];
}

export interface SelfLearningVerifyItem {
  query?: string;
  before?: {
    band?: string;
    best_score?: number;
  };
  after?: {
    band?: string;
    best_score?: number;
  };
  outcome?: string;
  hits_above_mid?: number;
}

export interface SelfLearningVerifyResponse {
  datapack_id: string;
  verified_count: number;
  verifications: SelfLearningVerifyItem[];
  updated_status?: SelfLearningStatusPayload | null;
}

export interface MekoTelemetryResponse {
  signal_token_savings?: {
    data?: {
      total_requests?: number;
      total_tokens_saved?: number;
    };
  } | null;
  pattern_metrics?: {
    data?: {
      kb_chunk_count?: number;
      kb_file_count?: number;
      memory_chunk_count?: number;
    };
  } | null;
  signal_self_learning?: SelfLearningStatusPayload | null;
  pattern_self_learning?: SelfLearningStatusPayload | null;
  postgres_account_states?: {
    blocked: number;
    step_up: number;
  };
}

export function formatProviderLabel(provider?: string | null): string {
  switch ((provider || "").trim().toLowerCase()) {
    case "opencode":
      return "OpenCode";
    case "openai":
      return "OpenAI";
    case "gemini":
      return "Gemini";
    case "heuristic":
      return "Heuristic Engine";
    case "anthropic":
      return "Claude";
    default:
      return "AI Security";
  }
}

export interface StatusNotice {
  tone: "info" | "success" | "error";
  text: string;
}

export function isLockedAccountEcho(reason?: string | null): boolean {
  const txt = String(reason ?? "");
  return /account (?:already )?locked|already blocked/i.test(txt);
}

export function extractErrorFromText(rawText: string, fallback: string): string {
  const trimmed = String(rawText ?? "").trim();
  if (!trimmed || trimmed.startsWith("<")) return fallback;
  if (trimmed.startsWith("{")) {
    try {
      const parsed = JSON.parse(trimmed) as {
        error?: string | { message?: string };
        message?: string;
      };
      if (typeof parsed.error === "string" && parsed.error.trim()) {
        return parsed.error.trim();
      }
      if (
        parsed.error &&
        typeof parsed.error === "object" &&
        typeof parsed.error.message === "string" &&
        parsed.error.message.trim()
      ) {
        return parsed.error.message.trim();
      }
      if (typeof parsed.message === "string" && parsed.message.trim()) {
        return parsed.message.trim();
      }
    } catch {
      // fall back to plain trimmed text
    }
  }
  return trimmed.slice(0, 220);
}

export function toStatusNotice(input: string | StatusNotice): StatusNotice {
  if (typeof input !== "string") return input;
  const lower = input.toLowerCase();
  if (lower.includes("escalated to blocked") || lower.includes("escalation complete")) {
    return { tone: "info", text: input };
  }
  if (
    lower.includes("failed") ||
    lower.includes("error") ||
    lower.includes("unreachable")
  ) {
    return { tone: "error", text: input };
  }
  if (
    lower.includes("complete") ||
    lower.includes("exported") ||
    lower.includes("downloaded") ||
    lower.includes("uploaded") ||
    lower.includes("promoted") ||
    lower.includes("saved") ||
    lower.includes("switched") ||
    lower.includes("verified")
  ) {
    return { tone: "success", text: input };
  }
  return { tone: "info", text: input };
}

export function badgeClass(decision: string): string {
  switch (decision) {
    case "BLOCK":
      return "bg-rose-50 text-rose-700 border border-rose-200/90 ring-1 ring-inset ring-rose-600/10";
    case "STEP_UP":
      return "bg-amber-50 text-amber-700 border border-amber-200/90 ring-1 ring-inset ring-amber-600/10";
    default:
      return "bg-emerald-50 text-emerald-700 border border-emerald-200/90 ring-1 ring-inset ring-emerald-600/10";
  }
}

export function describeCountermeasureCalldata(calldata?: string | null): {
  title: string;
  actionTag: string;
} {
  const lower = String(calldata ?? "").trim().toLowerCase();
  if (lower.startsWith("0xcc53287f")) {
    return {
      title: "Permit2 Lockdown Calldata (lockdown((address,address)[]))",
      actionTag: "BROADCAST_PERMIT2_LOCKDOWN",
    };
  }
  if (lower.startsWith("0x3ff9dcb1")) {
    return {
      title: "Permit2 Nonce Invalidation Calldata (invalidateUnorderedNonces)",
      actionTag: "BROADCAST_PERMIT2_INVALIDATE_NONCES",
    };
  }
  if (lower.startsWith("0xa22cb465")) {
    return {
      title: "NFT / MultiToken Operator Revoke Calldata (setApprovalForAll(operator, false))",
      actionTag: "BROADCAST_ERC721_REVOKE_OPERATOR",
    };
  }
  return {
    title: "ERC-20 Allowance Revoke Calldata (approve(spender, 0))",
    actionTag: "BROADCAST_ERC20_REVOKE_APPROVE_0",
  };
}

export function splitReasonAndAnalyst(reason: string): {
  signals: string[];
  analystNote: string | null;
  analystLabel: string | null;
} {
  const trimmedReason = String(reason ?? "").trim();
  const markers: { prefix: string; label: string }[] = [
    { prefix: "Claude Analyst: ", label: "Claude" },
    { prefix: "OpenCode Analyst: ", label: "OpenCode" },
    { prefix: "OpenAI Analyst: ", label: "OpenAI" },
    { prefix: "Gemini Analyst: ", label: "Gemini" },
    { prefix: "AI Analyst: ", label: "AI Security" },
  ];
  for (const { prefix, label } of markers) {
    const delimited = ` — ${prefix}`;
    const idx = trimmedReason.indexOf(delimited);
    if (idx !== -1) {
      const left = trimmedReason.slice(0, idx);
      const right = trimmedReason.slice(idx + delimited.length).trim();
      return {
        signals: left
          .split(" | ")
          .map((s) => s.trim())
          .filter(Boolean),
        analystNote: right || null,
        analystLabel: label,
      };
    }
    if (trimmedReason.startsWith(prefix)) {
      const right = trimmedReason.slice(prefix.length).trim();
      return {
        signals: [],
        analystNote: right || null,
        analystLabel: label,
      };
    }
  }
  return {
    signals: trimmedReason
      .split(" | ")
      .map((s) => s.trim())
      .filter(Boolean),
    analystNote: null,
    analystLabel: null,
  };
}

export interface RiskScoreBreakdown {
  baseChannelScore: number;
  mekoCrossChannelBoost: number;
  mekoPatternBoost: number;
  postgresVelocityBoost: number;
  rawBaseScore: number;
  rawCrossBoost: number;
  rawPatternBoost: number;
  rawPgBoost: number;
  fpAttenuation: number;
  greyZoneDelta: number;
  barBasePct: number;
  barCrossPct: number;
  barPatternPct: number;
  barPgPct: number;
  totalScore: number;
  priorChannels: string[];
  isSelfLearningHit: boolean;
  isSelfLearningPromoted: boolean;
}

const CROSS_BOOST_RE = /Cross-channel signals in Meko \(([^)]+)\) boosted risk \+(\d+)/;
const PG_BOOST_RE = /Postgres SQL context:[^|]+\+(\d+)/;
const FP_ATTEN_RE = /\[FP-CLEARED\][^|]*\(-(\d+)\)/;
const GREY_DELTA_RE = /grey-zone adjudication \(([+-]?\d+)\)/i;
const CHANNEL_KV_RE = /channel=(login|device|support|transaction)/;
const BRACKET_TAG_RE = /\[([^\]]+)\]/;
const PATTERN_PREFIX_RE = /^CONFIRMED ATTACKER PATTERN\s*(\[[^\]]+\])?:?\s*/;
const RULE_HEADING_RE = /Rule [A-Z]-\d+:[^\n]+/;

export function parseRiskScoreBreakdown(d: AgentDecision): RiskScoreBreakdown {
  const reason = String(d?.reason ?? "");
  const clampedTotal = Math.max(0, Math.min(100, Number(d?.risk_score) || 0));

  let rawCrossBoost = 0;
  let priorChannels: string[] = [];
  const crossMatch = reason.match(CROSS_BOOST_RE);
  if (crossMatch) {
    priorChannels = crossMatch[1]
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    rawCrossBoost = parseInt(crossMatch[2], 10) || 0;
  }

  const isSelfLearningHit = reason.includes("Self-learning hit:");
  const isPatternHit =
    isSelfLearningHit || reason.includes("Matched confirmed attacker pattern");
  const rawPatternBoost = isPatternHit ? 48 : 0;

  const pgMatch = reason.match(PG_BOOST_RE);
  const rawPgBoost = pgMatch
    ? parseInt(pgMatch[1], 10) || 0
    : d?.postgres_context?.sql_velocity_boost && clampedTotal >= 14
    ? d.postgres_context.sql_velocity_boost
    : 0;

  const fpMatch = reason.match(FP_ATTEN_RE);
  const fpAttenuation = fpMatch ? parseInt(fpMatch[1], 10) || 0 : 0;

  const greyMatch = reason.match(GREY_DELTA_RE);
  const greyZoneDelta = greyMatch ? parseInt(greyMatch[1], 10) || 0 : 0;

  if (priorChannels.length === 0 && Array.isArray(d?.meko_retrievals)) {
    const chSet = new Set<string>();
    for (const r of d.meko_retrievals) {
      const snip = String(r?.snippet ?? "");
      const m = snip.match(CHANNEL_KV_RE);
      if (m && m[1] !== d.channel) chSet.add(m[1]);
    }
    priorChannels = Array.from(chSet);
  }

  const rawBoosts = rawCrossBoost + rawPatternBoost + rawPgBoost;
  const isLockedEcho = isLockedAccountEcho(reason);

  let rawBase = isLockedEcho
    ? clampedTotal
    : clampedTotal < 100
    ? Math.max(0, clampedTotal - rawBoosts - greyZoneDelta + fpAttenuation)
    : Math.max(25, 100 - rawBoosts - Math.max(0, greyZoneDelta) + fpAttenuation);
  if (clampedTotal === 0 && fpAttenuation === 0 && greyZoneDelta >= 0) {
    rawBase = 0;
  }

  const rawSum = rawBase + rawCrossBoost + rawPatternBoost + rawPgBoost;
  const scale = rawSum > 0 ? clampedTotal / rawSum : 0;

  let barBasePct = rawBase > 0 ? Number((rawBase * scale).toFixed(2)) : 0;
  let barCrossPct =
    rawCrossBoost > 0 ? Number((rawCrossBoost * scale).toFixed(2)) : 0;
  let barPatternPct =
    rawPatternBoost > 0 ? Number((rawPatternBoost * scale).toFixed(2)) : 0;
  let barPgPct = rawPgBoost > 0 ? Number((rawPgBoost * scale).toFixed(2)) : 0;

  if (rawSum > 0 && clampedTotal > 0) {
    const roundedSum = Number(
      (barBasePct + barCrossPct + barPatternPct + barPgPct).toFixed(2)
    );
    const diff = Number((clampedTotal - roundedSum).toFixed(2));
    if (diff !== 0) {
      if (rawPgBoost > 0) {
        barPgPct = Math.max(0, Number((barPgPct + diff).toFixed(2)));
      } else if (rawPatternBoost > 0) {
        barPatternPct = Math.max(0, Number((barPatternPct + diff).toFixed(2)));
      } else if (rawCrossBoost > 0) {
        barCrossPct = Math.max(0, Number((barCrossPct + diff).toFixed(2)));
      } else {
        barBasePct = Math.max(0, Number((barBasePct + diff).toFixed(2)));
      }
    }
  }

  return {
    baseChannelScore: barBasePct,
    mekoCrossChannelBoost: barCrossPct,
    mekoPatternBoost: barPatternPct,
    postgresVelocityBoost: barPgPct,
    rawBaseScore: rawBase,
    rawCrossBoost,
    rawPatternBoost,
    rawPgBoost,
    fpAttenuation,
    greyZoneDelta,
    barBasePct,
    barCrossPct,
    barPatternPct,
    barPgPct,
    totalScore: clampedTotal,
    priorChannels,
    isSelfLearningHit,
    isSelfLearningPromoted: reason.includes("Self-learning: auto-promoted"),
  };
}

export interface ParsedMekoCard {
  kind: "risk_signal" | "pattern" | "playbook";
  title: string;
  badge: string;
  isAutoLearned?: boolean;
  meta: { label: string; value: string }[];
  summary: string;
  raw: string;
}

export function parseMekoSnippet(r: RetrievalItem): ParsedMekoCard {
  const txt = String(r?.snippet ?? "").trim();
  const dp = String(r?.source_datapack ?? "meko");

  if (!txt) {
    return {
      kind: "playbook",
      title: "Empty Context Snippet",
      badge: "Context",
      meta: [{ label: "Datapack", value: dp }],
      summary: "No text content attached.",
      raw: "",
    };
  }

  if (txt.startsWith("RISK SIGNAL")) {
    const sepIdx = txt.indexOf(" :: ");
    const head = sepIdx !== -1 ? txt.slice(0, sepIdx) : txt;
    const detail = sepIdx !== -1 ? txt.slice(sepIdx + 4).trim() : head;

    let ch = "signal";
    let evType = "anomaly";
    let ip = "";
    let dev = "";
    let score = "";
    let dec = "";

    for (const token of head.split(/\s+/)) {
      const eq = token.indexOf("=");
      if (eq <= 0) continue;
      const k = token.slice(0, eq);
      const v = token.slice(eq + 1);
      if (!v) continue;
      if (k === "channel") ch = v;
      else if (k === "type") evType = v;
      else if (k === "ip") ip = v;
      else if (k === "device") dev = v;
      else if (k === "score") score = v;
      else if (k === "decision") dec = v;
    }

    const meta: { label: string; value: string }[] = [];
    if (ip) meta.push({ label: "IP", value: ip });
    if (dev) meta.push({ label: "Device", value: dev });
    if (score) meta.push({ label: "Score", value: `${score} (${dec || "FLAG"})` });

    return {
      kind: "risk_signal",
      title: `${ch.toUpperCase()} Agent · ${evType}`,
      badge: "Shared Signal",
      meta,
      summary: detail || head,
      raw: txt,
    };
  }

  if (txt.startsWith("[FP-CLEARED") || txt.startsWith("[PASSKEY-VERIFIED")) {
    const isPasskey = txt.startsWith("[PASSKEY-VERIFIED");
    const sepIdx = txt.indexOf(" :: ");
    const detail = sepIdx !== -1 ? txt.slice(sepIdx + 4).trim() : txt;
    return {
      kind: "risk_signal",
      title: isPasskey
        ? "Memory Governance · Passkey Verified"
        : "Memory Governance · [FP-CLEARED] Guardrail",
      badge: isPasskey ? "Passkey Cleared" : "FP Guardrail",
      meta: [{ label: "Datapack", value: dp }],
      summary: detail || txt,
      raw: txt,
    };
  }

  if (txt.startsWith("CONFIRMED ATTACKER PATTERN")) {
    const bracketMatch = txt.match(BRACKET_TAG_RE);
    const tag = bracketMatch ? bracketMatch[1] : "CONFIRMED PATTERN";
    const isAuto = tag.includes("AUTO-LEARNED") || tag.includes("LIVE-LEARNED");
    const body = txt.replace(PATTERN_PREFIX_RE, "");
    return {
      kind: "pattern",
      title: isAuto ? "Runtime Self-Learned Fraud Ring" : `Threat Intel · ${tag}`,
      badge: isAuto ? "Auto-Promoted" : "Confirmed IOC",
      isAutoLearned: isAuto,
      meta: [{ label: "Datapack", value: dp }],
      summary: body || txt,
      raw: txt,
    };
  }

  const lines = txt.split("\n").map((l) => l.trim()).filter(Boolean);
  const sectionLine = lines.find((l) => l.startsWith("Section:")) || "";
  const rawRuleMatch = sectionLine.match(RULE_HEADING_RE) || txt.match(RULE_HEADING_RE);
  const ruleTitle = rawRuleMatch
    ? rawRuleMatch[0].split(" > ")[0].replace(/^#+\s*/, "").trim()
    : "Web3 Fraud Playbook Rule";
  const body = lines.filter((l) => !l.startsWith("Section:")).join(" ") || txt;

  return {
    kind: "playbook",
    title: ruleTitle,
    badge: "Playbook KB",
    meta: [{ label: "Source", value: "web3_ato_playbook.md" }],
    summary: body.slice(0, 220) + (body.length > 220 ? "..." : ""),
    raw: txt,
  };
}

export const SCENARIO_STEPS: Record<string, string[]> = {
  ato_slow_burn: ["Login", "Device", "Support", "Probe", "Drain"],
  ato_repeat_attacker: ["Login", "Support", "Probe", "Drain"],
  ato_fraud_ring: ["Device", "Login", "Probe", "Drain"],
};

export function channelToAgentId(channel: string): string {
  switch (channel) {
    case "login":
      return "login_agent";
    case "device":
      return "device_agent";
    case "support":
      return "support_agent";
    case "transaction":
      return "transaction_agent";
    default:
      return "login_agent";
  }
}

export interface AssistantHistoryMessage {
  role: "user" | "assistant";
  content: string;
}

export interface AssistantChatResponse {
  answer: string;
  meko_conversation_id?: string | null;
  meko_message_id?: string | null;
  focused_entity?: string | null;
  sources: RetrievalItem[];
  postgres_facts: Record<string, unknown>;
  provider?: string;
  model: string;
  tokens_used: number;
  latency_ms: number;
  suggested_followups: string[];
}

export interface AssistantMemorizeResponse {
  saved: boolean;
  datapack: string;
  promoted_to_shared: boolean;
  memory_ids: string[];
  meko_conversation_id: string;
}

export interface CopilotTriggerRequest {
  id: number;
  prompt: string;
  focusDecisionId?: string;
  focusCaseId?: string;
  focusUserId?: string;
}
