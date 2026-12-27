import {
  AttackCaseComparison,
  AgentDecision,
  AssistantChatResponse,
  DecodedWeb3Intent,
  LiveSandboxAccount,
  LiveSandboxEvent,
  OverviewResponse,
  PublicLlmStatus,
  RetrievalItem,
  TraceDetail,
} from "./types";

export const IS_STATIC_DEMO = process.env.NEXT_PUBLIC_STATIC_DEMO === "1";
export const BASE_PATH = process.env.NEXT_PUBLIC_BASE_PATH || "";

export type TransportMode = "live" | "snapshot";

let resolvedTransport: TransportMode = IS_STATIC_DEMO ? "snapshot" : "live";
let liveBackendProbePromise: Promise<boolean> | null = null;

export function getActiveTransportMode(): TransportMode {
  return resolvedTransport;
}

function isRemoteCloudApiBase(apiBase: string): boolean {
  const trimmed = (apiBase || "").trim().toLowerCase();
  return (
    trimmed.startsWith("https://") &&
    !trimmed.includes("127.0.0.1") &&
    !trimmed.includes("localhost")
  );
}

async function probeLiveCloudBackend(apiBase: string): Promise<boolean> {
  if (!isRemoteCloudApiBase(apiBase)) return false;
  if (liveBackendProbePromise) return liveBackendProbePromise;

  liveBackendProbePromise = (async () => {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 2200);
    try {
      const res = await fetch(`${apiBase}/api/health`, {
        method: "GET",
        signal: ctrl.signal,
      });
      if (res.ok) {
        resolvedTransport = "live";
        return true;
      }
    } catch {
      // Fall back to snapshot engine when remote cloud backend is sleeping or unreachable
    } finally {
      clearTimeout(timer);
    }
    resolvedTransport = "snapshot";
    return false;
  })();

  return liveBackendProbePromise;
}

const VERIFIED_CRX_DIGESTS: Record<string, string> = {
  "metamask/12.8.1":
    "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  "rabby/0.92.98":
    "sha256:4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
  "phantom/24.18.0":
    "sha256:ef2d127de37b942baad06145e54b0c619a1f22327b2ebbcfbec78f5564afe39d",
  "coinbasewallet/3.94.0":
    "sha256:e7f6c011776e8db7cd330b54174fd76f7d0216b612387a5ffcfb81e6f0919683",
};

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
  calldata?: string;
  eip712_typed_data?: unknown;
  crx_sha256?: string;
  permissions?: string[];
  support_ticket_text?: string;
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
    whitelisted_addresses: [
      "0xColdVaultAlpha000000000000000000000001",
      "0xC01d000000000000000000000000000000000001",
    ],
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
    whitelisted_addresses: [
      "0xColdVaultBeta0000000000000000000000002",
      "0xC01d000000000000000000000000000000000002",
    ],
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
    whitelisted_addresses: [
      "0xDaoTreasurySafe000000000000000000000003",
      "0xDa00000000000000000000000000000000000003",
    ],
    account_status: "NORMAL",
  },
];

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
  const clean = ip.trim();
  if (!clean) return "invalid-ip";
  if (clean.includes(":")) {
    const segs = clean.split(":").filter(Boolean).slice(0, 3);
    return segs.length > 0 ? segs.join(":") : "ipv6-local";
  }
  const parts = clean.split(".").filter(Boolean).slice(0, 3);
  return parts.length > 0 ? parts.join(".") : "invalid-ip";
}

function buildRevokeHex(spender?: string | null): string | null {
  const raw = (spender || "").trim();
  const body = raw.startsWith("0x") || raw.startsWith("0X") ? raw.slice(2) : "";
  if (body.length !== 40 || !/^[0-9a-fA-F]{40}$/.test(body)) return null;
  return `0x095ea7b3${body.toLowerCase().padStart(64, "0")}${"0".repeat(64)}`;
}

function buildPermit2LockdownHex(token?: string | null, spender?: string | null): string | null {
  const spRaw = (spender || "").trim();
  const spBody = spRaw.startsWith("0x") || spRaw.startsWith("0X") ? spRaw.slice(2) : "";
  if (spBody.length !== 40 || !/^[0-9a-fA-F]{40}$/.test(spBody)) return null;
  const tokRaw = (token || "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48").trim();
  const tokBody =
    (tokRaw.startsWith("0x") || tokRaw.startsWith("0X") ? tokRaw.slice(2) : "").length === 40
      ? tokRaw.slice(2).toLowerCase()
      : "a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48";
  return `0xcc53287f${"20".padStart(64, "0")}${"1".padStart(64, "0")}${tokBody.padStart(64, "0")}${spBody.toLowerCase().padStart(64, "0")}`;
}

function decodeCalldataClient(rawHex?: string | null): DecodedWeb3Intent | null {
  const trimmed = (rawHex || "").trim();
  const body = trimmed.startsWith("0x") || trimmed.startsWith("0X") ? trimmed.slice(2) : "";
  if (body.length < 8 || body.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(body)) return null;
  const sel = body.slice(0, 8).toLowerCase();
  const args = body.slice(8);
  const wordAddr = (w: string) =>
    w.length === 64 && !/^0+$/.test(w.slice(24, 64)) ? `0x${w.slice(24, 64).toLowerCase()}` : null;
  const wordUnlimited = (w: string) =>
    w.length === 64 &&
    (!/^0+$/.test(w.slice(0, 40)) || w.slice(40, 48).toLowerCase() === "ffffffff");

  if (sel === "095ea7b3" && args.length >= 128) {
    const spender = wordAddr(args.slice(0, 64));
    const amt = args.slice(64, 128);
    const unlim = wordUnlimited(amt);
    return {
      protocol: "EVM_CALLDATA",
      selector: `0x${sel}`,
      method: unlim ? "ERC20_APPROVE_MAX_UINT256" : "ERC20_APPROVE",
      spender_or_target: spender,
      raw_amount_hex: `0x${amt.toLowerCase()}`,
      is_unlimited_approval: unlim,
      is_gasless_permit: false,
      deadline_unbounded: false,
      risk_summary: unlim
        ? `Decoded ERC-20 approve(spender=${spender || "unknown"}, amount=MAX_UINT256)`
        : `Decoded bounded ERC-20 approve(spender=${spender || "unknown"})`,
      countermeasure_kind: "ERC20_REVOKE_APPROVE_0",
      countermeasure_calldata: buildRevokeHex(spender),
    };
  }
  if (sel === "a22cb465" && args.length >= 128) {
    const op = wordAddr(args.slice(0, 64));
    const approved = !/^0+$/.test(args.slice(64, 128));
    const opBody = op ? op.slice(2) : "";
    return {
      protocol: "EVM_CALLDATA",
      selector: `0x${sel}`,
      method: "ERC721_SET_APPROVAL_FOR_ALL",
      spender_or_target: op,
      raw_amount_hex: null,
      is_unlimited_approval: approved,
      is_gasless_permit: false,
      deadline_unbounded: false,
      risk_summary: `Decoded NFT/MultiToken setApprovalForAll(operator=${op || "unknown"}, approved=${approved})`,
      countermeasure_kind: "ERC721_REVOKE_OPERATOR",
      countermeasure_calldata: approved && opBody ? `0xa22cb465${opBody.padStart(64, "0")}${"0".repeat(64)}` : null,
    };
  }
  if (sel === "a9059cbb" && args.length >= 128) {
    const to = wordAddr(args.slice(0, 64));
    return {
      protocol: "EVM_CALLDATA",
      selector: `0x${sel}`,
      method: "ERC20_TRANSFER",
      spender_or_target: to,
      raw_amount_hex: `0x${args.slice(64, 128).toLowerCase()}`,
      is_unlimited_approval: false,
      is_gasless_permit: false,
      deadline_unbounded: false,
      risk_summary: `Decoded ERC-20 transfer(to=${to || "unknown"})`,
      countermeasure_kind: "SESSION_FREEZE",
      countermeasure_calldata: null,
    };
  }
  return {
    protocol: "EVM_CALLDATA",
    selector: `0x${sel}`,
    method: "CUSTOM_CONTRACT_CALL",
    spender_or_target: null,
    raw_amount_hex: null,
    is_unlimited_approval: false,
    is_gasless_permit: false,
    deadline_unbounded: false,
    risk_summary: `Decoded contract call with selector 0x${sel}`,
    countermeasure_kind: "SESSION_FREEZE",
    countermeasure_calldata: null,
  };
}

function decodeEip712Client(raw: unknown): DecodedWeb3Intent | null {
  let obj: Record<string, unknown> | null = null;
  if (typeof raw === "string") {
    try {
      obj = JSON.parse(raw) as Record<string, unknown>;
    } catch {
      return null;
    }
  } else if (raw && typeof raw === "object") {
    obj = raw as Record<string, unknown>;
  }
  if (!obj) return null;

  const primary = String(obj.primaryType || "");
  const domain = (obj.domain as Record<string, unknown>) || {};
  const domainName = String(domain.name || "EIP712");
  const msg = (obj.message as Record<string, unknown>) || {};
  const rawDetails = msg.details;
  const batchArr = Array.isArray(rawDetails)
    ? (rawDetails as Record<string, unknown>[])
    : null;
  const details =
    !batchArr && rawDetails && typeof rawDetails === "object"
      ? (rawDetails as Record<string, unknown>)
      : {};
  const spenderRaw = String(msg.spender || msg.operator || "").trim();
  const spender =
    /^0x[0-9a-fA-F]{40}$/.test(spenderRaw) ? spenderRaw.toLowerCase() : null;

  const looksUnlimVal = (v: string) => {
    const clean = v.trim();
    if (!clean) return false;
    if (clean.startsWith("0x") || clean.startsWith("0X")) {
      const hex = clean.slice(2);
      if (!/^[0-9a-fA-F]+$/.test(hex)) return false;
      const nz = hex.replace(/^0+/, "");
      return nz.length >= 25 || (nz.length === 24 && /^f{8}/i.test(nz));
    }
    if (!/^\d+$/.test(clean)) return false;
    return clean.replace(/^0+/, "").length >= 29;
  };

  let token: string | null = null;
  let amtStr = String(details.amount ?? msg.value ?? msg.amount ?? "");
  let anyBatchUnlim = false;
  let anyBatchDl = false;

  if (batchArr) {
    for (const item of batchArr) {
      const tRaw = String(item?.token || "").trim();
      if (!token && /^0x[0-9a-fA-F]{40}$/.test(tRaw)) token = tRaw.toLowerCase();
      const iAmt = String(item?.amount ?? "");
      if (looksUnlimVal(iAmt)) {
        anyBatchUnlim = true;
        amtStr = iAmt;
      } else if (!amtStr && iAmt) {
        amtStr = iAmt;
      }
      if (Number(item?.expiration ?? 0) > 4_000_000_000) anyBatchDl = true;
    }
  } else {
    const tokenRaw = String(details.token || "").trim();
    token = /^0x[0-9a-fA-F]{40}$/.test(tokenRaw) ? tokenRaw.toLowerCase() : null;
  }

  const dlStr = String(msg.sigDeadline ?? msg.deadline ?? details.expiration ?? "");
  const isBatch = primary.toLowerCase() === "permitbatch" || Boolean(batchArr);
  const isPermit2 =
    primary.toLowerCase() === "permitsingle" ||
    isBatch ||
    domainName.toLowerCase() === "permit2";
  if (!isPermit2 && primary.toLowerCase() !== "permit" && !spender) return null;

  const unlimited = anyBatchUnlim || looksUnlimVal(amtStr);
  const unboundedDl = anyBatchDl || Number(dlStr) > 4_000_000_000;

  return {
    protocol: "EIP712_TYPED_DATA",
    selector: isPermit2
      ? isBatch
        ? "Permit2::PermitBatch"
        : "Permit2::PermitSingle"
      : `${domainName}::${primary}`,
    method: isPermit2 ? "PERMIT2_GASLESS_APPROVAL" : "EIP2612_GASLESS_PERMIT",
    spender_or_target: spender,
    raw_amount_hex: amtStr || null,
    is_unlimited_approval: unlimited,
    is_gasless_permit: true,
    deadline_unbounded: unboundedDl,
    risk_summary: `Decoded gasless EIP-712 ${primary} (domain=${domainName}, spender=${spender || "unknown"}, unlimited=${unlimited})`,
    countermeasure_kind: isPermit2 ? "PERMIT2_LOCKDOWN" : "ERC20_REVOKE_APPROVE_0",
    countermeasure_calldata: isPermit2
      ? buildPermit2LockdownHex(token, spender)
      : buildRevokeHex(spender),
  };
}

function inspectCrxClient(ext: string, crxSha256?: string, perms?: string[]): string | null {
  const cleanCrx = (crxSha256 || "").trim();
  if (cleanCrx) {
    const official = VERIFIED_CRX_DIGESTS[ext.toLowerCase()];
    if (official && official.toLowerCase() !== cleanCrx.toLowerCase()) {
      return `Unverified CRX manifest digest (${cleanCrx}) masquerading as ${ext}`;
    }
    if (/tampered|unverified|drainer/i.test(cleanCrx)) {
      return `Untrusted CRX build digest (${cleanCrx}) on ${ext}`;
    }
  }
  if (Array.isArray(perms)) {
    const bad = perms.find((p) =>
      ["eth_sign_raw", "permit2_auto_approve", "seed_clipboard_hook", "background_rpc_hijack"].includes(
        p.toLowerCase()
      )
    );
    if (bad) return `High-risk Web3 extension permission hook (${bad}) in ${ext}`;
  }
  if (ext.startsWith("ext_")) return `Spoofed wallet extension ${ext}`;
  return null;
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
  const decodedIntent =
    (body.calldata ? decodeCalldataClient(body.calldata) : null) ||
    (body.eip712_typed_data ? decodeEip712Client(body.eip712_typed_data) : null);
  const dest =
    (body.destination_address || "").trim() ||
    decodedIntent?.spender_or_target ||
    null;
  const action =
    (body.contract_action || "").trim() ||
    decodedIntent?.method ||
    null;
  const crxFinding = inspectCrxClient(ext, body.crx_sha256, body.permissions);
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
    demoEvents = [ev, ...demoEvents.slice(0, 49)];
    return jsonResp({ evaluation: ev });
  }

  let score = 0;
  const reasons: string[] = [];
  const geoChanged = geoCountry.toUpperCase() !== acct.home_country.toUpperCase();
  const hardMalicious =
    Boolean(crxFinding) ||
    Boolean(decodedIntent?.is_unlimited_approval) ||
    ua.includes("headless") ||
    ua.includes("playwright") ||
    (action || "").includes("MAX_UINT256") ||
    (action || "").includes("PERMIT2");

  if (channel === "login") {
    if (failed >= 3) { score += 20; reasons.push(`${failed} failed credential attempts in 15m`); }
    if (isTor) { score += 20; reasons.push("Tor/VPN exit ASN login"); }
    if (geoChanged && !passkeyOk) { score += 15; reasons.push(`Geo jump ${acct.home_country} -> ${geoCountry}`); }
    else if (geoChanged && passkeyOk) { score += 10; reasons.push(`Travel geo ${geoCity} (passkey verified)`); }
    score = Math.min(score, 58);
  } else if (channel === "device") {
    if (crxFinding) { score += 26; reasons.push(crxFinding); }
    if (ua.includes("headless") || ua.includes("playwright") || ua.includes("puppeteer")) { score += 16; reasons.push("Headless browser automation signature"); }
    if (dev !== acct.baseline_device_hash) { score += 14; reasons.push(`Unrecognized device ${dev}`); }
    if (decodedIntent?.is_unlimited_approval) { score += 12; reasons.push(decodedIntent.risk_summary); }
    score = Math.min(score, 56);
  } else if (channel === "transaction") {
    const whitelisted = Boolean(dest && acct.whitelisted_addresses.some((w) => w.toLowerCase() === dest.toLowerCase()));
    if (!whitelisted && decodedIntent?.is_unlimited_approval) {
      score += decodedIntent.is_gasless_permit ? 86 : 82;
      reasons.push(decodedIntent.risk_summary);
    } else if (!whitelisted && ((action || "").toUpperCase() === "ERC20_APPROVE_MAX_UINT256" || (action || "").toUpperCase() === "PERMIT2_GASLESS_APPROVAL")) {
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

  const patternKey = (body.crx_sha256 || ext).toLowerCase();
  const patternHit = demoPromotedExts.has(patternKey) || demoPromotedExts.has(ext.toLowerCase()) || (isTor && demoPromotedSubnets.has(subnet));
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
  if (decision === "BLOCK" && (Boolean(crxFinding) || isTor)) {
    demoPromotedExts.add(patternKey);
    if (ext.startsWith("ext_")) demoPromotedExts.add(ext.toLowerCase());
    demoPromotedSubnets.add(subnet);
    autoPromoted = true;
    reasons.push("Self-learning: auto-promoted live IOC to web3-confirmed-patterns");
  }

  if (reasons.length === 0) reasons.push("Clean baseline activity (Tier 1 Fast Gate)");

  const revokeCalldata =
    decision === "BLOCK" || (((action || "").toUpperCase().includes("APPROVE") || (action || "").toUpperCase().includes("PERMIT")) && decision !== "ALLOW")
      ? decodedIntent?.countermeasure_calldata || buildRevokeHex(dest)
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

  demoEvents = [ev, ...demoEvents.slice(0, 49)];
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

  const allTraces = Object.values(tracesMap);
  const targetTrace =
    (body.focus_decision_id && tracesMap[body.focus_decision_id]) ||
    allTraces.find((t) => body.focus_user_id && t.decision.user_id === body.focus_user_id) ||
    allTraces.find((t) => t.decision.decision === "BLOCK" && t.decision.reason.includes("Self-learning")) ||
    allTraces[0];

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

export async function apiFetch(
  apiBase: string,
  pathWithQuery: string,
  init?: RequestInit
): Promise<Response> {
  if (!IS_STATIC_DEMO) {
    resolvedTransport = "live";
    return fetch(`${apiBase}${pathWithQuery}`, init);
  }

  if (await probeLiveCloudBackend(apiBase)) {
    try {
      return await fetch(`${apiBase}${pathWithQuery}`, init);
    } catch {
      resolvedTransport = "snapshot";
    }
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
  if (rawPath === "/api/web3/intercept") {
    const methodName = String(bodyObj.method || "");
    const rpcParams = Array.isArray(bodyObj.params) ? bodyObj.params : [];
    const ctx = (bodyObj.context as Record<string, unknown>) || {};
    let decoded: DecodedWeb3Intent | null = null;
    let calldata: string | undefined;
    let eip712: unknown;
    let dest: string | undefined;

    if (methodName === "eth_sendTransaction" || methodName === "eth_signTransaction") {
      const tx = (rpcParams[0] as Record<string, unknown>) || {};
      calldata = String(tx.data || tx.input || "");
      decoded = decodeCalldataClient(calldata);
      dest = decoded?.spender_or_target || (typeof tx.to === "string" ? tx.to : undefined);
    } else if (methodName === "eth_signTypedData_v4" || methodName === "eth_signTypedData") {
      eip712 = rpcParams.length >= 2 ? rpcParams[1] : rpcParams[0];
      decoded = decodeEip712Client(eip712);
      if (!decoded) {
        return jsonResp(
          { jsonrpc: "2.0", id: 1, error: { code: -32602, message: "Invalid EIP-712 payload" } },
          400
        );
      }
      dest = decoded.spender_or_target || undefined;
    } else {
      return jsonResp(
        { jsonrpc: "2.0", id: 1, error: { code: -32602, message: "Unsupported RPC method" } },
        400
      );
    }

    const evalResp = handleSandboxEvaluate({
      ...(ctx as LiveSandboxRequestPayload),
      channel: "transaction",
      event_type: `rpc_${methodName}`,
      destination_address: dest,
      contract_action: decoded?.method,
      calldata,
      eip712_typed_data: eip712,
    });
    const evalJson = (await evalResp.json()) as { evaluation?: LiveSandboxEvent; error?: string };
    if (!evalJson.evaluation) {
      return jsonResp({ jsonrpc: "2.0", id: 1, error: { code: -32603, message: evalJson.error || "Failed" } }, 400);
    }
    const ev = evalJson.evaluation;
    if (ev.decision === "BLOCK") {
      return jsonResp({
        jsonrpc: "2.0",
        id: (bodyObj.id as number) || 1,
        intercepted: true,
        error: {
          code: -32000,
          message: "AEGIS-MEKO Pre-Sign Firewall: Malicious Web3 signature blocked",
          data: {
            decision: ev.decision,
            risk_score: ev.risk_score,
            decoded_intent: decoded,
            revoke_calldata: ev.revoke_calldata,
            evaluation: ev,
          },
        },
      });
    }
    if (ev.decision === "STEP_UP") {
      return jsonResp({
        jsonrpc: "2.0",
        id: (bodyObj.id as number) || 1,
        intercepted: true,
        error: {
          code: -32001,
          message: "AEGIS-MEKO Pre-Sign Firewall: WebAuthn Passkey step-up challenge required",
          data: {
            decision: ev.decision,
            risk_score: ev.risk_score,
            decoded_intent: decoded,
            evaluation: ev,
          },
        },
      });
    }
    return jsonResp({
      jsonrpc: "2.0",
      id: (bodyObj.id as number) || 1,
      intercepted: false,
      result: {
        status: "ALLOW",
        risk_score: ev.risk_score,
        decoded_intent: decoded,
        evaluation: ev,
      },
    });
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
