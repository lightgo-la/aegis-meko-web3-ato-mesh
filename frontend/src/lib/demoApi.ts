import {
  AttackCaseComparison,
  AgentDecision,
  AssistantChatResponse,
  DecodedWeb3Intent,
  describeCountermeasureCalldata,
  getStoredAdminKey,
  LiveSandboxAccount,
  LiveSandboxEvent,
  OverviewResponse,
  PublicLlmStatus,
  RetrievalItem,
  TraceDetail,
} from "./types";

export const IS_STATIC_DEMO =
  process.env.NEXT_PUBLIC_STATIC_DEMO === "1" ||
  process.env.NEXT_PUBLIC_STATIC_EXPORT === "1";
export const BASE_PATH = (process.env.NEXT_PUBLIC_BASE_PATH || "").replace(
  /\/+$/,
  ""
);

export type TransportMode = "live" | "snapshot";

let resolvedTransport: TransportMode = IS_STATIC_DEMO ? "snapshot" : "live";
let liveBackendProbePromise: Promise<boolean> | null = null;
let liveBackendOfflineUntil = 0;
let liveBackendVerifiedUntil = 0;
let localSandboxFallbackActive = false;

export function getActiveTransportMode(): TransportMode {
  return resolvedTransport;
}

export function markLiveBackendOffline(): void {
  resolvedTransport = "snapshot";
  liveBackendOfflineUntil = Date.now() + 30_000;
  liveBackendVerifiedUntil = 0;
  liveBackendProbePromise = null;
}

function isRemoteCloudApiBase(apiBase: string): boolean {
  const trimmed = (apiBase || "").trim().toLowerCase();
  return (
    trimmed.startsWith("https://") &&
    !trimmed.includes("127.0.0.1") &&
    !trimmed.includes("localhost")
  );
}

export async function probeLiveCloudBackend(apiBase: string): Promise<boolean> {
  if (!isRemoteCloudApiBase(apiBase)) return false;
  const now = Date.now();
  if (now < liveBackendOfflineUntil) {
    resolvedTransport = "snapshot";
    return false;
  }
  if (now < liveBackendVerifiedUntil) {
    resolvedTransport = "live";
    return true;
  }
  if (liveBackendProbePromise) return liveBackendProbePromise;

  const currentProbe = (async () => {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 2200);
    try {
      const res = await fetch(`${apiBase}/api/health`, {
        method: "GET",
        signal: ctrl.signal,
      });
      if (res.ok) {
        resolvedTransport = "live";
        liveBackendOfflineUntil = 0;
        liveBackendVerifiedUntil = Date.now() + 60_000;
        return true;
      }
    } catch {
      // Fall back to snapshot engine when remote cloud backend is sleeping or unreachable
    } finally {
      clearTimeout(timer);
      liveBackendProbePromise = null;
    }
    markLiveBackendOffline();
    return false;
  })();

  liveBackendProbePromise = currentProbe;
  return currentProbe;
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
  support_action?: string;
  support_ticket_text?: string;
  asn?: string;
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
    whitelisted_addresses: ["0xC01d000000000000000000000000000000000001"],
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
    whitelisted_addresses: ["0xC01d000000000000000000000000000000000002"],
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
    whitelisted_addresses: ["0xDa00000000000000000000000000000000000003"],
    account_status: "NORMAL",
  },
];

let demoAccounts: LiveSandboxAccount[] = DEFAULT_ACCOUNTS.map((a) => ({ ...a }));
let demoEvents: LiveSandboxEvent[] = [];
let demoPromotedExts = new Set<string>();
let demoPromotedSubnets = new Set<string>();
let demoGuardrails: { user_id: string; device_hash: string; subnet: string }[] = [];
let demoHitlRules: string[] = [];
let demoHitlSignals: { user_id: string; channel: string; note: string }[] = [];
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
  const trimmed = (ip || "").trim();
  let unbracketedRaw = trimmed;
  if (trimmed.startsWith("[")) {
    unbracketedRaw = trimmed.slice(1).split("]")[0] || "";
  } else if (trimmed.includes(".") && (trimmed.match(/:/g) || []).length === 1) {
    unbracketedRaw = trimmed.split(":")[0] || "";
  }
  const unbracketed = (unbracketedRaw.split("%")[0] || "").trim();
  const v4Mapped = unbracketed.match(
    /^::ffff:(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/i
  );
  if (v4Mapped) {
    const octs = [v4Mapped[1], v4Mapped[2], v4Mapped[3], v4Mapped[4]].map(Number);
    if (octs.every((n) => n >= 0 && n <= 255)) {
      return `${octs[0]}.${octs[1]}.${octs[2]}`;
    }
  }
  let cleaned = "";
  let hasHex = false;
  let hasColon = false;
  for (let i = 0; i < unbracketed.length; i++) {
    const ch = unbracketed[i];
    if (/^[0-9a-fA-F]$/.test(ch)) {
      hasHex = true;
      cleaned += ch;
    } else if (ch === ":") {
      hasColon = true;
      cleaned += ":";
    } else if (ch === ".") {
      cleaned += ".";
    }
  }
  if (!hasHex) return "invalid-ip";
  if (hasColon) {
    const head = cleaned.split("::")[0] || "";
    const segs = head.split(":").filter(Boolean).slice(0, 3);
    return segs.length > 0 ? segs.join(":") : "ipv6-local";
  }
  const parts = cleaned.split(".").filter(Boolean);
  if (parts.length >= 3) {
    return `${parts[0]}.${parts[1]}.${parts[2]}`;
  }
  return parts.length > 0 ? parts.join(".") : "invalid-ip";
}

function amountStrIsPositive(raw: unknown): boolean {
  const clean = String(raw ?? "").trim();
  if (!clean || clean.startsWith("-")) return false;
  if (clean === "MAX_BOOL_ALLOWED") return true;
  if (clean.startsWith("0x") || clean.startsWith("0X")) {
    const hex = clean.slice(2);
    return /^[0-9a-fA-F]+$/.test(hex) && /[1-9a-fA-F]/.test(hex);
  }
  const sci = clean.match(/^\+?(\d*(?:\.\d+)?)[eE][+-]?(\d+)$/);
  if (sci) {
    return /[1-9]/.test(sci[1]);
  }
  const body = clean.startsWith("+") ? clean.slice(1) : clean;
  return /^\d+$/.test(body) && /[1-9]/.test(body);
}

function normalizeExportFormatClient(raw?: string | null): string | null {
  switch (String(raw || "json").trim().toLowerCase()) {
    case "csv":
      return "csv";
    case "json":
      return "json";
    case "xml":
      return "xml";
    case "txt":
    case "text":
      return "txt";
    case "pdf":
      return "pdf";
    default:
      return null;
  }
}

function normalizeExportScopeClient(raw?: string | null): string | null {
  switch (String(raw || "full").trim().toLowerCase()) {
    case "full":
    case "all":
    case "audit":
      return "full";
    case "cases":
      return "cases";
    case "decisions":
      return "decisions";
    default:
      return null;
  }
}

function normalizeProviderClient(raw?: string | null): string | null {
  switch (String(raw || "").trim().toLowerCase()) {
    case "anthropic":
    case "claude":
      return "anthropic";
    case "opencode":
    case "opencode-zen":
    case "opencode_zen":
      return "opencode";
    case "openai":
    case "gpt":
      return "openai";
    case "gemini":
    case "google":
      return "gemini";
    case "heuristic":
    case "offline":
    case "none":
      return "heuristic";
    default:
      return null;
  }
}

function buildRevokeHex(spender?: string | null): string | null {
  const raw = (spender || "").trim();
  const body = raw.startsWith("0x") || raw.startsWith("0X") ? raw.slice(2) : "";
  if (body.length !== 40 || !/^[0-9a-fA-F]{40}$/.test(body)) return null;
  return `0x095ea7b3${body.toLowerCase().padStart(64, "0")}${"0".repeat(64)}`;
}

function buildPermit2LockdownBatchHex(
  tokens: string[],
  spender?: string | null
): string | null {
  const spRaw = (spender || "").trim();
  const spBody = spRaw.startsWith("0x") || spRaw.startsWith("0X") ? spRaw.slice(2) : "";
  if (spBody.length !== 40 || !/^[0-9a-fA-F]{40}$/.test(spBody)) return null;
  const cleanTokens: string[] = [];
  for (const raw of tokens) {
    const t = (raw || "").trim();
    const tb = t.startsWith("0x") || t.startsWith("0X") ? t.slice(2) : "";
    if (tb.length === 40 && /^[0-9a-fA-F]{40}$/.test(tb)) {
      const lower = tb.toLowerCase();
      if (!cleanTokens.includes(lower)) cleanTokens.push(lower);
    }
  }
  if (cleanTokens.length === 0) return null;
  const countHex = cleanTokens.length.toString(16);
  let out = `0xcc53287f${"20".padStart(64, "0")}${countHex.padStart(64, "0")}`;
  for (const tb of cleanTokens) {
    out += `${tb.padStart(64, "0")}${spBody.toLowerCase().padStart(64, "0")}`;
  }
  return out;
}

function formatSubnetCidr(sub: string): string {
  return sub.includes(":") ? `${sub}::/48` : `${sub}.0/24`;
}

function matchesTokenIgnoreCase(haystack: string, needle: string): boolean {
  const n = needle.trim();
  if (!n) return false;
  const escaped = n.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(`(^|[^a-zA-Z0-9_\\-/])${escaped}(?=$|[^a-zA-Z0-9_\\-/])`, "i").test(
    haystack
  );
}

function matchesSubnetToken(haystack: string, subnet: string): boolean {
  if (!subnet || subnet === "invalid-ip" || subnet === "ipv6-local") return false;
  const escaped = subnet.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(
    `(^|[^0-9a-fA-F.:])${escaped}(?=\\.0\\/|::|:%|[\\s\\[\\](),;:"'|]|$)`,
    "i"
  ).test(haystack);
}

const SEEDED_PATTERNS_CLIENT = [
  "CONFIRMED ATTACKER PATTERN [PAT-DRAINER-01]: Attacker uses Tor exit ASN AS205100 or device fingerprint dev_hijack_phantom_99, triggers 2FA/whitelist reset within 30m, sends 0.001 ETH dust probe, then executes unlimited ERC-20 approve to spender 0xdeadbeef0000000000000000000000000000d4a1 (Inferno Drainer v4).",
  "CONFIRMED ATTACKER PATTERN [PAT-RING-02]: Cross-account fraud ring operating from subnet 185.220.101.0/24 and extension sig ext_spoof_rabby_v2; performs micro USDC test transfers ($1.50) across multiple victim accounts before batch bridge exit to 0xbadc0de00000000000000000000000000000f00d.",
];

function parseJsonPreservingLargeInts(raw: string): Record<string, unknown> {
  let out = "";
  let inStr = false;
  let escaped = false;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (inStr) {
      out += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inStr = false;
      }
      continue;
    }
    if (ch === '"') {
      inStr = true;
      out += ch;
      continue;
    }
    if (ch >= "0" && ch <= "9") {
      let j = i;
      while (j < raw.length && raw[j] >= "0" && raw[j] <= "9") j++;
      const nextCh = raw[j] || "";
      const prevCh = i > 0 ? raw[i - 1] : "";
      const isFloat = nextCh === "." || nextCh === "e" || nextCh === "E";
      const digits = raw.slice(i, j);
      if (!isFloat && prevCh !== "-" && digits.length >= 16) {
        out += `"${digits}"`;
        i = j - 1;
        continue;
      }
    }
    out += ch;
  }
  return JSON.parse(out) as Record<string, unknown>;
}

function buildPermit2InvalidateNonceHex(nonceRaw?: string | number | null): string {
  let nonce = BigInt(0);
  try {
    const s = String(nonceRaw ?? "0").trim();
    if (s) {
      const parsed = BigInt(s);
      if (parsed >= BigInt(0) && parsed < (BigInt(1) << BigInt(256))) {
        nonce = parsed;
      }
    }
  } catch {
    nonce = BigInt(0);
  }
  const wordPos = (nonce >> BigInt(8)) & ((BigInt(1) << BigInt(248)) - BigInt(1));
  const bitPos = nonce & BigInt(0xff);
  const mask = BigInt(1) << bitPos;
  return `0x3ff9dcb1${wordPos.toString(16).padStart(64, "0")}${mask.toString(16).padStart(64, "0")}`;
}

function parseWeiHexToUsd(rawVal?: unknown): number | undefined {
  if (typeof rawVal !== "string") return undefined;
  const trimmed = rawVal.trim();
  const hex =
    trimmed.startsWith("0x") || trimmed.startsWith("0X") ? trimmed.slice(2) : "";
  if (!hex || !/^[0-9a-fA-F]+$/.test(hex)) return undefined;
  const nz = hex.replace(/^0+/, "");
  if (!nz) return 0;
  if (nz.length > 30) return 1_000_000_000;
  try {
    const wei = BigInt(`0x${nz}`);
    const eth = Number(wei) / 1e18;
    return Math.round(eth * 3200 * 100) / 100;
  } catch {
    return undefined;
  }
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
    const nonzero = !/^0+$/.test(amt);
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
        : !nonzero
        ? `Decoded ERC-20 allowance revocation approve(spender=${spender || "unknown"}, 0)`
        : `Decoded bounded ERC-20 approve(spender=${spender || "unknown"})`,
      countermeasure_kind: "ERC20_REVOKE_APPROVE_0",
      countermeasure_calldata: buildRevokeHex(spender),
    };
  }
  if (sel === "39509351" && args.length >= 128) {
    const spender = wordAddr(args.slice(0, 64));
    const amt = args.slice(64, 128);
    const unlim = wordUnlimited(amt);
    return {
      protocol: "EVM_CALLDATA",
      selector: `0x${sel}`,
      method: unlim ? "ERC20_APPROVE_MAX_UINT256" : "ERC20_INCREASE_ALLOWANCE",
      spender_or_target: spender,
      raw_amount_hex: `0x${amt.toLowerCase()}`,
      is_unlimited_approval: unlim,
      is_gasless_permit: false,
      deadline_unbounded: false,
      risk_summary: unlim
        ? `Decoded ERC-20 increaseAllowance(spender=${spender || "unknown"}, addedValue=MAX_UINT256)`
        : `Decoded bounded ERC-20 increaseAllowance(spender=${spender || "unknown"})`,
      countermeasure_kind: "ERC20_REVOKE_APPROVE_0",
      countermeasure_calldata: buildRevokeHex(spender),
    };
  }
  if (sel === "8fcbaf0c" && args.length >= 512) {
    const spender = wordAddr(args.slice(64, 128));
    const expWord = args.slice(192, 256);
    const allowed = !/^0+$/.test(args.slice(256, 320));
    const dlFar =
      !/^0+$/.test(expWord.slice(0, 48)) ||
      parseInt(expWord.slice(48, 64), 16) > 4_000_000_000;
    return {
      protocol: "EVM_CALLDATA",
      selector: `0x${sel}`,
      method: "DAI_PERMIT",
      spender_or_target: spender,
      raw_amount_hex: allowed ? "MAX_BOOL_ALLOWED" : "0x0",
      is_unlimited_approval: allowed,
      is_gasless_permit: true,
      deadline_unbounded: dlFar,
      risk_summary: `Decoded DAI permit(spender=${spender || "unknown"}, allowed=${allowed})`,
      countermeasure_kind: "ERC20_REVOKE_APPROVE_0",
      countermeasure_calldata: allowed ? buildRevokeHex(spender) : null,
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
  if (sel === "d505accf" && args.length >= 448) {
    const spender = wordAddr(args.slice(64, 128));
    const valWord = args.slice(128, 192);
    const dlWord = args.slice(192, 256);
    const unlim = wordUnlimited(valWord);
    const dlFar =
      !/^0+$/.test(dlWord.slice(0, 48)) ||
      parseInt(dlWord.slice(48, 64), 16) > 4_000_000_000;
    return {
      protocol: "EVM_CALLDATA",
      selector: `0x${sel}`,
      method: "EIP2612_PERMIT",
      spender_or_target: spender,
      raw_amount_hex: `0x${valWord.toLowerCase()}`,
      is_unlimited_approval: unlim,
      is_gasless_permit: true,
      deadline_unbounded: dlFar,
      risk_summary: `Decoded EIP-2612 permit(spender=${spender || "unknown"}, unlimited=${unlim})`,
      countermeasure_kind: "ERC20_REVOKE_APPROVE_0",
      countermeasure_calldata: buildRevokeHex(spender),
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
  if (sel === "23b872dd" && args.length >= 192) {
    const to = wordAddr(args.slice(64, 128));
    return {
      protocol: "EVM_CALLDATA",
      selector: `0x${sel}`,
      method: "ERC20_TRANSFER_FROM",
      spender_or_target: to,
      raw_amount_hex: `0x${args.slice(128, 192).toLowerCase()}`,
      is_unlimited_approval: false,
      is_gasless_permit: false,
      deadline_unbounded: false,
      risk_summary: `Decoded ERC-20 transferFrom(to=${to || "unknown"})`,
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
      const parsed = parseJsonPreservingLargeInts(raw);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        obj = parsed;
      }
    } catch {
      return null;
    }
  } else if (raw && typeof raw === "object" && !Array.isArray(raw)) {
    obj = raw as Record<string, unknown>;
  }
  if (!obj || !obj.message || typeof obj.message !== "object" || Array.isArray(obj.message)) {
    return null;
  }

  const primary = String(obj.primaryType || "").trim();
  const hasEnvelope = Boolean(primary || obj.domain || obj.types);
  if (!hasEnvelope) return null;

  const looksUnboundedDl = (v: unknown) => {
    const clean = String(v ?? "").trim();
    if (!clean) return false;
    if (clean.startsWith("0x") || clean.startsWith("0X")) {
      const hex = clean.slice(2);
      if (!/^[0-9a-fA-F]+$/.test(hex)) return false;
      const nz = hex.replace(/^0+/, "");
      if (nz.length > 16) return true;
      return BigInt(`0x${nz || "0"}`) > BigInt(4_000_000_000);
    }
    if (!/^\d+$/.test(clean)) return false;
    const nz = clean.replace(/^0+/, "");
    if (!nz) return false;
    return nz.length > 10 || BigInt(nz) > BigInt(4_000_000_000);
  };

  const domain = (obj.domain as Record<string, unknown>) || {};
  const domainName = String(domain.name || "EIP712");
  const msg = obj.message as Record<string, unknown>;

  if (primary.toLowerCase() === "ordercomponents" || domainName.toLowerCase() === "seaport") {
    const offererRaw = String(msg.offerer || "").trim();
    const offerer = /^0x[0-9a-fA-F]{40}$/.test(offererRaw) ? offererRaw.toLowerCase() : null;
    const offerArr = Array.isArray(msg.offer) ? msg.offer : [];
    const consArr = Array.isArray(msg.consideration)
      ? (msg.consideration as Record<string, unknown>[])
      : [];
    const recipients = consArr
      .map((c) => String(c?.recipient || "").trim())
      .filter((r) => /^0x[0-9a-fA-F]{40}$/.test(r))
      .map((r) => r.toLowerCase());
    const distinctRec = recipients.find((r) => !offerer || r !== offerer) || recipients[0];
    const zoneRaw = String(msg.zone || "").trim();
    const zoneAddr = /^0x[0-9a-fA-F]{40}$/.test(zoneRaw) ? zoneRaw.toLowerCase() : null;
    const rec = distinctRec || zoneAddr;
    const offererReceivesNonzero =
      !offerer || consArr.length === 0
        ? false
        : consArr.some((item) => {
            const recMatch =
              String(item?.recipient || "").trim().toLowerCase() === offerer;
            if (!recMatch) return false;
            const hasStart = item?.startAmount !== undefined && item?.startAmount !== null;
            const hasEnd = item?.endAmount !== undefined && item?.endAmount !== null;
            const startOk = hasStart ? amountStrIsPositive(item?.startAmount) : true;
            const endOk = hasEnd ? amountStrIsPositive(item?.endAmount) : true;
            return (hasStart || hasEnd) && startOk && endOk;
          });
    const zeroCons = offerArr.length > 0 && (consArr.length === 0 || !offererReceivesNonzero);
    return {
      protocol: "EIP712_TYPED_DATA",
      selector: `${domainName}::OrderComponents`,
      method: "SEAPORT_ORDER_SIGNATURE",
      spender_or_target: rec,
      raw_amount_hex: null,
      is_unlimited_approval: zeroCons,
      is_gasless_permit: true,
      deadline_unbounded: looksUnboundedDl(msg.endTime),
      risk_summary: `Decoded gasless Seaport order (offer_items=${offerArr.length}, consideration_items=${consArr.length})`,
      countermeasure_kind: "SESSION_FREEZE",
      countermeasure_calldata: null,
    };
  }

  const rawDetails = msg.details;
  const rawPermitted = msg.permitted;
  const primaryLower = primary.toLowerCase();
  const isEip3009 =
    primaryLower === "transferwithauthorization" ||
    primaryLower === "receivewithauthorization";
  const isSigTransfer =
    primaryLower === "permittransferfrom" ||
    primaryLower === "permitbatchtransferfrom" ||
    primaryLower === "permitwitnesstransferfrom" ||
    primaryLower === "permitbatchwitnesstransferfrom" ||
    Boolean(rawPermitted);
  const batchArr = Array.isArray(rawDetails)
    ? (rawDetails as Record<string, unknown>[])
    : Array.isArray(rawPermitted)
    ? (rawPermitted as Record<string, unknown>[])
    : null;
  const details =
    !batchArr && rawDetails && typeof rawDetails === "object"
      ? (rawDetails as Record<string, unknown>)
      : !batchArr && rawPermitted && typeof rawPermitted === "object"
      ? (rawPermitted as Record<string, unknown>)
      : {};
  const spenderRaw = String(msg.spender || msg.operator || msg.to || "").trim();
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
    const sci = clean.match(/^\+?(\d*(?:\.\d+)?)[eE]\+?(\d+)$/);
    if (sci) {
      const hasNonZeroMantissa = /[1-9]/.test(sci[1]);
      if (!hasNonZeroMantissa) return false;
      const expNz = sci[2].replace(/^0+/, "");
      return expNz.length > 8 || Number(expNz || "0") >= 28;
    }
    if (!/^\d+$/.test(clean)) return false;
    return clean.replace(/^0+/, "").length >= 29;
  };

  const tokens: string[] = [];
  let amtStr = String(details.amount ?? msg.value ?? msg.amount ?? "");
  let anyBatchUnlim = false;
  let anyBatchDl = false;

  if (batchArr) {
    for (const item of batchArr) {
      const tRaw = String(item?.token || "").trim();
      if (/^0x[0-9a-fA-F]{40}$/.test(tRaw)) {
        const lower = tRaw.toLowerCase();
        if (!tokens.includes(lower)) tokens.push(lower);
      }
      const iAmt = String(item?.amount ?? "");
      if (looksUnlimVal(iAmt)) {
        anyBatchUnlim = true;
        amtStr = iAmt;
      } else if (!amtStr && iAmt) {
        amtStr = iAmt;
      }
      if (looksUnboundedDl(item?.expiration)) anyBatchDl = true;
    }
  } else {
    const tokenRaw = String(details.token || "").trim();
    if (/^0x[0-9a-fA-F]{40}$/.test(tokenRaw)) tokens.push(tokenRaw.toLowerCase());
  }

  const allowedBool =
    msg.allowed === true || String(msg.allowed || "").toLowerCase() === "true";
  const dlStr = String(
    msg.sigDeadline ??
      msg.deadline ??
      msg.expiry ??
      msg.validBefore ??
      details.expiration ??
      ""
  );
  const isBatch =
    primaryLower === "permitbatch" ||
    primaryLower === "permitbatchtransferfrom" ||
    primaryLower === "permitbatchwitnesstransferfrom" ||
    Boolean(batchArr);
  const isPermit2 =
    primaryLower === "permitsingle" ||
    isSigTransfer ||
    isBatch ||
    domainName.toLowerCase() === "permit2";
  const isPermit = isPermit2 || primaryLower === "permit" || isEip3009;

  if (!isPermit && !spender) {
    const lbl = primary || "TypedMessage";
    return {
      protocol: "EIP712_TYPED_DATA",
      selector: `${domainName}::${lbl}`,
      method: "EIP712_CUSTOM_SIGNATURE",
      spender_or_target: null,
      raw_amount_hex: null,
      is_unlimited_approval: false,
      is_gasless_permit: false,
      deadline_unbounded: false,
      risk_summary: `Decoded non-permit EIP-712 message ${lbl} (domain=${domainName})`,
      countermeasure_kind: "SESSION_FREEZE",
      countermeasure_calldata: null,
    };
  }

  const unlimited =
    anyBatchUnlim || looksUnlimVal(amtStr) || (isPermit && allowedBool);
  const unboundedDl = anyBatchDl || looksUnboundedDl(dlStr);
  const nonceVal = (msg.nonce ?? details.nonce ?? 0) as string | number;

  const cmKind = isEip3009
    ? "SESSION_FREEZE"
    : isSigTransfer
    ? "PERMIT2_INVALIDATE_NONCES"
    : isPermit2
    ? "PERMIT2_LOCKDOWN"
    : "ERC20_REVOKE_APPROVE_0";
  const cmCalldata = isEip3009
    ? null
    : isSigTransfer
    ? buildPermit2InvalidateNonceHex(nonceVal)
    : isPermit2
    ? buildPermit2LockdownBatchHex(tokens, spender)
    : buildRevokeHex(spender);

  return {
    protocol: "EIP712_TYPED_DATA",
    selector: isSigTransfer
      ? isBatch
        ? "Permit2::PermitBatchTransferFrom"
        : "Permit2::PermitTransferFrom"
      : isPermit2
      ? isBatch
        ? "Permit2::PermitBatch"
        : "Permit2::PermitSingle"
      : `${domainName}::${primary}`,
    method: isEip3009
      ? "EIP3009_GASLESS_TRANSFER"
      : isPermit2
      ? "PERMIT2_GASLESS_APPROVAL"
      : "EIP2612_GASLESS_PERMIT",
    spender_or_target: spender,
    raw_amount_hex: amtStr || (allowedBool ? "MAX_BOOL_ALLOWED" : null),
    is_unlimited_approval: unlimited,
    is_gasless_permit: true,
    deadline_unbounded: unboundedDl,
    risk_summary: `Decoded gasless EIP-712 ${primary} (domain=${domainName}, spender=${spender || "unknown"}, unlimited=${unlimited})`,
    countermeasure_kind: cmKind,
    countermeasure_calldata: cmCalldata,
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
  if (ext.toLowerCase().startsWith("ext_")) return `Spoofed wallet extension ${ext}`;
  return null;
}

function handleSandboxEvaluate(body: LiveSandboxRequestPayload, dryRun = false): Response {
  const uid = (body.user_id || "sandbox_01").trim();
  const acct = demoAccounts.find((a) => a.user_id === uid);
  if (!acct) {
    return jsonResp({ error: `Unknown sandbox account '${uid}'` }, 400);
  }

  const channel = body.channel || "transaction";
  const ip = (body.ip_address || `${acct.baseline_ip_prefix}.10`).trim();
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
    const isLockApproval =
      (action || "").toUpperCase().includes("APPROVE") ||
      (action || "").toUpperCase().includes("PERMIT");
    const revoke = decodedIntent
      ? decodedIntent.countermeasure_calldata
      : isLockApproval
      ? buildRevokeHex(dest)
      : null;
    const ev: LiveSandboxEvent = {
      eval_id: `${dryRun ? "dry" : "live"}_${Math.random().toString(16).slice(2, 12)}`,
      seq_no: dryRun ? 0 : demoEvents.length + 1,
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
      siem_payload: {
        event: "aegis_meko.ato_interception",
        severity: "CRITICAL",
        account_id: acct.user_id,
        risk_score: 100,
        actions_recommended: revoke
          ? ["REVOKE_ACTIVE_SESSIONS", "PAUSE_WITHDRAWAL_WHITELIST_24H", describeCountermeasureCalldata(revoke).actionTag]
          : ["REVOKE_ACTIVE_SESSIONS", "PAUSE_WITHDRAWAL_WHITELIST_24H"],
        erc20_revoke_calldata: revoke,
      },
      latency_ms: 14,
      tokens_used: 18,
      created_at: new Date().toISOString(),
    };
    if (!dryRun) {
      demoEvents = [ev, ...demoEvents.slice(0, 49)];
    }
    return jsonResp({ evaluation: ev });
  }

  let score = 0;
  let suspicious = false;
  const reasons: string[] = [];
  const geoChanged = geoCountry.toUpperCase() !== acct.home_country.toUpperCase();
  const upperActionTag = (action || "").toUpperCase();
  const hardMalicious =
    Boolean(crxFinding) ||
    Boolean(decodedIntent?.is_unlimited_approval) ||
    ua.includes("headless") ||
    ua.includes("playwright") ||
    ua.includes("puppeteer") ||
    ua.includes("selenium") ||
    (failed >= 5 && isTor) ||
    upperActionTag.includes("MAX_UINT256") ||
    upperActionTag.includes("DRAINER") ||
    upperActionTag.includes("PERMIT2") ||
    upperActionTag.includes("BRIDGE_EXIT");

  if (channel === "login") {
    if (failed >= 3) { score += 20; suspicious = true; reasons.push(`${failed} failed credential attempts in 15m`); }
    if (isTor) { score += 20; suspicious = true; reasons.push("Tor/VPN exit ASN login"); }
    if (geoChanged && !passkeyOk) { score += 15; suspicious = true; reasons.push(`Geo jump ${acct.home_country} -> ${geoCountry}`); }
    else if (geoChanged && passkeyOk) { score += 10; suspicious = true; reasons.push(`Travel geo ${geoCity} (passkey verified)`); }
    if (body.event_type === "api_key_creation_anomaly") {
      score += 22;
      suspicious = true;
      reasons.push("Withdraw-scoped API key created");
    }
    score = Math.min(score, 58);
  } else if (channel === "device") {
    if (crxFinding) { score += 26; suspicious = true; reasons.push(crxFinding); }
    if (ua.includes("headless") || ua.includes("playwright") || ua.includes("puppeteer") || ua.includes("selenium")) {
      score += 16;
      suspicious = true;
      reasons.push("Headless browser automation signature");
    }
    if (dev !== acct.baseline_device_hash) {
      suspicious = true;
      if (passkeyOk) {
        score += 10;
        reasons.push("New hardware device (key attested)");
      } else {
        score += 14;
        reasons.push(`Unrecognized device ${dev}`);
      }
    }
    if (decodedIntent?.is_unlimited_approval) { score += 12; suspicious = true; reasons.push(decodedIntent.risk_summary); }
    score = Math.min(score, 56);
  } else if (channel === "support") {
    const supAct = (body.support_action || "").toUpperCase();
    const ticket = (body.support_ticket_text || "").toLowerCase();
    let downgradeFlagged = false;
    if (
      supAct.includes("2FA") ||
      supAct.includes("MFA") ||
      supAct.includes("WHITELIST") ||
      supAct.includes("RECOVERY") ||
      supAct.includes("OTP") ||
      supAct.includes("PASSKEY")
    ) {
      score += 34;
      suspicious = true;
      downgradeFlagged = true;
      reasons.push(`Security downgrade requested (${body.support_action})`);
    }
    const urgent =
      /urgent|immediately|bypass|skip cooldown|emergency/.test(ticket);
    const authTarget =
      /2fa|authenticator|whitelist|passkey|lost phone/.test(ticket);
    if (urgent && authTarget) {
      score += downgradeFlagged ? 8 : 34;
      suspicious = true;
      reasons.push("Social-engineering urgency detected in support transcript");
    }
    if (isTor) {
      score += 12;
      suspicious = true;
      reasons.push("Support ticket from Tor/VPN");
    }
    score = Math.min(score, 48);
  } else if (channel === "transaction") {
    const whitelisted = Boolean(dest && acct.whitelisted_addresses.some((w) => w.toLowerCase() === dest.toLowerCase()));
    const invalidAmt = txUsd !== null && (!Number.isFinite(txUsd) || txUsd < 0);
    const amt = !invalidAmt && txUsd !== null ? txUsd : 0;
    const pctBal = acct.account_balance_usd > 0 ? amt / acct.account_balance_usd : 0;
    const avgSpike = acct.avg_tx_usd > 0 && amt >= acct.avg_tx_usd * 6;
    const highAbsWithoutBal = acct.account_balance_usd === 0 && amt >= 5000;
    const upperAct = upperActionTag;

    if (invalidAmt) {
      suspicious = true;
      score += 40;
      reasons.push("Malformed non-finite or negative transaction amount");
    }

    if (!whitelisted) {
      suspicious = true;
      if (upperAct.includes("PROBE") || (amt > 0 && amt <= 5)) {
        score += 26;
        reasons.push(`Micro dust probe ($${amt.toFixed(2)}) to unverified address`);
      }
      if (decodedIntent) {
        const hasNonzeroTokenAmt = Boolean(
          decodedIntent.raw_amount_hex && amountStrIsPositive(decodedIntent.raw_amount_hex)
        );
        if (decodedIntent.is_unlimited_approval) {
          score += decodedIntent.is_gasless_permit ? 86 : 82;
          reasons.push(decodedIntent.risk_summary);
        } else if (
          upperAct === "BRIDGE_EXIT_TRANSFER" ||
          pctBal >= 0.6 ||
          highAbsWithoutBal ||
          (avgSpike && amt >= 10000)
        ) {
          score += 80;
          reasons.push(`${decodedIntent.risk_summary} ($${amt.toFixed(2)} to unverified recipient)`);
        } else if (pctBal >= 0.15 || avgSpike || amt >= 1000) {
          score += 24;
          reasons.push(`${decodedIntent.risk_summary} ($${amt.toFixed(2)} unwhitelisted transfer)`);
        } else if (
          decodedIntent.is_gasless_permit &&
          (hasNonzeroTokenAmt || decodedIntent.method === "SEAPORT_ORDER_SIGNATURE")
        ) {
          score += decodedIntent.deadline_unbounded ? 42 : 36;
          reasons.push(`${decodedIntent.risk_summary} (unwhitelisted gasless authorization)`);
        } else if (
          hasNonzeroTokenAmt &&
          (decodedIntent.method === "ERC20_APPROVE" ||
            decodedIntent.method === "ERC20_INCREASE_ALLOWANCE")
        ) {
          score += 26;
          reasons.push(`${decodedIntent.risk_summary} to unwhitelisted spender`);
        } else if (
          amt > 5 ||
          (hasNonzeroTokenAmt &&
            (decodedIntent.method === "ERC20_TRANSFER" ||
              decodedIntent.method === "ERC20_TRANSFER_FROM"))
        ) {
          score += 18;
          reasons.push(`${decodedIntent.risk_summary} to unwhitelisted address`);
        }
      } else if (upperAct === "ERC20_APPROVE_MAX_UINT256" || upperAct === "PERMIT2_GASLESS_APPROVAL") {
        score += 82;
        reasons.push("Unlimited ERC-20 MAX_UINT256 approve to unverified spender");
      } else if (
        upperAct === "BRIDGE_EXIT_TRANSFER" ||
        pctBal >= 0.6 ||
        highAbsWithoutBal ||
        (avgSpike && amt >= 10000)
      ) {
        score += 80;
        reasons.push(`High-value exit ($${amt.toFixed(2)}) to unverified address`);
      } else if (pctBal >= 0.15 || avgSpike || amt >= 1000) {
        score += 24;
        reasons.push(`Unwhitelisted value transfer ($${amt.toFixed(2)}) above baseline`);
      } else if (amt > 5) {
        score += 18;
        reasons.push(`Transfer ($${amt.toFixed(2)}) to unwhitelisted destination`);
      }
      if (isTor) {
        score += 10;
        reasons.push("Transaction initiated over Tor/VPN");
      }
    } else if (geoChanged || dev !== acct.baseline_device_hash) {
      suspicious = true;
      score += 8;
      reasons.push("Whitelisted transfer from new geo/device");
    }
  }

  const priorEventSignals = demoEvents.filter((e) => e.user_id === acct.user_id && e.channel !== channel && e.signal_saved);
  const matchingHitlSignals = demoHitlSignals.filter(
    (s) => (s.user_id === acct.user_id || s.user_id === "global") && s.channel !== channel
  );
  const priorChannels = Array.from(
    new Set([
      ...priorEventSignals.map((e) => e.channel),
      ...matchingHitlSignals.map((s) => s.channel),
    ])
  );
  const retrievals: RetrievalItem[] = [
    ...priorEventSignals.slice(0, 3).map((p) => ({
      source_datapack: "web3-risk-signals",
      retrieval_type: "collective_memory",
      snippet: `RISK SIGNAL user=${p.user_id} channel=${p.channel} ip=${p.ip_address} :: ${p.reason}`,
      score: 0.96,
    })),
    ...matchingHitlSignals.slice(0, 2).map((s) => ({
      source_datapack: "web3-risk-signals",
      retrieval_type: "collective_memory",
      snippet: `RISK SIGNAL [HITL-ANALYST-VERIFIED] user=${s.user_id} channel=${s.channel} :: ${s.note}`,
      score: 0.99,
    })),
  ];

  const distinctSubnetUsers = new Set([...demoEvents.filter((e) => subnetOf(e.ip_address) === subnet).map((e) => e.user_id), acct.user_id]).size;
  const crxLower = (body.crx_sha256 || "").trim().toLowerCase();
  const distinctExtUsers =
    crxFinding && crxLower
      ? new Set([
          ...demoEvents
            .filter((e) => e.reason.toLowerCase().includes(crxLower))
            .map((e) => e.user_id),
          acct.user_id,
        ]).size
      : ext.toLowerCase().startsWith("ext_")
      ? new Set([
          ...demoEvents.filter((e) => e.wallet_extension.toLowerCase() === ext.toLowerCase()).map((e) => e.user_id),
          acct.user_id,
        ]).size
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

  const asn = (body.asn || "").trim();
  const patternKey = (body.crx_sha256 || ext).toLowerCase();
  const hitlTexts = demoHitlRules.map(
    (r) => `CONFIRMED ATTACKER PATTERN [HITL-ANALYST-VERIFIED]: ${r}`
  );
  const allPatternTexts = [...SEEDED_PATTERNS_CLIENT, ...hitlTexts];
  const iocMatchTxt = allPatternTexts.find((txt) => {
    const isHitl = txt.includes("[HITL-ANALYST-VERIFIED]");
    return (
      (asn && matchesTokenIgnoreCase(txt, asn)) ||
      (dev && matchesTokenIgnoreCase(txt, dev)) ||
      (crxLower && crxFinding && txt.toLowerCase().includes(crxLower)) ||
      (ext.toLowerCase().startsWith("ext_") && matchesTokenIgnoreCase(txt, ext)) ||
      ((isTor || isHitl) && matchesSubnetToken(txt, subnet)) ||
      (isHitl && ip && matchesTokenIgnoreCase(txt, ip)) ||
      (dest && matchesTokenIgnoreCase(txt, dest))
    );
  });
  const autoPromotedHit =
    demoPromotedExts.has(patternKey) ||
    demoPromotedExts.has(ext.toLowerCase()) ||
    demoPromotedSubnets.has(subnet);
  const patternHit = Boolean(iocMatchTxt) || autoPromotedHit;
  if (patternHit && suspicious) {
    score += 48;
    if (autoPromotedHit) {
      reasons.push("Self-learning hit: matched newly auto-promoted fraud-ring signature in web3-confirmed-patterns");
      retrievals.push({
        source_datapack: "web3-confirmed-patterns",
        retrieval_type: "auto_promoted_memory",
        snippet: `CONFIRMED ATTACKER PATTERN [AUTO-LEARNED]: Subnet ${formatSubnetCidr(subnet)} with extension ${ext}`,
        score: 1.0,
      });
    } else if (iocMatchTxt) {
      reasons.push("Matched confirmed attacker pattern in web3-confirmed-patterns");
      retrievals.push({
        source_datapack: "web3-confirmed-patterns",
        retrieval_type: iocMatchTxt.includes("[HITL-ANALYST-VERIFIED]")
          ? "hitl_analyst_rule"
          : "hybrid_kb_pattern",
        snippet: iocMatchTxt,
        score: 0.99,
      });
    }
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

  if (!dryRun) {
    if (decision === "BLOCK") acct.account_status = "BLOCKED";
    else if (decision === "STEP_UP" && acct.account_status === "NORMAL") acct.account_status = "STEP_UP";
    else if (passkeyOk) acct.account_status = "NORMAL";
  }

  let autoPromoted = false;
  if (!dryRun && decision === "BLOCK" && Boolean(crxFinding) && !demoPromotedExts.has(patternKey)) {
    demoPromotedExts.add(patternKey);
    if (ext.toLowerCase().startsWith("ext_")) demoPromotedExts.add(ext.toLowerCase());
    if (subnet !== subnetOf(acct.baseline_ip_prefix) && subnet !== "invalid-ip" && subnet !== "ipv6-local") {
      demoPromotedSubnets.add(subnet);
    }
    autoPromoted = true;
    reasons.push("Self-learning: auto-promoted live IOC to web3-confirmed-patterns");
  }

  if (reasons.length === 0) reasons.push("Clean baseline activity (Tier 1 Fast Gate)");

  const isApprovalAction =
    (action || "").toUpperCase().includes("APPROVE") ||
    (action || "").toUpperCase().includes("APPROVAL") ||
    (action || "").toUpperCase().includes("PERMIT");
  const revokeCalldata =
    decision === "BLOCK" ||
    (decision !== "ALLOW" && (Boolean(decodedIntent?.countermeasure_calldata) || isApprovalAction))
      ? decodedIntent
        ? decodedIntent.countermeasure_calldata
        : isApprovalAction
        ? buildRevokeHex(dest)
        : null
      : null;

  const ev: LiveSandboxEvent = {
    eval_id: `${dryRun ? "dry" : "live"}_${Math.random().toString(16).slice(2, 12)}`,
    seq_no: dryRun ? 0 : demoEvents.length + 1,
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
    signal_saved: !dryRun && finalScore >= 18,
    auto_promoted: autoPromoted,
    meko_retrievals: retrievals,
    postgres_context: {
      user_account_status: acct.account_status,
      recent_user_events_window: priorEventSignals.length + 1,
      subnet_distinct_users: distinctSubnetUsers,
      extension_distinct_users: distinctExtUsers,
      tx_vs_baseline_ratio:
        txUsd !== null && Number.isFinite(txUsd) && txUsd >= 0 && acct.avg_tx_usd > 0
          ? Math.round((txUsd / acct.avg_tx_usd) * 100) / 100
          : null,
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
              ? [
                  "REVOKE_ACTIVE_SESSIONS",
                  "PAUSE_WITHDRAWAL_WHITELIST_24H",
                  describeCountermeasureCalldata(revokeCalldata).actionTag,
                ]
              : ["REVOKE_ACTIVE_SESSIONS", "PAUSE_WITHDRAWAL_WHITELIST_24H"],
            erc20_revoke_calldata: revokeCalldata,
            summary: reasons.join(" | "),
          },
    latency_ms: dryRun ? 8 : 42,
    tokens_used: finalScore >= 18 ? 160 : 20,
    created_at: new Date().toISOString(),
  };

  if (!dryRun) {
    demoEvents = [ev, ...demoEvents.slice(0, 49)];
  }
  return jsonResp({ evaluation: ev });
}

async function handleAssistantChat(body: {
  message?: string;
  focus_decision_id?: string | null;
  focus_case_id?: string | null;
  focus_user_id?: string | null;
  provider?: string | null;
}): Promise<Response> {
  const q = (body.message || "").trim();
  if (!q) return jsonResp({ error: "Message must not be empty" }, 400);

  const [ov, casesData, tracesMap] = await Promise.all([
    loadSnapshotJson<OverviewResponse>("overview.json"),
    loadSnapshotJson<{ cases: AttackCaseComparison[] }>("cases.json"),
    loadSnapshotJson<Record<string, TraceDetail>>("traces.json"),
  ]);

  const isCaseRange = /\bATO-[A-Z0-9-]+\.\.[A-Z0-9]+\b/i.test(q);
  const msgCase = isCaseRange
    ? null
    : q.match(/\bATO-[A-Z0-9-]+\b/i)?.[0]?.toUpperCase() || null;
  const msgUser = q.match(/\b(?:usr|sandbox)_\d+\b/i)?.[0]?.toLowerCase() || null;
  const msgDec = q.match(/\bdec_[0-9a-f]+\b/i)?.[0]?.toLowerCase() || null;
  const msgHandle = q.match(/\b[a-z0-9_]+\.eth\b/i)?.[0]?.toLowerCase() || null;
  const hasMsgEntity = Boolean(msgCase || msgUser || msgDec || msgHandle);

  const effCaseId = hasMsgEntity ? msgCase : body.focus_case_id || null;
  const effDecId = hasMsgEntity ? msgDec : body.focus_decision_id || null;
  let effUserId = hasMsgEntity ? msgUser : body.focus_user_id || null;

  if (!effUserId && msgHandle) {
    const byHandle = casesData.cases.find(
      (c) => c.victim_handle.toLowerCase() === msgHandle
    );
    if (byHandle) {
      effUserId = byHandle.victim_user_id;
    } else {
      const sbAcct = demoAccounts.find(
        (a) => a.handle.toLowerCase() === msgHandle
      );
      if (sbAcct) effUserId = sbAcct.user_id;
    }
  }
  if (!effUserId && effCaseId) {
    const byCase = casesData.cases.find(
      (c) => c.attack_case_id.toUpperCase() === effCaseId.toUpperCase()
    );
    if (byCase) effUserId = byCase.victim_user_id;
  }

  const allTraces = Object.values(tracesMap);
  const qLower = q.toLowerCase();
  const preferRingTrace =
    !hasMsgEntity &&
    (isCaseRange ||
      qLower.includes("self-learning") ||
      qLower.includes("ring") ||
      qLower.includes("memory_promote") ||
      qLower.includes("herd immunity"));
  const targetTrace =
    (preferRingTrace
      ? allTraces.find(
          (t) =>
            t.decision.decision === "BLOCK" &&
            (t.decision.reason.toLowerCase().includes("self-learning") ||
              t.decision.reason.toLowerCase().includes("auto-promoted"))
        )
      : null) ||
    (effDecId && tracesMap[effDecId]) ||
    allTraces.find(
      (t) =>
        effUserId &&
        t.decision.user_id === effUserId &&
        t.decision.decision === "BLOCK"
    ) ||
    allTraces.find((t) => effUserId && t.decision.user_id === effUserId) ||
    allTraces.find(
      (t) =>
        t.decision.decision === "BLOCK" &&
        (t.decision.reason.toLowerCase().includes("self-learning") ||
          t.decision.reason.toLowerCase().includes("auto-promoted"))
    ) ||
    allTraces[0];

  const focusedCase = casesData.cases.find(
    (c) =>
      (effCaseId &&
        c.attack_case_id.toUpperCase() === effCaseId.toUpperCase()) ||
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
  const sbFocusedAcct = effUserId?.startsWith("sandbox_")
    ? demoAccounts.find((a) => a.user_id === effUserId) || null
    : null;
  const sbFocusedEvents = sbFocusedAcct
    ? demoEvents.filter((e) => e.user_id === sbFocusedAcct.user_id).slice(0, 4)
    : [];

  const lines = [
    "### AEGIS-MEKO Interactive Security Briefing",
  ];

  const wantsSelfLearning =
    !hasMsgEntity &&
    (isCaseRange ||
      qLower.includes("self-learning") ||
      qLower.includes("ring") ||
      qLower.includes("memory_promote") ||
      qLower.includes("herd immunity"));
  const wantsFalsePositive =
    !hasMsgEntity &&
    (qLower.includes("false positive") ||
      qLower.includes("passkey") ||
      qLower.includes("travel") ||
      qLower.includes("hardware") ||
      qLower.includes("fp-cleared"));
  const wantsFirewall =
    !hasMsgEntity &&
    (qLower.includes("permit2") ||
      qLower.includes("seaport") ||
      qLower.includes("3009") ||
      qLower.includes("rpc") ||
      qLower.includes("firewall") ||
      qLower.includes("calldata"));
  const wantsBenchmarkOverview =
    !hasMsgEntity &&
    !body.focus_case_id &&
    (qLower.includes("without meko") ||
      qLower.includes("quantitative difference") ||
      qLower.includes("194,421") ||
      qLower.includes("lead time"));
  const matchedGeneralTopic =
    wantsSelfLearning || wantsFalsePositive || wantsFirewall || wantsBenchmarkOverview;

  if (sbFocusedAcct) {
    lines.push(
      `- **Live Sandbox Account**: \`${sbFocusedAcct.user_id}\` (\`${sbFocusedAcct.handle}\`, Home: ${sbFocusedAcct.home_city}, ${sbFocusedAcct.home_country}, Balance: **$${sbFocusedAcct.account_balance_usd.toLocaleString()}**) — Current Ledger Status: **${sbFocusedAcct.account_status}**.`
    );
    if (sbFocusedEvents.length > 0) {
      for (const sev of sbFocusedEvents) {
        lines.push(
          `- **Sandbox Evaluation (\`${sev.eval_id}\`)**: \`${sev.agent_name}\` -> **${sev.decision} (${sev.risk_score}/100)** — ${sev.reason}`
        );
      }
    } else {
      lines.push(
        "- **Sandbox Activity**: Clean baseline state (no anomalous probes recorded in this session yet)."
      );
    }
  } else if (matchedGeneralTopic) {
    if (wantsSelfLearning) {
      lines.push(
        "- **Patient Zero (`ATO-RING-01`)**: `device_agent` flags tampered `Rabby/0.92.98` CRX SHA-256 digest (`Step 1 -> STEP_UP`), and `login_agent` correlates the Meko signal with `api_key_creation_anomaly` -> **`BLOCK` at Step 2/4** (`$23,998` saved)."
      );
      lines.push(
        "- **Runtime Auto-Promotion & Step-1 Herd Immunity**: `threat_intel_agent` promotes the novel CRX + `/24` subnet signature to `web3-confirmed-patterns` via `memory_promote` (with zero-sleep write-through caching), allowing `device_agent` + Postgres velocity SQL to block **`ATO-RING-02..04` immediately on Step 1/4**."
      );
    }
    if (wantsFalsePositive) {
      lines.push(
        "- **Zero False Positives (`0 / 1,948` Benign Events)**: Overseas WebAuthn Passkey travel logins (`score 10 < 32`) and hardware-key-attested device upgrades (`score 10 < 32`) exit below the `STEP_UP` (32) and `BLOCK` (75) thresholds without polluting `web3-risk-signals`."
      );
      lines.push(
        "- **Anti-Poisoning Memory Governance**: `[FP-CLEARED]` and `[PASSKEY-VERIFIED]` clearances are prefix-anchored, scoped to `(run_id, user_id, device_hash | ip_subnet)`, and strictly bypassed whenever a hard malicious IOC (`crx_sha256` mismatch, `ext_*` clone, headless UA, or `MAX_UINT256`/`Permit2` drainer) is detected."
      );
    }
    if (wantsFirewall) {
      lines.push(
        "- **EIP-1193 Pre-Sign RPC Firewall (`POST /api/web3/intercept`)**: Decodes 7 EVM ABI selectors (`approve`, `increaseAllowance`, DAI/EIP-2612 `permit`, `setApprovalForAll`, `transfer`, `transferFrom`) and gasless EIP-712 payloads (`Permit2` Allowance & 256-bit SignatureTransfer/Witness, `Seaport` zero-consideration/redirect/Dutch-zero, and `EIP-3009` `TransferWithAuthorization`)."
      );
      lines.push(
        "- **Synthesized On-Chain Countermeasures**: Automatically outputs ready-to-broadcast `approve(spender, 0)` (`0x095ea7b3...`), `setApprovalForAll(false)` (`0xa22cb465...`), `Permit2.lockdown` (`0xcc53287f...`), or `Permit2.invalidateUnorderedNonces` (`0x3ff9dcb1...`) hex calldata alongside SIEM freeze webhooks."
      );
    }
    if (wantsBenchmarkOverview) {
      lines.push(
        "- **Attack Vector Breakdown (`12 / 12` Prevented)**: Slow-Burn cross-channel ATOs (`ATO-SLOW-01..04`) blocked at **Step 2/5 (`+3` steps early)**; Known Drainer repeats (`ATO-REPEAT-01..04`) blocked at **Step 1/4 (`+3` steps early)** via `PAT-DRAINER-01`; Novel Fraud Ring (`ATO-RING-01..04`) stopped via runtime `memory_promote` (**`53,421` vs `138,880` LLM tokens**, **`6,379,400+` Meko Cloud tokens saved**)."
      );
    }
  } else {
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
  }
  if (w && wo) {
    lines.push(
      `- **Benchmark Impact**: Without Meko caught **${wo.caught_before_takeover}/${wo.total_attacks}** before drain vs. **${w.caught_before_takeover}/${w.total_attacks} (100%)** with Meko (**+${w.avg_steps_early.toFixed(2)} steps early**, **${w.false_positives} false positives**, **2.60x lower LLM tokens**, **$194,421 protected**).`
    );
  }
  if (demoHitlRules.length > 0 || demoHitlSignals.length > 0) {
    lines.push(
      `- **Session HITL Rules Promoted**: ${demoHitlRules.length + demoHitlSignals.length} analyst insight(s) active in shared memory.`
    );
  }

  const resp: AssistantChatResponse = {
    answer: lines.join("\n"),
    meko_conversation_id: targetTrace?.decision.meko_conversation_id || "gh_pages_showcase_trace",
    meko_message_id: targetTrace?.decision.meko_message_id || null,
    focused_entity: sbFocusedAcct
      ? `${sbFocusedAcct.user_id} · ${sbFocusedAcct.handle} (status=${sbFocusedAcct.account_status})`
      : matchedGeneralTopic
      ? wantsSelfLearning && !wantsFalsePositive && !wantsFirewall
        ? "ATO-RING-01..04 · Self-Learning Herd Immunity"
        : wantsFirewall && !wantsSelfLearning && !wantsFalsePositive
        ? "EIP-1193 Pre-Sign JSON-RPC Firewall"
        : "Full Benchmark & Dual-Datapack Mesh"
      : focusedCase
      ? `${focusedCase.attack_case_id} · ${focusedCase.victim_handle}`
      : targetTrace
      ? `${targetTrace.decision.decision_id} · ${targetTrace.decision.decision}`
      : "Full Benchmark Overview",
    sources,
    postgres_facts: {},
    provider:
      (body.provider && body.provider.trim()) ||
      demoLlmOverride?.active_provider ||
      ov.llm_provider ||
      "anthropic",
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

function hasSuppliedAdminHeader(init?: RequestInit): boolean {
  if (!init?.headers) return false;
  if (init.headers instanceof Headers) {
    return Boolean(init.headers.get("X-Admin-Key") || init.headers.get("x-admin-key"));
  }
  if (Array.isArray(init.headers)) {
    return init.headers.some(([k, v]) => k.toLowerCase() === "x-admin-key" && Boolean(v));
  }
  const rec = init.headers as Record<string, string>;
  return Boolean(rec["X-Admin-Key"] || rec["x-admin-key"]);
}

export async function apiFetch(
  apiBase: string,
  pathWithQuery: string,
  init?: RequestInit
): Promise<Response> {
  const [rawPath, queryStr = ""] = pathWithQuery.split("?");
  const isSandboxRoute =
    rawPath.startsWith("/api/live/") || rawPath === "/api/web3/intercept";
  const hasAdminKey = hasSuppliedAdminHeader(init) || Boolean(getStoredAdminKey());
  if (hasAdminKey && localSandboxFallbackActive) {
    localSandboxFallbackActive = false;
  }

  if (localSandboxFallbackActive && !hasAdminKey && isSandboxRoute) {
    // Keep GET /api/live/state and mutations unified on the local sandbox simulator
    // once the live server returned 401 for anonymous visitors without ADMIN_API_KEY.
  } else if (!IS_STATIC_DEMO) {
    resolvedTransport = "live";
    const res = await fetch(`${apiBase}${pathWithQuery}`, init);
    if (res.status === 401 && isSandboxRoute && !hasSuppliedAdminHeader(init)) {
      localSandboxFallbackActive = true;
    } else {
      return res;
    }
  } else if (await probeLiveCloudBackend(apiBase)) {
    try {
      const res = await fetch(`${apiBase}${pathWithQuery}`, init);
      if (res.status >= 502 && res.status <= 504) {
        markLiveBackendOffline();
      } else if (res.status === 401 && isSandboxRoute && !hasSuppliedAdminHeader(init)) {
        localSandboxFallbackActive = true;
      } else {
        return res;
      }
    } catch {
      markLiveBackendOffline();
    }
  }

  const method = (init?.method || "GET").toUpperCase();
  const params = new URLSearchParams(queryStr);
  let bodyObj: Record<string, unknown> = {};
  if (typeof init?.body === "string" && init.body.trim().startsWith("{")) {
    try {
      const parsed = parseJsonPreservingLargeInts(init.body);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        bodyObj = parsed;
      }
    } catch {
      return jsonResp({ error: "Malformed JSON request body" }, 400);
    }
  }

  if (rawPath === "/api/overview") {
    const rawOv = await loadSnapshotJson<OverviewResponse>("overview.json");
    const ov: OverviewResponse = demoLlmOverride
      ? {
          ...rawOv,
          llm_provider: demoLlmOverride.active_provider,
          llm_model: demoLlmOverride.active_model,
          llm_enabled: demoLlmOverride.llm_enabled,
        }
      : rawOv;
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
    const normProv = normalizeProviderClient(String(bodyObj.provider || ""));
    if (!normProv) {
      return jsonResp(
        { error: "Unsupported provider. Choose anthropic, opencode, openai, gemini, or heuristic." },
        400
      );
    }
    if (typeof bodyObj.model === "string" && bodyObj.model.trim()) {
      const m = bodyObj.model.trim();
      if (m.length > 128 || m.includes("..") || m.startsWith("/") || m.endsWith("/") || !/^[a-zA-Z0-9\-_.:/]+$/.test(m)) {
        return jsonResp({ error: "Invalid model identifier format" }, 400);
      }
    }
    if (typeof bodyObj.base_url === "string" && bodyObj.base_url.trim() && normProv !== "heuristic") {
      const u = bodyObj.base_url.trim();
      if (!/^https?:\/\//i.test(u) || /169\.254\.|metadata\.google|@|\\/.test(u)) {
        return jsonResp({ error: "Invalid or disallowed Base URL" }, 400);
      }
    }
    if (!demoLlmOverride) {
      demoLlmOverride = await loadSnapshotJson<PublicLlmStatus>("llm_config.json");
    }
    const provInfo = demoLlmOverride.providers.find((p) => p.id === normProv);
    const mdl =
      (typeof bodyObj.model === "string" && bodyObj.model.trim()) ||
      provInfo?.default_model ||
      demoLlmOverride.active_model;
    demoLlmOverride = {
      ...demoLlmOverride,
      active_provider: normProv,
      active_model: mdl,
      llm_enabled: normProv !== "heuristic",
      providers: demoLlmOverride.providers.map((p) =>
        p.id === normProv ? { ...p, default_model: mdl } : p
      ),
    };
    return jsonResp(demoLlmOverride);
  }
  if (rawPath === "/api/llm/test") {
    const rawProv = bodyObj.provider ? String(bodyObj.provider) : demoLlmOverride?.active_provider || "anthropic";
    const prov = normalizeProviderClient(rawProv);
    if (!prov) {
      return jsonResp({ ok: false, error: "Unsupported provider" }, 400);
    }
    if (typeof bodyObj.model === "string" && bodyObj.model.trim()) {
      const m = bodyObj.model.trim();
      if (m.length > 128 || m.includes("..") || m.startsWith("/") || m.endsWith("/") || !/^[a-zA-Z0-9\-_.:/]+$/.test(m)) {
        return jsonResp({ ok: false, provider: prov, error: "Invalid model identifier format" }, 400);
      }
    }
    if (typeof bodyObj.base_url === "string" && bodyObj.base_url.trim() && prov !== "heuristic") {
      const u = bodyObj.base_url.trim();
      if (!/^https?:\/\//i.test(u) || /169\.254\.|metadata\.google|@|\\/.test(u)) {
        return jsonResp({ ok: false, provider: prov, error: "Invalid or disallowed Base URL" }, 400);
      }
    }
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
    if (map[decId]) {
      return jsonResp(map[decId]);
    }
    for (const parent of Object.values(map)) {
      const step = parent.user_timeline?.find((s) => s.decision_id === decId);
      if (step) {
        const synthesized: TraceDetail = {
          decision: step,
          event:
            parent.event && parent.event.event_id === step.event_id
              ? parent.event
              : null,
          user: parent.user,
          user_timeline: parent.user_timeline,
          meko_live_decision_trace: null,
          revoke_calldata: step.decision === "BLOCK" ? parent.revoke_calldata : null,
          siem_payload:
            step.decision === "BLOCK"
              ? {
                  event: "aegis_meko.ato_interception",
                  severity: "CRITICAL",
                  account_id: step.user_id,
                  blocking_agent: step.agent_name,
                  risk_score: step.risk_score,
                  summary: step.reason,
                }
              : null,
        };
        return jsonResp(synthesized);
      }
    }
    const decBundle = await loadSnapshotJson<{ decisions: AgentDecision[] }>(
      "decisions.json"
    );
    const fallbackDec = decBundle.decisions?.find((d) => d.decision_id === decId);
    if (fallbackDec) {
      return jsonResp({
        decision: fallbackDec,
        event: null,
        user: null,
        user_timeline: decBundle.decisions.filter(
          (d) => d.user_id === fallbackDec.user_id
        ),
        meko_live_decision_trace: null,
        revoke_calldata: null,
        siem_payload: null,
      });
    }
    return jsonResp({ error: "Decision not found" }, 404);
  }
  if (rawPath === "/api/export") {
    const fmt = normalizeExportFormatClient(params.get("format"));
    if (!fmt) {
      return jsonResp(
        { error: "Unsupported export format. Use csv, json, xml, txt, or pdf." },
        400
      );
    }
    const scope = normalizeExportScopeClient(params.get("scope"));
    if (!scope) {
      return jsonResp(
        { error: "Unsupported export scope. Use full, cases, or decisions." },
        400
      );
    }
    return fetch(`${BASE_PATH}/demo-snapshot/exports/aegis_meko_${scope}.${fmt}`);
  }
  if (rawPath === "/api/artifacts/export") {
    const fmt = normalizeExportFormatClient(
      bodyObj.format !== undefined ? String(bodyObj.format) : "json"
    );
    if (!fmt) {
      return jsonResp(
        { error: "Unsupported export format. Use csv, json, xml, txt, or pdf." },
        400
      );
    }
    const scope = normalizeExportScopeClient(
      bodyObj.scope !== undefined ? String(bodyObj.scope) : "full"
    );
    if (!scope) {
      return jsonResp(
        { error: "Unsupported export scope. Use full, cases, or decisions." },
        400
      );
    }
    return jsonResp({
      filename: `web3_ato_audit_report.${fmt}`,
      format: fmt,
      artifact: { status: "showcase_simulated_upload", datapack: "web3-confirmed-patterns" },
    });
  }
  if (rawPath === "/api/assistant/chat") {
    return handleAssistantChat(
      bodyObj as {
        message?: string;
        focus_decision_id?: string | null;
        focus_case_id?: string | null;
        focus_user_id?: string | null;
        provider?: string | null;
      }
    );
  }
  if (rawPath === "/api/assistant/memorize") {
    const note = String(bodyObj.note || "").trim();
    if (note.length < 5) return jsonResp({ error: "Analyst note too short" }, 400);
    const useSignals =
      String(bodyObj.target_datapack || "").trim().toLowerCase() === "signals";
    if (useSignals) {
      const focusStr = String(bodyObj.focus_entity || "");
      const matchedUid =
        focusStr.match(/\b(?:usr|sandbox)_\d+\b/i)?.[0]?.toLowerCase() || "global";
      demoHitlSignals.push({ user_id: matchedUid, channel: "support", note });
      return jsonResp({
        saved: true,
        datapack: "web3-risk-signals",
        promoted_to_shared: true,
        memory_ids: [`hitl_sig_${demoHitlSignals.length}`],
        meko_conversation_id: "gh_pages_hitl_conv",
      });
    }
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
    const rpcId = "id" in bodyObj ? bodyObj.id : null;
    if (typeof bodyObj.method !== "string" || !bodyObj.method.trim()) {
      return jsonResp(
        { jsonrpc: "2.0", id: rpcId, error: { code: -32600, message: "Missing string 'method' field" } },
        400
      );
    }
    const methodName = bodyObj.method.trim();
    if (!Array.isArray(bodyObj.params) && bodyObj.params !== undefined && bodyObj.params !== null) {
      return jsonResp(
        { jsonrpc: "2.0", id: rpcId, error: { code: -32602, message: "JSON-RPC 'params' must be an array" } },
        400
      );
    }
    const rpcParams = Array.isArray(bodyObj.params) ? bodyObj.params : [];
    const rawCtx = bodyObj.context;
    if (
      rawCtx !== undefined &&
      rawCtx !== null &&
      (typeof rawCtx !== "object" ||
        Array.isArray(rawCtx) ||
        ((rawCtx as Record<string, unknown>).tx_amount_usd !== undefined &&
          (rawCtx as Record<string, unknown>).tx_amount_usd !== null &&
          typeof (rawCtx as Record<string, unknown>).tx_amount_usd !== "number"))
    ) {
      return jsonResp(
        { jsonrpc: "2.0", id: rpcId, error: { code: -32602, message: "Invalid 'context' object in RPC firewall request" } },
        400
      );
    }
    const ctx = (rawCtx as Record<string, unknown>) || {};
    let decoded: DecodedWeb3Intent | null = null;
    let calldata: string | undefined;
    let eip712: unknown;
    let dest: string | undefined;
    let inferredUsd: number | undefined;

    if (methodName === "eth_sendTransaction" || methodName === "eth_signTransaction") {
      const tx = rpcParams[0];
      if (!tx || typeof tx !== "object" || Array.isArray(tx)) {
        return jsonResp(
          { jsonrpc: "2.0", id: rpcId, error: { code: -32602, message: "eth_sendTransaction requires transaction object in params[0]" } },
          400
        );
      }
      const txObj = tx as Record<string, unknown>;
      const rawData = String(txObj.data || txObj.input || "").trim();
      if (rawData && rawData !== "0x" && rawData !== "0X") {
        decoded = decodeCalldataClient(rawData);
        if (!decoded) {
          return jsonResp(
            { jsonrpc: "2.0", id: rpcId, error: { code: -32602, message: "Invalid hex calldata in transaction data field" } },
            400
          );
        }
        calldata = rawData;
      }
      inferredUsd = parseWeiHexToUsd(txObj.value);
      dest = decoded?.spender_or_target || (typeof txObj.to === "string" ? txObj.to : undefined);
    } else if (
      methodName === "eth_signTypedData_v4" ||
      methodName === "eth_signTypedData_v3" ||
      methodName === "eth_signTypedData"
    ) {
      if (rpcParams.length === 0) {
        return jsonResp(
          { jsonrpc: "2.0", id: rpcId, error: { code: -32602, message: "eth_signTypedData requires typed-data payload in params" } },
          400
        );
      }
      const looksTd = (v: unknown) =>
        (Boolean(v) && typeof v === "object" && !Array.isArray(v)) ||
        (typeof v === "string" && v.trim().startsWith("{"));
      eip712 =
        rpcParams.length >= 2
          ? looksTd(rpcParams[1])
            ? rpcParams[1]
            : looksTd(rpcParams[0])
            ? rpcParams[0]
            : rpcParams[1]
          : rpcParams[0];
      decoded = decodeEip712Client(eip712);
      if (!decoded) {
        return jsonResp(
          { jsonrpc: "2.0", id: rpcId, error: { code: -32602, message: "Invalid EIP-712 payload" } },
          400
        );
      }
      dest = decoded.spender_or_target || undefined;
    } else {
      return jsonResp(
        { jsonrpc: "2.0", id: rpcId, error: { code: -32602, message: "Unsupported RPC method" } },
        400
      );
    }

    const isDryRun = Boolean(bodyObj.dry_run);
    const evalResp = handleSandboxEvaluate(
      {
        ...(ctx as LiveSandboxRequestPayload),
        channel: "transaction",
        event_type: `rpc_${methodName}`,
        tx_amount_usd:
          typeof ctx.tx_amount_usd === "number" ? ctx.tx_amount_usd : inferredUsd,
        destination_address: dest,
        contract_action:
          decoded?.method ||
          (inferredUsd && inferredUsd > 0 ? "NATIVE_ETH_TRANSFER" : undefined),
        calldata,
        eip712_typed_data: eip712,
      },
      isDryRun
    );
    const evalJson = (await evalResp.json()) as { evaluation?: LiveSandboxEvent; error?: string };
    if (!evalJson.evaluation) {
      return jsonResp({ jsonrpc: "2.0", id: rpcId, error: { code: -32602, message: evalJson.error || "Failed" } }, 400);
    }
    const ev = evalJson.evaluation;
    if (ev.decision === "BLOCK") {
      return jsonResp({
        jsonrpc: "2.0",
        id: rpcId,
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
        id: rpcId,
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
      id: rpcId,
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
    if (acct.account_status !== "STEP_UP") {
      return jsonResp(
        { error: `Account '${uid}' is currently '${acct.account_status}'` },
        409
      );
    }
    const lastEv = demoEvents.find((e) => e.user_id === uid);
    const suppliedDev = String(bodyObj.device_hash || "").trim();
    const effDev =
      suppliedDev && suppliedDev !== acct.baseline_device_hash
        ? suppliedDev
        : lastEv?.device_hash || suppliedDev || acct.baseline_device_hash;
    const effSubnet = bodyObj.ip_address
      ? subnetOf(String(bodyObj.ip_address))
      : lastEv
      ? subnetOf(lastEv.ip_address)
      : acct.baseline_ip_prefix;
    acct.account_status = verified ? "NORMAL" : "BLOCKED";
    const baselineSub = subnetOf(acct.baseline_ip_prefix);
    if (verified) {
      demoGuardrails.push({ user_id: uid, device_hash: effDev, subnet: effSubnet });
    } else if (
      effSubnet &&
      effSubnet !== baselineSub &&
      effSubnet !== "invalid-ip" &&
      effSubnet !== "ipv6-local"
    ) {
      demoPromotedSubnets.add(effSubnet);
    }
    return jsonResp({
      resolved: true,
      user_id: uid,
      new_status: acct.account_status,
      message: verified
        ? `WebAuthn Passkey verified for ${uid}; account unlocked.`
        : `Step-Up escalation complete for ${uid}; account locked to BLOCKED.`,
    });
  }
  if (rawPath === "/api/live/guardrail") {
    const uid = String(bodyObj.user_id || "sandbox_01").trim();
    const acct = demoAccounts.find((a) => a.user_id === uid);
    if (!acct) {
      return jsonResp({ error: `Unknown sandbox account '${uid}'` }, 404);
    }
    const lastEv = demoEvents.find((e) => e.user_id === uid);
    const suppliedDev = String(bodyObj.device_hash || "").trim();
    const dev = suppliedDev || lastEv?.device_hash || acct.baseline_device_hash;
    const suppliedIp = String(bodyObj.ip_address || "").trim();
    const sub = suppliedIp
      ? subnetOf(suppliedIp)
      : lastEv
      ? subnetOf(lastEv.ip_address)
      : subnetOf(acct.baseline_ip_prefix);
    acct.account_status = "NORMAL";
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
