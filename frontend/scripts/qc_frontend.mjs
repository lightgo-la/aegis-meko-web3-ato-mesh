import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import ts from "typescript";

const tsPath = path.resolve("src/lib/types.ts");
const tsSource = fs.readFileSync(tsPath, "utf8");
const transpiled = ts.transpileModule(tsSource, {
  compilerOptions: {
    module: ts.ModuleKind.CommonJS,
    target: ts.ScriptTarget.ES2020,
  },
}).outputText;

const sandbox = { exports: {}, module: { exports: {} } };
vm.createContext(sandbox);
vm.runInContext(transpiled, sandbox);

const {
  isLockedAccountEcho,
  badgeClass,
  describeCountermeasureCalldata,
  splitReasonAndAnalyst,
  parseRiskScoreBreakdown,
  parseMekoSnippet,
} = sandbox.exports;

if (
  describeCountermeasureCalldata("0xcc53287f0000").actionTag !==
    "BROADCAST_PERMIT2_LOCKDOWN" ||
  describeCountermeasureCalldata("0x3ff9dcb10000").actionTag !==
    "BROADCAST_PERMIT2_INVALIDATE_NONCES" ||
  describeCountermeasureCalldata("0xa22cb4650000").actionTag !==
    "BROADCAST_ERC721_REVOKE_OPERATOR" ||
  describeCountermeasureCalldata("0x095ea7b30000").actionTag !==
    "BROADCAST_ERC20_REVOKE_APPROVE_0"
) {
  throw new Error("describeCountermeasureCalldata failed selector classification");
}

const ruleT01 = parseMekoSnippet({
  source_datapack: "web3-confirmed-patterns",
  retrieval_type: "knowledge_base",
  snippet:
    "Section: 2. Channel Risk Rules > Rule T-01: Dust Probe -> Unlimited Approve -> Drainer Exit (On-Chain Transaction Agent)\nClassic Web3 ATO drain sequence",
});
if (!ruleT01.title.includes("Unlimited Approve -> Drainer Exit")) {
  throw new Error(`Rule T-01 heading truncated at arrow: ${ruleT01.title}`);
}
const fpCard = parseMekoSnippet({
  source_datapack: "web3-risk-signals",
  retrieval_type: "collective_memory",
  snippet: "[FP-CLEARED run=r1] user=sandbox_01 device=dev_1 subnet=1.2.3 :: Cleared",
});
if (fpCard.kind !== "risk_signal" || fpCard.badge !== "FP Guardrail") {
  throw new Error(`FP guardrail misclassified: ${JSON.stringify(fpCard)}`);
}
if (!isLockedAccountEcho("Sandbox account locked (PostgreSQL)") || !isLockedAccountEcho("Account already locked in PostgreSQL")) {
  throw new Error("isLockedAccountEcho missed sandbox/preflight lock reason");
}

const appTsPath = path.resolve("src/lib/appearance.ts");
const appTranspiled = ts.transpileModule(fs.readFileSync(appTsPath, "utf8"), {
  compilerOptions: {
    module: ts.ModuleKind.CommonJS,
    target: ts.ScriptTarget.ES2020,
  },
}).outputText;
const appSandbox = { exports: {}, module: { exports: {} } };
vm.createContext(appSandbox);
vm.runInContext(appTranspiled, appSandbox);
const {
  GRADIENT_PRESETS,
  WALLPAPER_PATTERNS,
  buildAppearanceBackgroundStyle,
  cardSurfaceAlpha,
} = appSandbox.exports;

function countTopLevelCommas(css) {
  let depth = 0;
  let count = 1;
  for (let i = 0; i < css.length; i++) {
    const ch = css[i];
    if (ch === "(") depth++;
    else if (ch === ")" && depth > 0) depth--;
    else if (ch === "," && depth === 0) count++;
  }
  return count;
}

if (!Array.isArray(GRADIENT_PRESETS) || GRADIENT_PRESETS.length !== 20) {
  throw new Error(`Expected exactly 20 gradient presets, got ${GRADIENT_PRESETS?.length}`);
}
const uniqueIds = new Set(GRADIENT_PRESETS.map((g) => g.id));
if (uniqueIds.size !== 20) {
  throw new Error("Duplicate gradient preset IDs found");
}

let seed = 20261227;
function rand() {
  seed = (seed * 1664525 + 1013904223) >>> 0;
  return seed / 4294967296;
}
function pick(arr) {
  return arr[Math.floor(rand() * arr.length)];
}

const CHANNELS = ["login", "device", "support", "transaction", "unknown"];
const DECISIONS = ["ALLOW", "STEP_UP", "BLOCK"];

let passed = 0;
const failures = [];

for (let i = 0; i < 10000; i++) {
  try {
    const baseRaw = Math.floor(rand() * 85);
    const hasCross = rand() < 0.5;
    const crossCount = hasCross ? 1 + Math.floor(rand() * 3) : 0;
    const crossBoost = crossCount * 28;
    const hasPat = rand() < 0.4;
    const patBoost = hasPat ? 48 : 0;
    const hasPg = rand() < 0.4;
    const pgBoost = hasPg ? 12 : 0;
    const greyDelta = rand() < 0.35 ? Math.floor(rand() * 41) - 15 : 0;
    const totalScore = Math.max(
      0,
      Math.min(100, baseRaw + crossBoost + patBoost + pgBoost + greyDelta)
    );

    const parts = [];
    if (baseRaw > 0) parts.push(`Base anomaly (${baseRaw})`);
    if (hasCross) {
      const chs = ["login", "device", "support"].slice(0, crossCount).join(", ");
      parts.push(`Cross-channel signals in Meko (${chs}) boosted risk +${crossBoost}`);
    }
    if (hasPat) {
      parts.push(
        rand() < 0.5
          ? "Self-learning hit: matched newly auto-promoted fraud-ring signature in web3-confirmed-patterns"
          : "Matched confirmed attacker pattern in web3-confirmed-patterns"
      );
    }
    if (hasPg) {
      parts.push(`Postgres SQL context: cross-account velocity (subnet_users=3, ext_users=2) +${pgBoost}`);
    }
    if (greyDelta !== 0) {
      const sign = greyDelta > 0 ? `+${greyDelta}` : `${greyDelta}`;
      parts.push(`Neuro-symbolic grey-zone adjudication (${sign})`);
    }
    const analystLabels = ["Claude", "OpenCode", "OpenAI", "Gemini", "AI"];
    const chosenAnalyst = analystLabels[i % analystLabels.length];
    const hasAnalyst = rand() < 0.5;
    if (hasAnalyst) {
      if (parts.length === 0) {
        parts.push(`${chosenAnalyst} Analyst: Concise explanation with pipes | inside text.`);
      } else {
        parts[parts.length - 1] +=
          ` — ${chosenAnalyst} Analyst: Concise explanation with pipes | inside text.`;
      }
    }

    const reason = parts.join(" | ");
    const d = {
      decision_id: `dec_${i}`,
      channel: pick(CHANNELS),
      decision: pick(DECISIONS),
      risk_score: totalScore,
      reason,
      postgres_context: { sql_velocity_boost: pgBoost },
      meko_retrievals: [],
    };

    const bd = parseRiskScoreBreakdown(d);
    const barSum =
      bd.baseChannelScore +
      bd.mekoCrossChannelBoost +
      bd.mekoPatternBoost +
      bd.postgresVelocityBoost;

    if (barSum > 100.01 || barSum < -0.01) {
      throw new Error(`Score bar out of bounds: sum=${barSum} (total=${totalScore}, reason=${reason})`);
    }
    if (
      bd.barBasePct < 0 ||
      bd.barCrossPct < 0 ||
      bd.barPatternPct < 0 ||
      bd.barPgPct < 0
    ) {
      throw new Error(`Negative bar segment in breakdown: ${JSON.stringify(bd)}`);
    }
    if (pgBoost === 0 && bd.postgresVelocityBoost !== 0) {
      throw new Error(`Phantom Postgres boost ${bd.postgresVelocityBoost} when pgBoost=0`);
    }
    if (crossBoost === 0 && bd.mekoCrossChannelBoost !== 0) {
      throw new Error(`Phantom cross-channel boost ${bd.mekoCrossChannelBoost} when crossBoost=0`);
    }
    if (patBoost === 0 && bd.mekoPatternBoost !== 0) {
      throw new Error(`Phantom pattern boost ${bd.mekoPatternBoost} when patBoost=0`);
    }
    if (baseRaw >= 20 && totalScore === 100 && bd.baseChannelScore <= 0) {
      throw new Error(`Base channel score collapsed to 0 when capped at 100 (baseRaw=${baseRaw}, boosts=${crossBoost + patBoost + pgBoost})`);
    }

    const sp = splitReasonAndAnalyst(reason);
    if (hasAnalyst && (!sp.analystNote || !sp.analystNote.includes("inside text."))) {
      throw new Error(`Analyst note truncated on pipe char: ${JSON.stringify(sp)}`);
    }

    const snippets = [
      "",
      "   ",
      "RISK SIGNAL",
      "RISK SIGNAL run=r1 user=usr_01 channel=login type=tor ip=1.2.3.4 score=55 decision=STEP_UP :: first :: second :: detail",
      "CONFIRMED ATTACKER PATTERN [AUTO-LEARNED run=r1]: Subnet 194.26.135.0/24",
      "CONFIRMED ATTACKER PATTERN without brackets",
      "Section: Playbook > Rule L-01: Stuffing\nOnly header",
      null,
      undefined,
    ];
    const chosen = snippets[i % snippets.length];
    const card = parseMekoSnippet({
      source_datapack: "web3-risk-signals",
      retrieval_type: "collective_memory",
      snippet: chosen,
    });
    if (!card || typeof card.title !== "string" || typeof card.summary !== "string") {
      throw new Error(`Invalid card output for snippet=${chosen}`);
    }

    if (!badgeClass(d.decision).includes("bg-")) {
      throw new Error("Empty badgeClass");
    }

    const preset = GRADIENT_PRESETS[i % GRADIENT_PRESETS.length];
    const pat = WALLPAPER_PATTERNS[i % WALLPAPER_PATTERNS.length].id;
    const intensities = ["subtle", "balanced", "vivid"];
    const surfaces = ["solid", "glass", "sheer"];
    const customUrls = [
      "",
      "https://example.com/wallpaper.png",
      "data:image/png;base64,iVBORw0KGgo=",
      "javascript:alert(1)",
      "https://evil.test/a\"onmouseover=alert(1)",
    ];
    const appUrl = customUrls[i % customUrls.length];
    const bg = buildAppearanceBackgroundStyle({
      gradientId: i % 17 === 0 ? "missing-fallback" : preset.id,
      pattern: pat,
      intensity: intensities[i % intensities.length],
      cardSurface: surfaces[i % surfaces.length],
      customWallpaperUrl: appUrl,
      wallpaperOpacity: 10 + (i % 75),
    });
    if (!bg.backgroundColor || !bg.backgroundImage) {
      throw new Error("Missing computed background styles");
    }
    const imgLayers = countTopLevelCommas(bg.backgroundImage);
    const sizeLayers = countTopLevelCommas(bg.backgroundSize);
    if (imgLayers !== sizeLayers) {
      throw new Error(
        `CSS background layer/size mismatch (${imgLayers} images vs ${sizeLayers} sizes) for pattern=${pat}`
      );
    }
    if (bg.backgroundImage.includes("javascript:")) {
      throw new Error("Unsafe javascript: scheme leaked into backgroundImage");
    }
    if (bg.backgroundImage.includes("onmouseover")) {
      const inner = bg.backgroundImage;
      if (inner.includes('"onmouseover')) {
        throw new Error("Unescaped double quote leaked inside CSS url(...)");
      }
    }
    const alpha = cardSurfaceAlpha(surfaces[i % surfaces.length]);
    if (!alpha) {
      throw new Error("Empty cardSurfaceAlpha");
    }

    passed++;
  } catch (err) {
    if (failures.length < 15) {
      failures.push({ iteration: i, error: String(err.message || err) });
    }
  }
}

console.log(
  JSON.stringify(
    {
      suite: "frontend_qc_10000",
      total: 10000,
      passed,
      failed: 10000 - passed,
      sample_failures: failures,
    },
    null,
    2
  )
);
if (passed !== 10000) {
  process.exit(1);
}

// End-to-end regression checks on demoApi.ts (failover recovery, 401 split-brain guard, u256 dry_run RPC firewall)
const demoTsPath = path.resolve("src/lib/demoApi.ts");
const demoTranspiled = ts.transpileModule(fs.readFileSync(demoTsPath, "utf8"), {
  compilerOptions: {
    module: ts.ModuleKind.CommonJS,
    target: ts.ScriptTarget.ES2020,
  },
}).outputText;

const sessionStore = new Map();
const mockWindow = {
  sessionStorage: {
    getItem: (k) => (sessionStore.has(k) ? sessionStore.get(k) : null),
    setItem: (k, v) => sessionStore.set(k, String(v)),
    removeItem: (k) => sessionStore.delete(k),
  },
};

let mockCloudHealthy = false;
let liveStateFetchCalls = 0;
const mockFetch = async (url, init) => {
  const u = String(url);
  if (u.endsWith("/api/health")) {
    if (mockCloudHealthy) {
      return new Response(JSON.stringify({ status: "ok" }), { status: 200 });
    }
    throw new TypeError("cloud sleeping");
  }
  if (u.includes("127.0.0.1:8080/api/live/evaluate")) {
    const hdrs = init?.headers || {};
    if (!hdrs["X-Admin-Key"]) {
      return new Response(JSON.stringify({ error: "Admin key required" }), { status: 401 });
    }
    return new Response(
      JSON.stringify({ evaluation: { eval_id: "server_1", user_id: "sandbox_01", decision: "ALLOW", risk_score: 0 } }),
      { status: 200 }
    );
  }
  if (u.includes("127.0.0.1:8080/api/live/state")) {
    liveStateFetchCalls++;
    return new Response(JSON.stringify({ accounts: [], events: [] }), { status: 200 });
  }
  throw new Error(`Unexpected fetch URL in QC test: ${u}`);
};

let mockNow = 1_000_000;
class MockDate extends Date {
  static now() {
    return mockNow;
  }
}

const typesModule = sandbox.exports;
const demoSandbox = {
  exports: {},
  module: { exports: {} },
  process: { env: {} },
  window: mockWindow,
  fetch: mockFetch,
  Response,
  Headers,
  AbortController,
  URLSearchParams,
  setTimeout,
  clearTimeout,
  BigInt,
  Date: MockDate,
  require: (id) => {
    if (id === "./types") return typesModule;
    throw new Error(`Unexpected require: ${id}`);
  },
};
// Make window global inside typesSandbox too so getStoredAdminKey sees sessionStore
sandbox.window = mockWindow;

vm.createContext(demoSandbox);
vm.runInContext(demoTranspiled, demoSandbox);
const { apiFetch, probeLiveCloudBackend } = demoSandbox.exports;

(async () => {
  // 1. Cloud probe must recover automatically after 30s offline cooldown expires
  mockCloudHealthy = false;
  const firstProbe = await probeLiveCloudBackend("https://cloud.aegis-test.example");
  if (firstProbe !== false) throw new Error("Expected initial offline probe=false");
  mockCloudHealthy = true;
  mockNow += 31_000;
  const recoveredProbe = await probeLiveCloudBackend("https://cloud.aegis-test.example");
  if (recoveredProbe !== true) {
    throw new Error("probeLiveCloudBackend failed to recover after 30s offline cooldown");
  }

  // 2. Anonymous 401 on POST /api/live/evaluate must NOT be wiped by subsequent GET /api/live/state
  const evalRes = await apiFetch("http://127.0.0.1:8080", "/api/live/evaluate", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      user_id: "sandbox_01",
      channel: "login",
      ip_address: "91.214.124.42",
      geo_country: "RO",
      is_tor_vpn: true,
      failed_attempts: 5,
    }),
  });
  if (!evalRes.ok) throw new Error("Anonymous sandbox fallback POST failed");
  const stateBeforeKey = await (
    await apiFetch("http://127.0.0.1:8080", "/api/live/state")
  ).json();
  if (!Array.isArray(stateBeforeKey.events) || stateBeforeKey.events.length !== 1) {
    throw new Error(
      `Split-brain bug: GET /api/live/state wiped anonymous sandbox events (got ${stateBeforeKey.events?.length})`
    );
  }

  // 3. Unquoted 256-bit nonce/deadline + dry_run:true on /api/web3/intercept must preserve uint256 & not mutate state
  const rawRpcJson =
    '{"jsonrpc":"2.0","id":77,"dry_run":true,"method":"eth_signTypedData_v4","params":["0xAa1100000000000000000000000000000000aA11",{"domain":{"name":"Permit2","chainId":1},"primaryType":"PermitTransferFrom","message":{"permitted":{"token":"0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48","amount":115792089237316195423570985008687907853269984665640564039457584007913129639935},"spender":"0xCafeBabe00000000000000000000000000009999","nonce":115792089237316195423570985008687907853269984665640564039457584007913129639935,"deadline":115792089237316195423570985008687907853269984665640564039457584007913129639935}}],"context":{"user_id":"sandbox_02"}}';
  const rpcRes = await (
    await apiFetch("http://127.0.0.1:8080", "/api/web3/intercept", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: rawRpcJson,
    })
  ).json();
  const expectedInvalidate = `0x3ff9dcb100${"f".repeat(62)}8${"0".repeat(63)}`;
  if (rpcRes?.error?.data?.revoke_calldata !== expectedInvalidate) {
    throw new Error(
      `256-bit unquoted Permit2 nonce corrupted: got ${rpcRes?.error?.data?.revoke_calldata}`
    );
  }
  const stateAfterDry = await (
    await apiFetch("http://127.0.0.1:8080", "/api/live/state")
  ).json();
  const acct2 = stateAfterDry.accounts.find((a) => a.user_id === "sandbox_02");
  if (acct2?.account_status !== "NORMAL" || stateAfterDry.events.length !== 1) {
    throw new Error("dry_run=true mutated demoAccounts or demoEvents");
  }

  // 4. Static showcase mode (`NEXT_PUBLIC_STATIC_DEMO=1`) checks: stringified 256-bit EIP-712, increaseAllowance, $5k normal-balance, & HITL rule enforcement
  const staticSandbox = {
    exports: {},
    module: { exports: {} },
    process: { env: { NEXT_PUBLIC_STATIC_DEMO: "1" } },
    window: mockWindow,
    fetch: mockFetch,
    Response,
    Headers,
    AbortController,
    URLSearchParams,
    setTimeout,
    clearTimeout,
    BigInt,
    Date: MockDate,
    require: (id) => {
      if (id === "./types") return typesModule;
      throw new Error(`Unexpected require: ${id}`);
    },
  };
  vm.createContext(staticSandbox);
  vm.runInContext(demoTranspiled, staticSandbox);
  const { apiFetch: staticFetch } = staticSandbox.exports;

  const stringifiedInner =
    '{"domain":{"name":"Permit2","chainId":1},"primaryType":"PermitTransferFrom","message":{"permitted":{"token":"0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48","amount":115792089237316195423570985008687907853269984665640564039457584007913129639935},"spender":"0xCafeBabe00000000000000000000000000009999","nonce":115792089237316195423570985008687907853269984665640564039457584007913129639935,"deadline":115792089237316195423570985008687907853269984665640564039457584007913129639935}}';
  const strRpcRes = await (
    await staticFetch("http://127.0.0.1:8080", "/api/web3/intercept", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 78,
        dry_run: true,
        method: "eth_signTypedData_v4",
        params: ["0xAa1100000000000000000000000000000000aA11", stringifiedInner],
        context: { user_id: "sandbox_02" },
      }),
    })
  ).json();
  if (strRpcRes?.error?.data?.revoke_calldata !== expectedInvalidate) {
    throw new Error(
      `Stringified 256-bit Permit2 nonce corrupted: got ${strRpcRes?.error?.data?.revoke_calldata}`
    );
  }

  const incRes = await (
    await staticFetch("http://127.0.0.1:8080", "/api/web3/intercept", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 79,
        dry_run: true,
        method: "eth_sendTransaction",
        params: [
          {
            to: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
            data: "0x39509351000000000000000000000000deadbeef0000000000000000000000000000d4a1ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
          },
        ],
        context: { user_id: "sandbox_02" },
      }),
    })
  ).json();
  if (incRes?.error?.data?.decision !== "BLOCK") {
    throw new Error(`increaseAllowance MAX_UINT256 was not blocked: ${JSON.stringify(incRes)}`);
  }

  const midTransferRes = await (
    await staticFetch("http://127.0.0.1:8080", "/api/web3/intercept", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 80,
        dry_run: true,
        method: "eth_sendTransaction",
        params: [{ to: "0x1111111111111111111111111111111111112222", data: "0x" }],
        context: { user_id: "sandbox_03", tx_amount_usd: 5000 },
      }),
    })
  ).json();
  if (midTransferRes?.error?.data?.decision === "BLOCK") {
    throw new Error(`$5,000 transfer on $92,000 balance over-blocked: ${JSON.stringify(midTransferRes)}`);
  }

  await staticFetch("http://127.0.0.1:8080", "/api/assistant/memorize", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      note: "Block any transaction to 0x7777000000000000000000000000000000007777",
      target_datapack: "patterns",
    }),
  });
  const hitlEval = await (
    await staticFetch("http://127.0.0.1:8080", "/api/live/evaluate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        user_id: "sandbox_03",
        channel: "transaction",
        destination_address: "0x7777000000000000000000000000000000007777",
        tx_amount_usd: 1500,
        is_tor_vpn: true,
      }),
    })
  ).json();
  if (hitlEval?.evaluation?.decision !== "BLOCK") {
    throw new Error(`HITL rule failed to enforce BLOCK in sandbox: ${JSON.stringify(hitlEval)}`);
  }

  // 4b. Bounded gasless PermitSingle, Seaport Dutch-auction endAmount=0, EIP-3009, fail-closed RPC context, & export 400 validation
  const boundedPermitRes = await (
    await staticFetch("http://127.0.0.1:8080", "/api/web3/intercept", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 81,
        dry_run: true,
        method: "eth_signTypedData_v4",
        params: [
          "0xAa1100000000000000000000000000000000aA11",
          {
            domain: { name: "Permit2", chainId: 1 },
            primaryType: "PermitSingle",
            message: {
              details: {
                token: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
                amount: "50000000000",
                expiration: "1750000000",
              },
              spender: "0x8888000000000000000000000000000000008888",
              sigDeadline: "4102444800",
            },
          },
        ],
        context: { user_id: "sandbox_02" },
      }),
    })
  ).json();
  if (boundedPermitRes?.error?.data?.decision !== "STEP_UP") {
    throw new Error(
      `Bounded gasless PermitSingle without tx_amount_usd bypassed STEP_UP: ${JSON.stringify(boundedPermitRes)}`
    );
  }

  const dutchZeroRes = await (
    await staticFetch("http://127.0.0.1:8080", "/api/web3/intercept", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 82,
        dry_run: true,
        method: "eth_signTypedData_v4",
        params: [
          "0xBb2200000000000000000000000000000000bB22",
          {
            domain: { name: "Seaport", version: "1.5" },
            primaryType: "OrderComponents",
            message: {
              offerer: "0xBb2200000000000000000000000000000000bB22",
              offer: [{ itemType: 2, token: "0xBC4CA0EdA7647A8aB7C2061c2E118A18a936f13D", identifierOrCriteria: "1" }],
              consideration: [
                {
                  itemType: 0,
                  startAmount: "1000000000000000000",
                  endAmount: "0",
                  recipient: "0xBb2200000000000000000000000000000000bB22",
                },
              ],
              endTime: "4102444800",
            },
          },
        ],
        context: { user_id: "sandbox_02" },
      }),
    })
  ).json();
  if (dutchZeroRes?.error?.data?.decision !== "BLOCK") {
    throw new Error(`Seaport Dutch-auction endAmount=0 drain was not blocked: ${JSON.stringify(dutchZeroRes)}`);
  }

  const eip3009Res = await (
    await staticFetch("http://127.0.0.1:8080", "/api/web3/intercept", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 83,
        dry_run: true,
        method: "eth_signTypedData_v4",
        params: [
          "0xBb2200000000000000000000000000000000bB22",
          {
            domain: { name: "USD Coin", version: "2", chainId: 1 },
            primaryType: "TransferWithAuthorization",
            message: {
              from: "0xBb2200000000000000000000000000000000bB22",
              to: "0x8888000000000000000000000000000000008888",
              value: "25000000000",
              validAfter: 0,
              validBefore: 4102444800,
              nonce: "0x1234",
            },
          },
        ],
        context: { user_id: "sandbox_02" },
      }),
    })
  ).json();
  if (
    eip3009Res?.error?.data?.decision !== "STEP_UP" ||
    eip3009Res?.error?.data?.decoded_intent?.method !== "EIP3009_GASLESS_TRANSFER"
  ) {
    throw new Error(`EIP-3009 TransferWithAuthorization misclassified: ${JSON.stringify(eip3009Res)}`);
  }

  const badCtxResp = await staticFetch("http://127.0.0.1:8080", "/api/web3/intercept", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 84,
      dry_run: true,
      method: "eth_sendTransaction",
      params: [{ to: "0x1111111111111111111111111111111111112222", data: "0x" }],
      context: { user_id: "sandbox_02", tx_amount_usd: "not_a_number" },
    }),
  });
  if (badCtxResp.status !== 400) {
    throw new Error(`Malformed RPC context failed open with status ${badCtxResp.status}`);
  }

  const badExportResp = await staticFetch("http://127.0.0.1:8080", "/api/export?format=../../secret&scope=full");
  if (badExportResp.status !== 400) {
    throw new Error(`Expected 400 on invalid /api/export format, got ${badExportResp.status}`);
  }
  const badGuardResp = await staticFetch("http://127.0.0.1:8080", "/api/live/guardrail", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ user_id: "nonexistent_sandbox" }),
  });
  if (badGuardResp.status !== 404) {
    throw new Error(`Expected 404 on unknown guardrail account, got ${badGuardResp.status}`);
  }

  // 4c. Topic-aware showcase Copilot checks (ATO-RING-01..04 range, multi-topic Step 5 prompt, RPC firewall)
  const snapshotBase = path.resolve("public/demo-snapshot");
  const staticCopilotSandbox = {
    exports: {},
    module: { exports: {} },
    process: { env: { NEXT_PUBLIC_STATIC_DEMO: "1" } },
    window: mockWindow,
    fetch: async (url) => {
      const u = String(url);
      if (u.includes("/demo-snapshot/")) {
        const rel = u.split("/demo-snapshot/")[1];
        const fileBuf = fs.readFileSync(path.join(snapshotBase, rel), "utf8");
        return new Response(fileBuf, { status: 200 });
      }
      return mockFetch(url);
    },
    Response,
    Headers,
    AbortController,
    URLSearchParams,
    setTimeout,
    clearTimeout,
    BigInt,
    Date: MockDate,
    require: (id) => {
      if (id === "./types") return typesModule;
      throw new Error(`Unexpected require: ${id}`);
    },
  };
  vm.createContext(staticCopilotSandbox);
  vm.runInContext(demoTranspiled, staticCopilotSandbox);
  const { apiFetch: copilotFetch } = staticCopilotSandbox.exports;

  const ringRangeChat = await (
    await copilotFetch("http://127.0.0.1:8080", "/api/assistant/chat", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        message:
          "Explain how the unseeded ATO-RING-01..04 fraud ring was detected on victim #1, auto-promoted via Meko memory_promote, and immediately blocked at Step 1 for the remaining three victims.",
        focus_decision_id: "dec_dummy",
      }),
    })
  ).json();
  if (
    !ringRangeChat?.answer?.includes("`ATO-RING-02..04` immediately on Step 1/4") ||
    ringRangeChat?.focused_entity !== "ATO-RING-01..04 · Self-Learning Herd Immunity"
  ) {
    throw new Error(`ATO-RING-01..04 range Copilot briefing failed: ${JSON.stringify(ringRangeChat)}`);
  }

  const multiTopicChat = await (
    await copilotFetch("http://127.0.0.1:8080", "/api/assistant/chat", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        message:
          "Explain how AEGIS-MEKO achieved 12/12 ATO prevention with 0 false positives using Dual-Datapacks and Self-Learning Herd Immunity.",
      }),
    })
  ).json();
  if (
    !multiTopicChat?.answer?.includes("Zero False Positives") ||
    !multiTopicChat?.answer?.includes("Patient Zero (`ATO-RING-01`)")
  ) {
    throw new Error(`Multi-topic Copilot briefing missed combined topics: ${JSON.stringify(multiTopicChat)}`);
  }

  const rpcTopicChat = await (
    await copilotFetch("http://127.0.0.1:8080", "/api/assistant/chat", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        message: "How does the EIP-1193 RPC Firewall stop Permit2 and Seaport drains?",
      }),
    })
  ).json();
  if (!rpcTopicChat?.answer?.includes("invalidateUnorderedNonces")) {
    throw new Error(`RPC Firewall Copilot briefing missed Permit2 nonce invalidation: ${JSON.stringify(rpcTopicChat)}`);
  }

  // 5. Supplying admin key exits local fallback back to live server
  typesModule.setStoredAdminKey("secret-admin-key");
  await apiFetch("http://127.0.0.1:8080", "/api/live/state");
  if (liveStateFetchCalls !== 1) {
    throw new Error("Expected live server GET /api/live/state once admin key is set");
  }
  process.exit(0);
})().catch((err) => {
  console.error("demoApi regression failure:", err);
  process.exit(1);
});
