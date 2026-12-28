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
  splitReasonAndAnalyst,
  parseRiskScoreBreakdown,
  parseMekoSnippet,
} = sandbox.exports;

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
process.exit(passed === 10000 ? 0 : 1);
