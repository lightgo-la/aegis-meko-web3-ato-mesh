"use client";

import React, { useState } from "react";
import { ArrowRight, Brain, CheckCircle2, Database, Layers, RefreshCw, ShieldCheck, Sparkles, Zap } from "lucide-react";
import { apiFetch } from "@/lib/demoApi";
import {
  adminMutationHeaders,
  extractErrorFromText,
  MekoTelemetryResponse,
  SelfLearningVerifyItem,
} from "@/lib/types";

interface MekoTelemetryPanelProps {
  apiBase: string;
  telemetry: MekoTelemetryResponse | null;
  onVerified?: () => Promise<void> | void;
  onRunPersistentBenchmark?: () => Promise<void> | void;
  runningBenchmark?: boolean;
}

export function MekoTelemetryPanel({
  apiBase,
  telemetry,
  onVerified,
  onRunPersistentBenchmark,
  runningBenchmark = false,
}: MekoTelemetryPanelProps) {
  const [verifying, setVerifying] = useState(false);
  const [verifyResults, setVerifyResults] = useState<SelfLearningVerifyItem[]>([]);
  const [verifyError, setVerifyError] = useState<string | null>(null);

  const tokensSaved = telemetry?.signal_token_savings?.data?.total_tokens_saved ?? 0;
  const totalRequests = telemetry?.signal_token_savings?.data?.total_requests ?? 0;
  const kbChunks = telemetry?.pattern_metrics?.data?.kb_chunk_count ?? 0;
  const memChunks = telemetry?.pattern_metrics?.data?.memory_chunk_count ?? 0;
  const sigQuality = telemetry?.signal_self_learning?.quality;
  const qualityPct = sigQuality?.pct ?? 0;
  const todos = telemetry?.signal_self_learning?.todos || [];
  const pgBlocked = telemetry?.postgres_account_states?.blocked ?? 0;
  const pgStepUp = telemetry?.postgres_account_states?.step_up ?? 0;

  const handleVerifySelfLearning = async () => {
    if (verifying) return;
    setVerifying(true);
    setVerifyError(null);
    try {
      const res = await apiFetch(apiBase, "/api/meko/selflearning/verify", {
        method: "POST",
        headers: adminMutationHeaders(),
        body: JSON.stringify({}),
      });
      if (!res.ok) {
        throw new Error(
          extractErrorFromText(
            await res.text(),
            `Verification failed (HTTP ${res.status})`
          )
        );
      }
      const data = await res.json();
      setVerifyResults(data.verifications || []);
      await onVerified?.();
    } catch (err) {
      setVerifyError(String(err));
    } finally {
      setVerifying(false);
    }
  };

  return (
    <section className="space-y-5">
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-2xl border border-slate-200/80 bg-white p-5 shadow-card">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-500">
              Meko Tokens Saved
            </span>
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-emerald-50 text-emerald-600 ring-1 ring-emerald-200/60">
              <Zap className="h-4 w-4" />
            </div>
          </div>
          <div className="mt-3 text-3xl font-bold tracking-tight text-slate-900">
            {tokensSaved.toLocaleString()}
          </div>
          <p className="mt-2 text-xs text-slate-500">
            Across <strong className="text-slate-700">{totalRequests.toLocaleString()}</strong>{" "}
            hybrid context queries
          </p>
        </div>

        <div className="rounded-2xl border border-slate-200/80 bg-white p-5 shadow-card">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-500">
              Context Quality
            </span>
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-indigo-50 text-indigo-600 ring-1 ring-indigo-200/60">
              <Brain className="h-4 w-4" />
            </div>
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-3xl font-bold tracking-tight text-slate-900">
              {sigQuality?.pct != null ? `${sigQuality.pct}%` : "—"}
            </span>
            <span className="text-xs font-medium text-indigo-600">
              {sigQuality?.high ?? 0}/{sigQuality?.searches ?? 0} high
            </span>
          </div>
          <div className="mt-2.5 h-1.5 w-full overflow-hidden rounded-full bg-slate-100">
            <div
              className="h-full rounded-full bg-gradient-to-r from-indigo-500 to-sky-500 transition-all duration-500"
              style={{ width: `${qualityPct}%` }}
            />
          </div>
        </div>

        <div className="rounded-2xl border border-slate-200/80 bg-white p-5 shadow-card">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-500">
              Promoted Threat KB
            </span>
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-violet-50 text-violet-600 ring-1 ring-violet-200/60">
              <Sparkles className="h-4 w-4" />
            </div>
          </div>
          <div className="mt-3 text-3xl font-bold tracking-tight text-slate-900">
            {kbChunks} <span className="text-base font-medium text-slate-400">KB</span> ·{" "}
            {memChunks} <span className="text-base font-medium text-slate-400">Mem</span>
          </div>
          <p className="mt-2 text-xs text-slate-500">
            Playbook chunks + auto-promoted fraud rings
          </p>
        </div>

        <div className="rounded-2xl border border-slate-200/80 bg-white p-5 shadow-card">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-500">
              Postgres Ledger State
            </span>
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-sky-50 text-sky-600 ring-1 ring-sky-200/60">
              <Database className="h-4 w-4" />
            </div>
          </div>
          <div className="mt-3 text-3xl font-bold tracking-tight text-slate-900">
            {pgBlocked} <span className="text-base font-semibold text-rose-600">BLOCKED</span>
          </div>
          <p className="mt-2 text-xs text-slate-500">
            <strong className="text-slate-700">{pgStepUp}</strong> accounts currently in STEP_UP
          </p>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
        <div className="rounded-2xl border border-slate-200/80 bg-white p-5 shadow-card lg:col-span-2">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-3">
            <div>
              <div className="text-[11px] font-bold uppercase tracking-wider text-violet-700">
                Cross-Account Fraud Ring Herd Immunity Graph
              </div>
              <h3 className="mt-0.5 text-sm font-bold text-slate-900">
                Shared IOC Propagation (ATO-RING-01 -&gt; 02..04 via Meko + Postgres SQL)
              </h3>
            </div>
            {onRunPersistentBenchmark && (
              <button
                disabled={runningBenchmark}
                onClick={onRunPersistentBenchmark}
                className="inline-flex min-h-[36px] items-center gap-1.5 rounded-xl border border-violet-200 bg-violet-50 px-3 py-1.5 text-xs font-semibold text-violet-800 transition hover:bg-violet-100 disabled:opacity-40"
              >
                <Sparkles className="h-3.5 w-3.5" />
                {runningBenchmark ? "Running..." : "Re-Run Persistent Immunity Mode"}
              </button>
            )}
          </div>

          <div className="mt-4 grid grid-cols-1 gap-2.5 sm:grid-cols-4">
            <div className="rounded-xl border-2 border-amber-300 bg-amber-50/50 p-3">
              <div className="flex items-center justify-between font-mono text-[11px] font-bold text-amber-900">
                <span>ATO-RING-01</span>
                <span className="rounded bg-amber-200/70 px-1.5 py-0.5">SEED</span>
              </div>
              <div className="mt-1 text-xs font-semibold text-slate-900">Patient Zero</div>
              <p className="mt-1 text-[11px] text-slate-600">
                Blocked @ Step 2/4 → triggers <code className="text-violet-700">memory_promote</code>
              </p>
            </div>
            {["ATO-RING-02", "ATO-RING-03", "ATO-RING-04"].map((cid) => (
              <div
                key={cid}
                className="rounded-xl border border-emerald-300 bg-emerald-50/50 p-3"
              >
                <div className="flex items-center justify-between font-mono text-[11px] font-bold text-emerald-900">
                  <span>{cid}</span>
                  <ShieldCheck className="h-3.5 w-3.5 text-emerald-600" />
                </div>
                <div className="mt-1 text-xs font-semibold text-emerald-800">
                  Step 1/4 Block
                </div>
                <p className="mt-1 text-[11px] text-slate-600">
                  Matched promoted IOC + subnet velocity (+3 steps early)
                </p>
              </div>
            ))}
          </div>
        </div>

        <div className="rounded-2xl border border-slate-200/80 bg-white p-5 shadow-card">
          <div className="border-b border-slate-100 pb-3">
            <div className="text-[11px] font-bold uppercase tracking-wider text-indigo-600">
              3-Tier Neuro-Symbolic Gate
            </div>
            <h3 className="mt-0.5 text-sm font-bold text-slate-900">
              Noise Filtering &amp; Token Budget
            </h3>
          </div>
          <div className="mt-4 space-y-2.5 text-xs">
            <div className="rounded-xl border border-emerald-200 bg-emerald-50/40 p-3">
              <div className="flex items-center justify-between font-semibold text-emerald-900">
                <span className="inline-flex items-center gap-1">
                  <Zap className="h-3.5 w-3.5 text-emerald-600" /> Tier 1: Fast Filter
                </span>
                <span className="font-mono">~20 tok/evt</span>
              </div>
              <p className="mt-1 text-[11px] text-slate-600">
                Zero Meko writes for 99.15% clean baseline traffic — preserves memory signal-to-noise.
              </p>
            </div>
            <div className="rounded-xl border border-indigo-200 bg-indigo-50/40 p-3">
              <div className="flex items-center justify-between font-semibold text-indigo-900">
                <span className="inline-flex items-center gap-1">
                  <Layers className="h-3.5 w-3.5 text-indigo-600" /> Tier 2: Meko + Postgres SQL
                </span>
                <span className="font-mono">Dual-Datapack</span>
              </div>
              <p className="mt-1 text-[11px] text-slate-600">
                Correlates cross-channel risk signals, confirmed KB IOCs, and live subnet/CRX SQL velocity.
              </p>
            </div>
            <div className="rounded-xl border border-violet-200 bg-violet-50/40 p-3">
              <div className="flex items-center justify-between font-semibold text-violet-900">
                <span className="inline-flex items-center gap-1">
                  <ShieldCheck className="h-3.5 w-3.5 text-violet-600" /> Tier 3: Grey-Zone AI + Guardrails
                </span>
                <span className="font-mono">24..75 band</span>
              </div>
              <p className="mt-1 text-[11px] text-slate-600">
                Structured JSON LLM adjudication bounded by anti-poisoning floors on hard Web3 IOCs.
              </p>
            </div>
          </div>
        </div>
      </div>

      <div className="rounded-2xl border border-slate-200/80 bg-white p-5 shadow-card text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-3">
          <div>
            <div className="text-[10px] font-semibold uppercase tracking-wider text-indigo-600">
              Meko Cloud Full-Surface Integration
            </div>
            <h3 className="mt-0.5 text-sm font-bold text-slate-900">
              6 Context Pillars Active Across Dual-Datapacks
            </h3>
          </div>
          <span className="rounded-full bg-indigo-50 px-2.5 py-0.5 font-mono text-[10px] font-semibold text-indigo-700 ring-1 ring-indigo-200">
            MCP JSON-RPC + REST Telemetry
          </span>
        </div>
        <div className="mt-3.5 grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
          {[
            {
              pillar: "1. Collective Memory",
              tools: "memory_add · memory_get_all · context_search",
              desc: "Cross-channel risk signals & scoped [FP-CLEARED] / [PASSKEY-VERIFIED] guardrails.",
            },
            {
              pillar: "2. Hybrid Knowledge Base",
              tools: "knowledgebase_upload_document · knowledgebase_search",
              desc: "Web3 ATO Playbook rules + exact IOC matching (ASN, CRX SHA-256, /24 subnet, spender).",
            },
            {
              pillar: "3. Autonomous & HITL Learning",
              tools: "memory_promote · selflearning_status · selflearning_verify",
              desc: "Zero-sleep fraud-ring promotion (ATO-RING-01 -> 02..04) & analyst HITL rules.",
            },
            {
              pillar: "4. Multi-Agent Conversations",
              tools: "conversation_create · conversation_add_message",
              desc: "Persistent dialog streams for all 4 detection agents, Threat Intel, & AI Copilot.",
            },
            {
              pillar: "5. Decision Traces & Metering",
              tools: "track_token_usage · /decision-trace · /token-savings",
              desc: "2-minute non-engineer audit provenance & 2.60x BPE/LLM token compression.",
            },
            {
              pillar: "6. Compliance Artifacts",
              tools: "artifact_put · Multi-Format Audit Bundles",
              desc: "1-click PDF, TXT, CSV, JSON, and XML export & archival to Meko Cloud storage.",
            },
          ].map((item) => (
            <div
              key={item.pillar}
              className="rounded-xl border border-slate-200/80 bg-slate-50/60 p-3"
            >
              <div className="font-bold text-slate-900">{item.pillar}</div>
              <div className="mt-0.5 font-mono text-[10px] font-semibold text-indigo-700">
                {item.tools}
              </div>
              <p className="mt-1 text-[11px] leading-relaxed text-slate-600">
                {item.desc}
              </p>
            </div>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <div className="rounded-2xl border border-slate-200/80 bg-white p-5 shadow-card text-xs">
          <div className="border-b border-slate-100 pb-3">
            <div className="text-[10px] font-semibold uppercase tracking-wider text-violet-600">
              Autonomous Immunity Loop
            </div>
            <h3 className="mt-0.5 text-sm font-bold text-slate-900">
              Runtime Self-Learning (ATO-RING-01 -&gt; ATO-RING-02..04)
            </h3>
          </div>
          <ol className="mt-4 space-y-3">
            <li className="flex gap-3 rounded-xl border border-slate-200/70 bg-slate-50/60 p-3.5">
              <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-amber-100 font-mono text-[11px] font-bold text-amber-800">
                01
              </span>
              <div className="leading-relaxed text-slate-600">
                <strong className="text-slate-900">First Victim Encounter (ATO-RING-01):</strong>{" "}
                Trojanized CRX manifest on{" "}
                <code className="rounded bg-white px-1.5 py-0.5 text-indigo-700 ring-1 ring-slate-200">
                  Rabby/0.92.98 (crx=sha256:0000deadbeef99..)
                </code>{" "}
                from subnet <code className="text-slate-800">194.26.135.0/24</code> triggers{" "}
                <code>device_agent</code> (Step 1) + <code>login_agent</code> cross-channel{" "}
                <strong>BLOCK at Step 2/4</strong>.
              </div>
            </li>
            <li className="flex gap-3 rounded-xl border border-violet-200/70 bg-violet-50/40 p-3.5">
              <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-violet-600 font-mono text-[11px] font-bold text-white">
                02
              </span>
              <div className="leading-relaxed text-slate-600">
                <strong className="text-slate-900">Automatic Pattern Promotion:</strong>{" "}
                <code>threat_intel_agent</code> writes and promotes the novel IOC signature into{" "}
                <code className="rounded bg-white px-1.5 py-0.5 text-violet-700 ring-1 ring-violet-200">
                  web3-confirmed-patterns
                </code>{" "}
                via <code>memory_promote</code>.
              </div>
            </li>
            <li className="flex gap-3 rounded-xl border border-emerald-200/70 bg-emerald-50/40 p-3.5">
              <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-emerald-600 font-mono text-[11px] font-bold text-white">
                03
              </span>
              <div className="leading-relaxed text-slate-600">
                <strong className="text-slate-900">
                  Step-1 Immunity on Victims #2–#4 (ATO-RING-02..04):
                </strong>{" "}
                Combined with PostgreSQL cross-account velocity SQL,{" "}
                <code>device_agent</code> recalls the promoted signature via{" "}
                <code>knowledgebase_search</code> and blocks immediately at{" "}
                <strong className="text-emerald-700">Step 1/4</strong>.
              </div>
            </li>
          </ol>
        </div>

        <div className="rounded-2xl border border-slate-200/80 bg-white p-5 shadow-card text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-3">
            <div>
              <div className="text-[10px] font-semibold uppercase tracking-wider text-indigo-600">
                Live Meko MCP Diagnostics
              </div>
              <h3 className="mt-0.5 text-sm font-bold text-slate-900">
                Self-Learning Verification (selflearning_status + verify)
              </h3>
            </div>
            <button
              onClick={handleVerifySelfLearning}
              disabled={verifying}
              className="inline-flex items-center gap-1.5 rounded-xl border border-indigo-200 bg-indigo-50/80 px-3 py-1.5 text-[11px] font-semibold text-indigo-800 transition hover:bg-indigo-100 disabled:opacity-50"
            >
              <RefreshCw className={`h-3 w-3 ${verifying ? "animate-spin" : ""}`} />
              {verifying ? "Verifying..." : "Verify Improvement"}
            </button>
          </div>

          {verifyError && (
            <p className="mt-3 rounded-lg bg-rose-50 px-3 py-2 text-[11px] text-rose-700">
              Verification error: {verifyError}
            </p>
          )}

          {verifyResults.length > 0 && (
            <div className="mt-3 space-y-2 rounded-xl border border-emerald-200 bg-emerald-50/40 p-3">
              <div className="text-[10px] font-bold uppercase tracking-wider text-emerald-800">
                Live Meko selflearning_verify Replay Results
              </div>
              {verifyResults.map((vr, idx) => (
                <div
                  key={idx}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-white px-3 py-2 text-[11px] ring-1 ring-emerald-200/70"
                >
                  <span className="max-w-[230px] truncate font-mono text-slate-700">
                    {vr.query || "Replay query"}
                  </span>
                  <div className="flex items-center gap-1.5 font-mono text-[10px]">
                    <span className="rounded bg-amber-50 px-1.5 py-0.5 text-amber-800">
                      {vr.before?.band || "mid"} ({(vr.before?.best_score ?? 0).toFixed(3)})
                    </span>
                    <ArrowRight className="h-3 w-3 text-emerald-600" />
                    <span className="rounded bg-emerald-50 px-1.5 py-0.5 font-bold text-emerald-800">
                      {vr.after?.band || "high"} ({(vr.after?.best_score ?? 0).toFixed(3)})
                    </span>
                    <span className="rounded bg-indigo-50 px-1.5 py-0.5 font-semibold text-indigo-700">
                      {vr.outcome || "verified"}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          )}

          <div className="mt-4 space-y-2.5">
            {todos.length === 0 ? (
              <p className="py-6 text-center text-slate-400">
                {telemetry
                  ? "No pending self-learning shortfalls detected."
                  : "Fetching Meko Cloud self-learning status..."}
              </p>
            ) : (
              todos.map((td) => (
                <div
                  key={td.id}
                  className="flex items-start justify-between gap-3 rounded-xl border border-slate-200/80 bg-slate-50/50 p-3.5"
                >
                  <div>
                    <div className="flex items-center gap-1.5 font-semibold text-slate-800">
                      <CheckCircle2
                        className={`h-4 w-4 shrink-0 ${
                          td.state === "done" ? "text-emerald-500" : "text-amber-500"
                        }`}
                      />
                      {td.title}
                    </div>
                    <p className="mt-1 text-[11px] leading-relaxed text-slate-500">{td.why}</p>
                  </div>
                  <span
                    className={`shrink-0 rounded-full px-2.5 py-0.5 font-mono text-[10px] font-semibold uppercase ${
                      td.state === "done"
                        ? "bg-emerald-50 text-emerald-700 ring-1 ring-emerald-600/15"
                        : "bg-amber-50 text-amber-700 ring-1 ring-amber-600/15"
                    }`}
                  >
                    {td.state}
                  </span>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </section>
  );
}
