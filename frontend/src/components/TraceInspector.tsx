import React, { useMemo, useState } from "react";
import {
  Bookmark,
  Bot,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Code2,
  Copy,
  Database,
  FileSearch,
  Globe,
  ShieldAlert,
  Terminal,
} from "lucide-react";
import {
  AgentDecision,
  badgeClass,
  describeCountermeasureCalldata,
  formatProviderLabel,
  isLockedAccountEcho,
  parseMekoSnippet,
  parseRiskScoreBreakdown,
  splitReasonAndAnalyst,
  TraceDetail,
} from "@/lib/types";

interface TraceInspectorProps {
  decisions: AgentDecision[];
  selectedTrace: TraceDetail | null;
  llmProvider?: string;
  onSelectDecision: (decisionId: string) => void;
  onAskAiTrace?: (trace: TraceDetail) => void;
}

export function TraceInspector({
  decisions,
  selectedTrace,
  llmProvider,
  onSelectDecision,
  onAskAiTrace,
}: TraceInspectorProps) {
  const [filter, setFilter] = useState<"ALL" | "BLOCK" | "STEP_UP" | "ALLOW">("ALL");
  const [showRawJson, setShowRawJson] = useState(false);
  const [showRawSnippets, setShowRawSnippets] = useState(false);
  const [copiedRevoke, setCopiedRevoke] = useState(false);
  const [showSiem, setShowSiem] = useState(false);

  const cleanDecisions = useMemo(() => {
    const nonEcho = decisions.filter((d) => !isLockedAccountEcho(d.reason));
    return nonEcho.length > 0 ? nonEcho : decisions;
  }, [decisions]);

  const filteredDecisions = useMemo(() => {
    return filter === "ALL"
      ? cleanDecisions
      : cleanDecisions.filter((d) => d.decision === filter);
  }, [cleanDecisions, filter]);

  const featuredBookmarks = useMemo(() => {
    const crossBlock = cleanDecisions.find(
      (d) => d.decision === "BLOCK" && d.reason.includes("Cross-channel signals in Meko")
    );
    const selfLearnBlock =
      cleanDecisions.find((d) => d.reason.includes("Self-learning hit:")) ||
      cleanDecisions.find((d) => d.reason.includes("Matched confirmed attacker pattern"));
    const allowTravel = cleanDecisions.find((d) => d.decision === "ALLOW");

    return [
      crossBlock && {
        id: crossBlock.decision_id,
        tag: "Walkthrough #1 · BLOCK",
        title: "Cross-Channel Signal Correlation",
        desc: `${crossBlock.user_id}: Login probe + Device hijack combined via Meko`,
        tone: "border-rose-200 bg-rose-50/50 hover:bg-rose-50",
      },
      selfLearnBlock && {
        id: selfLearnBlock.decision_id,
        tag: "Walkthrough #2 · SELF-LEARNING",
        title: "Auto-Promoted Fraud Ring Immunity",
        desc: `${selfLearnBlock.user_id}: Blocked at Step 1 using learned KB + Postgres SQL`,
        tone: "border-violet-200 bg-violet-50/50 hover:bg-violet-50",
      },
      allowTravel && {
        id: allowTravel.decision_id,
        tag: "Walkthrough #3 · ALLOW (0% FP)",
        title: "Benign Passkey Travel Guardrail",
        desc: `${allowTravel.user_id}: Legitimate geo change verified with zero false block`,
        tone: "border-emerald-200 bg-emerald-50/50 hover:bg-emerald-50",
      },
    ].filter(Boolean) as {
      id: string;
      tag: string;
      title: string;
      desc: string;
      tone: string;
    }[];
  }, [cleanDecisions]);

  const pgCtx = selectedTrace?.decision.postgres_context;
  const parsed = useMemo(
    () => (selectedTrace ? splitReasonAndAnalyst(selectedTrace.decision.reason) : null),
    [selectedTrace]
  );
  const breakdown = useMemo(
    () => (selectedTrace ? parseRiskScoreBreakdown(selectedTrace.decision) : null),
    [selectedTrace]
  );
  const parsedRetrievals = useMemo(
    () =>
      selectedTrace
        ? selectedTrace.decision.meko_retrievals.map(parseMekoSnippet)
        : [],
    [selectedTrace]
  );
  const parsedTimeline = useMemo(
    () =>
      (selectedTrace?.user_timeline || []).map((step) => ({
        step,
        signalsText: splitReasonAndAnalyst(step.reason).signals.join(" · "),
      })),
    [selectedTrace]
  );

  return (
    <section className="space-y-4">
      {featuredBookmarks.length > 0 && (
        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          {featuredBookmarks.map((bm) => {
            const active = selectedTrace?.decision.decision_id === bm.id;
            return (
              <button
                key={bm.id}
                onClick={() => onSelectDecision(bm.id)}
                className={`rounded-2xl border p-4 text-left transition shadow-sm ${bm.tone} ${
                  active ? "ring-2 ring-indigo-600" : ""
                }`}
              >
                <div className="flex items-center justify-between text-[10px] font-bold uppercase tracking-wider text-slate-600">
                  <span className="inline-flex items-center gap-1">
                    <Bookmark className="h-3 w-3 text-indigo-600" />
                    {bm.tag}
                  </span>
                  {active && (
                    <span className="rounded bg-indigo-600 px-1.5 py-0.5 text-[9px] text-white">
                      Viewing
                    </span>
                  )}
                </div>
                <div className="mt-1 text-xs font-bold text-slate-900">{bm.title}</div>
                <p className="mt-0.5 text-[11px] text-slate-600">{bm.desc}</p>
              </button>
            );
          })}
        </div>
      )}

      <div className="rounded-2xl border border-slate-200/80 bg-white p-4 shadow-card">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-3">
          <div className="flex items-center gap-2 text-xs font-semibold text-slate-700">
            <FileSearch className="h-4 w-4 text-indigo-600" />
            All Flagged &amp; Edge-Case Decisions
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            {(["ALL", "BLOCK", "STEP_UP", "ALLOW"] as const).map((f) => (
              <button
                key={f}
                onClick={() => setFilter(f)}
                className={`rounded-lg px-2.5 py-1 text-xs font-medium transition ${
                  filter === f
                    ? "bg-indigo-600 text-white shadow-sm"
                    : "bg-slate-100 text-slate-600 hover:bg-slate-200/70 hover:text-slate-900"
                }`}
              >
                {f === "ALLOW" ? "ALLOW (Edge Cases)" : f}
              </button>
            ))}
          </div>
        </div>

        <div className="mt-3 flex flex-wrap gap-2">
          {filteredDecisions.map((d) => {
            const active = selectedTrace?.decision.decision_id === d.decision_id;
            return (
              <button
                key={d.decision_id}
                onClick={() => onSelectDecision(d.decision_id)}
                className={`inline-flex items-center gap-1.5 rounded-xl border px-3 py-1.5 font-mono text-[11px] font-medium transition ${
                  active
                    ? "border-indigo-500 bg-indigo-50/80 text-indigo-900 shadow-sm ring-2 ring-indigo-500/15"
                    : "border-slate-200 bg-white text-slate-700 hover:border-slate-300 hover:bg-slate-50"
                }`}
              >
                <span className="font-semibold">{d.user_id}</span>
                <span className="text-slate-400">·</span>
                <span className="text-slate-500">{d.channel}</span>
                <span
                  className={`ml-0.5 rounded px-1.5 py-0.5 text-[10px] font-bold ${badgeClass(
                    d.decision
                  )}`}
                >
                  {d.decision}
                </span>
              </button>
            );
          })}
        </div>
      </div>

      {selectedTrace && parsed && breakdown ? (
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
          <div className="space-y-4 rounded-2xl border border-slate-200/80 bg-white p-5 shadow-card text-xs">
            <div className="flex items-center justify-between border-b border-slate-100 pb-3.5">
              <div>
                <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                  Audit Decision Record
                </div>
                <h3 className="mt-0.5 flex items-center gap-2 text-sm font-bold text-slate-900">
                  <ShieldAlert className="h-4 w-4 text-indigo-600" />
                  {selectedTrace.decision.decision_id}
                </h3>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {onAskAiTrace && (
                  <button
                    onClick={() => onAskAiTrace(selectedTrace)}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-violet-200 bg-violet-50/80 px-2.5 py-1 text-xs font-semibold text-violet-700 transition hover:bg-violet-100"
                  >
                    <Bot className="h-3.5 w-3.5" />
                    AI Audit Brief
                  </button>
                )}
                <span
                  className={`rounded-lg px-3 py-1 font-mono text-xs font-semibold ${badgeClass(
                    selectedTrace.decision.decision
                  )}`}
                >
                  {selectedTrace.decision.decision} · {selectedTrace.decision.risk_score}/100
                </span>
              </div>
            </div>

            <div className="rounded-xl border border-slate-200/90 bg-slate-50/70 p-3.5">
              <div className="flex items-center justify-between text-[11px] font-semibold text-slate-700">
                <span>Risk Score Composition</span>
                <span className="font-mono text-slate-900">
                  {breakdown.totalScore} / 100 pts
                </span>
              </div>

              <div className="relative mt-3 h-4 w-full overflow-hidden rounded-full bg-slate-200/80">
                <div className="flex h-full w-full">
                  {breakdown.barBasePct > 0 && (
                    <div
                      style={{ width: `${breakdown.barBasePct}%` }}
                      title={`Single-Channel Base Share: ${breakdown.barBasePct}%`}
                      className="h-full bg-amber-400 transition-all"
                    />
                  )}
                  {breakdown.barCrossPct > 0 && (
                    <div
                      style={{ width: `${breakdown.barCrossPct}%` }}
                      title={`Meko Cross-Channel Signal Share: ${breakdown.barCrossPct}%`}
                      className="h-full bg-indigo-600 transition-all"
                    />
                  )}
                  {breakdown.barPatternPct > 0 && (
                    <div
                      style={{ width: `${breakdown.barPatternPct}%` }}
                      title={`Meko Confirmed / Self-Learned Pattern Share: ${breakdown.barPatternPct}%`}
                      className="h-full bg-violet-600 transition-all"
                    />
                  )}
                  {breakdown.barPgPct > 0 && (
                    <div
                      style={{ width: `${breakdown.barPgPct}%` }}
                      title={`Postgres SQL Cross-Account Velocity Share: ${breakdown.barPgPct}%`}
                      className="h-full bg-sky-500 transition-all"
                    />
                  )}
                </div>
                <div
                  style={{ left: "32%" }}
                  title="STEP_UP Threshold (32)"
                  className="pointer-events-none absolute inset-y-0 border-l-2 border-dashed border-amber-800/60"
                />
                <div
                  style={{ left: "75%" }}
                  title="BLOCK Threshold (75)"
                  className="pointer-events-none absolute inset-y-0 border-l-2 border-dashed border-rose-700"
                />
              </div>

              <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-[10px] font-medium text-slate-500">
                <div className="flex flex-wrap items-center gap-2.5">
                  <span className="inline-flex items-center gap-1">
                    <span className="h-2 w-2 rounded-sm bg-amber-400" />
                    Single-Channel ({breakdown.rawBaseScore} pts)
                  </span>
                  {breakdown.rawCrossBoost > 0 && (
                    <span className="inline-flex items-center gap-1 text-indigo-700">
                      <span className="h-2 w-2 rounded-sm bg-indigo-600" />
                      +Meko Signals (+{breakdown.rawCrossBoost} pts)
                    </span>
                  )}
                  {breakdown.rawPatternBoost > 0 && (
                    <span className="inline-flex items-center gap-1 text-violet-700">
                      <span className="h-2 w-2 rounded-sm bg-violet-600" />
                      +Meko Pattern KB (+{breakdown.rawPatternBoost} pts)
                    </span>
                  )}
                  {breakdown.rawPgBoost > 0 && (
                    <span className="inline-flex items-center gap-1 text-sky-700">
                      <span className="h-2 w-2 rounded-sm bg-sky-500" />
                      +Postgres SQL (+{breakdown.rawPgBoost} pts)
                    </span>
                  )}
                  {breakdown.fpAttenuation > 0 && (
                    <span className="inline-flex items-center gap-1 text-emerald-700">
                      <span className="h-2 w-2 rounded-sm bg-emerald-500" />
                      [FP-CLEARED] (-{breakdown.fpAttenuation} pts)
                    </span>
                  )}
                  {breakdown.greyZoneDelta !== 0 && (
                    <span className="inline-flex items-center gap-1 text-slate-700">
                      Grey-Zone ({breakdown.greyZoneDelta > 0 ? `+${breakdown.greyZoneDelta}` : breakdown.greyZoneDelta} pts)
                    </span>
                  )}
                </div>
                <span className="font-mono text-rose-700">┆ 75 = BLOCK</span>
              </div>
            </div>

            {parsed.analystNote && (
              <div className="rounded-xl border border-indigo-200/80 bg-gradient-to-br from-indigo-50/70 via-white to-sky-50/60 p-4">
                <div className="flex items-center gap-1.5 text-xs font-semibold text-indigo-700">
                  <Bot className="h-4 w-4" />
                  {parsed.analystLabel || formatProviderLabel(llmProvider)} Security Analyst Brief
                  <span className="ml-auto font-mono text-[11px] font-normal text-slate-500">
                    {selectedTrace.decision.tokens_used} tokens
                  </span>
                </div>
                <p className="mt-1.5 text-xs leading-relaxed text-slate-700">
                  {parsed.analystNote}
                </p>
              </div>
            )}

            {selectedTrace.user && (
              <div className="rounded-xl border border-slate-200/80 bg-slate-50/60 p-3.5">
                <div className="mb-2 font-semibold text-slate-800">
                  Account Baseline ({selectedTrace.user.handle})
                </div>
                <div className="grid grid-cols-2 gap-2 font-mono text-[11px]">
                  <div className="rounded-lg bg-white p-2 ring-1 ring-slate-200/70">
                    <div className="text-[10px] text-slate-400">Home Location</div>
                    <div className="font-semibold text-slate-800">
                      {selectedTrace.user.home_city}, {selectedTrace.user.home_country}
                    </div>
                  </div>
                  <div className="rounded-lg bg-white p-2 ring-1 ring-slate-200/70">
                    <div className="text-[10px] text-slate-400">Portfolio Balance</div>
                    <div className="font-semibold text-slate-800">
                      ${selectedTrace.user.account_balance_usd.toLocaleString()}
                    </div>
                  </div>
                </div>
              </div>
            )}

            {pgCtx && (
              <div className="rounded-xl border border-indigo-200/70 bg-indigo-50/35 p-3.5">
                <div className="mb-2 flex items-center gap-1.5 font-semibold text-indigo-800">
                  <Database className="h-3.5 w-3.5 text-indigo-600" />
                  PostgreSQL In-Context SQL Telemetry
                </div>
                <div className="grid grid-cols-3 gap-2 font-mono text-[11px]">
                  <div className="rounded-lg bg-white p-2 ring-1 ring-indigo-100">
                    <div className="text-[10px] text-slate-400">Ledger Lock</div>
                    <div className="font-semibold text-slate-800">
                      {pgCtx.user_account_status || "NORMAL"}
                    </div>
                  </div>
                  <div className="rounded-lg bg-white p-2 ring-1 ring-indigo-100">
                    <div className="text-[10px] text-slate-400">/24 Subnet Users</div>
                    <div className="font-semibold text-slate-800">
                      {pgCtx.subnet_distinct_users}
                    </div>
                  </div>
                  <div className="rounded-lg bg-white p-2 ring-1 ring-indigo-100">
                    <div className="text-[10px] text-slate-400">Ext Spread</div>
                    <div className="font-semibold text-slate-800">
                      {pgCtx.extension_distinct_users} users
                    </div>
                  </div>
                </div>
              </div>
            )}

            {selectedTrace.event && (
              <div className="rounded-xl border border-slate-200/80 bg-slate-50/60 p-3.5">
                <div className="mb-2 flex items-center gap-1.5 font-semibold text-slate-800">
                  <Globe className="h-3.5 w-3.5 text-sky-600" />
                  Triggering Event ({selectedTrace.event.event_id} ·{" "}
                  {selectedTrace.event.event_type})
                </div>
                <div className="grid grid-cols-2 gap-1.5 font-mono text-[11px] text-slate-600">
                  <span>
                    IP: <strong className="text-slate-800">{selectedTrace.event.ip_address}</strong>{" "}
                    {selectedTrace.event.is_tor_vpn && (
                      <span className="rounded bg-rose-100 px-1 text-[10px] font-semibold text-rose-700">
                        Tor/VPN
                      </span>
                    )}
                  </span>
                  <span>
                    Geo:{" "}
                    <strong className="text-slate-800">
                      {selectedTrace.event.geo_city}, {selectedTrace.event.geo_country}
                    </strong>
                  </span>
                  <span className="truncate">
                    Device:{" "}
                    <strong className="text-slate-800">{selectedTrace.event.device_hash}</strong>
                  </span>
                  <span className="truncate">
                    Wallet Ext:{" "}
                    <strong className="text-slate-800">
                      {selectedTrace.event.wallet_extension}
                    </strong>
                  </span>
                </div>
              </div>
            )}

            {Boolean(selectedTrace.revoke_calldata || selectedTrace.siem_payload) && (
              <div className="space-y-2 rounded-xl border border-rose-200/80 bg-rose-50/40 p-3.5">
                <div className="flex items-center justify-between gap-2 font-semibold text-rose-900">
                  <span>Executable Web3 &amp; SOAR Countermeasures</span>
                  {Boolean(selectedTrace.siem_payload) && (
                    <button
                      onClick={() => setShowSiem((v) => !v)}
                      className="inline-flex items-center gap-1 rounded bg-white px-2 py-1 text-[11px] font-semibold text-slate-700 ring-1 ring-slate-200 hover:bg-slate-50"
                    >
                      <Terminal className="h-3 w-3 text-indigo-600" />
                      {showSiem ? "Hide SIEM JSON" : "SIEM Freeze JSON"}
                    </button>
                  )}
                </div>
                {selectedTrace.revoke_calldata && (
                  <div className="flex items-center justify-between gap-2 rounded-lg bg-white p-2 ring-1 ring-rose-200/80">
                    <div className="min-w-0 flex-1">
                      <div className="text-[11px] font-medium text-slate-600">
                        {describeCountermeasureCalldata(selectedTrace.revoke_calldata).title}
                      </div>
                      <div className="truncate font-mono text-[11px] font-semibold text-rose-800">
                        {selectedTrace.revoke_calldata}
                      </div>
                    </div>
                    <button
                      onClick={async () => {
                        try {
                          await navigator.clipboard.writeText(selectedTrace.revoke_calldata || "");
                          setCopiedRevoke(true);
                          setTimeout(() => setCopiedRevoke(false), 1800);
                        } catch {
                          // ignore clipboard errors
                        }
                      }}
                      className="inline-flex shrink-0 items-center gap-1 rounded-md bg-rose-50 px-2.5 py-1 text-[11px] font-semibold text-rose-800 hover:bg-rose-100"
                    >
                      <Copy className="h-3 w-3" />
                      {copiedRevoke ? "Copied" : "Copy"}
                    </button>
                  </div>
                )}
                {showSiem && Boolean(selectedTrace.siem_payload) && (
                  <pre className="max-h-40 overflow-auto rounded-lg border border-slate-200 bg-slate-900 p-2.5 font-mono text-[11px] text-emerald-300">
                    {JSON.stringify(selectedTrace.siem_payload, null, 2)}
                  </pre>
                )}
              </div>
            )}

            <div className="rounded-xl border border-slate-200/80 bg-slate-50/60 p-3.5">
              <button
                onClick={() => setShowRawJson((v) => !v)}
                className="flex w-full items-center justify-between font-semibold text-slate-800"
              >
                <span>Meko Cloud Portal Live Trace (Raw JSON)</span>
                {showRawJson ? (
                  <ChevronUp className="h-4 w-4 text-slate-400" />
                ) : (
                  <ChevronDown className="h-4 w-4 text-slate-400" />
                )}
              </button>
              <div className="mt-1 font-mono text-[10px] text-slate-500">
                Conv: {selectedTrace.decision.meko_conversation_id || "—"} · Msg:{" "}
                {selectedTrace.decision.meko_message_id || "—"}
              </div>
              {showRawJson &&
                (selectedTrace.meko_live_decision_trace ? (
                  <pre className="mt-2.5 max-h-44 overflow-auto rounded-lg border border-slate-200 bg-white p-3 font-mono text-[10px] leading-relaxed text-slate-700">
                    {JSON.stringify(selectedTrace.meko_live_decision_trace, null, 2)}
                  </pre>
                ) : (
                  <p className="mt-2 text-[11px] text-slate-500">
                    No remote trace turn stored (clean benign edge case or pre-locked account).
                  </p>
                ))}
            </div>
          </div>

          <div className="space-y-4 rounded-2xl border border-slate-200/80 bg-white p-5 shadow-card text-xs">
            <div className="border-b border-slate-100 pb-3.5">
              <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                End-to-End Provenance
              </div>
              <h3 className="mt-0.5 flex items-center gap-2 text-sm font-bold text-slate-900">
                <CheckCircle2 className="h-4 w-4 text-emerald-600" />
                Meko Context Evidence &amp; Account Timeline
              </h3>
            </div>

            <div className="rounded-xl border border-emerald-200/80 bg-emerald-50/35 p-3.5">
              <div className="mb-2 flex items-center justify-between">
                <span className="font-semibold text-emerald-900">
                  Meko Memories &amp; Playbook Hits ({selectedTrace.decision.meko_retrievals.length})
                </span>
                {selectedTrace.decision.meko_retrievals.length > 0 && (
                  <button
                    onClick={() => setShowRawSnippets((v) => !v)}
                    className="inline-flex items-center gap-1 text-[11px] font-medium text-emerald-800 hover:underline"
                  >
                    <Code2 className="h-3 w-3" />
                    {showRawSnippets ? "Structured Cards" : "Raw Log"}
                  </button>
                )}
              </div>
              {selectedTrace.decision.meko_retrievals.length === 0 ? (
                <p className="text-slate-600">
                  First anomalous probe on this account — risk signal saved into{" "}
                  <code className="rounded bg-white px-1 py-0.5 text-indigo-700">
                    web3-risk-signals
                  </code>{" "}
                  for downstream agents.
                </p>
              ) : (
                <ul className="space-y-2">
                  {parsedRetrievals.map((card, i) => (
                      <li
                        key={i}
                        className="rounded-xl border border-emerald-200/70 bg-white p-3 text-[11px] shadow-sm"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-bold text-slate-900">{card.title}</span>
                          <span
                            className={`rounded-full px-2 py-0.5 font-mono text-[10px] font-semibold ${
                              card.isAutoLearned
                                ? "bg-violet-50 text-violet-700 ring-1 ring-violet-200"
                                : card.kind === "risk_signal"
                                ? "bg-amber-50 text-amber-800 ring-1 ring-amber-200"
                                : "bg-emerald-50 text-emerald-700 ring-1 ring-emerald-200"
                            }`}
                          >
                            {card.badge}
                          </span>
                        </div>
                        {showRawSnippets ? (
                          <p className="mt-1.5 break-all font-mono text-[10px] text-slate-500">
                            {card.raw}
                          </p>
                        ) : (
                          <>
                            {card.meta.length > 0 && (
                              <div className="mt-1.5 flex flex-wrap gap-1.5">
                                {card.meta.map((m, mi) => (
                                  <span
                                    key={mi}
                                    className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] text-slate-600"
                                  >
                                    {m.label}: <strong>{m.value}</strong>
                                  </span>
                                ))}
                              </div>
                            )}
                            <p className="mt-1.5 text-slate-700">{card.summary}</p>
                          </>
                        )}
                      </li>
                  ))}
                </ul>
              )}
            </div>

            <div>
              <div className="mb-2.5 text-[11px] font-semibold text-slate-500">
                Chronological Account Activity ({selectedTrace.user_timeline.length} events)
              </div>
              <div className="max-h-[420px] space-y-2 overflow-y-auto pr-1">
                {parsedTimeline.map(({ step, signalsText }) => {
                  const isCurrent = step.decision_id === selectedTrace.decision.decision_id;
                  return (
                    <button
                      type="button"
                      key={step.decision_id}
                      onClick={() => onSelectDecision(step.decision_id)}
                      className={`w-full rounded-xl border p-3 text-left transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500 ${
                        isCurrent
                          ? "border-indigo-400 bg-indigo-50/40 ring-2 ring-indigo-500/15"
                          : "border-slate-200/80 bg-slate-50/40 hover:border-slate-300 hover:bg-white"
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-[11px] font-semibold text-indigo-700">
                          seq #{step.seq_no} · {step.agent_name}
                        </span>
                        <span
                          className={`shrink-0 rounded-md px-2 py-0.5 font-mono text-[11px] font-semibold ${badgeClass(
                            step.decision
                          )}`}
                        >
                          {step.decision}
                        </span>
                      </div>
                      <p className="mt-1 text-[11px] text-slate-600">
                        {signalsText}
                      </p>
                    </button>
                  );
                })}
              </div>
            </div>
          </div>
        </div>
      ) : (
        <div className="rounded-2xl border border-slate-200/80 bg-white p-10 text-center text-xs text-slate-400 shadow-card">
          Run a benchmark first, then select any decision or ATO case to inspect its full Trace.
        </div>
      )}
    </section>
  );
}
