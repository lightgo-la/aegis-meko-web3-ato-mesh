import React, { useEffect, useMemo, useState } from "react";
import {
  ArrowRight,
  ArrowUpRight,
  Bot,
  ChevronDown,
  ChevronUp,
  Download,
  Search,
  ShieldCheck,
  ShieldX,
  Sparkles,
} from "lucide-react";
import { ALL_EXPORT_FORMATS, downloadExportFile, ExportFormat } from "@/lib/exportClient";
import {
  AgentDecision,
  AttackCaseComparison,
  badgeClass,
  SCENARIO_STEPS,
  splitReasonAndAnalyst,
} from "@/lib/types";

interface CasesTableProps {
  apiBase?: string;
  cases: AttackCaseComparison[];
  decisions: AgentDecision[];
  loading?: boolean;
  focusCaseRequest?: { caseId: string; nonce: number } | null;
  onInspectVictim: (userId: string) => void;
  onAskAiCase?: (c: AttackCaseComparison) => void;
  onExportStatus?: (msg: string) => void;
}

const SCENARIO_LABELS: Record<string, { label: string; pill: string }> = {
  ato_slow_burn: {
    label: "Slow-Burn Cross-Channel",
    pill: "bg-sky-50 text-sky-700 ring-1 ring-inset ring-sky-600/15",
  },
  ato_repeat_attacker: {
    label: "Known Drainer Pattern",
    pill: "bg-indigo-50 text-indigo-700 ring-1 ring-inset ring-indigo-600/15",
  },
  ato_fraud_ring: {
    label: "Novel Fraud Ring (Self-Learning)",
    pill: "bg-violet-50 text-violet-700 ring-1 ring-inset ring-violet-600/15",
  },
};

function ChannelStepChain({
  scenarioTag,
  blockedStep,
  totalSteps,
  isMeko,
}: {
  scenarioTag: string;
  blockedStep: number | null;
  totalSteps: number;
  isMeko: boolean;
}) {
  const names =
    SCENARIO_STEPS[scenarioTag] ||
    Array.from({ length: totalSteps }, (_, i) => `S${i + 1}`);

  return (
    <div className="flex flex-wrap items-center gap-1">
      {names.slice(0, totalSteps).map((name, idx) => {
        const stepNum = idx + 1;
        const isInterceptedHere = isMeko && blockedStep === stepNum && stepNum < totalSteps;
        const isPreventedAfter = isMeko && blockedStep != null && stepNum > blockedStep;
        const isDrainHit =
          stepNum === totalSteps && (!isMeko || blockedStep === totalSteps || blockedStep == null);

        let cls = "bg-slate-100 text-slate-600 ring-1 ring-slate-200/80";
        if (isInterceptedHere) {
          cls = "bg-emerald-600 text-white font-semibold shadow-sm";
        } else if (isPreventedAfter) {
          cls = "bg-slate-50 text-slate-400 line-through ring-1 ring-slate-200/50";
        } else if (isDrainHit) {
          cls = "bg-rose-100 text-rose-800 font-semibold ring-1 ring-rose-300";
        } else if (isMeko && blockedStep != null && stepNum < blockedStep) {
          cls = "bg-amber-50 text-amber-800 ring-1 ring-amber-300/70";
        }

        return (
          <React.Fragment key={stepNum}>
            <span className={`rounded px-1.5 py-0.5 font-mono text-[11px] ${cls}`}>
              {stepNum}.{name}
              {isInterceptedHere ? " ✓" : ""}
            </span>
            {stepNum < totalSteps && <span className="text-[11px] text-slate-400">→</span>}
          </React.Fragment>
        );
      })}
    </div>
  );
}

function CaseComparisonDetail({
  c,
  victimDecisions,
  analystNote,
}: {
  c: AttackCaseComparison;
  victimDecisions: AgentDecision[];
  analystNote: string | null;
}) {
  return (
    <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
      {/* Without Meko Card */}
      <div className="rounded-xl border border-rose-200/80 bg-white p-4 shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="inline-flex items-center gap-1.5 text-xs font-bold text-rose-700">
            <ShieldX className="h-4 w-4" />
            Without Meko (Isolated Agents)
          </span>
          <span className="rounded-md bg-rose-50 px-2 py-0.5 font-mono text-[11px] font-semibold text-rose-700">
            Drain Reached (Step {c.without_meko_step || c.total_steps}/{c.total_steps})
          </span>
        </div>
        <p className="mt-2 text-xs text-slate-600">
          Each channel agent saw only its isolated slice (score 25–58 &lt; 75 block threshold),
          allowing the attacker to reach the final{" "}
          <strong className="text-rose-700">
            ${c.at_risk_usd.toLocaleString("en-US", { maximumFractionDigits: 0 })}
          </strong>{" "}
          drain step.
        </p>
        <div className="mt-3">
          <ChannelStepChain
            scenarioTag={c.scenario_tag}
            blockedStep={c.without_meko_step}
            totalSteps={c.total_steps}
            isMeko={false}
          />
        </div>
      </div>

      {/* With Meko Card */}
      <div className="rounded-xl border border-emerald-200/90 bg-white p-4 shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="inline-flex items-center gap-1.5 text-xs font-bold text-emerald-700">
            <ShieldCheck className="h-4 w-4" />
            With Meko Collective Memory + Postgres SQL
          </span>
          <span
            className={`rounded-md px-2 py-0.5 font-mono text-[11px] font-semibold ${badgeClass(
              c.with_meko_decision
            )}`}
          >
            Blocked @ Step {c.with_meko_step}/{c.total_steps} (+{c.steps_earlier_with_meko} early)
          </span>
        </div>
        <div className="mt-2 space-y-1.5">
          {victimDecisions.map((vd) => {
            const vp = splitReasonAndAnalyst(vd.reason);
            return (
              <div
                key={vd.decision_id}
                className="flex items-center justify-between gap-2 rounded-lg bg-slate-50 px-2.5 py-1.5 text-[11px]"
              >
                <span className="font-mono font-semibold text-indigo-700">{vd.agent_name}</span>
                <ArrowRight className="h-3 w-3 shrink-0 text-slate-400" />
                <span className="truncate text-slate-600">{vp.signals[0] || vd.reason}</span>
                <span
                  className={`shrink-0 rounded px-1.5 py-0.5 font-mono text-[10px] font-bold ${badgeClass(
                    vd.decision
                  )}`}
                >
                  {vd.decision} ({vd.risk_score})
                </span>
              </div>
            );
          })}
        </div>
        {analystNote && (
          <p className="mt-2.5 rounded-lg border border-indigo-100 bg-indigo-50/50 p-2.5 text-[11px] leading-relaxed text-slate-700">
            <strong className="text-indigo-700">AI Analyst Brief:</strong> {analystNote}
          </p>
        )}
      </div>
    </div>
  );
}

export function CasesTable({
  apiBase = "http://127.0.0.1:8080",
  cases,
  decisions,
  loading = false,
  focusCaseRequest = null,
  onInspectVictim,
  onAskAiCase,
  onExportStatus,
}: CasesTableProps) {
  const [scenarioFilter, setScenarioFilter] = useState<string>("ALL");
  const [sortBy, setSortBy] = useState<"default" | "risk_desc" | "lead_desc">("default");
  const [query, setQuery] = useState("");
  const [expandedCaseId, setExpandedCaseId] = useState<string | null>(null);
  const [busyFormat, setBusyFormat] = useState<ExportFormat | null>(null);

  useEffect(() => {
    if (!focusCaseRequest?.caseId) return;
    setScenarioFilter("ALL");
    setQuery("");
    setExpandedCaseId(focusCaseRequest.caseId);
  }, [focusCaseRequest]);

  const handleCasesExport = async (fmt: ExportFormat) => {
    if (busyFormat) return;
    setBusyFormat(fmt);
    try {
      const fn = await downloadExportFile(apiBase, fmt, "cases");
      onExportStatus?.(`Downloaded ${fn} (${fmt.toUpperCase()}) table export.`);
    } catch (err) {
      onExportStatus?.(`Failed exporting cases (${fmt.toUpperCase()}): ${String(err)}`);
    } finally {
      setBusyFormat(null);
    }
  };

  const filtered = useMemo(() => {
    const matched = cases.filter((c) => {
      if (scenarioFilter !== "ALL" && c.scenario_tag !== scenarioFilter) return false;
      if (query.trim()) {
        const q = query.toLowerCase();
        return (
          c.attack_case_id.toLowerCase().includes(q) ||
          c.victim_handle.toLowerCase().includes(q) ||
          c.scenario_tag.toLowerCase().includes(q)
        );
      }
      return true;
    });
    if (sortBy === "risk_desc") {
      return [...matched].sort((a, b) => b.at_risk_usd - a.at_risk_usd);
    }
    if (sortBy === "lead_desc") {
      return [...matched].sort(
        (a, b) => b.steps_earlier_with_meko - a.steps_earlier_with_meko
      );
    }
    return matched;
  }, [cases, scenarioFilter, query, sortBy]);

  const toggleExpanded = (caseId: string) => {
    setExpandedCaseId((prev) => (prev === caseId ? null : caseId));
  };

  return (
    <section className="overflow-hidden rounded-2xl border border-slate-200/80 bg-white shadow-card">
      {/* Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-100 bg-slate-50/60 px-5 py-3.5">
        <div className="flex flex-wrap items-center gap-1.5">
          {[
            { id: "ALL", label: `All Scenarios (${cases.length})` },
            { id: "ato_fraud_ring", label: "Self-Learning Ring" },
            { id: "ato_slow_burn", label: "Slow-Burn ATO" },
            { id: "ato_repeat_attacker", label: "Repeat Attacker" },
          ].map((f) => (
            <button
              key={f.id}
              onClick={() => setScenarioFilter(f.id)}
              className={`min-h-[38px] rounded-lg px-3 py-1.5 text-xs font-medium transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500 md:min-h-0 ${
                scenarioFilter === f.id
                  ? "bg-white text-indigo-700 shadow-sm ring-1 ring-slate-200"
                  : "text-slate-600 hover:bg-white/60 hover:text-slate-900"
              }`}
            >
              {f.label}
            </button>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <div className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2 py-1">
            <Download className="h-3.5 w-3.5 text-emerald-600" />
            <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-600">
              Export
            </span>
            {ALL_EXPORT_FORMATS.map((fmt) => (
              <button
                key={fmt}
                disabled={busyFormat !== null}
                onClick={() => handleCasesExport(fmt)}
                aria-label={`Export Cases Table as ${fmt.toUpperCase()}`}
                className="min-h-[32px] rounded px-2 py-1 font-mono text-[11px] font-bold uppercase text-slate-700 transition hover:bg-indigo-50 hover:text-indigo-700 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500 disabled:opacity-40 md:min-h-0 md:px-1.5 md:py-0.5"
              >
                {busyFormat === fmt ? ".." : fmt}
              </button>
            ))}
          </div>
          <div className="relative">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              aria-label="Filter attack cases by ID or Ethereum handle"
              placeholder="Filter case or .eth handle..."
              className="w-48 rounded-lg border border-slate-200 bg-white py-1.5 pl-8 pr-3 text-xs text-slate-800 placeholder:text-slate-400 focus:border-indigo-400 focus:outline-none focus:ring-2 focus:ring-indigo-100 sm:w-52"
            />
          </div>
        </div>
      </div>

      {/* Loading Skeleton State */}
      {loading && (
        <div aria-label="Loading attack cases" className="space-y-3 p-5">
          {[0, 1, 2, 3].map((idx) => (
            <div
              key={idx}
              className="h-14 animate-pulse rounded-xl border border-slate-100 bg-slate-50/90"
            />
          ))}
        </div>
      )}

      {/* Responsive Mobile Card Stack View (< md) — zero horizontal scrolling on phones */}
      {!loading && (
        <div className="space-y-3 p-4 md:hidden">
          {filtered.map((c) => {
            const sc = SCENARIO_LABELS[c.scenario_tag] || {
              label: c.scenario_tag,
              pill: "bg-slate-100 text-slate-700",
            };
            const isExpanded = expandedCaseId === c.attack_case_id;
            const victimDecisions = decisions.filter(
              (d) =>
                d.user_id === c.victim_user_id &&
                !d.reason.includes("Account locked") &&
                !d.reason.includes("already blocked")
            );
            const blockDec = victimDecisions.find((d) => d.decision === "BLOCK");
            const parsedBlock = blockDec ? splitReasonAndAnalyst(blockDec.reason) : null;

            return (
              <article
                key={c.attack_case_id}
                className="rounded-xl border border-slate-200/90 bg-white p-3.5 shadow-sm"
              >
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="font-mono text-xs font-bold text-slate-900">
                      {c.attack_case_id}
                    </div>
                    <div className="mt-0.5 font-mono text-[11px] text-slate-600">
                      {c.victim_handle}
                    </div>
                  </div>
                  <div className="text-right">
                    <div className="font-mono text-xs font-bold text-slate-900">
                      ${c.at_risk_usd.toLocaleString("en-US", { maximumFractionDigits: 0 })}
                    </div>
                    {c.steps_earlier_with_meko > 0 && (
                      <span className="mt-0.5 inline-flex rounded-full bg-emerald-50 px-2 py-0.5 text-[10px] font-semibold text-emerald-700">
                        +{c.steps_earlier_with_meko} steps early
                      </span>
                    )}
                  </div>
                </div>

                  <div className="mt-2 flex items-center justify-between gap-2">
                    <span className={`inline-flex rounded-full px-2.5 py-0.5 text-[11px] font-medium ${sc.pill}`}>
                      {sc.label}
                    </span>
                  </div>

                <div className="mt-2.5">
                  <ChannelStepChain
                    scenarioTag={c.scenario_tag}
                    blockedStep={c.with_meko_step}
                    totalSteps={c.total_steps}
                    isMeko={true}
                  />
                </div>

                <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-slate-100 pt-2.5">
                  <button
                    onClick={() => toggleExpanded(c.attack_case_id)}
                    aria-expanded={isExpanded}
                    className="inline-flex min-h-[40px] items-center gap-1 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-xs font-medium text-slate-700 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500"
                  >
                    {isExpanded ? (
                      <>
                        Hide Comparison <ChevronUp className="h-3.5 w-3.5" />
                      </>
                    ) : (
                      <>
                        Before vs After <ChevronDown className="h-3.5 w-3.5" />
                      </>
                    )}
                  </button>
                  <div className="flex items-center gap-1.5">
                    {onAskAiCase && (
                      <button
                        onClick={() => onAskAiCase(c)}
                        className="inline-flex min-h-[40px] items-center gap-1 rounded-lg border border-violet-200 bg-violet-50/80 px-3 py-2 text-xs font-semibold text-violet-700 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500"
                      >
                        <Bot className="h-3.5 w-3.5" />
                        Ask AI
                      </button>
                    )}
                    <button
                      onClick={() => onInspectVictim(c.victim_user_id)}
                      className="inline-flex min-h-[40px] items-center gap-1 rounded-lg border border-indigo-200 bg-indigo-50/70 px-3 py-2 text-xs font-semibold text-indigo-700 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500"
                    >
                      Trace <ArrowUpRight className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>

                {isExpanded && (
                  <div className="mt-3 border-t border-slate-100 pt-3">
                    <CaseComparisonDetail
                      c={c}
                      victimDecisions={victimDecisions}
                      analystNote={parsedBlock?.analystNote || null}
                    />
                  </div>
                )}
              </article>
            );
          })}
          {filtered.length === 0 && (
            <p className="py-8 text-center text-xs text-slate-500">
              No matching attack cases. Click &ldquo;Run A/B Benchmark&rdquo; above to populate evaluations.
            </p>
          )}
        </div>
      )}

      {/* Desktop & Tablet Accessible Table View (>= md) */}
      {!loading && (
        <div className="hidden overflow-x-auto md:block">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200/80 bg-slate-50/80 text-[11px] font-semibold uppercase tracking-wider text-slate-600">
              <tr>
                <th className="px-5 py-3.5">Case ID</th>
                <th className="px-3 py-3.5">Vector</th>
                <th className="px-3 py-3.5">Victim</th>
                <th className="px-3 py-3.5">
                  <button
                    type="button"
                    onClick={() =>
                      setSortBy((s) => (s === "risk_desc" ? "default" : "risk_desc"))
                    }
                    className="inline-flex items-center gap-1 font-semibold uppercase tracking-wider text-slate-700 hover:text-indigo-700 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500"
                  >
                    At-Risk {sortBy === "risk_desc" ? "↓" : ""}
                  </button>
                </th>
                <th className="px-4 py-3.5">With Meko Channel Chain (✓ Blocked · ~~Prevented~~)</th>
                <th className="px-3 py-3.5">
                  <button
                    type="button"
                    onClick={() =>
                      setSortBy((s) => (s === "lead_desc" ? "default" : "lead_desc"))
                    }
                    className="inline-flex items-center gap-1 font-semibold uppercase tracking-wider text-slate-700 hover:text-indigo-700 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500"
                  >
                    Lead Time {sortBy === "lead_desc" ? "↓" : ""}
                  </button>
                </th>
                <th className="px-5 py-3.5 text-right">Compare / Trace</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {filtered.map((c) => {
                const sc = SCENARIO_LABELS[c.scenario_tag] || {
                  label: c.scenario_tag,
                  pill: "bg-slate-100 text-slate-700",
                };
                const isRingSeed = c.attack_case_id === "ATO-RING-01";
                const isRingImmunity =
                  c.scenario_tag === "ato_fraud_ring" && c.attack_case_id !== "ATO-RING-01";
                const isExpanded = expandedCaseId === c.attack_case_id;
                const victimDecisions = decisions.filter(
                  (d) =>
                    d.user_id === c.victim_user_id &&
                    !d.reason.includes("Account locked") &&
                    !d.reason.includes("already blocked")
                );
                const blockDec = victimDecisions.find((d) => d.decision === "BLOCK");
                const parsedBlock = blockDec ? splitReasonAndAnalyst(blockDec.reason) : null;

                return (
                  <React.Fragment key={c.attack_case_id}>
                    <tr
                      onClick={() => toggleExpanded(c.attack_case_id)}
                      className={`cursor-pointer transition ${
                        isExpanded ? "bg-indigo-50/40" : "hover:bg-slate-50/90"
                      }`}
                    >
                      <td className="px-5 py-3.5">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            toggleExpanded(c.attack_case_id);
                          }}
                          aria-expanded={isExpanded}
                          aria-label={`Inspect before and after comparison for ${c.attack_case_id}`}
                          className="rounded font-mono font-semibold text-slate-900 hover:text-indigo-700 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500"
                        >
                          {c.attack_case_id}
                        </button>
                        {isRingSeed && (
                          <div className="mt-0.5 inline-flex items-center gap-1 text-[11px] font-semibold text-violet-700">
                            <Sparkles className="h-2.5 w-2.5" /> Learned &amp; Promoted
                          </div>
                        )}
                        {isRingImmunity && (
                          <div className="mt-0.5 inline-flex items-center gap-1 text-[11px] font-semibold text-emerald-700">
                            <Sparkles className="h-2.5 w-2.5" /> Auto-Learned Hit
                          </div>
                        )}
                      </td>
                      <td className="px-3 py-3.5">
                        <span
                          className={`inline-flex rounded-full px-2.5 py-0.5 text-[11px] font-medium ${sc.pill}`}
                        >
                          {sc.label}
                        </span>
                      </td>
                      <td className="px-3 py-3.5 font-mono font-medium text-slate-700">
                        {c.victim_handle}
                      </td>
                      <td className="px-3 py-3.5 font-mono font-semibold text-slate-900">
                        ${c.at_risk_usd.toLocaleString("en-US", { maximumFractionDigits: 0 })}
                      </td>
                      <td className="px-4 py-3.5">
                        <ChannelStepChain
                          scenarioTag={c.scenario_tag}
                          blockedStep={c.with_meko_step}
                          totalSteps={c.total_steps}
                          isMeko={true}
                        />
                      </td>
                      <td className="px-3 py-3.5">
                        {c.steps_earlier_with_meko > 0 ? (
                          <span className="inline-flex items-center rounded-full bg-emerald-50 px-2.5 py-0.5 text-xs font-semibold text-emerald-700 ring-1 ring-emerald-600/15">
                            +{c.steps_earlier_with_meko} steps
                          </span>
                        ) : (
                          <span className="text-slate-500">—</span>
                        )}
                      </td>
                      <td className="px-5 py-3.5 text-right">
                        <div
                          className="inline-flex items-center gap-1.5"
                          onClick={(e) => e.stopPropagation()}
                        >
                          <button
                            onClick={() => toggleExpanded(c.attack_case_id)}
                            aria-expanded={isExpanded}
                            aria-label={`Toggle Before and After comparison for ${c.attack_case_id}`}
                            className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-600 transition hover:bg-slate-50"
                          >
                            {isExpanded ? (
                              <ChevronUp className="h-3.5 w-3.5" />
                            ) : (
                              <ChevronDown className="h-3.5 w-3.5" />
                            )}
                          </button>
                          {onAskAiCase && (
                            <button
                              onClick={() => onAskAiCase(c)}
                              className="inline-flex items-center gap-1 rounded-lg border border-violet-200 bg-violet-50/80 px-2.5 py-1.5 text-xs font-semibold text-violet-700 transition hover:bg-violet-100"
                            >
                              <Bot className="h-3.5 w-3.5" />
                              Ask AI
                            </button>
                          )}
                          <button
                            onClick={() => onInspectVictim(c.victim_user_id)}
                            className="inline-flex items-center gap-1 rounded-lg border border-indigo-200 bg-indigo-50/70 px-3 py-1.5 text-xs font-semibold text-indigo-700 transition hover:bg-indigo-100"
                          >
                            Trace
                            <ArrowUpRight className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>

                    {isExpanded && (
                      <tr className="bg-slate-50/80">
                        <td colSpan={7} className="px-6 py-4">
                          <CaseComparisonDetail
                            c={c}
                            victimDecisions={victimDecisions}
                            analystNote={parsedBlock?.analystNote || null}
                          />
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                );
              })}
              {filtered.length === 0 && (
                <tr>
                  <td colSpan={7} className="px-5 py-10 text-center text-slate-500">
                    No matching attack cases. Click &ldquo;Run A/B Benchmark&rdquo; above to populate
                    evaluations.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
