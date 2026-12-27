import React, { useMemo, useState } from "react";
import {
  ArrowRight,
  Bot,
  Code2,
  Cpu,
  Layers,
  Pause,
  Play,
  RotateCcw,
  SkipBack,
  SkipForward,
  Sparkles,
} from "lucide-react";
import {
  AgentDecision,
  badgeClass,
  channelToAgentId,
  formatProviderLabel,
  parseMekoSnippet,
  parseRiskScoreBreakdown,
  splitReasonAndAnalyst,
} from "@/lib/types";

interface ReplayMeshProps {
  decisions: AgentDecision[];
  replayIndex: number;
  isPlaying: boolean;
  llmProvider?: string;
  onTogglePlay: () => void;
  onPrev: () => void;
  onNext: () => void;
  onSelectIndex: (idx: number) => void;
  onOpenTrace: (decisionId: string) => void;
}

const AGENTS = [
  {
    id: "login_agent",
    label: "Login Agent",
    channel: "Auth & Session",
    desc: "Credential stuffing, geo velocity, Tor exit ASN",
  },
  {
    id: "device_agent",
    label: "Device Agent",
    channel: "Browser & Wallet",
    desc: "Wallet extension hash, spoofed fingerprint",
  },
  {
    id: "support_agent",
    label: "Support Agent",
    channel: "Recovery Desk",
    desc: "2FA disable & whitelist cooldown bypass",
  },
  {
    id: "transaction_agent",
    label: "On-Chain Tx Agent",
    channel: "Mempool & Signing",
    desc: "Dust probes, MAX_UINT256 approve, drain exit",
  },
];

export function ReplayMesh({
  decisions,
  replayIndex,
  isPlaying,
  llmProvider,
  onTogglePlay,
  onPrev,
  onNext,
  onSelectIndex,
  onOpenTrace,
}: ReplayMeshProps) {
  const [showRawSnippets, setShowRawSnippets] = useState(false);

  // Filter out redundant post-lock "Account locked" echoes so replay focuses on meaningful signals
  const playable = useMemo(() => {
    const clean = decisions.filter(
      (d) => !d.reason.includes("Account locked") && !d.reason.includes("already blocked")
    );
    return clean.length > 0 ? clean : decisions;
  }, [decisions]);

  const safeIdx = Math.min(replayIndex, Math.max(0, playable.length - 1));
  const current = playable[safeIdx] || null;
  const breakdown = useMemo(
    () => (current ? parseRiskScoreBreakdown(current) : null),
    [current]
  );
  const priorWriterAgentIds = useMemo(
    () => new Set((breakdown?.priorChannels || []).map(channelToAgentId)),
    [breakdown]
  );
  const parsed = current ? splitReasonAndAnalyst(current.reason) : null;

  // Guided 1-click scenario presets
  const presets = useMemo(() => {
    const crossIdx = playable.findIndex(
      (d) => d.decision === "BLOCK" && d.reason.includes("Cross-channel signals in Meko")
    );
    const selfLearnHitIdx = playable.findIndex((d) =>
      d.reason.includes("Self-learning hit:")
    );
    const selfLearnPromIdx = playable.findIndex((d) =>
      d.reason.includes("Self-learning: auto-promoted")
    );
    const repeatIdx = playable.findIndex(
      (d) => d.decision === "BLOCK" && d.reason.includes("Matched confirmed attacker pattern")
    );
    const allowIdx = playable.findIndex((d) => d.decision === "ALLOW");

    return [
      {
        label: "1. Cross-Channel Block",
        sub: "Login ➔ Device",
        idx: crossIdx,
        tone: "border-indigo-200 bg-indigo-50/70 text-indigo-800 hover:bg-indigo-100",
      },
      {
        label: "2. Self-Learning Immunity",
        sub: "Auto-Promoted Ring",
        idx: selfLearnHitIdx !== -1 ? selfLearnHitIdx : selfLearnPromIdx,
        tone: "border-violet-200 bg-violet-50/70 text-violet-800 hover:bg-violet-100",
      },
      {
        label: "3. Known Drainer KB",
        sub: "Step-1 Intercept",
        idx: repeatIdx,
        tone: "border-sky-200 bg-sky-50/70 text-sky-800 hover:bg-sky-100",
      },
      {
        label: "4. Passkey Travel",
        sub: "Zero-FP ALLOW",
        idx: allowIdx,
        tone: "border-emerald-200 bg-emerald-50/70 text-emerald-800 hover:bg-emerald-100",
      },
    ].filter((p) => p.idx !== -1);
  }, [playable]);

  return (
    <section className="space-y-4">
      {/* Guided Presets + Playback Controls */}
      <div className="rounded-2xl border border-slate-200/80 bg-white p-4 shadow-card">
        {presets.length > 0 && (
          <div className="mb-3.5 flex flex-wrap items-center gap-2 border-b border-slate-100 pb-3.5">
            <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              Guided Scenarios:
            </span>
            {presets.map((p) => (
              <button
                key={p.label}
                onClick={() => onSelectIndex(p.idx)}
                className={`inline-flex items-center gap-1.5 rounded-xl border px-3 py-1.5 text-xs font-semibold transition ${
                  safeIdx === p.idx ? "ring-2 ring-indigo-500/40 " + p.tone : p.tone
                }`}
              >
                <span>{p.label}</span>
                <span className="rounded bg-white/80 px-1.5 py-0.2 font-mono text-[10px] font-medium opacity-80">
                  {p.sub}
                </span>
              </button>
            ))}
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <button
              onClick={onTogglePlay}
              disabled={playable.length === 0}
              className="inline-flex items-center gap-1.5 rounded-xl bg-indigo-600 px-4 py-2 text-xs font-semibold text-white shadow-sm transition hover:bg-indigo-700 disabled:opacity-40"
            >
              {isPlaying ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
              {isPlaying ? "Pause Replay" : "Auto-Play Signals"}
            </button>
            <button
              onClick={onPrev}
              disabled={playable.length === 0 || safeIdx === 0}
              className="inline-flex items-center justify-center rounded-xl border border-slate-200 bg-white p-2 text-slate-700 transition hover:bg-slate-50 disabled:opacity-40"
              title="Previous signal"
            >
              <SkipBack className="h-3.5 w-3.5" />
            </button>
            <button
              onClick={onNext}
              disabled={playable.length === 0 || safeIdx >= playable.length - 1}
              className="inline-flex items-center gap-1 rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs font-medium text-slate-700 transition hover:bg-slate-50 disabled:opacity-40"
            >
              Next
              <SkipForward className="h-3.5 w-3.5" />
            </button>
            <button
              onClick={() => onSelectIndex(0)}
              disabled={playable.length === 0 || safeIdx === 0}
              className="inline-flex items-center justify-center rounded-xl border border-slate-200 bg-white p-2 text-slate-500 transition hover:bg-slate-50 disabled:opacity-40"
              title="Reset to start"
            >
              <RotateCcw className="h-3.5 w-3.5" />
            </button>
            <span className="ml-2 font-mono text-xs font-medium text-slate-500">
              Signal {playable.length ? safeIdx + 1 : 0} / {playable.length}
            </span>
          </div>

          {current && (
            <button
              onClick={() => onOpenTrace(current.decision_id)}
              className="inline-flex items-center gap-1.5 rounded-xl border border-indigo-200 bg-indigo-50/70 px-3.5 py-2 text-xs font-semibold text-indigo-700 transition hover:bg-indigo-100"
            >
              Inspect Full Audit Trace →
            </button>
          )}
        </div>

        {/* Color-Coded Interactive Event Markers + Scalable Scrubber */}
        {playable.length > 1 && (
          <div className="mt-4 space-y-2">
            <div className="flex items-center gap-1 overflow-x-auto pb-1">
              {playable.map((d, idx) => {
                const isSelf =
                  d.reason.includes("Self-learning") || d.reason.includes("auto-promoted");
                let dotColor = "bg-emerald-400";
                if (isSelf) dotColor = "bg-violet-500";
                else if (d.decision === "BLOCK") dotColor = "bg-rose-500";
                else if (d.decision === "STEP_UP") dotColor = "bg-amber-400";

                return (
                  <button
                    key={d.decision_id}
                    onClick={() => onSelectIndex(idx)}
                    aria-label={`Jump to signal #${idx + 1} (${d.user_id} ${d.decision})`}
                    title={`#${idx + 1} · ${d.user_id} · ${d.agent_name} · ${d.decision}`}
                    className={`h-3 min-w-[8px] flex-1 rounded-sm transition ${dotColor} ${
                      idx === safeIdx
                        ? "scale-y-125 ring-2 ring-slate-900"
                        : "opacity-60 hover:opacity-100"
                    }`}
                  />
                );
              })}
            </div>
            <input
              type="range"
              min={0}
              max={playable.length - 1}
              value={safeIdx}
              onChange={(e) => onSelectIndex(Number(e.target.value))}
              aria-label="Scrub through flagged signal timeline"
              className="h-1.5 w-full cursor-pointer accent-indigo-600"
            />
            <div className="flex flex-wrap items-center justify-between text-[10px] font-medium text-slate-600">
              <div className="flex flex-wrap items-center gap-3">
                <span className="inline-flex items-center gap-1">
                  <span className="h-2 w-2 rounded-full bg-rose-500" /> BLOCK
                </span>
                <span className="inline-flex items-center gap-1">
                  <span className="h-2 w-2 rounded-full bg-violet-500" /> Self-Learning
                </span>
                <span className="inline-flex items-center gap-1">
                  <span className="h-2 w-2 rounded-full bg-amber-400" /> STEP_UP
                </span>
                <span className="inline-flex items-center gap-1">
                  <span className="h-2 w-2 rounded-full bg-emerald-400" /> ALLOW Edge Case
                </span>
              </div>
              <span>Use slider or click any colored marker above</span>
            </div>
          </div>
        )}
      </div>

      {/* Dual-Highlight 4-Agent Collaboration Mesh */}
      <div className="rounded-2xl border border-slate-200/80 bg-white p-5 shadow-card">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-xs font-bold text-slate-800">
            <Layers className="h-4 w-4 text-indigo-600" />
            Multi-Agent Shared Memory Mesh (&ldquo;Connect the Dots&rdquo;)
          </div>
          <div className="flex flex-wrap items-center gap-3 text-[11px]">
            <span className="inline-flex items-center gap-1.5 font-medium text-amber-700">
              <span className="h-2.5 w-2.5 rounded-full bg-amber-400 ring-2 ring-amber-100" />
              Prior Signal Writer (memory_add)
            </span>
            <span className="inline-flex items-center gap-1.5 font-medium text-indigo-700">
              <span className="h-2.5 w-2.5 rounded-full bg-indigo-600 ring-2 ring-indigo-100" />
              Active Evaluator (context_search)
            </span>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2 lg:grid-cols-4">
          {AGENTS.map((ag) => {
            const isActiveReader = current?.agent_name === ag.id;
            const isPriorWriter = !isActiveReader && priorWriterAgentIds.has(ag.id);

            let cardStyle = "border-slate-200/80 bg-slate-50/40 opacity-75";
            if (isActiveReader) {
              cardStyle =
                "border-indigo-500 bg-indigo-50/25 shadow-elevated ring-2 ring-indigo-500/20 opacity-100";
            } else if (isPriorWriter) {
              cardStyle =
                "border-amber-400 border-dashed bg-amber-50/40 shadow-sm ring-2 ring-amber-400/20 opacity-100";
            }

            return (
              <div
                key={ag.id}
                className={`relative rounded-2xl border p-4 transition duration-200 ${cardStyle}`}
              >
                <div className="flex items-center justify-between">
                  <div>
                    <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                      {ag.channel}
                    </div>
                    <div className="text-sm font-bold text-slate-900">{ag.label}</div>
                  </div>
                  <div
                    className={`flex h-9 w-9 items-center justify-center rounded-xl ${
                      isActiveReader
                        ? "bg-indigo-600 text-white shadow-sm"
                        : isPriorWriter
                        ? "bg-amber-500 text-white shadow-sm"
                        : "bg-slate-200/70 text-slate-400"
                    }`}
                  >
                    <Cpu className="h-4 w-4" />
                  </div>
                </div>
                <p className="mt-2 text-xs text-slate-500">{ag.desc}</p>

                {isPriorWriter && current && (
                  <div className="mt-3 rounded-lg border border-amber-200 bg-white px-2.5 py-1.5 text-[11px] font-medium text-amber-800">
                    ★ Wrote earlier risk signal for{" "}
                    <span className="font-mono font-semibold">{current.user_id}</span> to Meko
                  </div>
                )}

                {isActiveReader && current && (
                  <div className="mt-3 space-y-1.5 border-t border-indigo-100 pt-2.5 text-xs">
                    <div className="flex items-center justify-between">
                      <span className="text-slate-500">Evaluating</span>
                      <span className="font-mono font-semibold text-slate-900">
                        {current.user_id}
                      </span>
                    </div>
                    <div className="flex items-center justify-between">
                      <span className="text-slate-500">Verdict</span>
                      <span
                        className={`rounded-md px-2 py-0.5 font-mono text-[11px] font-semibold ${badgeClass(
                          current.decision
                        )}`}
                      >
                        {current.decision} ({current.risk_score}/100)
                      </span>
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>

        {/* Central Meko Handoff Strip */}
        {current && breakdown && (
          <div className="mt-4 flex flex-wrap items-center gap-2 rounded-xl border border-indigo-200/70 bg-gradient-to-r from-amber-50/60 via-indigo-50/60 to-emerald-50/60 px-4 py-2.5 text-xs">
            {breakdown.priorChannels.length > 0 ? (
              <>
                <span className="rounded-md bg-amber-100 px-2 py-0.5 font-mono text-[11px] font-semibold text-amber-900">
                  Prior: {breakdown.priorChannels.join(", ")} (+{breakdown.mekoCrossChannelBoost} pts)
                </span>
                <ArrowRight className="h-3.5 w-3.5 text-slate-400" />
              </>
            ) : null}
            <span className="rounded-md bg-indigo-600 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-white">
              {current.agent_name} (base {breakdown.baseChannelScore} pts)
            </span>
            {breakdown.mekoPatternBoost > 0 && (
              <>
                <span className="text-slate-400">+</span>
                <span className="rounded-md bg-violet-100 px-2 py-0.5 font-mono text-[11px] font-semibold text-violet-800">
                  {breakdown.isSelfLearningHit ? "Self-Learned KB" : "Confirmed Pattern KB"} (+
                  {breakdown.mekoPatternBoost} pts)
                </span>
              </>
            )}
            {breakdown.postgresVelocityBoost > 0 && (
              <>
                <span className="text-slate-400">+</span>
                <span className="rounded-md bg-sky-100 px-2 py-0.5 font-mono text-[11px] font-semibold text-sky-800">
                  Postgres SQL Velocity (+{breakdown.postgresVelocityBoost} pts)
                </span>
              </>
            )}
            <ArrowRight className="h-3.5 w-3.5 text-slate-400" />
            <span
              className={`rounded-md px-2 py-0.5 font-mono text-[11px] font-bold ${badgeClass(
                current.decision
              )}`}
            >
              Total {current.risk_score}/100 ({current.decision})
            </span>
            {breakdown.isSelfLearningPromoted && (
              <span className="ml-auto inline-flex items-center gap-1 rounded-md border border-violet-200 bg-violet-50 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-violet-700">
                <Sparkles className="h-3 w-3" />
                memory_promote -&gt; web3-confirmed-patterns
              </span>
            )}
          </div>
        )}
      </div>

      {/* Active Signal Deep-Dive & Parsed Memory Cards */}
      {current && parsed && (
        <div className="rounded-2xl border border-slate-200/80 bg-white p-5 shadow-card">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-3.5">
            <div className="flex items-center gap-2 text-xs">
              <span className="rounded-md bg-slate-100 px-2 py-1 font-mono font-semibold text-slate-800">
                {current.event_id}
              </span>
              <span className="text-slate-400">·</span>
              <span className="font-mono text-slate-500">seq #{current.seq_no}</span>
              <span className="text-slate-400">·</span>
              <span className="font-mono font-semibold text-indigo-600">{current.user_id}</span>
            </div>
            <span
              className={`rounded-lg px-2.5 py-1 font-mono text-xs font-semibold ${badgeClass(
                current.decision
              )}`}
            >
              {current.decision} · Risk {current.risk_score}/100
            </span>
          </div>

          {parsed.analystNote && (
            <div className="mt-3.5 rounded-xl border border-indigo-200/80 bg-gradient-to-br from-indigo-50/70 via-white to-sky-50/50 p-3.5">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-indigo-700">
                <Bot className="h-4 w-4" />
                {parsed.analystLabel || formatProviderLabel(llmProvider)} Security Analyst Assessment
                <span className="ml-auto font-mono text-[11px] font-normal text-slate-500">
                  {current.tokens_used} tokens
                </span>
              </div>
              <p className="mt-1.5 text-xs leading-relaxed text-slate-700">{parsed.analystNote}</p>
            </div>
          )}

          <div className="mt-4 grid grid-cols-1 gap-4 md:grid-cols-2">
            <div className="rounded-xl border border-slate-200/80 bg-slate-50/60 p-3.5 text-xs">
              <div className="mb-2 flex items-center justify-between">
                <span className="font-semibold text-slate-800">
                  Meko Shared Context Retrieved ({current.meko_retrievals.length})
                </span>
                {current.meko_retrievals.length > 0 && (
                  <button
                    onClick={() => setShowRawSnippets((v) => !v)}
                    className="inline-flex items-center gap-1 text-[11px] font-medium text-indigo-600 hover:text-indigo-800"
                  >
                    <Code2 className="h-3 w-3" />
                    {showRawSnippets ? "Card View" : "Raw String"}
                  </button>
                )}
              </div>
              {current.meko_retrievals.length === 0 ? (
                <p className="text-slate-500">
                  No prior account signals matched (first anomalous probe recorded).
                </p>
              ) : (
                <ul className="space-y-2">
                  {current.meko_retrievals.map((r, idx) => {
                    const card = parseMekoSnippet(r);
                    return (
                      <li
                        key={idx}
                        className="rounded-xl border border-slate-200/90 bg-white p-3 text-[11px] shadow-sm"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-semibold text-slate-900">{card.title}</span>
                          <span
                            className={`rounded-full px-2 py-0.5 font-mono text-[10px] font-semibold ${
                              card.isAutoLearned
                                ? "bg-violet-50 text-violet-700 ring-1 ring-violet-200"
                                : card.kind === "risk_signal"
                                ? "bg-amber-50 text-amber-800 ring-1 ring-amber-200"
                                : "bg-indigo-50 text-indigo-700 ring-1 ring-indigo-200"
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
                            <p className="mt-1.5 text-slate-600">{card.summary}</p>
                          </>
                        )}
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>

            <div className="rounded-xl border border-slate-200/80 bg-slate-50/60 p-3.5 text-xs">
              <div className="mb-2 font-semibold text-slate-800">
                Meko Trace &amp; PostgreSQL SQL Context
              </div>
              <div className="space-y-1.5 font-mono text-[11px] text-slate-600">
                <div className="flex justify-between rounded-lg bg-white px-2.5 py-1.5 ring-1 ring-slate-200/70">
                  <span className="text-slate-400">Meko Signal Write</span>
                  <span className="font-semibold text-slate-800">
                    {current.signal_saved ? "Saved -> web3-risk-signals" : "Filtered (No Write)"}
                  </span>
                </div>
                <div className="flex justify-between rounded-lg bg-white px-2.5 py-1.5 ring-1 ring-slate-200/70">
                  <span className="text-slate-400">Postgres Velocity</span>
                  <span className="font-semibold text-slate-800">
                    Subnet: {current.postgres_context?.subnet_distinct_users ?? 1} usr · Ext:{" "}
                    {current.postgres_context?.extension_distinct_users ?? 0} usr
                  </span>
                </div>
                <div className="flex justify-between rounded-lg bg-white px-2.5 py-1.5 ring-1 ring-slate-200/70">
                  <span className="text-slate-400">Conversation ID</span>
                  <span className="truncate pl-4 text-slate-700">
                    {current.meko_conversation_id || "—"}
                  </span>
                </div>
                <div className="flex justify-between rounded-lg bg-white px-2.5 py-1.5 ring-1 ring-slate-200/70">
                  <span className="text-slate-400">Message Trace ID</span>
                  <span className="truncate pl-4 text-slate-700">
                    {current.meko_message_id || "—"}
                  </span>
                </div>
              </div>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
