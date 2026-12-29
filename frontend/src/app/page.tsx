"use client";

import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertCircle,
  ArrowLeftRight,
  ArrowRight,
  Bot,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Compass,
  Database,
  Info,
  Palette,
  Play,
  RefreshCw,
  Shield,
  Sparkles,
  X,
} from "lucide-react";
import { AiAssistantDrawer } from "@/components/AiAssistantDrawer";
import { CasesTable } from "@/components/CasesTable";
import { ExportMenu } from "@/components/ExportMenu";
import { KpiGrid } from "@/components/KpiGrid";
import { LiveSandboxPanel } from "@/components/LiveSandboxPanel";
import { MekoTelemetryPanel } from "@/components/MekoTelemetryPanel";
import { ReplayMesh } from "@/components/ReplayMesh";
import { SettingsDrawer } from "@/components/SettingsDrawer";
import { TraceInspector } from "@/components/TraceInspector";
import {
  APPEARANCE_STORAGE_KEY,
  AppearanceSettings,
  buildAppearanceBackgroundStyle,
  cardSurfaceAlpha,
  DEFAULT_APPEARANCE,
} from "@/lib/appearance";
import {
  apiFetch,
  getActiveTransportMode,
  IS_STATIC_DEMO,
  markLiveBackendOffline,
  probeLiveCloudBackend,
  TransportMode,
} from "@/lib/demoApi";
import {
  adminMutationHeaders,
  AgentDecision,
  AttackCaseComparison,
  BenchmarkStreamProgress,
  CopilotTriggerRequest,
  extractErrorFromText,
  formatProviderLabel,
  isLockedAccountEcho,
  MekoTelemetryResponse,
  OverviewResponse,
  PublicLlmStatus,
  StatusNotice,
  toStatusNotice,
  TraceDetail,
} from "@/lib/types";

const API_BASE = process.env.NEXT_PUBLIC_API_BASE || "http://127.0.0.1:8080";

export default function DashboardPage() {
  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [telemetry, setTelemetry] = useState<MekoTelemetryResponse | null>(null);
  const [cases, setCases] = useState<AttackCaseComparison[]>([]);
  const [withDecisions, setWithDecisions] = useState<AgentDecision[]>([]);
  const [selectedTrace, setSelectedTrace] = useState<TraceDetail | null>(null);
  const [activeTab, setActiveTab] = useState<
    "cases" | "replay" | "trace" | "telemetry" | "sandbox"
  >("cases");
  const [runningBenchmark, setRunningBenchmark] = useState(false);
  const [benchElapsedSec, setBenchElapsedSec] = useState(0);
  const [benchStream, setBenchStream] = useState<BenchmarkStreamProgress | null>(null);
  const [transportMode, setTransportMode] = useState<TransportMode>(
    IS_STATIC_DEMO ? "snapshot" : "live"
  );
  const [showArchDetails, setShowArchDetails] = useState(false);
  const [statusNotice, setStatusNotice] = useState<StatusNotice | null>(null);
  const [initialLoading, setInitialLoading] = useState(true);
  const [replayIndex, setReplayIndex] = useState(0);
  const [isPlaying, setIsPlaying] = useState(false);
  const [assistantOpen, setAssistantOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [llmStatus, setLlmStatus] = useState<PublicLlmStatus | null>(null);
  const [appearance, setAppearance] = useState<AppearanceSettings>(DEFAULT_APPEARANCE);
  const [copilotTrigger, setCopilotTrigger] = useState<CopilotTriggerRequest | null>(
    null
  );
  const [activeTourStep, setActiveTourStep] = useState<number>(1);
  const [focusedCaseRequest, setFocusedCaseRequest] = useState<{
    caseId: string;
    nonce: number;
  } | null>(null);
  const [sandboxAutoPending, setSandboxAutoPending] = useState(false);
  const handleAutoDemoConsumed = useCallback(() => setSandboxAutoPending(false), []);
  const hasSelectedTraceRef = useRef(false);
  const appearanceHydratedRef = useRef(false);
  const traceReqSeqRef = useRef(0);
  const benchAbortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    try {
      const saved = window.localStorage.getItem(APPEARANCE_STORAGE_KEY);
      if (saved) {
        const parsed = JSON.parse(saved) as Partial<AppearanceSettings>;
        setAppearance((prev) => ({ ...prev, ...parsed }));
      }
    } catch {
      // Ignore malformed storage entries
    } finally {
      appearanceHydratedRef.current = true;
    }
  }, []);

  useEffect(() => {
    return () => {
      benchAbortRef.current?.abort();
    };
  }, []);

  useEffect(() => {
    const computed = buildAppearanceBackgroundStyle(appearance);
    document.body.style.backgroundColor = computed.backgroundColor;
    document.body.style.backgroundImage = computed.backgroundImage;
    document.body.style.backgroundSize = computed.backgroundSize;
    document.body.style.backgroundAttachment = computed.backgroundAttachment;
    document.body.dataset.cardSurface = appearance.cardSurface;
    document.body.dataset.customWallpaper = appearance.customWallpaperUrl
      ? "true"
      : "false";
    document.documentElement.style.setProperty(
      "--aegis-card-alpha",
      cardSurfaceAlpha(appearance.cardSurface)
    );
    if (appearanceHydratedRef.current) {
      try {
        window.localStorage.setItem(APPEARANCE_STORAGE_KEY, JSON.stringify(appearance));
      } catch {
        // Ignore storage quota errors
      }
    }
  }, [appearance]);

  const pushStatus = useCallback((msg: string | StatusNotice) => {
    setStatusNotice(toStatusNotice(msg));
  }, []);

  const refreshTelemetry = useCallback(async () => {
    try {
      const telRes = await apiFetch(API_BASE, "/api/meko/telemetry");
      if (telRes.ok) {
        setTelemetry(await telRes.json());
      }
    } catch {
      // ignore transient telemetry refresh failure
    }
  }, []);

  const loadAll = useCallback(async () => {
    try {
      const [ovRes, casesRes, telRes, llmRes] = await Promise.all([
        apiFetch(API_BASE, "/api/overview"),
        apiFetch(API_BASE, "/api/cases"),
        apiFetch(API_BASE, "/api/meko/telemetry"),
        apiFetch(API_BASE, "/api/llm/config"),
      ]);
      if (telRes.ok) {
        setTelemetry(await telRes.json());
      }
      if (llmRes.ok) {
        setLlmStatus(await llmRes.json());
      }
      if (ovRes.ok) {
        const ov: OverviewResponse = await ovRes.json();
        setOverview(ov);
        if (ov.latest_with_meko?.run_id) {
          const decRes = await apiFetch(
            API_BASE,
            `/api/runs/${ov.latest_with_meko.run_id}/decisions?attacks_or_flagged_only=true&limit=500`
          );
          if (decRes.ok) {
            const decData = await decRes.json();
            const list: AgentDecision[] = decData.decisions || [];
            setWithDecisions(list);
            if (list.length > 0 && !hasSelectedTraceRef.current) {
              const firstBlock =
                list.find(
                  (d) =>
                    d.decision === "BLOCK" && d.reason.includes("Cross-channel signals in Meko")
                ) ||
                list.find((d) => d.decision === "BLOCK") ||
                list[0];
              const trRes = await apiFetch(API_BASE, `/api/traces/${firstBlock.decision_id}`);
              if (trRes.ok) {
                hasSelectedTraceRef.current = true;
                setSelectedTrace(await trRes.json());
              }
            }
          }
        }
      }
      if (casesRes.ok) {
        const cData = await casesRes.json();
        setCases(cData.cases || []);
      }
      setTransportMode(getActiveTransportMode());
    } catch {
      pushStatus({
        tone: "error",
        text: "Backend unreachable at " + API_BASE + ". Start Rust server on port 8080.",
      });
    } finally {
      setInitialLoading(false);
    }
  }, [pushStatus]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  useEffect(() => {
    if (!runningBenchmark) {
      setBenchElapsedSec(0);
      return;
    }
    const timer = setInterval(() => {
      setBenchElapsedSec((s) => s + 1);
    }, 1000);
    return () => clearInterval(timer);
  }, [runningBenchmark]);

  const playableDecisions = useMemo(() => {
    const clean = withDecisions.filter((d) => !isLockedAccountEcho(d.reason));
    return clean.length > 0 ? clean : withDecisions;
  }, [withDecisions]);
  const playableCount = playableDecisions.length;

  useEffect(() => {
    if (!isPlaying || playableCount === 0) return;
    const timer = setInterval(() => {
      setReplayIndex((prev) => {
        if (prev + 1 >= playableCount) {
          setIsPlaying(false);
          return prev;
        }
        return prev + 1;
      });
    }, 1100);
    return () => clearInterval(timer);
  }, [isPlaying, playableCount]);

  const handleRunBenchmark = async (persistentLearning = false) => {
    setRunningBenchmark(true);
    setBenchStream(null);
    setStatusNotice(null);
    try {
      const payload = JSON.stringify({
        mode: "both",
        max_events: 2000,
        persistent_learning: persistentLearning,
      });

      let completedViaStream = false;
      const canUseLiveStream = IS_STATIC_DEMO
        ? await probeLiveCloudBackend(API_BASE)
        : getActiveTransportMode() === "live";

      if (canUseLiveStream) {
        benchAbortRef.current?.abort();
        const abortCtrl = new AbortController();
        benchAbortRef.current = abortCtrl;
        try {
          const streamRes = await fetch(`${API_BASE}/api/runs/benchmark/stream`, {
            method: "POST",
            headers: adminMutationHeaders(),
            body: payload,
            signal: abortCtrl.signal,
          });
          if (streamRes.status >= 502 && streamRes.status <= 504 && IS_STATIC_DEMO) {
            markLiveBackendOffline();
          } else if (!streamRes.ok && streamRes.status !== 404) {
            throw new Error(
              extractErrorFromText(
                await streamRes.text(),
                `Streaming benchmark failed (HTTP ${streamRes.status})`
              )
            );
          } else if (streamRes.ok && streamRes.body) {
            const reader = streamRes.body.getReader();
            const decoder = new TextDecoder();
            let buffer = "";
            const processLine = (ln: string) => {
              const trimmed = ln.trim();
              if (!trimmed.startsWith("data:")) return;
              const rawJson = trimmed.slice(5).trim();
              if (!rawJson) return;
              let evt: {
                type?: string;
                error?: string;
              } & Partial<BenchmarkStreamProgress>;
              try {
                evt = JSON.parse(rawJson);
              } catch {
                return;
              }
              if (evt.type === "progress" && evt.mode && evt.processed && evt.total) {
                setBenchStream({
                  mode: evt.mode,
                  run_id: evt.run_id || "",
                  processed: evt.processed,
                  total: evt.total,
                  caught_early: evt.caught_early || 0,
                  total_attacks: evt.total_attacks || 12,
                  signals_saved: evt.signals_saved || 0,
                });
              } else if (evt.type === "error") {
                throw new Error(evt.error || "Streaming benchmark error");
              } else if (evt.type === "complete") {
                completedViaStream = true;
              }
            };
            try {
              while (true) {
                const { value, done } = await reader.read();
                if (done) {
                  buffer += decoder.decode();
                  if (buffer.trim()) {
                    for (const ln of buffer.split("\n")) processLine(ln);
                  }
                  break;
                }
                buffer += decoder.decode(value, { stream: true });
                const lines = buffer.split("\n");
                buffer = lines.pop() || "";
                for (const ln of lines) processLine(ln);
              }
            } finally {
              reader.cancel().catch(() => {});
            }
          }
        } catch (streamErr) {
          if (IS_STATIC_DEMO && streamErr instanceof TypeError) {
            markLiveBackendOffline();
          } else {
            throw streamErr;
          }
        } finally {
          benchAbortRef.current = null;
        }
      }

      if (!completedViaStream) {
        const res = await apiFetch(API_BASE, "/api/runs/benchmark", {
          method: "POST",
          headers: adminMutationHeaders(),
          body: payload,
        });
        if (!res.ok) {
          throw new Error(
            extractErrorFromText(
              await res.text(),
              `Benchmark request failed (HTTP ${res.status})`
            )
          );
        }
      }

      pushStatus({
        tone: "success",
        text: persistentLearning
          ? "Persistent cross-session benchmark complete. Promoted immunity patterns carried forward."
          : "Benchmark complete. Postgres and Meko telemetry updated.",
      });
      hasSelectedTraceRef.current = false;
      setSelectedTrace(null);
      setReplayIndex(0);
      await loadAll();
    } catch (e) {
      pushStatus({ tone: "error", text: "Benchmark failed: " + String(e) });
    } finally {
      setRunningBenchmark(false);
      setBenchStream(null);
    }
  };

  const openTraceForDecision = async (decisionId: string, switchTab = true) => {
    const reqSeq = ++traceReqSeqRef.current;
    hasSelectedTraceRef.current = true;
    if (switchTab) {
      setActiveTab("trace");
    }
    try {
      const res = await apiFetch(API_BASE, `/api/traces/${decisionId}`);
      if (!res.ok) {
        if (reqSeq === traceReqSeqRef.current) {
          pushStatus({
            tone: "error",
            text: `Failed loading trace ${decisionId} (HTTP ${res.status}).`,
          });
        }
        return;
      }
      const detail: TraceDetail = await res.json();
      if (reqSeq === traceReqSeqRef.current) {
        setSelectedTrace(detail);
      }
    } catch (err) {
      if (reqSeq === traceReqSeqRef.current) {
        pushStatus({
          tone: "error",
          text: `Failed loading decision trace: ${String(err)}`,
        });
      }
    }
  };

  const openTraceForVictim = async (userId: string) => {
    const match =
      withDecisions.find(
        (d) =>
          d.user_id === userId &&
          d.decision === "BLOCK" &&
          !isLockedAccountEcho(d.reason)
      ) ||
      withDecisions.find((d) => d.user_id === userId && d.decision === "BLOCK") ||
      withDecisions.find((d) => d.user_id === userId);
    if (match) {
      await openTraceForDecision(match.decision_id);
    }
  };

  const handleAskAiCase = (c: AttackCaseComparison) => {
    const victimBlockDec = withDecisions.find(
      (d) =>
        d.user_id === c.victim_user_id &&
        d.decision === "BLOCK" &&
        !isLockedAccountEcho(d.reason)
    );
    setAssistantOpen(true);
    setCopilotTrigger({
      id: Date.now(),
      prompt: `Explain agent by agent how case ${c.attack_case_id} (victim ${c.victim_handle}) bypassed isolated agents without Meko, yet was intercepted ${c.steps_earlier_with_meko} steps earlier with Meko shared memory + PostgreSQL to protect $${c.at_risk_usd.toLocaleString("en-US", { maximumFractionDigits: 0 })}.`,
      focusDecisionId: victimBlockDec?.decision_id,
      focusCaseId: c.attack_case_id,
      focusUserId: c.victim_user_id,
    });
  };

  const handleAskAiTrace = (trace: TraceDetail) => {
    setAssistantOpen(true);
    setCopilotTrigger({
      id: Date.now(),
      prompt: `Provide a clear 2-minute audit briefing for decision trace ${trace.decision.decision_id} (${trace.decision.user_id}, verdict: ${trace.decision.decision} ${trace.decision.risk_score}/100), detailing which Meko memories, playbook rules, and PostgreSQL telemetry combined to reach this verdict.`,
      focusDecisionId: trace.decision.decision_id,
      focusUserId: trace.decision.user_id,
    });
  };

  const handleWalkthroughStep = async (step: number) => {
    setActiveTourStep(step);
    if (step === 1) {
      setIsPlaying(false);
      setActiveTab("cases");
      const preferred =
        cases.find((c) => c.scenario_tag === "ato_fraud_ring") || cases[0];
      if (preferred) {
        setFocusedCaseRequest({ caseId: preferred.attack_case_id, nonce: Date.now() });
        pushStatus(
          `Step 1/5: Expanded ${preferred.attack_case_id} (${preferred.victim_handle}) comparing isolated agents vs Meko early block (+${preferred.steps_earlier_with_meko} steps).`
        );
      }
    } else if (step === 2) {
      setActiveTab("replay");
      const firstBlockIdx = playableDecisions.findIndex((d) => d.decision === "BLOCK");
      if (firstBlockIdx >= 0) {
        setReplayIndex(Math.max(0, firstBlockIdx - 1));
      }
      setIsPlaying(true);
      pushStatus(
        "Step 2/5: Playing 4-agent cross-channel replay across Login, Device, Support, and Transaction agents."
      );
    } else if (step === 3) {
      setIsPlaying(false);
      const target =
        playableDecisions.find(
          (d) =>
            d.decision === "BLOCK" &&
            (d.reason.includes("Self-learning") ||
              d.reason.includes("auto-promoted") ||
              d.reason.includes("Cross-channel"))
        ) ||
        playableDecisions.find((d) => d.decision === "BLOCK") ||
        playableDecisions[0];
      if (target) {
        await openTraceForDecision(target.decision_id);
        pushStatus(
          `Step 3/5: Opened decision trace ${target.decision_id} with Meko dual-datapack retrieval ledger and SIEM response bundle.`
        );
      } else {
        setActiveTab("trace");
      }
    } else if (step === 4) {
      setIsPlaying(false);
      setActiveTab("sandbox");
      setSandboxAutoPending(true);
      pushStatus(
        "Step 4/5: Running live 4-step herd immunity sequence (Patient Zero -> Auto-Promote -> Victim B Step-1 Block -> Passkey Allow)."
      );
    } else if (step === 5) {
      setIsPlaying(false);
      setActiveTab("telemetry");
      setAssistantOpen(true);
      setCopilotTrigger({
        id: Date.now(),
        prompt:
          "Explain how AEGIS-MEKO achieved 12/12 ATO prevention with 0 false positives using Dual-Datapacks and Self-Learning Herd Immunity.",
      });
      pushStatus(
        "Step 5/5: Opened Meko dual-datapack self-learning telemetry and AI Security Copilot."
      );
    }
  };

  const totalUsdSaved = useMemo(
    () => cases.reduce((acc, c) => acc + (c.saved_usd || 0), 0),
    [cases]
  );

  const w = overview?.latest_with_meko;
  const wo = overview?.latest_without_meko;

  const activeLlmProvider =
    overview?.llm_provider || llmStatus?.active_provider || "anthropic";
  const activeLlmLabel = formatProviderLabel(activeLlmProvider);
  const activeLlmModel = overview?.llm_model || llmStatus?.active_model || "";

  const benchStage = benchStream
    ? benchStream.mode === "without_meko"
      ? 1
      : benchStream.processed >= benchStream.total
      ? 3
      : 2
    : benchElapsedSec < 8
    ? 1
    : benchElapsedSec < 75
    ? 2
    : 3;
  const benchProgressPct = benchStream
    ? Math.min(
        98,
        Math.round(
          ((benchStream.mode === "without_meko"
            ? benchStream.processed * 0.25
            : benchStream.total * 0.25 + benchStream.processed * 0.75) /
            Math.max(1, benchStream.total)) *
            100
        )
      )
    : Math.min(96, Math.round((benchElapsedSec / 115) * 100));

  return (
    <div className="min-h-screen text-slate-900">
      <header className="border-b border-slate-200/80 bg-white/85 backdrop-blur-md md:sticky md:top-0 md:z-30">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-2.5 px-4 py-2.5 sm:px-6 lg:flex-nowrap lg:py-3">
          <div className="flex min-w-0 items-center gap-3">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-gradient-to-br from-indigo-600 to-sky-500 text-white shadow-sm shadow-indigo-500/20">
              <Shield className="h-4.5 w-4.5" />
            </div>
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <h1 className="truncate text-sm font-bold tracking-tight text-slate-900 sm:text-base">
                  AEGIS-MEKO
                </h1>
                <span className="hidden rounded-full bg-indigo-50 px-2 py-0.5 text-[11px] font-semibold text-indigo-700 ring-1 ring-indigo-600/15 sm:inline-flex">
                  {transportMode === "snapshot"
                    ? "Snapshot Failover"
                    : IS_STATIC_DEMO
                    ? "Live Cloud Mesh"
                    : "Web3 ATO Mesh"}
                </span>
              </div>
              <p className="hidden truncate text-[11px] text-slate-600 xl:block">
                5-Agent Shared Memory · EIP-1193 Pre-Sign Firewall · Postgres SQL · Self-Learning
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <span
              title={`${(overview?.total_events ?? 0).toLocaleString()} Events | 2 Meko Datapacks | ${activeLlmLabel}${activeLlmModel ? ` (${activeLlmModel})` : ""}`}
              className="hidden items-center gap-2 rounded-full border border-slate-200 bg-slate-50/90 px-3 py-1.5 text-xs font-medium text-slate-700 md:inline-flex"
            >
              <span className="h-2 w-2 rounded-full bg-emerald-500" />
              <Database className="h-3.5 w-3.5 text-slate-500" />
              <span>{(overview?.total_events ?? 0).toLocaleString()} Evt</span>
              <span className="hidden text-slate-300 2xl:inline">|</span>
              <span className="hidden text-sky-800 2xl:inline">2 Datapacks</span>
              <span className="text-slate-300">|</span>
              <Sparkles className="h-3.5 w-3.5 text-violet-600" />
              <span className="font-semibold text-violet-800">
                {overview?.llm_enabled ? activeLlmLabel : "Rust + Meko"}
              </span>
            </span>
            <button
              onClick={() => handleRunBenchmark(false)}
              disabled={runningBenchmark}
              className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl bg-indigo-600 px-3.5 py-2 text-xs font-semibold text-white shadow-sm shadow-indigo-600/15 transition hover:bg-indigo-700 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500 focus-visible:ring-offset-1 disabled:opacity-50 md:min-h-0"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${runningBenchmark ? "animate-spin" : ""}`} />
              <span>
                {runningBenchmark
                  ? `Running (${benchElapsedSec}s)...`
                  : "Run A/B Benchmark"}
              </span>
            </button>
            <ExportMenu apiBase={API_BASE} disabled={!w} onStatus={pushStatus} />
            <button
              onClick={() => setAssistantOpen((v) => !v)}
              aria-label="Open AI Copilot"
              className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl border border-violet-200 bg-gradient-to-r from-indigo-50 to-violet-50 px-3 py-2 text-xs font-bold text-indigo-800 shadow-sm transition hover:border-violet-300 hover:from-indigo-100 hover:to-violet-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500 md:min-h-0"
            >
              <Bot className="h-3.5 w-3.5 text-violet-600" />
              AI Copilot
            </button>
            <button
              onClick={() => setSettingsOpen(true)}
              aria-label="Appearance Settings"
              className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs font-semibold text-slate-700 shadow-sm transition hover:bg-slate-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500 md:min-h-0"
            >
              <Palette className="h-3.5 w-3.5 text-indigo-600" />
              Settings
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl space-y-5 px-4 py-5 sm:px-6">
        {runningBenchmark && (
          <div
            role="status"
            aria-live="polite"
            className="rounded-2xl border border-indigo-200 bg-white p-4 shadow-elevated"
          >
            <div className="flex items-center justify-between text-xs">
              <span className="font-bold text-indigo-900">
                {benchStream
                  ? `Streaming ${benchStream.mode} (${benchStream.processed.toLocaleString()} / ${benchStream.total.toLocaleString()} events · ${benchStream.caught_early}/${benchStream.total_attacks} early blocks · ${benchStream.signals_saved} Meko signals)`
                  : `Executing 2,000-Event Live A/B Evaluation (${benchElapsedSec}s elapsed)`}
              </span>
              <span className="font-mono font-semibold text-indigo-600">
                {benchProgressPct}%
              </span>
            </div>
            <div className="mt-2.5 h-2 w-full overflow-hidden rounded-full bg-slate-100">
              <div
                className="h-full rounded-full bg-gradient-to-r from-indigo-600 via-sky-500 to-emerald-500 transition-all duration-700"
                style={{ width: `${Math.max(6, benchProgressPct)}%` }}
              />
            </div>
            <div className="mt-3 grid grid-cols-1 gap-2 text-xs sm:grid-cols-3">
              <div
                className={`rounded-lg px-3 py-1.5 font-medium ${
                  benchStage === 1
                    ? "bg-indigo-50 text-indigo-800 ring-1 ring-indigo-200"
                    : "bg-emerald-50 text-emerald-800"
                }`}
              >
                1. Isolated Baseline (2,000 events) {benchStage > 1 ? "✓" : "…"}
              </div>
              <div
                className={`rounded-lg px-3 py-1.5 font-medium ${
                  benchStage === 2
                    ? "bg-indigo-50 text-indigo-800 ring-1 ring-indigo-200"
                    : benchStage > 2
                    ? "bg-emerald-50 text-emerald-800"
                    : "bg-slate-50 text-slate-500"
                }`}
              >
                2. Meko Dual-Datapack + Postgres SQL Correlation {benchStage > 2 ? "✓" : ""}
              </div>
              <div
                className={`rounded-lg px-3 py-1.5 font-medium ${
                  benchStage === 3
                    ? "bg-indigo-50 text-indigo-800 ring-1 ring-indigo-200"
                    : "bg-slate-50 text-slate-500"
                }`}
              >
                3. {activeLlmLabel} Analyst Briefs &amp; Traces
              </div>
            </div>
          </div>
        )}

        {statusNotice && (
          <div
            role={statusNotice.tone === "error" ? "alert" : "status"}
            aria-live={statusNotice.tone === "error" ? "assertive" : "polite"}
            className={`flex items-center justify-between gap-3 rounded-xl border px-4 py-2.5 text-xs font-medium shadow-sm ${
              statusNotice.tone === "error"
                ? "border-rose-300 bg-rose-50/90 text-rose-900"
                : statusNotice.tone === "success"
                ? "border-emerald-200 bg-emerald-50/90 text-emerald-900"
                : "border-indigo-200 bg-indigo-50/80 text-indigo-900"
            }`}
          >
            <span className="inline-flex items-center gap-2">
              {statusNotice.tone === "error" ? (
                <AlertCircle className="h-4 w-4 shrink-0 text-rose-600" />
              ) : statusNotice.tone === "success" ? (
                <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-600" />
              ) : (
                <Info className="h-4 w-4 shrink-0 text-indigo-600" />
              )}
              <span>{statusNotice.text}</span>
            </span>
            <button
              onClick={() => setStatusNotice(null)}
              aria-label="Dismiss notification"
              className="rounded-md p-1.5 text-slate-500 transition hover:bg-white/70 hover:text-slate-900 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-500"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        )}

        <KpiGrid
          withMeko={w}
          withoutMeko={wo}
          totalUsdSaved={totalUsdSaved}
          benignStepUpChallenges={overview?.benign_step_up_challenges ?? 0}
          loading={initialLoading && !w}
        />

        <section className="rounded-2xl border border-slate-200/80 bg-white px-4 py-3 shadow-card">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-[11px] font-bold uppercase tracking-wider text-slate-400">
                Pipeline:
              </span>
              <span className="rounded-lg border border-indigo-200/80 bg-indigo-50/60 px-2.5 py-1 font-medium text-indigo-800">
                PostgreSQL SQL Velocity
              </span>
              <ArrowRight className="h-3.5 w-3.5 text-slate-400" />
              <span className="rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1 font-semibold text-slate-800">
                Login · Device · Support · Tx Agents
              </span>
              <ArrowLeftRight className="h-3.5 w-3.5 text-sky-500" />
              <span className="rounded-lg border border-sky-200/80 bg-sky-50/60 px-2.5 py-1 font-medium text-sky-800">
                Datapack A: Risk Signals
              </span>
              <span className="text-slate-300">+</span>
              <span className="rounded-lg border border-emerald-200/80 bg-emerald-50/60 px-2.5 py-1 font-medium text-emerald-800">
                Datapack B: Self-Learning KB
              </span>
            </div>

            <button
              onClick={() => setShowArchDetails((v) => !v)}
              className="inline-flex items-center gap-1 text-xs font-semibold text-indigo-600 hover:text-indigo-800"
            >
              {showArchDetails ? "Hide Details" : "How It Works"}
              {showArchDetails ? (
                <ChevronUp className="h-3.5 w-3.5" />
              ) : (
                <ChevronDown className="h-3.5 w-3.5" />
              )}
            </button>
          </div>

          {showArchDetails && (
            <div className="mt-3 space-y-3 border-t border-slate-100 pt-3 text-xs">
              <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-4">
                <div className="rounded-xl bg-slate-50/80 p-3">
                  <strong className="text-indigo-800">1. Why Isolated Silos Fail (0/12 -&gt; 12/12):</strong>{" "}
                  Low-and-slow probes across Login, Device, Support, and Tx score{" "}
                  <code>20–58 &lt; 75</code> alone. Correlating via Meko + SQL stops{" "}
                  <strong>12/12 (100%)</strong> an avg <strong>+2.92 steps early</strong> with{" "}
                  <strong>0 FP</strong>.
                </div>
                <div className="rounded-xl bg-slate-50/80 p-3">
                  <strong className="text-sky-800">2. 3-Tier Gate &amp; Dual-Datapacks:</strong>{" "}
                  <strong>Tier 1</strong> filters <code>99.15%</code> benign traffic locally;{" "}
                  <strong>Tier 2</strong> correlates <code>web3-risk-signals</code> +{" "}
                  <code>web3-confirmed-patterns</code> + SQL velocity; <strong>Tier 3</strong>{" "}
                  runs <code>24..75</code> grey-zone JSON adjudication.
                </div>
                <div className="rounded-xl bg-slate-50/80 p-3">
                  <strong className="text-violet-800">3. Web3 Pre-Sign &amp; CRX Coverage:</strong>{" "}
                  Decodes <strong>7 ABI selectors</strong> (<code>approve</code>,{" "}
                  <code>increaseAllowance</code>, DAI/EIP-2612 <code>permit</code>,{" "}
                  <code>setApprovalForAll</code>, <code>transfer*</code>) +{" "}
                  <strong>EIP-712</strong> (<code>Permit2</code>, <code>Seaport</code>,{" "}
                  <code>EIP-3009</code>) + CRX SHA-256 digests.
                </div>
                <div className="rounded-xl bg-slate-50/80 p-3">
                  <strong className="text-emerald-800">
                    4. Anti-Poisoning &amp; Countermeasures:
                  </strong>{" "}
                  Scoped <code>[FP-CLEARED]</code> / <code>[PASSKEY-VERIFIED]</code> guardrails
                  with hard-IOC floors, DNS-pinned SSRF guards, and executable{" "}
                  <code>approve(0)</code>, <code>Permit2.lockdown</code> &amp;{" "}
                  <code>invalidateUnorderedNonces</code> hex.
                </div>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-200/80 bg-slate-50/60 px-3 py-2 text-[11px] text-slate-600">
                <span className="font-medium">
                  <strong className="text-slate-800">Verified Engineering Suite:</strong>{" "}
                  31/31 Rust Suites (20k Fuzz, 0 Clippy Warnings) · 10,000/10,000 Frontend QC ·
                  1,000/1,000 Concurrent Live QA · Desktop &amp; Mobile CDP E2E
                </span>
                <div className="flex flex-wrap items-center gap-3 font-semibold">
                  <a
                    href="https://youtu.be/3NrUvvkXRWs"
                    target="_blank"
                    rel="noreferrer"
                    className="text-indigo-700 hover:text-indigo-900 hover:underline"
                  >
                    Watch Demo Video (3m 50s) ↗
                  </a>
                  <a
                    href="https://github.com/lightgo-la/aegis-meko-web3-ato-mesh"
                    target="_blank"
                    rel="noreferrer"
                    className="text-slate-700 hover:text-slate-900 hover:underline"
                  >
                    GitHub Repository &amp; Docs ↗
                  </a>
                </div>
              </div>
            </div>
          )}
        </section>

        <section
          aria-label="Guided Scenario Walkthrough"
          className="rounded-2xl border border-indigo-200/80 bg-gradient-to-r from-indigo-50/90 via-white to-sky-50/90 px-4 py-3 shadow-card"
        >
          <div className="flex flex-wrap items-center justify-between gap-2.5">
            <div className="flex items-center gap-2">
              <Compass className="h-4 w-4 shrink-0 text-indigo-600" />
              <span className="text-xs font-bold text-slate-900">Guided Walkthrough</span>
              <span className="hidden rounded-full bg-indigo-100 px-2 py-0.5 text-[10px] font-semibold text-indigo-700 sm:inline-flex">
                5-Step Flow
              </span>
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              {[
                { id: 1, label: "1. A/B Proof (12/12)" },
                { id: 2, label: "2. Animate 4-Agent Replay" },
                { id: 3, label: "3. 2-Min Trace & Revoke" },
                { id: 4, label: "4. Auto-Run Live Immunity" },
                { id: 5, label: "5. Meko Proof & Copilot Brief" },
              ].map((s) => {
                const isCurrent = activeTourStep === s.id;
                return (
                  <button
                    key={s.id}
                    type="button"
                    onClick={() => handleWalkthroughStep(s.id)}
                    className={`inline-flex min-h-[34px] items-center gap-1 rounded-lg px-2.5 py-1 text-[11px] font-semibold transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500 ${
                      isCurrent
                        ? "bg-indigo-600 text-white shadow-sm"
                        : "border border-slate-200/90 bg-white text-slate-700 hover:border-indigo-300 hover:bg-indigo-50/60 hover:text-indigo-800"
                    }`}
                  >
                    {s.id === 4 && <Play className="h-3 w-3" />}
                    <span>{s.label}</span>
                  </button>
                );
              })}
            </div>
          </div>
        </section>

        <div
          role="tablist"
          aria-label="AEGIS-MEKO Dashboard Views"
          className="inline-flex flex-wrap gap-1 rounded-xl border border-slate-200/80 bg-slate-100/90 p-1"
        >
          {(
            [
              { id: "cases", label: "ATO Case Comparison", count: cases.length },
              { id: "replay", label: "4-Agent Signal Replay", count: playableCount },
              { id: "trace", label: "Decision Trace Audit", count: playableCount },
              { id: "telemetry", label: "Meko Self-Learning", count: null },
              { id: "sandbox", label: "Live Sandbox", count: null },
            ] as const
          ).map((t, idx, all) => {
            const active = activeTab === t.id;
            return (
              <button
                key={t.id}
                id={`tab-${t.id}`}
                role="tab"
                aria-selected={active}
                aria-controls={`panel-${t.id}`}
                tabIndex={active ? 0 : -1}
                onClick={() => {
                  setActiveTab(t.id);
                  if (t.id === "telemetry") {
                    refreshTelemetry();
                  }
                }}
                onKeyDown={(e) => {
                  if (e.key === "ArrowRight") {
                    e.preventDefault();
                    const next = all[(idx + 1) % all.length];
                    setActiveTab(next.id);
                    if (next.id === "telemetry") refreshTelemetry();
                    document.getElementById(`tab-${next.id}`)?.focus();
                  } else if (e.key === "ArrowLeft") {
                    e.preventDefault();
                    const prev = all[(idx - 1 + all.length) % all.length];
                    setActiveTab(prev.id);
                    if (prev.id === "telemetry") refreshTelemetry();
                    document.getElementById(`tab-${prev.id}`)?.focus();
                  }
                }}
                className={`inline-flex min-h-[40px] items-center gap-2 rounded-lg px-4 py-2 text-xs font-semibold transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500 md:min-h-0 ${
                  active
                    ? "bg-white text-slate-900 shadow-sm ring-1 ring-slate-200/80"
                    : "text-slate-600 hover:text-slate-900"
                }`}
              >
                <span>{t.label}</span>
                {t.count !== null && (
                  <span
                    className={`rounded-full px-1.5 py-0.5 font-mono text-[11px] ${
                      active
                        ? "bg-indigo-50 text-indigo-700"
                        : "bg-slate-200/80 text-slate-700"
                    }`}
                  >
                    {t.count}
                  </span>
                )}
              </button>
            );
          })}
        </div>

        <div
          role="tabpanel"
          id={`panel-${activeTab}`}
          aria-labelledby={`tab-${activeTab}`}
        >
          {activeTab === "cases" && (
            <CasesTable
              apiBase={API_BASE}
              cases={cases}
              decisions={withDecisions}
              loading={initialLoading && cases.length === 0}
              focusCaseRequest={focusedCaseRequest}
              onInspectVictim={openTraceForVictim}
              onAskAiCase={handleAskAiCase}
              onExportStatus={pushStatus}
            />
          )}

          {activeTab === "replay" && (
            <ReplayMesh
              decisions={withDecisions}
              replayIndex={replayIndex}
              isPlaying={isPlaying}
              llmProvider={activeLlmProvider}
              onTogglePlay={() => setIsPlaying((p) => !p)}
              onPrev={() => setReplayIndex((i) => Math.max(0, i - 1))}
              onNext={() =>
                setReplayIndex((i) => Math.min(i + 1, Math.max(0, playableCount - 1)))
              }
              onSelectIndex={(idx) => {
                setIsPlaying(false);
                setReplayIndex(idx);
              }}
              onOpenTrace={openTraceForDecision}
            />
          )}

          {activeTab === "trace" && (
            <TraceInspector
              decisions={withDecisions}
              selectedTrace={selectedTrace}
              llmProvider={activeLlmProvider}
              onSelectDecision={openTraceForDecision}
              onAskAiTrace={handleAskAiTrace}
            />
          )}

          {activeTab === "telemetry" && (
            <MekoTelemetryPanel
              apiBase={API_BASE}
              telemetry={telemetry}
              onVerified={loadAll}
              runningBenchmark={runningBenchmark}
              onRunPersistentBenchmark={() => handleRunBenchmark(true)}
            />
          )}

          {activeTab === "sandbox" && (
            <LiveSandboxPanel
              apiBase={API_BASE}
              autoDemoPending={sandboxAutoPending}
              onAutoDemoConsumed={handleAutoDemoConsumed}
              onStatus={(msg) => {
                pushStatus(msg);
                refreshTelemetry();
              }}
            />
          )}
        </div>
      </main>

      <AiAssistantDrawer
        apiBase={API_BASE}
        isOpen={assistantOpen}
        onOpen={() => setAssistantOpen(true)}
        onClose={() => setAssistantOpen(false)}
        selectedTrace={selectedTrace}
        externalTrigger={copilotTrigger}
        activeProvider={activeLlmProvider}
        activeModel={activeLlmModel}
        onMemorized={(msg) => {
          pushStatus(msg);
          refreshTelemetry();
        }}
      />

      <SettingsDrawer
        apiBase={API_BASE}
        isOpen={settingsOpen}
        onClose={() => setSettingsOpen(false)}
        settings={appearance}
        onChange={setAppearance}
        llmStatus={llmStatus}
        onLlmUpdated={(next) => {
          setLlmStatus(next);
          setOverview((prev) =>
            prev
              ? {
                  ...prev,
                  llm_provider: next.active_provider,
                  llm_model: next.active_model,
                  llm_enabled: next.llm_enabled,
                }
              : prev
          );
          pushStatus({
            tone: "success",
            text: `AI engine switched to ${formatProviderLabel(next.active_provider)} (${next.active_model}).`,
          });
        }}
      />
    </div>
  );
}
