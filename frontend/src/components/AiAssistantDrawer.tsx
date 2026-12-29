"use client";

import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  BookmarkPlus,
  Bot,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Database,
  Layers,
  Loader2,
  MessageSquarePlus,
  RotateCcw,
  Send,
  Sparkles,
  Target,
  X,
} from "lucide-react";
import { apiFetch } from "@/lib/demoApi";
import {
  adminMutationHeaders,
  AssistantChatResponse,
  AssistantHistoryMessage,
  AssistantMemorizeResponse,
  CopilotTriggerRequest,
  extractErrorFromText,
  formatProviderLabel,
  parseMekoSnippet,
  RetrievalItem,
  TraceDetail,
} from "@/lib/types";
import { useModalFocusTrap } from "@/lib/useModalFocusTrap";

interface ChatEntry {
  id: string;
  role: "user" | "assistant";
  content: string;
  meta?: {
    focusedEntity?: string | null;
    sources: RetrievalItem[];
    provider?: string;
    model: string;
    tokensUsed: number;
    latencyMs: number;
    mekoConversationId?: string | null;
    mekoMessageId?: string | null;
    suggestedFollowups: string[];
  };
  memorizedIds?: string[];
  memorizing?: boolean;
}

interface AiAssistantDrawerProps {
  apiBase: string;
  isOpen: boolean;
  onOpen: () => void;
  onClose: () => void;
  selectedTrace: TraceDetail | null;
  externalTrigger: CopilotTriggerRequest | null;
  activeProvider?: string;
  activeModel?: string;
  onMemorized?: (msg: string) => void;
}

const QUICK_PROMPTS = [
  {
    label: "2-Min Audit Brief (Selected Trace)",
    prompt:
      "Explain the selected decision trace for an external security auditor, breaking down how each agent correlated risk signals through Meko shared memory within 2 minutes.",
  },
  {
    label: "Self-Learning Ring (ATO-RING-01..04)",
    prompt:
      "Explain how the unseeded ATO-RING-01..04 fraud ring was detected on victim #1, auto-promoted via Meko memory_promote, and immediately blocked at Step 1 for the remaining three victims.",
  },
  {
    label: "Meko A/B Impact ($194,421 Saved)",
    prompt:
      "Summarize the quantitative difference between isolated agents (Without Meko) and Meko Dual-Datapack + PostgreSQL correlation across early blocks, lead time, and protected Web3 assets ($194,421).",
  },
  {
    label: "Zero False Positives (Travel & HW)",
    prompt:
      "Explain how AEGIS-MEKO achieved zero false positives on benign edge cases like passkey-verified overseas travel and attested hardware wallet upgrades.",
  },
  {
    label: "Pre-Sign RPC Firewall (Permit2 & Seaport)",
    prompt:
      "How does the EIP-1193 Pre-Sign RPC Firewall decode Permit2, Seaport, and EIP-3009 signatures and synthesize on-chain revocation calldata?",
  },
];

function renderInlineFormatted(text: string): React.ReactNode[] {
  const parts = text.split(/(\*\*[^*]+\*\*|`[^`]+`)/g);
  return parts.map((part, idx) => {
    if (part.startsWith("**") && part.endsWith("**") && part.length > 4) {
      return (
        <strong key={idx} className="font-semibold text-slate-900">
          {part.slice(2, -2)}
        </strong>
      );
    }
    if (part.startsWith("`") && part.endsWith("`") && part.length > 2) {
      return (
        <code
          key={idx}
          className="rounded bg-indigo-50 px-1 py-0.5 font-mono text-[11px] font-medium text-indigo-700"
        >
          {part.slice(1, -1)}
        </code>
      );
    }
    return <React.Fragment key={idx}>{part}</React.Fragment>;
  });
}

function FormattedAnswer({ text }: { text: string }) {
  const lines = text.split("\n");
  return (
    <div className="space-y-1.5 text-xs leading-relaxed text-slate-700">
      {lines.map((raw, i) => {
        const line = raw.trim();
        if (!line) return <div key={i} className="h-1" />;
        if (line.startsWith("### ")) {
          return (
            <h4 key={i} className="pt-1 text-xs font-bold text-slate-900">
              {renderInlineFormatted(line.slice(4))}
            </h4>
          );
        }
        if (line.startsWith("## ") || line.startsWith("# ")) {
          const clean = line.replace(/^#+\s*/, "");
          return (
            <h4 key={i} className="pt-1 text-xs font-bold text-indigo-900">
              {renderInlineFormatted(clean)}
            </h4>
          );
        }
        if (line.startsWith("- ") || line.startsWith("* ")) {
          return (
            <div key={i} className="flex items-start gap-2 pl-1">
              <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-indigo-500" />
              <span>{renderInlineFormatted(line.slice(2))}</span>
            </div>
          );
        }
        const numMatch = line.match(/^(\d+)\.\s+(.*)$/);
        if (numMatch) {
          return (
            <div key={i} className="flex items-start gap-2 pl-1">
              <span className="shrink-0 font-mono text-[11px] font-bold text-indigo-600">
                {numMatch[1]}.
              </span>
              <span>{renderInlineFormatted(numMatch[2])}</span>
            </div>
          );
        }
        return <p key={i}>{renderInlineFormatted(line)}</p>;
      })}
    </div>
  );
}

export function AiAssistantDrawer({
  apiBase,
  isOpen,
  onOpen,
  onClose,
  selectedTrace,
  externalTrigger,
  activeProvider,
  activeModel,
  onMemorized,
}: AiAssistantDrawerProps) {
  const [messages, setMessages] = useState<ChatEntry[]>([
    {
      id: "welcome",
      role: "assistant",
      content:
        "### Welcome to AEGIS-MEKO AI Security Copilot\n" +
        "- Connected to **Meko Dual-Datapacks** (`web3-risk-signals`, `web3-confirmed-patterns`), **PostgreSQL In-Context SQL telemetry**, and selectable AI engines (**Claude · OpenCode · OpenAI · Gemini · Heuristic**).\n" +
        "- Ask about any attack case (`ATO-RING-02`), account (`usr_009`), or block rationale, or promote verified analyst insights directly into **Meko shared memory (HITL)**.",
    },
  ]);
  const [input, setInput] = useState("");
  const [loading, setLoading] = useState(false);
  const [useTraceFocus, setUseTraceFocus] = useState(true);
  const [mekoConvId, setMekoConvId] = useState<string | null>(null);
  const [expandedSourcesId, setExpandedSourcesId] = useState<string | null>(null);
  const [showCustomRuleBox, setShowCustomRuleBox] = useState(false);
  const [customRuleText, setCustomRuleText] = useState("");
  const [savingCustomRule, setSavingCustomRule] = useState(false);
  const [providerOverride, setProviderOverride] = useState<string>("");

  const lastTriggerIdRef = useRef<number | null>(null);
  const scrollEndRef = useRef<HTMLDivElement | null>(null);
  const drawerRef = useRef<HTMLElement | null>(null);
  const chatAbortRef = useRef<AbortController | null>(null);
  const chatEpochRef = useRef(0);
  const messagesRef = useRef<ChatEntry[]>(messages);
  messagesRef.current = messages;

  useEffect(() => {
    return () => {
      chatAbortRef.current?.abort();
    };
  }, []);

  useEffect(() => {
    if (isOpen) {
      scrollEndRef.current?.scrollIntoView({ behavior: "smooth" });
    }
  }, [messages, loading, isOpen]);

  useModalFocusTrap(isOpen, drawerRef, onClose);

  const sendMessage = useCallback(
    async (
      promptText: string,
      overrideFocus?: {
        focusDecisionId?: string;
        focusCaseId?: string;
        focusUserId?: string;
      }
    ) => {
      const trimmed = promptText.trim();
      if (!trimmed || loading) return;

      const userEntry: ChatEntry = {
        id: `u_${Date.now()}`,
        role: "user",
        content: trimmed,
      };

      const historyPayload: AssistantHistoryMessage[] = messagesRef.current
        .filter((m) => m.id !== "welcome")
        .slice(-6)
        .map((m) => ({ role: m.role, content: m.content }));

      setMessages((prev) => [...prev, userEntry]);
      setInput("");
      setLoading(true);

      const focusDecisionId =
        overrideFocus?.focusDecisionId ??
        (useTraceFocus ? selectedTrace?.decision.decision_id : undefined);
      const focusCaseId =
        overrideFocus?.focusCaseId ??
        (useTraceFocus
          ? selectedTrace?.event?.attack_case_id ?? undefined
          : undefined);
      const focusUserId =
        overrideFocus?.focusUserId ??
        (useTraceFocus ? selectedTrace?.decision.user_id : undefined);

      const reqEpoch = ++chatEpochRef.current;
      chatAbortRef.current?.abort();
      const abortCtrl = new AbortController();
      chatAbortRef.current = abortCtrl;

      try {
        const res = await apiFetch(apiBase, "/api/assistant/chat", {
          method: "POST",
          headers: providerOverride
            ? adminMutationHeaders()
            : { "Content-Type": "application/json" },
          signal: abortCtrl.signal,
          body: JSON.stringify({
            message: trimmed,
            conversation_id: mekoConvId,
            history: historyPayload,
            focus_decision_id: focusDecisionId,
            focus_case_id: focusCaseId,
            focus_user_id: focusUserId,
            provider: providerOverride || undefined,
          }),
        });

        if (!res.ok) {
          throw new Error(
            extractErrorFromText(await res.text(), `HTTP ${res.status}`)
          );
        }

        const data: AssistantChatResponse = await res.json();
        if (reqEpoch !== chatEpochRef.current) return;
        if (data.meko_conversation_id) {
          setMekoConvId(data.meko_conversation_id);
        }

        const assistantEntry: ChatEntry = {
          id: `a_${Date.now()}`,
          role: "assistant",
          content: data.answer,
          meta: {
            focusedEntity: data.focused_entity,
            sources: data.sources || [],
            provider: data.provider,
            model: data.model,
            tokensUsed: data.tokens_used,
            latencyMs: data.latency_ms,
            mekoConversationId: data.meko_conversation_id,
            mekoMessageId: data.meko_message_id,
            suggestedFollowups: data.suggested_followups || [],
          },
        };
        setMessages((prev) => [...prev, assistantEntry]);
      } catch (err) {
        if (reqEpoch !== chatEpochRef.current) return;
        setMessages((prev) => [
          ...prev,
          {
            id: `err_${Date.now()}`,
            role: "assistant",
            content: `Failed to fetch AI Copilot response: ${String(err)}`,
          },
        ]);
      } finally {
        if (reqEpoch === chatEpochRef.current) {
          setLoading(false);
        }
      }
    },
    [apiBase, loading, mekoConvId, providerOverride, selectedTrace, useTraceFocus]
  );

  useEffect(() => {
    if (
      externalTrigger &&
      externalTrigger.id !== lastTriggerIdRef.current &&
      !loading
    ) {
      lastTriggerIdRef.current = externalTrigger.id;
      sendMessage(externalTrigger.prompt, {
        focusDecisionId: externalTrigger.focusDecisionId,
        focusCaseId: externalTrigger.focusCaseId,
        focusUserId: externalTrigger.focusUserId,
      });
    }
  }, [externalTrigger, loading, sendMessage]);

  const handleMemorizeEntry = async (entry: ChatEntry) => {
    if (entry.memorizing || (entry.memorizedIds && entry.memorizedIds.length > 0)) {
      return;
    }
    setMessages((prev) =>
      prev.map((m) => (m.id === entry.id ? { ...m, memorizing: true } : m))
    );
    try {
      const compactNote = entry.content.replace(/\s+/g, " ").slice(0, 600);
      const res = await apiFetch(apiBase, "/api/assistant/memorize", {
        method: "POST",
        headers: adminMutationHeaders(),
        body: JSON.stringify({
          note: compactNote,
          target_datapack: "patterns",
          focus_entity:
            entry.meta?.focusedEntity ||
            selectedTrace?.decision.decision_id ||
            "analyst_copilot_insight",
        }),
      });
      if (!res.ok) {
        throw new Error(
          extractErrorFromText(await res.text(), `HTTP ${res.status}`)
        );
      }
      const data: AssistantMemorizeResponse = await res.json();
      setMessages((prev) =>
        prev.map((m) =>
          m.id === entry.id
            ? {
                ...m,
                memorizing: false,
                memorizedIds:
                  data.memory_ids && data.memory_ids.length > 0
                    ? data.memory_ids
                    : ["promoted"],
              }
            : m
        )
      );
      onMemorized?.(
        `Analyst insight promoted to Meko shared memory (${data.datapack}).`
      );
    } catch (err) {
      setMessages((prev) =>
        prev.map((m) => (m.id === entry.id ? { ...m, memorizing: false } : m))
      );
      onMemorized?.(`Failed saving Meko memory: ${String(err)}`);
    }
  };

  const handleSaveCustomRule = async () => {
    const rule = customRuleText.trim();
    if (rule.length < 5 || savingCustomRule) return;
    setSavingCustomRule(true);
    try {
      const res = await apiFetch(apiBase, "/api/assistant/memorize", {
        method: "POST",
        headers: adminMutationHeaders(),
        body: JSON.stringify({
          note: rule,
          target_datapack: "patterns",
          focus_entity:
            selectedTrace?.decision.user_id || "manual_hitl_security_rule",
        }),
      });
      if (!res.ok) {
        throw new Error(
          extractErrorFromText(await res.text(), `HTTP ${res.status}`)
        );
      }
      const data: AssistantMemorizeResponse = await res.json();
      setCustomRuleText("");
      setShowCustomRuleBox(false);
      setMessages((prev) => [
        ...prev,
        {
          id: `hitl_${Date.now()}`,
          role: "assistant",
          content:
            `### Analyst Security Rule Promoted to Meko\n` +
            `- **Target Datapack**: \`${data.datapack}\` (\`memory_promote\` shared across agents)\n` +
            `- **Stored Pattern**: ${rule}\n` +
            `- All 4 detection agents (\`login\`, \`device\`, \`support\`, \`transaction\`) will now reference this rule on subsequent evaluations.`,
          memorizedIds:
            data.memory_ids && data.memory_ids.length > 0
              ? data.memory_ids
              : ["promoted"],
        },
      ]);
      onMemorized?.(
        `Manual security rule promoted to Meko (${data.datapack}).`
      );
    } catch (err) {
      onMemorized?.(`Failed promoting manual rule: ${String(err)}`);
    } finally {
      setSavingCustomRule(false);
    }
  };

  const handleResetChat = () => {
    chatEpochRef.current += 1;
    chatAbortRef.current?.abort();
    chatAbortRef.current = null;
    setLoading(false);
    setMekoConvId(null);
    setExpandedSourcesId(null);
    setMessages((prev) => [prev[0]]);
  };

  const latestAssistant = useMemo(() => {
    for (let i = messages.length - 1; i >= 0; i--) {
      const m = messages[i];
      if (m.role === "assistant" && m.meta?.suggestedFollowups?.length) {
        return m;
      }
    }
    return undefined;
  }, [messages]);

  return (
    <>
      <button
        onClick={onOpen}
        aria-label="Open AI Security Copilot Drawer"
        aria-hidden={isOpen}
        tabIndex={isOpen ? -1 : 0}
        className={
          isOpen
            ? "sr-only pointer-events-none"
            : "fixed bottom-5 right-5 z-40 inline-flex items-center gap-2.5 rounded-full border border-indigo-200 bg-white px-4 py-3 text-xs font-bold text-slate-900 shadow-elevated ring-1 ring-indigo-600/10 transition hover:-translate-y-0.5 hover:border-indigo-300 hover:bg-indigo-50/40"
        }
      >
        <span className="flex h-7 w-7 items-center justify-center rounded-full bg-gradient-to-br from-indigo-600 to-violet-600 text-white shadow-sm">
          <Bot className="h-4 w-4" />
        </span>
        <div className="text-left">
          <div className="flex items-center gap-1.5">
            <span>AI Security Copilot</span>
            <span className="h-2 w-2 rounded-full bg-emerald-500" />
          </div>
          <div className="text-[10px] font-normal text-slate-600">
            Meko + Postgres + LLM
          </div>
        </div>
      </button>

      {isOpen && (
        <div
          onClick={(e) => {
            if (e.target === e.currentTarget) onClose();
          }}
          className="animate-fade-in fixed inset-0 z-50 flex justify-end bg-slate-900/20 backdrop-blur-[2px]"
        >
          <aside
            ref={drawerRef}
            tabIndex={-1}
            role="dialog"
            aria-modal="true"
            aria-labelledby="copilot-drawer-title"
            className="animate-drawer-in flex h-full w-full max-w-[470px] flex-col border-l border-slate-200/90 bg-white shadow-2xl focus:outline-none"
          >
            <div className="flex items-center justify-between border-b border-slate-200/80 bg-gradient-to-r from-indigo-50/80 via-white to-violet-50/70 px-5 py-3.5">
              <div className="flex items-center gap-3">
                <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-gradient-to-br from-indigo-600 to-violet-600 text-white shadow-sm shadow-indigo-500/20">
                  <Bot className="h-5 w-5" />
                </div>
                <div>
                  <div className="flex items-center gap-2">
                    <h2 id="copilot-drawer-title" className="text-sm font-bold text-slate-900">
                      AEGIS AI Security Copilot
                    </h2>
                    <span className="rounded-full bg-violet-100 px-2 py-0.5 font-mono text-[11px] font-semibold text-violet-800">
                      {formatProviderLabel(providerOverride || activeProvider)}
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-600">
                    <code>analyst_copilot_agent</code> ·{" "}
                    {providerOverride && providerOverride !== activeProvider
                      ? `${formatProviderLabel(providerOverride)} Default`
                      : activeModel
                      ? activeModel
                      : "Meko 2 Datapacks + SQL"}
                  </p>
                </div>
              </div>

              <div className="flex items-center gap-1">
                <button
                  onClick={handleResetChat}
                  title="Reset Conversation"
                  aria-label="Reset Conversation"
                  className="rounded-lg p-1.5 text-slate-500 transition hover:bg-slate-100 hover:text-slate-700"
                >
                  <RotateCcw className="h-4 w-4" />
                </button>
                <button
                  onClick={onClose}
                  title="Close Drawer"
                  aria-label="Close Drawer"
                  className="rounded-lg p-1.5 text-slate-500 transition hover:bg-slate-100 hover:text-slate-900"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
            </div>

            <div className="border-b border-slate-100 bg-slate-50/80 px-4 py-2.5 text-[11px]">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <button
                  onClick={() => setUseTraceFocus((v) => !v)}
                  className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 font-medium transition ${
                    useTraceFocus && selectedTrace
                      ? "border-indigo-200 bg-indigo-50 text-indigo-800"
                      : "border-slate-200 bg-white text-slate-600"
                  }`}
                >
                  <Target className="h-3 w-3 text-indigo-600" />
                  {useTraceFocus && selectedTrace ? (
                    <span>
                      Focus: <strong>{selectedTrace.decision.user_id}</strong> (
                      {selectedTrace.decision.decision}{" "}
                      {selectedTrace.decision.risk_score}/100)
                    </span>
                  ) : (
                    <span>Focus: Full Benchmark (12 ATO Cases)</span>
                  )}
                </button>

                <button
                  onClick={() => setShowCustomRuleBox((v) => !v)}
                  className="inline-flex items-center gap-1 rounded-full border border-emerald-200 bg-emerald-50/80 px-2.5 py-1 font-semibold text-emerald-800 transition hover:bg-emerald-100"
                >
                  <MessageSquarePlus className="h-3 w-3" />
                  Teach HITL Rule
                </button>
              </div>

              <div className="mt-2 flex flex-wrap items-center gap-1 text-[10px]">
                <span className="mr-1 font-semibold text-slate-500">Engine:</span>
                {[
                  { id: "", label: "Default" },
                  { id: "anthropic", label: "Claude" },
                  { id: "opencode", label: "OpenCode" },
                  { id: "openai", label: "OpenAI" },
                  { id: "gemini", label: "Gemini" },
                  { id: "heuristic", label: "Heuristic" },
                ].map((eng) => (
                  <button
                    key={eng.id || "auto"}
                    onClick={() => setProviderOverride(eng.id)}
                    className={`rounded-md px-2 py-0.5 font-semibold transition ${
                      providerOverride === eng.id
                        ? "bg-indigo-600 text-white shadow-sm"
                        : "bg-white text-slate-600 ring-1 ring-slate-200 hover:bg-slate-100"
                    }`}
                  >
                    {eng.label}
                  </button>
                ))}
              </div>

              {showCustomRuleBox && (
                <div className="mt-2.5 rounded-xl border border-emerald-200 bg-white p-3 shadow-sm">
                  <div className="text-[11px] font-bold text-emerald-900">
                    Promote Analyst Threat Rule → Meko Shared Memory (HITL)
                  </div>
                  <p className="mt-0.5 text-[10px] text-slate-500">
                    Submitted rules are immediately shared in{" "}
                    <code>web3-confirmed-patterns</code> via <code>memory_promote</code>.
                  </p>
                  <div className="mt-2 flex gap-1.5">
                    <input
                      type="text"
                      value={customRuleText}
                      onChange={(e) => setCustomRuleText(e.target.value)}
                      placeholder="e.g., Block approvals to drainer 0x999... on first contact"
                      className="flex-1 rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs text-slate-800 placeholder:text-slate-400 focus:border-emerald-400 focus:outline-none"
                    />
                    <button
                      onClick={handleSaveCustomRule}
                      disabled={savingCustomRule || customRuleText.trim().length < 5}
                      className="rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-emerald-700 disabled:opacity-40"
                    >
                      {savingCustomRule ? "Saving..." : "Promote"}
                    </button>
                  </div>
                </div>
              )}
            </div>

            <div className="flex-1 space-y-3.5 overflow-y-auto bg-slate-50/40 px-4 py-4">
              <div className="grid grid-cols-1 gap-1.5">
                <div className="flex items-center gap-1 text-[10px] font-bold uppercase tracking-wider text-slate-400">
                  <Sparkles className="h-3 w-3 text-indigo-500" />
                  One-Click AI Deep Dives (Quick Prompts)
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {QUICK_PROMPTS.map((qp, idx) => (
                    <button
                      key={idx}
                      disabled={loading}
                      onClick={() => sendMessage(qp.prompt)}
                      className="rounded-xl border border-slate-200/90 bg-white px-2.5 py-1.5 text-left text-[11px] font-medium text-slate-700 shadow-sm transition hover:border-indigo-300 hover:bg-indigo-50/50 hover:text-indigo-800 disabled:opacity-50"
                    >
                      {qp.label}
                    </button>
                  ))}
                </div>
              </div>

              {messages.map((m) => {
                const isUser = m.role === "user";
                const sourcesOpen = expandedSourcesId === m.id;
                const isMemorized = m.memorizedIds && m.memorizedIds.length > 0;

                if (isUser) {
                  return (
                    <div key={m.id} className="flex justify-end">
                      <div className="max-w-[85%] rounded-2xl rounded-tr-sm bg-indigo-600 px-3.5 py-2.5 text-xs leading-relaxed text-white shadow-sm">
                        {m.content}
                      </div>
                    </div>
                  );
                }

                return (
                  <div key={m.id} className="flex justify-start">
                    <div className="w-full rounded-2xl rounded-tl-sm border border-slate-200/90 bg-white p-3.5 shadow-sm">
                      {m.meta?.focusedEntity && (
                        <div className="mb-2 inline-flex items-center gap-1.5 rounded-md bg-indigo-50 px-2 py-0.5 font-mono text-[10px] font-semibold text-indigo-700">
                          <Database className="h-3 w-3" />
                          {m.meta.focusedEntity}
                        </div>
                      )}

                      <FormattedAnswer text={m.content} />

                      {m.meta && (
                        <div className="mt-3 space-y-2 border-t border-slate-100 pt-2.5">
                          <div className="flex flex-wrap items-center justify-between gap-1.5 text-[10px] text-slate-400">
                            <span className="font-mono">
                              {m.meta.provider ? `${m.meta.provider} · ` : ""}
                              {m.meta.model} · {m.meta.tokensUsed} tok ·{" "}
                              {m.meta.latencyMs}ms
                            </span>
                            {m.meta.mekoConversationId && (
                              <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-slate-500">
                                Meko Traced ✓
                              </span>
                            )}
                          </div>

                          <div className="flex flex-wrap items-center gap-1.5">
                            {m.meta.sources.length > 0 && (
                              <button
                                onClick={() =>
                                  setExpandedSourcesId(sourcesOpen ? null : m.id)
                                }
                                className="inline-flex items-center gap-1 rounded-lg border border-sky-200 bg-sky-50/70 px-2.5 py-1 text-[11px] font-semibold text-sky-800 transition hover:bg-sky-100"
                              >
                                <Layers className="h-3 w-3" />
                                Meko Sources ({m.meta.sources.length})
                                {sourcesOpen ? (
                                  <ChevronUp className="h-3 w-3" />
                                ) : (
                                  <ChevronDown className="h-3 w-3" />
                                )}
                              </button>
                            )}

                            <button
                              onClick={() => handleMemorizeEntry(m)}
                              disabled={m.memorizing || isMemorized}
                              className={`inline-flex items-center gap-1 rounded-lg border px-2.5 py-1 text-[11px] font-semibold transition ${
                                isMemorized
                                  ? "border-emerald-200 bg-emerald-50 text-emerald-700"
                                  : "border-violet-200 bg-violet-50/70 text-violet-800 hover:bg-violet-100"
                              }`}
                            >
                              {isMemorized ? (
                                <>
                                  <CheckCircle2 className="h-3 w-3" />
                                  Saved to Meko Memory
                                </>
                              ) : (
                                <>
                                  <BookmarkPlus className="h-3 w-3" />
                                  {m.memorizing
                                    ? "Saving to Meko..."
                                    : "Promote to Meko Memory"}
                                </>
                              )}
                            </button>
                          </div>

                          {sourcesOpen && m.meta.sources.length > 0 && (
                            <div className="space-y-1.5 rounded-xl border border-slate-200/80 bg-slate-50/80 p-2.5">
                              {m.meta.sources.map((src, sIdx) => {
                                const card = parseMekoSnippet(src);
                                return (
                                  <div
                                    key={sIdx}
                                    className="rounded-lg border border-slate-200/70 bg-white p-2 text-[11px]"
                                  >
                                    <div className="flex items-center justify-between gap-2">
                                      <span className="font-bold text-slate-800">
                                        {card.title}
                                      </span>
                                      <span className="rounded bg-emerald-50 px-1.5 py-0.5 font-mono text-[9px] font-semibold text-emerald-700">
                                        {src.source_datapack}
                                      </span>
                                    </div>
                                    <p className="mt-1 text-[10px] text-slate-600">
                                      {card.summary}
                                    </p>
                                  </div>
                                );
                              })}
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  </div>
                );
              })}

              {loading && (
                <div
                  role="status"
                  aria-live="polite"
                  className="flex items-center gap-2 rounded-2xl border border-indigo-100 bg-white px-4 py-3 text-xs text-slate-600 shadow-sm"
                >
                  <Loader2 className="h-4 w-4 animate-spin text-indigo-600" />
                  <span>
                    Querying Meko Dual-Datapacks &amp; PostgreSQL telemetry...
                  </span>
                </div>
              )}

              {!loading &&
                latestAssistant?.meta?.suggestedFollowups &&
                latestAssistant.meta.suggestedFollowups.length > 0 && (
                  <div className="space-y-1 pt-1">
                    <div className="text-[10px] font-semibold text-slate-400">
                      Suggested Follow-Up Questions:
                    </div>
                    <div className="flex flex-col gap-1.5">
                      {latestAssistant.meta.suggestedFollowups.map((fq, fi) => (
                        <button
                          key={fi}
                          onClick={() => sendMessage(fq)}
                          className="rounded-xl border border-indigo-100 bg-indigo-50/40 px-3 py-1.5 text-left text-[11px] font-medium text-indigo-800 transition hover:border-indigo-300 hover:bg-indigo-50"
                        >
                          → {fq}
                        </button>
                      ))}
                    </div>
                  </div>
                )}

              <div ref={scrollEndRef} />
            </div>

            <form
              onSubmit={(e) => {
                e.preventDefault();
                sendMessage(input);
              }}
              className="border-t border-slate-200/80 bg-white p-3.5"
            >
              <div className="flex items-center gap-2">
                <input
                  type="text"
                  value={input}
                  onChange={(e) => setInput(e.target.value)}
                  disabled={loading}
                  placeholder="Ask about a case (ATO-RING-02), account (usr_009), or block rationale..."
                  className="flex-1 rounded-xl border border-slate-200 bg-slate-50/70 px-3.5 py-2.5 text-xs text-slate-900 placeholder:text-slate-400 focus:border-indigo-400 focus:bg-white focus:outline-none focus:ring-2 focus:ring-indigo-100"
                />
                <button
                  type="submit"
                  disabled={loading || !input.trim()}
                  className="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-indigo-600 text-white shadow-sm transition hover:bg-indigo-700 disabled:opacity-40"
                >
                  <Send className="h-4 w-4" />
                </button>
              </div>
            </form>
          </aside>
        </div>
      )}
    </>
  );
}
