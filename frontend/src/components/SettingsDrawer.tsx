"use client";

import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  Bot,
  Check,
  CheckCircle2,
  ImagePlus,
  KeyRound,
  Layers,
  Loader2,
  Palette,
  RotateCcw,
  Sliders,
  Sparkles,
  Trash2,
  X,
  XCircle,
} from "lucide-react";
import {
  AppearanceSettings,
  CardSurfaceMode,
  DEFAULT_APPEARANCE,
  getPresetById,
  GRADIENT_PRESETS,
  GradientCategory,
  GradientIntensity,
  WALLPAPER_PATTERNS,
} from "@/lib/appearance";
import { apiFetch } from "@/lib/demoApi";
import {
  adminMutationHeaders,
  extractErrorFromText,
  getStoredAdminKey,
  PublicLlmStatus,
  setStoredAdminKey,
  TestLlmResponse,
} from "@/lib/types";
import { useModalFocusTrap } from "@/lib/useModalFocusTrap";

interface SettingsDrawerProps {
  apiBase: string;
  isOpen: boolean;
  onClose: () => void;
  settings: AppearanceSettings;
  onChange: React.Dispatch<React.SetStateAction<AppearanceSettings>>;
  llmStatus: PublicLlmStatus | null;
  onLlmUpdated: (next: PublicLlmStatus) => void;
}

const CATEGORIES: { id: GradientCategory; label: string }[] = [
  { id: "all", label: "All (20)" },
  { id: "frost", label: "Frost (5)" },
  { id: "pastel", label: "Pastel (5)" },
  { id: "cyber", label: "Cyber (5)" },
  { id: "studio", label: "Studio (5)" },
];

export function SettingsDrawer({
  apiBase,
  isOpen,
  onClose,
  settings,
  onChange,
  llmStatus,
  onLlmUpdated,
}: SettingsDrawerProps) {
  const [category, setCategory] = useState<GradientCategory>("all");
  const [urlDraft, setUrlDraft] = useState(settings.customWallpaperUrl || "");
  const [uploadError, setUploadError] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const drawerRef = useRef<HTMLElement | null>(null);

  const [selectedProv, setSelectedProv] = useState(
    llmStatus?.active_provider || "anthropic"
  );
  const [modelDraft, setModelDraft] = useState(
    llmStatus?.active_model || "claude-haiku-5-5"
  );
  const [baseUrlDraft, setBaseUrlDraft] = useState("");
  const [apiKeyDraft, setApiKeyDraft] = useState("");
  const [adminKeyDraft, setAdminKeyDraft] = useState("");
  const [savingLlm, setSavingLlm] = useState(false);
  const [testingLlm, setTestingLlm] = useState(false);
  const [llmMsg, setLlmMsg] = useState<{ ok: boolean; text: string } | null>(null);

  useEffect(() => {
    setUrlDraft(settings.customWallpaperUrl || "");
  }, [settings.customWallpaperUrl, isOpen]);

  useEffect(() => {
    if (isOpen) {
      setLlmMsg(null);
      setApiKeyDraft("");
    }
  }, [isOpen]);

  useEffect(() => {
    if (!llmStatus) return;
    setSelectedProv(llmStatus.active_provider);
    setModelDraft(llmStatus.active_model);
    const activeInfo = llmStatus.providers.find(
      (p) => p.id === llmStatus.active_provider
    );
    setBaseUrlDraft(activeInfo?.base_url || "");
    setAdminKeyDraft(getStoredAdminKey());
  }, [llmStatus, isOpen]);

  useModalFocusTrap(isOpen, drawerRef, onClose);

  const activePreset = useMemo(
    () => getPresetById(settings.gradientId),
    [settings.gradientId]
  );

  const visiblePresets = useMemo(
    () =>
      category === "all"
        ? GRADIENT_PRESETS
        : GRADIENT_PRESETS.filter((g) => g.category === category),
    [category]
  );

  const selectedProviderInfo = useMemo(
    () => llmStatus?.providers.find((p) => p.id === selectedProv),
    [llmStatus, selectedProv]
  );

  if (!isOpen) return null;

  const handleSelectProviderCard = (provId: string) => {
    setSelectedProv(provId);
    setLlmMsg(null);
    setApiKeyDraft("");
    const info = llmStatus?.providers.find((p) => p.id === provId);
    if (info) {
      setModelDraft(info.default_model);
      setBaseUrlDraft(info.base_url);
    }
  };

  const handleSaveLlm = async () => {
    if (savingLlm) return;
    setSavingLlm(true);
    setLlmMsg(null);
    try {
      const res = await apiFetch(apiBase, "/api/llm/config", {
        method: "POST",
        headers: adminMutationHeaders(),
        body: JSON.stringify({
          provider: selectedProv,
          model: modelDraft.trim() || undefined,
          base_url: baseUrlDraft.trim() || undefined,
          api_key: apiKeyDraft.trim() || undefined,
        }),
      });
      const rawTxt = await res.text();
      if (!res.ok) {
        throw new Error(
          extractErrorFromText(rawTxt, "Failed updating AI engine config")
        );
      }
      const data: PublicLlmStatus = JSON.parse(rawTxt);
      setApiKeyDraft("");
      onLlmUpdated(data);
      setLlmMsg({
        ok: true,
        text: `Active AI Engine set to ${data.active_provider} (${data.active_model}).`,
      });
    } catch (err) {
      setLlmMsg({ ok: false, text: String(err) });
    } finally {
      setSavingLlm(false);
    }
  };

  const handleTestLlm = async () => {
    if (testingLlm) return;
    setTestingLlm(true);
    setLlmMsg(null);
    try {
      const res = await apiFetch(apiBase, "/api/llm/test", {
        method: "POST",
        headers: adminMutationHeaders(),
        body: JSON.stringify({
          provider: selectedProv,
          model: modelDraft.trim() || undefined,
          base_url: baseUrlDraft.trim() || undefined,
          api_key: apiKeyDraft.trim() || undefined,
        }),
      });
      const rawTxt = await res.text();
      let data: Partial<TestLlmResponse> | null = null;
      try {
        data = JSON.parse(rawTxt) as Partial<TestLlmResponse>;
      } catch {
        // non-JSON error body
      }
      if (!res.ok || !data?.ok) {
        const provLabel = data?.provider || selectedProv;
        const errMsg =
          data?.error || extractErrorFromText(rawTxt, "Connection test failed");
        setLlmMsg({
          ok: false,
          text: `${provLabel}: ${errMsg}`,
        });
      } else {
        setLlmMsg({
          ok: true,
          text: `Connected to ${data.provider || selectedProv} (${data.model || modelDraft}) in ${data.latency_ms ?? 1}ms — "${data.reply || "OK"}"`,
        });
      }
    } catch (err) {
      setLlmMsg({ ok: false, text: String(err) });
    } finally {
      setTestingLlm(false);
    }
  };

  const handleApplyUrl = () => {
    const trimmed = urlDraft.trim();
    if (!trimmed) {
      onChange((prev) => ({ ...prev, customWallpaperUrl: "" }));
      setUploadError(null);
      return;
    }
    if (
      !trimmed.startsWith("https://") &&
      !trimmed.startsWith("http://") &&
      !trimmed.startsWith("data:image/")
    ) {
      setUploadError("Please enter a valid http(s):// image URL.");
      return;
    }
    setUploadError(null);
    onChange((prev) => ({ ...prev, customWallpaperUrl: trimmed }));
  };

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 2_500_000) {
      setUploadError("Image must be 2.5 MB or smaller for local browser storage.");
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      const result = typeof reader.result === "string" ? reader.result : "";
      if (result.startsWith("data:image/")) {
        setUploadError(null);
        setUrlDraft("");
        onChange((prev) => ({ ...prev, customWallpaperUrl: result }));
      }
    };
    reader.readAsDataURL(file);
    e.target.value = "";
  };

  return (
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
        aria-labelledby="settings-drawer-title"
        className="animate-drawer-in flex h-full w-full max-w-[540px] flex-col border-l border-slate-200/90 bg-white shadow-2xl focus:outline-none"
      >
        <div className="flex items-center justify-between border-b border-slate-200/80 bg-gradient-to-r from-slate-50 via-white to-indigo-50/70 px-5 py-4">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-gradient-to-br from-indigo-600 to-sky-500 text-white shadow-sm">
              <Palette className="h-5 w-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h2 id="settings-drawer-title" className="text-sm font-bold text-slate-900">
                  AI Engines &amp; UI/UX Appearance
                </h2>
                <span className="rounded-full bg-indigo-100 px-2 py-0.5 font-mono text-[10px] font-semibold text-indigo-800">
                  Studio
                </span>
              </div>
              <p className="text-[11px] text-slate-600">
                Claude · OpenCode · OpenAI · Gemini APIs · 20 Gradients · Wallpapers
              </p>
            </div>
          </div>

          <div className="flex items-center gap-1">
            <button
              onClick={() => {
                setUrlDraft("");
                setUploadError(null);
                onChange(DEFAULT_APPEARANCE);
              }}
              title="Reset Appearance Defaults"
              aria-label="Reset Appearance Defaults"
              className="inline-flex items-center gap-1 rounded-lg px-2 py-1.5 text-[11px] font-medium text-slate-600 transition hover:bg-slate-100 hover:text-slate-800"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              Reset
            </button>
            <button
              onClick={onClose}
              title="Close Settings"
              aria-label="Close Settings"
              className="rounded-lg p-1.5 text-slate-500 transition hover:bg-slate-100 hover:text-slate-900"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>

        <div className="flex-1 space-y-6 overflow-y-auto px-5 py-4 text-xs">
          <section className="space-y-3 rounded-2xl border border-indigo-200/80 bg-gradient-to-br from-indigo-50/50 via-white to-violet-50/40 p-4 shadow-sm">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 font-bold text-slate-900">
                <Bot className="h-4 w-4 text-indigo-600" />
                <span>AI Engine &amp; API Integrations (Claude · OpenCode · OpenAI · Gemini)</span>
              </div>
              <span className="rounded-full bg-white px-2 py-0.5 font-mono text-[10px] font-semibold text-indigo-700 ring-1 ring-indigo-200">
                Active: {llmStatus?.active_provider || "anthropic"}
              </span>
            </div>

            <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
              {(llmStatus?.providers || []).map((prov) => {
                const isSelected = selectedProv === prov.id;
                const isActive = llmStatus?.active_provider === prov.id;
                return (
                  <button
                    key={prov.id}
                    onClick={() => handleSelectProviderCard(prov.id)}
                    className={`rounded-xl border p-2.5 text-left transition ${
                      isSelected
                        ? "border-indigo-500 bg-white ring-2 ring-indigo-500/20 shadow-sm"
                        : "border-slate-200/90 bg-white/80 hover:border-slate-300"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-1">
                      <span className="truncate text-[11px] font-bold text-slate-900">
                        {prov.label}
                      </span>
                      {isActive && (
                        <span className="h-2 w-2 shrink-0 rounded-full bg-emerald-500" />
                      )}
                    </div>
                    <div className="mt-1 flex items-center justify-between font-mono text-[9px]">
                      <span
                        className={
                          prov.configured ? "font-semibold text-emerald-700" : "text-slate-400"
                        }
                      >
                        {prov.id === "heuristic"
                          ? "Offline Rules"
                          : prov.configured
                          ? `Ready (${prov.key_hint || "local"})`
                          : "Needs Key"}
                      </span>
                    </div>
                  </button>
                );
              })}
            </div>

            <div className="space-y-2.5 rounded-xl border border-slate-200/80 bg-white p-3">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                  Model Presets:
                </span>
                {(selectedProviderInfo?.preset_models || []).map((pm) => (
                  <button
                    key={pm}
                    onClick={() => setModelDraft(pm)}
                    className={`rounded-md px-2 py-0.5 font-mono text-[10px] transition ${
                      modelDraft === pm
                        ? "bg-indigo-600 font-semibold text-white"
                        : "bg-slate-100 text-slate-600 hover:bg-slate-200"
                    }`}
                  >
                    {pm}
                  </button>
                ))}
              </div>

              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                <div>
                  <label
                    htmlFor="llm-model-input"
                    className="mb-1 block text-[11px] font-semibold text-slate-600"
                  >
                    Model ID
                  </label>
                  <input
                    id="llm-model-input"
                    type="text"
                    value={modelDraft}
                    onChange={(e) => setModelDraft(e.target.value)}
                    placeholder="e.g., claude-haiku-5-5 or opencode/gpt-5-5"
                    className="w-full rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono text-[11px] text-slate-800 focus:border-indigo-400 focus:outline-none"
                  />
                </div>
                {selectedProv !== "heuristic" && (
                  <div>
                    <label
                      htmlFor="llm-baseurl-input"
                      className="mb-1 block text-[11px] font-semibold text-slate-600"
                    >
                      API Endpoint Base URL
                    </label>
                    <input
                      id="llm-baseurl-input"
                      type="text"
                      value={baseUrlDraft}
                      onChange={(e) => setBaseUrlDraft(e.target.value)}
                      placeholder="https://opencode.ai/zen/v1"
                      className="w-full rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono text-[11px] text-slate-800 focus:border-indigo-400 focus:outline-none"
                    />
                  </div>
                )}
              </div>

              {selectedProv !== "heuristic" && (
                <div>
                  <label
                    htmlFor="llm-apikey-input"
                    className="mb-1 flex items-center gap-1 text-[11px] font-semibold text-slate-600"
                  >
                    <KeyRound className="h-3 w-3 text-indigo-600" />
                    Runtime API Key (Optional Override — stays in backend RAM)
                  </label>
                  <input
                    id="llm-apikey-input"
                    type="password"
                    value={apiKeyDraft}
                    onChange={(e) => setApiKeyDraft(e.target.value)}
                    placeholder={
                      selectedProviderInfo?.configured
                        ? `Loaded (${selectedProviderInfo.key_hint || "local server"}) — leave blank to keep`
                        : `Paste ${selectedProv.toUpperCase()} API key...`
                    }
                    className="w-full rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono text-[11px] text-slate-800 focus:border-indigo-400 focus:outline-none"
                  />
                </div>
              )}

              {llmStatus?.admin_auth_required && (
                <div>
                  <label
                    htmlFor="admin-access-key-input"
                    className="mb-1 flex items-center justify-between text-[11px] font-semibold text-slate-600"
                  >
                    <span className="inline-flex items-center gap-1">
                      <KeyRound className="h-3 w-3 text-amber-600" />
                      Admin Access Key (Required by Server)
                    </span>
                    <span className="font-mono text-[10px] text-amber-700">
                      {adminKeyDraft.trim() ? "Key Set (Session)" : "Locked"}
                    </span>
                  </label>
                  <input
                    id="admin-access-key-input"
                    type="password"
                    value={adminKeyDraft}
                    onChange={(e) => {
                      setAdminKeyDraft(e.target.value);
                      setStoredAdminKey(e.target.value);
                    }}
                    placeholder="Enter server ADMIN_API_KEY to unlock write actions..."
                    className="w-full rounded-lg border border-amber-200 bg-amber-50/40 px-2.5 py-1.5 font-mono text-[11px] text-slate-800 focus:border-amber-400 focus:outline-none"
                  />
                </div>
              )}

              <div className="flex flex-wrap items-center gap-2 pt-1">
                <button
                  onClick={handleSaveLlm}
                  disabled={savingLlm}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3 py-1.5 text-[11px] font-semibold text-white shadow-sm transition hover:bg-indigo-700 disabled:opacity-50"
                >
                  {savingLlm ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Check className="h-3.5 w-3.5" />
                  )}
                  Apply AI Config
                </button>
                <button
                  onClick={handleTestLlm}
                  disabled={testingLlm}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-[11px] font-semibold text-slate-700 transition hover:bg-slate-50 disabled:opacity-50"
                >
                  {testingLlm ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Activity className="h-3.5 w-3.5 text-emerald-600" />
                  )}
                  Test API Connection
                </button>
              </div>

              {llmMsg && (
                <div
                  role={llmMsg.ok ? "status" : "alert"}
                  aria-live="polite"
                  className={`flex items-start gap-1.5 rounded-lg px-2.5 py-2 text-[11px] ${
                    llmMsg.ok
                      ? "bg-emerald-50 text-emerald-800"
                      : "bg-rose-50 text-rose-800"
                  }`}
                >
                  {llmMsg.ok ? (
                    <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-600" />
                  ) : (
                    <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-600" />
                  )}
                  <span className="break-all">{llmMsg.text}</span>
                </div>
              )}
            </div>
          </section>

          <div
            className="relative overflow-hidden rounded-2xl border border-slate-200/90 p-4 shadow-sm"
            style={{
              backgroundColor: activePreset.baseColor,
              backgroundImage: activePreset.gradientCss,
            }}
          >
            <div className="relative flex items-center justify-between rounded-xl bg-white/80 px-3.5 py-2.5 backdrop-blur-md ring-1 ring-slate-200/70">
              <div>
                <div className="text-[10px] font-bold uppercase tracking-wider text-slate-400">
                  Active Workspace Backdrop
                </div>
                <div className="mt-0.5 flex items-center gap-2 text-xs font-bold text-slate-900">
                  <span>
                    #{String(activePreset.index).padStart(2, "0")} · {activePreset.name}
                  </span>
                  <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] font-medium text-slate-600">
                    {settings.customWallpaperUrl ? "Custom Image" : settings.pattern}
                  </span>
                </div>
              </div>
              <span className="rounded-full bg-indigo-50 px-2.5 py-1 font-mono text-[10px] font-semibold text-indigo-700 ring-1 ring-indigo-200">
                {settings.cardSurface} · {settings.intensity}
              </span>
            </div>
          </div>

          <section className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 font-bold text-slate-800">
                <Sparkles className="h-3.5 w-3.5 text-indigo-600" />
                <span>20 Curated Background Gradients</span>
              </div>
              <div className="flex flex-wrap gap-1">
                {CATEGORIES.map((c) => (
                  <button
                    key={c.id}
                    onClick={() => setCategory(c.id)}
                    className={`rounded-lg px-2 py-1 text-[10px] font-semibold transition ${
                      category === c.id
                        ? "bg-indigo-600 text-white shadow-sm"
                        : "bg-slate-100 text-slate-600 hover:bg-slate-200/70"
                    }`}
                  >
                    {c.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
              {visiblePresets.map((preset) => {
                const selected = settings.gradientId === preset.id;
                return (
                  <button
                    key={preset.id}
                    onClick={() =>
                      onChange((prev) => ({
                        ...prev,
                        gradientId: preset.id,
                        customWallpaperUrl: "",
                      }))
                    }
                    className={`group overflow-hidden rounded-xl border text-left transition ${
                      selected
                        ? "border-indigo-500 ring-2 ring-indigo-500/25 shadow-sm"
                        : "border-slate-200/90 hover:border-slate-300"
                    }`}
                  >
                    <div
                      className="relative h-12 w-full"
                      style={{
                        backgroundColor: preset.baseColor,
                        backgroundImage: preset.gradientCss,
                      }}
                    >
                      <span className="absolute left-1.5 top-1.5 rounded bg-white/85 px-1.5 py-0.5 font-mono text-[9px] font-bold text-slate-700 backdrop-blur-sm">
                        {String(preset.index).padStart(2, "0")}
                      </span>
                      {selected && (
                        <span className="absolute right-1.5 top-1.5 flex h-4 w-4 items-center justify-center rounded-full bg-indigo-600 text-white shadow-sm">
                          <Check className="h-2.5 w-2.5" />
                        </span>
                      )}
                    </div>
                    <div className="bg-white px-2 py-1.5">
                      <div className="truncate text-[11px] font-semibold text-slate-800">
                        {preset.name}
                      </div>
                      <div className="truncate text-[10px] text-slate-500">
                        {preset.subtitle}
                      </div>
                    </div>
                  </button>
                );
              })}
            </div>
          </section>

          <section className="grid grid-cols-1 gap-3 rounded-2xl border border-slate-200/80 bg-slate-50/70 p-4 sm:grid-cols-2">
            <div>
              <div className="mb-2 flex items-center gap-1.5 text-[11px] font-bold text-slate-700">
                <Sliders className="h-3.5 w-3.5 text-indigo-600" />
                Gradient Intensity
              </div>
              <div className="grid grid-cols-3 gap-1 rounded-xl border border-slate-200 bg-white p-1">
                {(["subtle", "balanced", "vivid"] as GradientIntensity[]).map((mode) => (
                  <button
                    key={mode}
                    onClick={() => onChange((prev) => ({ ...prev, intensity: mode }))}
                    className={`rounded-lg py-1.5 text-[11px] font-semibold capitalize transition ${
                      settings.intensity === mode
                        ? "bg-indigo-600 text-white shadow-sm"
                        : "text-slate-600 hover:bg-slate-50"
                    }`}
                  >
                    {mode}
                  </button>
                ))}
              </div>
            </div>

            <div>
              <div className="mb-2 flex items-center gap-1.5 text-[11px] font-bold text-slate-700">
                <Layers className="h-3.5 w-3.5 text-sky-600" />
                Card Surface Finish
              </div>
              <div className="grid grid-cols-3 gap-1 rounded-xl border border-slate-200 bg-white p-1">
                {(
                  [
                    { id: "solid", label: "Solid" },
                    { id: "glass", label: "Glass" },
                    { id: "sheer", label: "Sheer" },
                  ] as { id: CardSurfaceMode; label: string }[]
                ).map((mode) => (
                  <button
                    key={mode.id}
                    onClick={() => onChange((prev) => ({ ...prev, cardSurface: mode.id }))}
                    className={`rounded-lg py-1.5 text-[11px] font-semibold transition ${
                      settings.cardSurface === mode.id
                        ? "bg-sky-600 text-white shadow-sm"
                        : "text-slate-600 hover:bg-slate-50"
                    }`}
                  >
                    {mode.label}
                  </button>
                ))}
              </div>
            </div>
          </section>

          <section className="space-y-2.5">
            <div className="text-[11px] font-bold text-slate-800">
              UI/UX Wallpaper Texture Overlay
            </div>
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
              {WALLPAPER_PATTERNS.map((pat) => {
                const active = settings.pattern === pat.id;
                return (
                  <button
                    key={pat.id}
                    onClick={() => onChange((prev) => ({ ...prev, pattern: pat.id }))}
                    className={`rounded-xl border p-2.5 text-left transition ${
                      active
                        ? "border-indigo-500 bg-indigo-50/50 ring-1 ring-indigo-500/20"
                        : "border-slate-200/80 bg-white hover:border-slate-300"
                    }`}
                  >
                    <div className="flex items-center justify-between">
                      <span className="text-[11px] font-semibold text-slate-800">
                        {pat.label}
                      </span>
                      {active && <Check className="h-3.5 w-3.5 text-indigo-600" />}
                    </div>
                    <p className="mt-0.5 text-[10px] text-slate-500">{pat.desc}</p>
                  </button>
                );
              })}
            </div>
          </section>

          <section className="space-y-3 rounded-2xl border border-slate-200/80 bg-slate-50/70 p-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-1.5 text-[11px] font-bold text-slate-800">
                <ImagePlus className="h-3.5 w-3.5 text-violet-600" />
                <span>Custom Wallpaper Image (Upload or URL)</span>
              </div>
              {settings.customWallpaperUrl && (
                <button
                  onClick={() => {
                    setUrlDraft("");
                    setUploadError(null);
                    onChange((prev) => ({ ...prev, customWallpaperUrl: "" }));
                  }}
                  className="inline-flex items-center gap-1 rounded-lg bg-rose-50 px-2 py-1 text-[10px] font-semibold text-rose-700 hover:bg-rose-100"
                >
                  <Trash2 className="h-3 w-3" />
                  Clear Image
                </button>
              )}
            </div>

            <div className="flex flex-wrap gap-2">
              <input
                type="text"
                aria-label="Custom wallpaper image URL"
                value={urlDraft}
                onChange={(e) => setUrlDraft(e.target.value)}
                placeholder="https://images.unsplash.com/... background URL"
                className="min-w-[180px] flex-1 rounded-xl border border-slate-200 bg-white px-3 py-1.5 text-[11px] text-slate-800 placeholder:text-slate-400 focus:border-indigo-400 focus:outline-none"
              />
              <button
                onClick={handleApplyUrl}
                className="rounded-xl bg-slate-900 px-3 py-1.5 text-[11px] font-semibold text-white transition hover:bg-slate-700"
              >
                Apply URL
              </button>
              <button
                onClick={() => fileInputRef.current?.click()}
                className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3 py-1.5 text-[11px] font-semibold text-slate-700 transition hover:bg-slate-100"
              >
                <ImagePlus className="h-3.5 w-3.5 text-indigo-600" />
                Upload File
              </button>
              <input
                ref={fileInputRef}
                type="file"
                accept="image/*"
                onChange={handleFileUpload}
                className="hidden"
              />
            </div>

            {uploadError && (
              <p className="text-[11px] font-medium text-rose-600">{uploadError}</p>
            )}

            <div className="space-y-1">
              <div className="flex items-center justify-between text-[10px] font-medium text-slate-600">
                <span>Custom Wallpaper Visibility (Frosted Contrast Balance)</span>
                <span className="font-mono font-bold text-indigo-700">
                  {settings.wallpaperOpacity}%
                </span>
              </div>
              <input
                type="range"
                aria-label="Custom wallpaper visibility opacity percentage"
                min={10}
                max={85}
                step={5}
                value={settings.wallpaperOpacity}
                onChange={(e) =>
                  onChange((prev) => ({
                    ...prev,
                    wallpaperOpacity: Number(e.target.value),
                  }))
                }
                className="w-full accent-indigo-600"
              />
            </div>

            {settings.customWallpaperUrl &&
              settings.cardSurface === "sheer" &&
              settings.wallpaperOpacity >= 55 && (
                <div className="flex items-center justify-between gap-2 rounded-xl border border-amber-200 bg-amber-50/90 px-3 py-2 text-[11px] text-amber-900">
                  <span>
                    High wallpaper opacity with <strong>Sheer</strong> cards can reduce text contrast on dark photos.
                  </span>
                  <button
                    onClick={() => onChange((prev) => ({ ...prev, cardSurface: "glass" }))}
                    className="shrink-0 rounded-lg bg-amber-900 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-amber-800"
                  >
                    Use Glass
                  </button>
                </div>
              )}
          </section>
        </div>
      </aside>
    </div>
  );
}
