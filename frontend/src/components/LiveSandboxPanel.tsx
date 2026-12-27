"use client";

import React, { useCallback, useEffect, useState } from "react";
import {
  CheckCircle2,
  Copy,
  KeyRound,
  Play,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Terminal,
  Zap,
} from "lucide-react";
import { apiFetch } from "@/lib/demoApi";
import {
  adminMutationHeaders,
  badgeClass,
  LiveSandboxAccount,
  LiveSandboxEvent,
  parseMekoSnippet,
  splitReasonAndAnalyst,
} from "@/lib/types";

interface LiveSandboxPanelProps {
  apiBase: string;
  onStatus: (msg: string) => void;
}

const DEFAULT_DRAINER_ADDR = "0xCafeBabe00000000000000000000000000009999";

export function LiveSandboxPanel({ apiBase, onStatus }: LiveSandboxPanelProps) {
  const [accounts, setAccounts] = useState<LiveSandboxAccount[]>([]);
  const [events, setEvents] = useState<LiveSandboxEvent[]>([]);
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);

  // Interactive Event Form State
  const [userId, setUserId] = useState("sandbox_01");
  const [channel, setChannel] = useState<"login" | "device" | "support" | "transaction">("transaction");
  const [ipAddress, setIpAddress] = useState("91.214.124.42");
  const [geoCity, setGeoCity] = useState("Bucharest");
  const [geoCountry, setGeoCountry] = useState("RO");
  const [isTorVpn, setIsTorVpn] = useState(true);
  const [deviceHash, setDeviceHash] = useState("dev_hijack_sandbox_99");
  const [walletExt, setWalletExt] = useState("ext_phantom_drainer_v4");
  const [destAddr, setDestAddr] = useState(DEFAULT_DRAINER_ADDR);
  const [contractAction, setContractAction] = useState("ERC20_APPROVE_MAX_UINT256");
  const [txAmountUsd, setTxAmountUsd] = useState("18500");
  const [failedAttempts, setFailedAttempts] = useState(0);
  const [passkeyVerified, setPasskeyVerified] = useState(false);
  const [expandedSiems, setExpandedSiems] = useState<Record<string, boolean>>({});
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const loadSandbox = useCallback(async () => {
    try {
      const res = await apiFetch(apiBase, "/api/live/state");
      if (res.ok) {
        const data = await res.json();
        setAccounts(data.accounts || []);
        setEvents(data.events || []);
      }
    } catch {
      // ignore initial error
    } finally {
      setLoading(false);
    }
  }, [apiBase]);

  useEffect(() => {
    loadSandbox();
  }, [loadSandbox]);

  const submitEvaluation = async (payload: Record<string, unknown>, label?: string) => {
    if (submitting) return;
    setSubmitting(true);
    try {
      const res = await apiFetch(apiBase, "/api/live/evaluate", {
        method: "POST",
        headers: adminMutationHeaders(),
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.error || "Live evaluation failed");
      const ev: LiveSandboxEvent = data.evaluation;
      onStatus(
        `${label || ev.agent_name}: ${ev.handle} scored ${ev.risk_score}/100 (${ev.decision})${
          ev.auto_promoted ? " — Auto-promoted to Meko Datapack B!" : ""
        }`
      );
      await loadSandbox();
    } catch (err) {
      onStatus(`Live sandbox error: ${String(err)}`);
    } finally {
      setSubmitting(false);
    }
  };

  const handlePresetScenario = async (presetId: string) => {
    if (presetId === "probe_a") {
      await submitEvaluation(
        {
          user_id: "sandbox_01",
          channel: "login",
          event_type: "tor_credential_stuffing",
          ip_address: "91.214.124.42",
          geo_city: "Bucharest",
          geo_country: "RO",
          is_tor_vpn: true,
          device_hash: "dev_hijack_sandbox_99",
          wallet_extension: "MetaMask/12.8.1",
          failed_attempts: 5,
          scenario_tag: "live_ring_step1",
        },
        "1. Victim A Tor Probe"
      );
    } else if (presetId === "drainer_a") {
      await submitEvaluation(
        {
          user_id: "sandbox_01",
          channel: "device",
          event_type: "malicious_wallet_ext_attach",
          ip_address: "91.214.124.42",
          geo_city: "Bucharest",
          geo_country: "RO",
          is_tor_vpn: true,
          device_hash: "dev_hijack_sandbox_99",
          user_agent: "HeadlessChrome/130.0",
          wallet_extension: "ext_phantom_drainer_v4",
          destination_address: DEFAULT_DRAINER_ADDR,
          contract_action: "ERC20_APPROVE_MAX_UINT256",
          tx_amount_usd: 18500,
          scenario_tag: "live_ring_step2_promote",
        },
        "2. Victim A Block & Auto-Promote"
      );
    } else if (presetId === "immunity_b") {
      await submitEvaluation(
        {
          user_id: "sandbox_02",
          channel: "device",
          event_type: "cross_account_ring_hit",
          ip_address: "91.214.124.77",
          geo_city: "Bucharest",
          geo_country: "RO",
          is_tor_vpn: true,
          device_hash: "dev_hijack_sandbox_100",
          user_agent: "Playwright/1.49",
          wallet_extension: "ext_phantom_drainer_v4",
          destination_address: DEFAULT_DRAINER_ADDR,
          contract_action: "ERC20_APPROVE_MAX_UINT256",
          tx_amount_usd: 32000,
          scenario_tag: "live_ring_immunity",
        },
        "3. Victim B Zero-Day Immunity"
      );
    } else if (presetId === "travel_passkey") {
      await submitEvaluation(
        {
          user_id: "sandbox_03",
          channel: "login",
          event_type: "passkey_travel_login",
          ip_address: "203.112.44.19",
          geo_city: "Tokyo",
          geo_country: "JP",
          is_tor_vpn: false,
          device_hash: "dev_sandbox_dao_linux",
          wallet_extension: "MetaMask/12.8.1",
          passkey_verified: true,
          scenario_tag: "live_passkey_benign",
        },
        "4. Passkey Travel Safeguard"
      );
    }
  };

  const handleStepUpResolve = async (acct: LiveSandboxAccount, verified: boolean) => {
    if (submitting) return;
    setSubmitting(true);
    try {
      const res = await apiFetch(apiBase, "/api/live/stepup-resolve", {
        method: "POST",
        headers: adminMutationHeaders(),
        body: JSON.stringify({
          user_id: acct.user_id,
          verified,
          device_hash: acct.baseline_device_hash,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.error || "Step-up resolution failed");
      onStatus(data.message);
      await loadSandbox();
    } catch (err) {
      onStatus(`Step-up error: ${String(err)}`);
    } finally {
      setSubmitting(false);
    }
  };

  const handleTeachGuardrail = async (ev: LiveSandboxEvent) => {
    if (submitting) return;
    setSubmitting(true);
    try {
      const res = await apiFetch(apiBase, "/api/live/guardrail", {
        method: "POST",
        headers: adminMutationHeaders(),
        body: JSON.stringify({
          user_id: ev.user_id,
          device_hash: ev.device_hash,
          ip_address: ev.ip_address,
          reason: `Analyst cleared ${ev.handle} on ${ev.device_hash} via Memory Governance`,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.error || "Failed saving guardrail");
      onStatus(
        `Saved [FP-CLEARED] guardrail for ${ev.handle} (${ev.user_id}) — future ambiguous probes attenuate -45 pts!`
      );
      await loadSandbox();
    } catch (err) {
      onStatus(`Guardrail failed: ${String(err)}`);
    } finally {
      setSubmitting(false);
    }
  };

  const handleReset = async () => {
    if (submitting) return;
    setSubmitting(true);
    try {
      const res = await apiFetch(apiBase, "/api/live/reset", {
        method: "POST",
        headers: adminMutationHeaders(),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.error || "Failed resetting sandbox");
      onStatus("Live sandbox accounts reset cleanly to NORMAL.");
      await loadSandbox();
    } catch (err) {
      onStatus(`Sandbox reset failed: ${String(err)}`);
    } finally {
      setSubmitting(false);
    }
  };

  const copyCalldata = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      setTimeout(() => setCopiedId((p) => (p === id ? null : p)), 1800);
    } catch {
      // ignore clipboard restrictions
    }
  };

  const stepUpAccounts = accounts.filter((a) => a.account_status === "STEP_UP");

  return (
    <section className="space-y-5">
      {/* Header & Account State Matrix */}
      <div className="rounded-2xl border border-slate-200/80 bg-white p-5 shadow-card">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-100 pb-4">
          <div>
            <div className="flex items-center gap-2">
              <span className="inline-flex h-2 w-2 rounded-full bg-emerald-500" />
              <h2 className="text-sm font-bold text-slate-900">
                Live Web3 Defense Sandbox &amp; Pre-Sign Firewall
              </h2>
              <span className="rounded-full bg-emerald-50 px-2 py-0.5 font-mono text-[11px] font-semibold text-emerald-700 ring-1 ring-emerald-200">
                Real-Time Meko + Postgres
              </span>
            </div>
            <p className="mt-1 text-xs text-slate-600">
              Inject live events, trigger cross-account ring auto-promotion, resolve adaptive WebAuthn Step-Up challenges, and generate executable ERC-20 Revoke calldata.
            </p>
          </div>
          <button
            onClick={handleReset}
            disabled={submitting}
            className="inline-flex min-h-[38px] items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 transition hover:bg-slate-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500 disabled:opacity-40"
          >
            <RotateCcw className="h-3.5 w-3.5 text-slate-500" />
            Reset Sandbox
          </button>
        </div>

        {/* 3 Live Sandbox Account Cards */}
        <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-3">
          {(loading ? [] : accounts).map((acct) => (
            <div
              key={acct.user_id}
              className={`rounded-xl border p-3.5 transition ${
                acct.account_status === "BLOCKED"
                  ? "border-rose-300 bg-rose-50/50"
                  : acct.account_status === "STEP_UP"
                  ? "border-amber-300 bg-amber-50/50"
                  : "border-slate-200/80 bg-slate-50/50"
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <div>
                  <div className="font-mono text-xs font-bold text-slate-900">
                    {acct.handle}
                  </div>
                  <div className="font-mono text-[11px] text-slate-500">
                    {acct.user_id} · {acct.home_city}, {acct.home_country}
                  </div>
                </div>
                <span
                  className={`rounded-md px-2 py-0.5 font-mono text-[11px] font-bold ${
                    acct.account_status === "BLOCKED"
                      ? "bg-rose-100 text-rose-800"
                      : acct.account_status === "STEP_UP"
                      ? "bg-amber-100 text-amber-800"
                      : "bg-emerald-100 text-emerald-800"
                  }`}
                >
                  {acct.account_status}
                </span>
              </div>
              <div className="mt-2 flex items-center justify-between font-mono text-[11px] text-slate-600">
                <span>Balance: ${acct.account_balance_usd.toLocaleString()}</span>
                <span>Avg Tx: ${acct.avg_tx_usd}</span>
              </div>
            </div>
          ))}
        </div>

        {/* Adaptive Step-Up Interactive Challenge Banner */}
        {stepUpAccounts.length > 0 && (
          <div className="mt-4 space-y-2 rounded-xl border border-amber-300 bg-amber-50/70 p-4">
            <div className="flex items-center gap-2 text-xs font-bold text-amber-900">
              <KeyRound className="h-4 w-4 text-amber-700" />
              Adaptive Step-Up Authentication Challenge Active
            </div>
            {stepUpAccounts.map((sa) => (
              <div
                key={`stepup-${sa.user_id}`}
                className="flex flex-wrap items-center justify-between gap-3 rounded-lg bg-white p-3 text-xs ring-1 ring-amber-200"
              >
                <div>
                  <strong className="font-mono text-slate-900">{sa.handle}</strong> is awaiting WebAuthn Passkey verification before transfers proceed.
                </div>
                <div className="flex flex-wrap gap-2">
                  <button
                    disabled={submitting}
                    onClick={() => handleStepUpResolve(sa, true)}
                    className="inline-flex min-h-[38px] items-center gap-1 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-emerald-700 disabled:opacity-40"
                  >
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    Pass Passkey (Unlock)
                  </button>
                  <button
                    disabled={submitting}
                    onClick={() => handleStepUpResolve(sa, false)}
                    className="inline-flex min-h-[38px] items-center gap-1 rounded-lg bg-rose-600 px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-rose-700 disabled:opacity-40"
                  >
                    <ShieldAlert className="h-3.5 w-3.5" />
                    Fail Auth (Escalate BLOCK)
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}

        {/* 1-Click Cross-Account Immunity Walkthrough Buttons */}
        <div className="mt-4 border-t border-slate-100 pt-4">
          <div className="mb-2 text-[11px] font-bold uppercase tracking-wider text-slate-600">
            Guided Live Scenarios (Test Sequential Cross-Account Immunity)
          </div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
            <button
              disabled={submitting}
              onClick={() => handlePresetScenario("probe_a")}
              className="flex min-h-[44px] flex-col items-start rounded-xl border border-amber-200 bg-amber-50/70 p-3 text-left transition hover:bg-amber-100 disabled:opacity-50"
            >
              <span className="text-xs font-bold text-amber-900">1. Victim A: Tor Probe</span>
              <span className="mt-0.5 text-[11px] text-amber-800">
                Writes risk signal -&gt; STEP_UP
              </span>
            </button>
            <button
              disabled={submitting}
              onClick={() => handlePresetScenario("drainer_a")}
              className="flex min-h-[44px] flex-col items-start rounded-xl border border-rose-200 bg-rose-50/70 p-3 text-left transition hover:bg-rose-100 disabled:opacity-50"
            >
              <span className="text-xs font-bold text-rose-900">2. Victim A: Drainer Ext</span>
              <span className="mt-0.5 text-[11px] text-rose-800">
                Correlates + Auto-Promotes Pattern
              </span>
            </button>
            <button
              disabled={submitting}
              onClick={() => handlePresetScenario("immunity_b")}
              className="flex min-h-[44px] flex-col items-start rounded-xl border border-violet-200 bg-violet-50/70 p-3 text-left transition hover:bg-violet-100 disabled:opacity-50"
            >
              <span className="text-xs font-bold text-violet-900">3. Victim B: Step-1 Block</span>
              <span className="mt-0.5 text-[11px] text-violet-800">
                Instant Immunity from Victim A
              </span>
            </button>
            <button
              disabled={submitting}
              onClick={() => handlePresetScenario("travel_passkey")}
              className="flex min-h-[44px] flex-col items-start rounded-xl border border-emerald-200 bg-emerald-50/70 p-3 text-left transition hover:bg-emerald-100 disabled:opacity-50"
            >
              <span className="text-xs font-bold text-emerald-900">4. Passkey Travel Test</span>
              <span className="mt-0.5 text-[11px] text-emerald-800">
                Zero False Positives -&gt; ALLOW
              </span>
            </button>
          </div>
        </div>
      </div>

      {/* Custom Web3 Pre-Sign & Signal Builder */}
      <div className="rounded-2xl border border-slate-200/80 bg-white p-5 shadow-card text-xs">
        <div className="mb-3 flex items-center gap-2 font-bold text-slate-900">
          <Zap className="h-4 w-4 text-indigo-600" />
          Custom Pre-Sign &amp; Event Evaluator
        </div>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div>
            <label htmlFor="sb-user" className="mb-1 block text-[11px] font-semibold text-slate-600">
              Target Account
            </label>
            <select
              id="sb-user"
              value={userId}
              onChange={(e) => setUserId(e.target.value)}
              className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-2 text-xs text-slate-800"
            >
              <option value="sandbox_01">sandbox_01 (trader_alpha.eth)</option>
              <option value="sandbox_02">sandbox_02 (vault_beta.eth)</option>
              <option value="sandbox_03">sandbox_03 (dao_ops.eth)</option>
            </select>
          </div>
          <div>
            <label htmlFor="sb-channel" className="mb-1 block text-[11px] font-semibold text-slate-600">
              Agent Channel
            </label>
            <select
              id="sb-channel"
              value={channel}
              onChange={(e) => setChannel(e.target.value as typeof channel)}
              className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-2 text-xs text-slate-800"
            >
              <option value="login">login (Login Agent)</option>
              <option value="device">device (Device Agent)</option>
              <option value="support">support (Support Agent)</option>
              <option value="transaction">transaction (On-Chain Tx Agent)</option>
            </select>
          </div>
          <div>
            <label htmlFor="sb-action" className="mb-1 block text-[11px] font-semibold text-slate-600">
              Contract Action
            </label>
            <select
              id="sb-action"
              value={contractAction}
              onChange={(e) => setContractAction(e.target.value)}
              className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-2 font-mono text-[11px] text-slate-800"
            >
              <option value="ERC20_APPROVE_MAX_UINT256">ERC20_APPROVE_MAX_UINT256</option>
              <option value="BRIDGE_EXIT_TRANSFER">BRIDGE_EXIT_TRANSFER</option>
              <option value="ERC20_TRANSFER">ERC20_TRANSFER</option>
            </select>
          </div>
          <div>
            <label htmlFor="sb-usd" className="mb-1 block text-[11px] font-semibold text-slate-600">
              Tx Amount (USD)
            </label>
            <input
              id="sb-usd"
              type="number"
              value={txAmountUsd}
              onChange={(e) => setTxAmountUsd(e.target.value)}
              className="w-full rounded-lg border border-slate-200 px-2.5 py-2 font-mono text-xs text-slate-800"
            />
          </div>
          <div className="sm:col-span-2">
            <label htmlFor="sb-dest" className="mb-1 block text-[11px] font-semibold text-slate-600">
              Spender / Destination EVM Address
            </label>
            <input
              id="sb-dest"
              type="text"
              value={destAddr}
              onChange={(e) => setDestAddr(e.target.value)}
              className="w-full rounded-lg border border-slate-200 px-2.5 py-2 font-mono text-[11px] text-slate-800"
            />
          </div>
          <div>
            <label htmlFor="sb-ext" className="mb-1 block text-[11px] font-semibold text-slate-600">
              Wallet Extension
            </label>
            <input
              id="sb-ext"
              type="text"
              value={walletExt}
              onChange={(e) => setWalletExt(e.target.value)}
              className="w-full rounded-lg border border-slate-200 px-2.5 py-2 font-mono text-[11px] text-slate-800"
            />
          </div>
          <div>
            <label htmlFor="sb-ip" className="mb-1 block text-[11px] font-semibold text-slate-600">
              IP · City · Country
            </label>
            <div className="flex gap-1.5">
              <input
                id="sb-ip"
                type="text"
                value={ipAddress}
                onChange={(e) => setIpAddress(e.target.value)}
                className="w-32 flex-1 rounded-lg border border-slate-200 px-2 py-2 font-mono text-[11px] text-slate-800"
              />
              <input
                aria-label="Country code"
                type="text"
                value={geoCountry}
                onChange={(e) => setGeoCountry(e.target.value)}
                className="w-12 rounded-lg border border-slate-200 px-2 py-2 text-center font-mono text-[11px] text-slate-800"
              />
            </div>
          </div>
        </div>

        <div className="mt-3 flex flex-wrap items-center justify-between gap-3 border-t border-slate-100 pt-3">
          <div className="flex flex-wrap items-center gap-4">
            <label className="inline-flex cursor-pointer items-center gap-1.5 text-xs font-medium text-slate-700">
              <input
                type="checkbox"
                checked={isTorVpn}
                onChange={(e) => setIsTorVpn(e.target.checked)}
                className="rounded border-slate-300 accent-indigo-600"
              />
              Tor / Proxy Exit
            </label>
            <label className="inline-flex cursor-pointer items-center gap-1.5 text-xs font-medium text-slate-700">
              <input
                type="checkbox"
                checked={passkeyVerified}
                onChange={(e) => setPasskeyVerified(e.target.checked)}
                className="rounded border-slate-300 accent-emerald-600"
              />
              WebAuthn Passkey Verified
            </label>
            <label className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-700">
              <span>Device:</span>
              <input
                type="text"
                value={deviceHash}
                onChange={(e) => setDeviceHash(e.target.value)}
                className="w-36 rounded-lg border border-slate-200 px-2 py-1 font-mono text-[11px]"
              />
            </label>
            <label className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-700">
              <span>Fails:</span>
              <input
                type="number"
                min={0}
                max={20}
                value={failedAttempts}
                onChange={(e) => setFailedAttempts(Number(e.target.value))}
                className="w-14 rounded-lg border border-slate-200 px-2 py-1 font-mono text-[11px]"
              />
            </label>
          </div>

          <button
            disabled={submitting}
            onClick={() =>
              submitEvaluation({
                user_id: userId,
                channel,
                ip_address: ipAddress,
                geo_city: geoCity,
                geo_country: geoCountry,
                is_tor_vpn: isTorVpn,
                device_hash: deviceHash,
                wallet_extension: walletExt,
                destination_address: destAddr,
                contract_action: contractAction,
                tx_amount_usd: Number(txAmountUsd) || 0,
                failed_attempts: failedAttempts,
                passkey_verified: passkeyVerified,
                scenario_tag: "live_custom",
              })
            }
            className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl bg-indigo-600 px-4 py-2 text-xs font-semibold text-white shadow-sm transition hover:bg-indigo-700 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500 disabled:opacity-40"
          >
            <Play className="h-3.5 w-3.5" />
            {submitting ? "Evaluating via Meko..." : "Evaluate Live Signal"}
          </button>
        </div>
      </div>

      {/* Live Feed & Executable Web3 Countermeasures */}
      <div className="space-y-3">
        {events.length === 0 ? (
          <div className="rounded-2xl border border-slate-200/80 bg-white p-8 text-center text-xs text-slate-500 shadow-card">
            No live sandbox events recorded yet. Click one of the 4 guided scenarios or submit a Web3 transaction above!
          </div>
        ) : (
          events.map((ev) => {
            const parsed = splitReasonAndAnalyst(ev.reason);
            const siemOpen = Boolean(expandedSiems[ev.eval_id]);
            return (
              <div
                key={ev.eval_id}
                className="rounded-2xl border border-slate-200/80 bg-white p-4 shadow-card text-xs"
              >
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono font-bold text-slate-900">{ev.eval_id}</span>
                    <span className="font-mono font-semibold text-indigo-700">{ev.handle}</span>
                    <span className="rounded bg-slate-100 px-2 py-0.5 font-mono text-[11px] text-slate-700">
                      {ev.agent_name}
                    </span>
                    {ev.auto_promoted && (
                      <span className="inline-flex items-center gap-1 rounded-full bg-violet-100 px-2 py-0.5 text-[11px] font-semibold text-violet-800">
                        <Sparkles className="h-3 w-3" /> Auto-Promoted Pattern
                      </span>
                    )}
                    {ev.signal_saved && (
                      <span className="rounded-full bg-sky-50 px-2 py-0.5 text-[11px] font-semibold text-sky-800">
                        Saved -&gt; Meko Signals
                      </span>
                    )}
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-[11px] text-slate-500">
                      {ev.latency_ms}ms · {ev.tokens_used} tok
                    </span>
                    <span
                      className={`rounded-lg px-2.5 py-1 font-mono text-xs font-bold ${badgeClass(
                        ev.decision
                      )}`}
                    >
                      {ev.decision} · {ev.risk_score}/100
                    </span>
                  </div>
                </div>

                <p className="mt-2.5 leading-relaxed text-slate-700">
                  {parsed.signals.join(" · ")}
                </p>
                {parsed.analystNote && (
                  <p className="mt-2 rounded-lg border border-indigo-100 bg-indigo-50/50 px-3 py-2 text-[11px] text-slate-700">
                    <strong className="text-indigo-700">
                      {parsed.analystLabel || "AI"} Brief:
                    </strong>{" "}
                    {parsed.analystNote}
                  </p>
                )}

                {/* Retrieved Meko Snippets */}
                {Array.isArray(ev.meko_retrievals) && ev.meko_retrievals.length > 0 && (
                  <div className="mt-2.5 flex flex-wrap gap-1.5">
                    {ev.meko_retrievals.slice(0, 4).map((r, ri) => {
                      const card = parseMekoSnippet(r);
                      return (
                        <span
                          key={ri}
                          className="rounded-lg border border-slate-200 bg-slate-50 px-2 py-1 font-mono text-[11px] text-slate-700"
                        >
                          [{r.source_datapack}] {card.title}
                        </span>
                      );
                    })}
                  </div>
                )}

                {/* Web3 Revoke Calldata + SIEM Alert + Memory Governance False-Positive Override */}
                {(ev.revoke_calldata || ev.decision !== "ALLOW") && (
                  <div className="mt-3 space-y-2 border-t border-slate-100 pt-3">
                    {ev.revoke_calldata && (
                      <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rose-200 bg-rose-50/50 p-2.5">
                        <div className="min-w-0 flex-1">
                          <div className="text-[11px] font-bold text-rose-900">
                            ERC-20 Allowance Revoke Calldata (`approve(spender, 0)`)
                          </div>
                          <div className="mt-0.5 truncate font-mono text-[11px] text-rose-800">
                            {ev.revoke_calldata}
                          </div>
                        </div>
                        <button
                          onClick={() => copyCalldata(ev.eval_id, ev.revoke_calldata || "")}
                          className="inline-flex shrink-0 items-center gap-1 rounded-lg bg-white px-2.5 py-1.5 text-[11px] font-semibold text-rose-800 ring-1 ring-rose-200 hover:bg-rose-50"
                        >
                          <Copy className="h-3 w-3" />
                          {copiedId === ev.eval_id ? "Copied" : "Copy Hex"}
                        </button>
                      </div>
                    )}

                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <button
                        onClick={() =>
                          setExpandedSiems((prev) => ({
                            ...prev,
                            [ev.eval_id]: !prev[ev.eval_id],
                          }))
                        }
                        className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-[11px] font-semibold text-slate-700 hover:bg-slate-100"
                      >
                        <Terminal className="h-3.5 w-3.5 text-indigo-600" />
                        {siemOpen ? "Hide SIEM Webhook" : "View SIEM Freeze Payload"}
                      </button>

                      <button
                        disabled={submitting}
                        onClick={() => handleTeachGuardrail(ev)}
                        className="inline-flex items-center gap-1 rounded-lg border border-emerald-200 bg-emerald-50/80 px-3 py-1.5 text-[11px] font-semibold text-emerald-800 hover:bg-emerald-100 disabled:opacity-40"
                      >
                        <ShieldCheck className="h-3.5 w-3.5" />
                        Mark Safe &amp; Teach Guardrail ([FP-CLEARED])
                      </button>
                    </div>

                    {siemOpen && Boolean(ev.siem_payload) && (
                      <pre className="max-h-40 overflow-auto rounded-lg border border-slate-200 bg-slate-900 p-3 font-mono text-[11px] text-emerald-300">
                        {JSON.stringify(ev.siem_payload, null, 2)}
                      </pre>
                    )}
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>
    </section>
  );
}
