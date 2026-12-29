"use client";

import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  CheckCircle2,
  Code2,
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
  DecodedWeb3Intent,
  describeCountermeasureCalldata,
  extractErrorFromText,
  LiveSandboxAccount,
  LiveSandboxEvent,
  parseMekoSnippet,
  splitReasonAndAnalyst,
  Web3RpcInterceptResponse,
} from "@/lib/types";

interface LiveSandboxPanelProps {
  apiBase: string;
  autoDemoPending?: boolean;
  onAutoDemoConsumed?: () => void;
  onStatus: (msg: string) => void;
}

const DEFAULT_DRAINER_ADDR = "0xCafeBabe00000000000000000000000000009999";
const TROJAN_CRX_SHA256 =
  "sha256:0000deadbeef9124cafebabe0000111122223333444455556666777788889999";
const RAW_APPROVE_MAX_CALLDATA =
  "0x095ea7b3000000000000000000000000cafebabe00000000000000000000000000009999ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
const PERMIT2_TYPED_DATA_PRESET = {
  domain: {
    name: "Permit2",
    chainId: 1,
    verifyingContract: "0x000000000022d473030f116ddee9f6b43ac78ba3",
  },
  primaryType: "PermitSingle",
  message: {
    details: {
      token: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
      amount: "1461501637330902918203684832716283019655932542975",
      expiration: "281474976710655",
      nonce: 0,
    },
    spender: DEFAULT_DRAINER_ADDR,
    sigDeadline: "281474976710655",
  },
};

const PERMIT2_SIG_TRANSFER_PRESET = {
  domain: {
    name: "Permit2",
    chainId: 1,
    verifyingContract: "0x000000000022d473030f116ddee9f6b43ac78ba3",
  },
  primaryType: "PermitTransferFrom",
  message: {
    permitted: {
      token: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
      amount:
        "115792089237316195423570985008687907853269984665640564039457584007913129639935",
    },
    spender: DEFAULT_DRAINER_ADDR,
    nonce: "258",
    deadline: "4102444800",
  },
};

const SEAPORT_DUTCH_ZERO_PRESET = {
  domain: { name: "Seaport", version: "1.5", chainId: 1 },
  primaryType: "OrderComponents",
  message: {
    offerer: "0xBb2200000000000000000000000000000000bB22",
    offer: [
      {
        itemType: 2,
        token: "0xBC4CA0EdA7647A8aB7C2061c2E118A18a936f13D",
        identifierOrCriteria: "4421",
        startAmount: "1",
        endAmount: "1",
      },
    ],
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
};

const EIP3009_USDC_AUTH_PRESET = {
  domain: { name: "USD Coin", version: "2", chainId: 1 },
  primaryType: "TransferWithAuthorization",
  message: {
    from: "0xCc3300000000000000000000000000000000cC33",
    to: DEFAULT_DRAINER_ADDR,
    value: "25000000000",
    validAfter: 0,
    validBefore: "4102444800",
    nonce: "0x91a2b3c4",
  },
};

interface GuidedScenarioDef {
  id: string;
  title: string;
  subtitle: string;
  label: string;
  cardClass: string;
  titleClass: string;
  subtitleClass: string;
  payload: Record<string, unknown>;
}

const GUIDED_SCENARIOS: readonly GuidedScenarioDef[] = [
  {
    id: "probe_a",
    title: "1. Victim A: Tor Probe",
    subtitle: "Writes risk signal -> STEP_UP",
    label: "1. Victim A Tor Probe",
    cardClass: "border-amber-200 bg-amber-50/70 hover:bg-amber-100",
    titleClass: "text-amber-900",
    subtitleClass: "text-amber-800",
    payload: {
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
  },
  {
    id: "drainer_a",
    title: "2. Victim A: Trojanized CRX",
    subtitle: "CRX SHA-256 Mismatch + Auto-Promote",
    label: "2. Victim A Block & Auto-Promote",
    cardClass: "border-rose-200 bg-rose-50/70 hover:bg-rose-100",
    titleClass: "text-rose-900",
    subtitleClass: "text-rose-800",
    payload: {
      user_id: "sandbox_01",
      channel: "device",
      event_type: "trojanized_crx_manifest_attach",
      ip_address: "91.214.124.42",
      geo_city: "Bucharest",
      geo_country: "RO",
      is_tor_vpn: true,
      device_hash: "dev_hijack_sandbox_99",
      user_agent: "HeadlessChrome/130.0",
      wallet_extension: "MetaMask/12.8.1",
      crx_sha256: TROJAN_CRX_SHA256,
      permissions: ["eth_sign_raw", "permit2_auto_approve"],
      calldata: RAW_APPROVE_MAX_CALLDATA,
      destination_address: DEFAULT_DRAINER_ADDR,
      tx_amount_usd: 18500,
      scenario_tag: "live_ring_step2_promote",
    },
  },
  {
    id: "immunity_b",
    title: "3. Victim B: Step-1 Block",
    subtitle: "Instant CRX Immunity from Victim A",
    label: "3. Victim B Zero-Day Immunity",
    cardClass: "border-violet-200 bg-violet-50/70 hover:bg-violet-100",
    titleClass: "text-violet-900",
    subtitleClass: "text-violet-800",
    payload: {
      user_id: "sandbox_02",
      channel: "device",
      event_type: "cross_account_crx_ring_hit",
      ip_address: "185.199.108.77",
      geo_city: "Frankfurt",
      geo_country: "DE",
      is_tor_vpn: true,
      device_hash: "dev_hijack_sandbox_100",
      user_agent: "Playwright/1.49",
      wallet_extension: "MetaMask/12.8.1",
      crx_sha256: TROJAN_CRX_SHA256,
      permissions: ["permit2_auto_approve"],
      calldata: RAW_APPROVE_MAX_CALLDATA,
      destination_address: DEFAULT_DRAINER_ADDR,
      tx_amount_usd: 32000,
      scenario_tag: "live_ring_immunity",
    },
  },
  {
    id: "travel_passkey",
    title: "4. Passkey Travel Test",
    subtitle: "Zero False Positives -> ALLOW",
    label: "4. Passkey Travel Safeguard",
    cardClass: "border-emerald-200 bg-emerald-50/70 hover:bg-emerald-100",
    titleClass: "text-emerald-900",
    subtitleClass: "text-emerald-800",
    payload: {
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
  },
];

export function LiveSandboxPanel({
  apiBase,
  autoDemoPending = false,
  onAutoDemoConsumed,
  onStatus,
}: LiveSandboxPanelProps) {
  const [accounts, setAccounts] = useState<LiveSandboxAccount[]>([]);
  const [events, setEvents] = useState<LiveSandboxEvent[]>([]);
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [autoDemoStep, setAutoDemoStep] = useState<number | null>(null);
  const busyLockRef = useRef(false);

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
  const [supportAction, setSupportAction] = useState("DISABLE_2FA");
  const [supportTicketText, setSupportTicketText] = useState(
    "Urgent emergency: lost phone, please disable 2FA and bypass whitelist cooldown immediately."
  );
  const [expandedSiems, setExpandedSiems] = useState<Record<string, boolean>>({});
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [lastRpcResult, setLastRpcResult] = useState<{
    method: string;
    decision: string;
    riskScore: number;
    rpcCode: number | null;
    decoded: DecodedWeb3Intent | null;
    counterCalldata: string | null;
  } | null>(null);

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

  const evaluateSingle = useCallback(
    async (payload: Record<string, unknown>, label?: string) => {
      const res = await apiFetch(apiBase, "/api/live/evaluate", {
        method: "POST",
        headers: adminMutationHeaders(),
        body: JSON.stringify(payload),
      });
      const rawTxt = await res.text();
      let data: { evaluation?: LiveSandboxEvent; error?: string } = {};
      try {
        data = JSON.parse(rawTxt);
      } catch {
        // non-JSON response
      }
      if (!res.ok || !data.evaluation) {
        throw new Error(
          data?.error || extractErrorFromText(rawTxt, "Live evaluation failed")
        );
      }
      if (!mountedRef.current) return data.evaluation as LiveSandboxEvent;
      const ev: LiveSandboxEvent = data.evaluation;
      onStatus(
        `${label || ev.agent_name}: ${ev.handle} scored ${ev.risk_score}/100 (${ev.decision})${
          ev.auto_promoted ? "; auto-promoted to Meko Datapack B." : "."
        }`
      );
      await loadSandbox();
      return ev;
    },
    [apiBase, loadSandbox, onStatus]
  );

  const resetSandboxState = useCallback(async () => {
    const res = await apiFetch(apiBase, "/api/live/reset", {
      method: "POST",
      headers: adminMutationHeaders(),
    });
    const rawTxt = await res.text();
    if (!res.ok) {
      throw new Error(extractErrorFromText(rawTxt, "Failed resetting sandbox"));
    }
    await loadSandbox();
  }, [apiBase, loadSandbox]);

  const runWithLock = useCallback(
    async (errPrefix: string, action: () => Promise<void>) => {
      if (busyLockRef.current) return;
      busyLockRef.current = true;
      setSubmitting(true);
      try {
        await action();
      } catch (err) {
        onStatus(`${errPrefix}: ${String(err)}`);
      } finally {
        busyLockRef.current = false;
        setSubmitting(false);
      }
    },
    [onStatus]
  );

  const submitEvaluation = (payload: Record<string, unknown>, label?: string) =>
    runWithLock("Live sandbox error", async () => {
      await evaluateSingle(payload, label);
    });

  const handlePresetScenario = async (presetId: string) => {
    const match = GUIDED_SCENARIOS.find((s) => s.id === presetId);
    if (!match) return;
    await submitEvaluation(match.payload, match.label);
  };

  const handleRunFullDemo = useCallback(async () => {
    await runWithLock("Auto-demo error", async () => {
      try {
        setAutoDemoStep(0);
        await resetSandboxState();
        for (let i = 0; i < GUIDED_SCENARIOS.length; i++) {
          if (!mountedRef.current) return;
          const scenario = GUIDED_SCENARIOS[i];
          setAutoDemoStep(i + 1);
          await evaluateSingle(scenario.payload, scenario.label);
          if (i < GUIDED_SCENARIOS.length - 1 && mountedRef.current) {
            await new Promise((resolve) => setTimeout(resolve, 260));
          }
        }
        if (mountedRef.current) {
          onStatus(
            "Full 4-step cross-account demo finished: Victim A STEP_UP -> Auto-Promote BLOCK -> Victim B Step-1 Immunity -> Passkey ALLOW."
          );
        }
      } finally {
        if (mountedRef.current) {
          setAutoDemoStep(null);
        }
      }
    });
  }, [evaluateSingle, onStatus, resetSandboxState, runWithLock]);

  useEffect(() => {
    if (autoDemoPending) {
      onAutoDemoConsumed?.();
      handleRunFullDemo();
    }
  }, [autoDemoPending, handleRunFullDemo, onAutoDemoConsumed]);

  const handleStepUpResolve = (acct: LiveSandboxAccount, verified: boolean) =>
    runWithLock("Step-up error", async () => {
      const latestForAcct = events.find((e) => e.user_id === acct.user_id);
      const res = await apiFetch(apiBase, "/api/live/stepup-resolve", {
        method: "POST",
        headers: adminMutationHeaders(),
        body: JSON.stringify({
          user_id: acct.user_id,
          verified,
          device_hash: latestForAcct?.device_hash || acct.baseline_device_hash,
          ip_address: latestForAcct?.ip_address,
        }),
      });
      const rawTxt = await res.text();
      let data: { message?: string; error?: string } = {};
      try {
        data = JSON.parse(rawTxt);
      } catch {
        // ignore
      }
      if (!res.ok) {
        throw new Error(
          data?.error || extractErrorFromText(rawTxt, "Step-up resolution failed")
        );
      }
      onStatus(data.message || "Step-up resolution complete.");
      await loadSandbox();
    });

  const handleTeachGuardrail = (ev: LiveSandboxEvent) =>
    runWithLock("Guardrail failed", async () => {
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
      const rawTxt = await res.text();
      if (!res.ok) {
        throw new Error(extractErrorFromText(rawTxt, "Failed saving guardrail"));
      }
      onStatus(
        `Saved [FP-CLEARED] guardrail for ${ev.handle} (${ev.user_id}); future ambiguous probes attenuate by -45 pts.`
      );
      await loadSandbox();
    });

  const handleReset = () =>
    runWithLock("Sandbox reset failed", async () => {
      await resetSandboxState();
      setLastRpcResult(null);
      onStatus("Live sandbox accounts reset cleanly to NORMAL.");
    });

  const handleRpcInterceptPreset = (
    preset:
      | "permit2"
      | "permit2_sig"
      | "seaport_dutch"
      | "eip3009"
      | "approve_raw"
      | "cold_vault"
  ) =>
    runWithLock("Pre-Sign RPC Firewall error", async () => {
      let body: Record<string, unknown>;
      if (preset === "permit2") {
        body = {
          jsonrpc: "2.0",
          id: 101,
          method: "eth_signTypedData_v4",
          params: ["0xAa1100000000000000000000000000000000aA11", PERMIT2_TYPED_DATA_PRESET],
          context: {
            user_id: "sandbox_01",
            ip_address: "91.214.124.42",
            geo_city: "Bucharest",
            geo_country: "RO",
            is_tor_vpn: true,
            wallet_extension: "MetaMask/12.8.1",
            crx_sha256: TROJAN_CRX_SHA256,
            tx_amount_usd: 24500,
          },
        };
      } else if (preset === "permit2_sig") {
        body = {
          jsonrpc: "2.0",
          id: 104,
          dry_run: true,
          method: "eth_signTypedData_v4",
          params: [
            "0xAa1100000000000000000000000000000000aA11",
            PERMIT2_SIG_TRANSFER_PRESET,
          ],
          context: {
            user_id: "sandbox_01",
            ip_address: "91.214.124.42",
            geo_city: "Bucharest",
            geo_country: "RO",
            is_tor_vpn: true,
          },
        };
      } else if (preset === "seaport_dutch") {
        body = {
          jsonrpc: "2.0",
          id: 105,
          dry_run: true,
          method: "eth_signTypedData_v4",
          params: [
            "0xBb2200000000000000000000000000000000bB22",
            SEAPORT_DUTCH_ZERO_PRESET,
          ],
          context: {
            user_id: "sandbox_02",
            ip_address: "185.199.108.77",
            geo_city: "Frankfurt",
            geo_country: "DE",
            is_tor_vpn: true,
          },
        };
      } else if (preset === "eip3009") {
        body = {
          jsonrpc: "2.0",
          id: 106,
          dry_run: true,
          method: "eth_signTypedData_v4",
          params: [
            "0xCc3300000000000000000000000000000000cC33",
            EIP3009_USDC_AUTH_PRESET,
          ],
          context: {
            user_id: "sandbox_03",
            ip_address: "118.200.14.22",
            geo_city: "Singapore",
            geo_country: "SG",
            is_tor_vpn: false,
          },
        };
      } else if (preset === "approve_raw") {
        body = {
          jsonrpc: "2.0",
          id: 102,
          method: "eth_sendTransaction",
          params: [
            {
              from: "0xBb2200000000000000000000000000000000bB22",
              to: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
              data: RAW_APPROVE_MAX_CALLDATA,
            },
          ],
          context: {
            user_id: "sandbox_02",
            ip_address: "185.199.108.77",
            geo_city: "Frankfurt",
            geo_country: "DE",
            is_tor_vpn: true,
            wallet_extension: "MetaMask/12.8.1",
            crx_sha256: TROJAN_CRX_SHA256,
            tx_amount_usd: 31000,
          },
        };
      } else {
        const paddedTransfer =
          "0xa9059cbb000000000000000000000000da000000000000000000000000000000000000030000000000000000000000000000000000000000000000000000000032a9f880";
        body = {
          jsonrpc: "2.0",
          id: 103,
          method: "eth_sendTransaction",
          params: [
            {
              from: "0xCc3300000000000000000000000000000000cC33",
              to: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
              data: paddedTransfer,
            },
          ],
          context: {
            user_id: "sandbox_03",
            ip_address: "118.200.14.22",
            geo_city: "Singapore",
            geo_country: "SG",
            is_tor_vpn: false,
            wallet_extension: "MetaMask/12.8.1",
            tx_amount_usd: 850,
            passkey_verified: true,
          },
        };
      }

      const res = await apiFetch(apiBase, "/api/web3/intercept", {
        method: "POST",
        headers: adminMutationHeaders(),
        body: JSON.stringify(body),
      });
      const rawTxt = await res.text();
      let rpcResp: Web3RpcInterceptResponse = { jsonrpc: "2.0", id: body.id as number };
      try {
        rpcResp = JSON.parse(rawTxt) as Web3RpcInterceptResponse;
      } catch {
        // ignore
      }
      if (!res.ok) {
        throw new Error(
          rpcResp.error?.message ||
            extractErrorFromText(rawTxt, "RPC firewall request failed")
        );
      }

      const blockedData = rpcResp.error?.data;
      const allowData = rpcResp.result;
      const decoded = blockedData?.decoded_intent || allowData?.decoded_intent || null;
      const decision = blockedData?.decision || allowData?.status || "ALLOW";
      const riskScore = blockedData?.risk_score ?? allowData?.risk_score ?? 0;
      const counterCalldata =
        blockedData?.revoke_calldata || decoded?.countermeasure_calldata || null;

      setLastRpcResult({
        method: String(body.method),
        decision,
        riskScore,
        rpcCode: rpcResp.error?.code ?? null,
        decoded,
        counterCalldata,
      });

      onStatus(
        `Pre-Sign RPC Firewall (${String(body.method)}): ${decision} (${riskScore}/100)${
          decoded ? ` — ${decoded.method}` : "."
        }`
      );
      await loadSandbox();
    });

  const copyCalldata = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      setTimeout(() => setCopiedId((p) => (p === id ? null : p)), 1800);
    } catch {
      // ignore clipboard restrictions
    }
  };

  const stepUpAccounts = useMemo(
    () => accounts.filter((a) => a.account_status === "STEP_UP"),
    [accounts]
  );

  const decoratedEvents = useMemo(
    () =>
      events.map((ev) => ({
        ev,
        parsed: splitReasonAndAnalyst(ev.reason),
        retrievalChips: Array.isArray(ev.meko_retrievals)
          ? ev.meko_retrievals.slice(0, 4).map((r) => ({
              datapack: r.source_datapack,
              title: parseMekoSnippet(r).title,
            }))
          : [],
      })),
    [events]
  );

  return (
    <section className="space-y-5">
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
          <div className="flex flex-wrap items-center gap-2">
            <button
              onClick={handleRunFullDemo}
              disabled={submitting}
              className="inline-flex min-h-[38px] items-center gap-1.5 rounded-xl bg-indigo-600 px-3.5 py-1.5 text-xs font-semibold text-white shadow-sm transition hover:bg-indigo-700 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500 disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5" />
              {autoDemoStep !== null
                ? autoDemoStep === 0
                  ? "Resetting..."
                  : `Running Step ${autoDemoStep}/4...`
                : "Play Full 4-Step Demo"}
            </button>
            <button
              onClick={handleReset}
              disabled={submitting}
              className="inline-flex min-h-[38px] items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 transition hover:bg-slate-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500 disabled:opacity-40"
            >
              <RotateCcw className="h-3.5 w-3.5 text-slate-500" />
              Reset Sandbox
            </button>
          </div>
        </div>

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

        <div className="mt-4 border-t border-slate-100 pt-4">
          <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
            <span className="text-[11px] font-bold uppercase tracking-wider text-slate-600">
              Guided Live Scenarios (1-Click Auto-Sequence or Individual Steps)
            </span>
            {autoDemoStep !== null && (
              <span className="rounded-full bg-indigo-50 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-indigo-700 ring-1 ring-indigo-200">
                Executing Step {Math.max(1, autoDemoStep)} of {GUIDED_SCENARIOS.length}
              </span>
            )}
          </div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
            {GUIDED_SCENARIOS.map((s, idx) => {
              const isActiveAuto = autoDemoStep === idx + 1;
              return (
                <button
                  key={s.id}
                  disabled={submitting}
                  onClick={() => handlePresetScenario(s.id)}
                  className={`flex min-h-[44px] flex-col items-start rounded-xl border p-3 text-left transition disabled:opacity-50 ${
                    s.cardClass
                  } ${isActiveAuto ? "ring-2 ring-indigo-500 ring-offset-1" : ""}`}
                >
                  <span className={`text-xs font-bold ${s.titleClass}`}>{s.title}</span>
                  <span className={`mt-0.5 text-[11px] ${s.subtitleClass}`}>
                    {s.subtitle}
                  </span>
                </button>
              );
            })}
          </div>
        </div>
      </div>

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
          {channel === "support" ? (
            <>
              <div>
                <label
                  htmlFor="sb-support-action"
                  className="mb-1 block text-[11px] font-semibold text-slate-600"
                >
                  Support Action
                </label>
                <select
                  id="sb-support-action"
                  value={supportAction}
                  onChange={(e) => setSupportAction(e.target.value)}
                  className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-2 font-mono text-[11px] text-slate-800"
                >
                  <option value="DISABLE_2FA">DISABLE_2FA</option>
                  <option value="DISABLE_PASSKEY">DISABLE_PASSKEY</option>
                  <option value="BYPASS_WHITELIST_COOLDOWN">
                    BYPASS_WHITELIST_COOLDOWN
                  </option>
                  <option value="RESET_MFA_TOKEN">RESET_MFA_TOKEN</option>
                  <option value="FEE_INQUIRY">FEE_INQUIRY (Benign)</option>
                </select>
              </div>
              <div>
                <label
                  htmlFor="sb-ticket-txt"
                  className="mb-1 block text-[11px] font-semibold text-slate-600"
                >
                  Support Ticket Transcript
                </label>
                <input
                  id="sb-ticket-txt"
                  type="text"
                  value={supportTicketText}
                  onChange={(e) => setSupportTicketText(e.target.value)}
                  className="w-full rounded-lg border border-slate-200 px-2.5 py-2 text-xs text-slate-800"
                />
              </div>
            </>
          ) : (
            <>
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
                  <option value="PERMIT2_GASLESS_APPROVAL">PERMIT2_GASLESS_APPROVAL</option>
                  <option value="ERC721_SET_APPROVAL_FOR_ALL">ERC721_SET_APPROVAL_FOR_ALL</option>
                  <option value="EIP3009_GASLESS_TRANSFER">EIP3009_GASLESS_TRANSFER</option>
                  <option value="SEAPORT_ORDER_SIGNATURE">SEAPORT_ORDER_SIGNATURE</option>
                  <option value="ERC20_TRANSFER_PROBE">ERC20_TRANSFER_PROBE</option>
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
            </>
          )}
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
                className="w-28 flex-1 rounded-lg border border-slate-200 px-2 py-2 font-mono text-[11px] text-slate-800"
              />
              <input
                aria-label="City"
                type="text"
                value={geoCity}
                onChange={(e) => setGeoCity(e.target.value)}
                className="w-20 rounded-lg border border-slate-200 px-2 py-2 text-[11px] text-slate-800"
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
                onChange={(e) =>
                  setFailedAttempts(Math.max(0, Number(e.target.value) || 0))
                }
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
                destination_address:
                  channel === "transaction" || channel === "device"
                    ? destAddr
                    : undefined,
                contract_action: channel === "transaction" ? contractAction : undefined,
                tx_amount_usd: channel === "transaction" ? Number(txAmountUsd) || 0 : undefined,
                support_action: channel === "support" ? supportAction : undefined,
                support_ticket_text: channel === "support" ? supportTicketText : undefined,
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

      <div className="rounded-2xl border border-indigo-200/80 bg-gradient-to-br from-indigo-50/50 via-white to-violet-50/40 p-5 shadow-card text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-indigo-100 pb-3">
          <div>
            <div className="flex items-center gap-2 font-bold text-slate-900">
              <Code2 className="h-4 w-4 text-indigo-600" />
              <span>
                EIP-1193 Pre-Sign JSON-RPC Firewall (7 ABI Selectors · Permit2 · Seaport · EIP-3009)
              </span>
            </div>
            <p className="mt-0.5 text-[11px] text-slate-600">
              Intercepts raw <code>eth_sendTransaction</code> calldata (<code>approve</code>,{" "}
              <code>increaseAllowance</code>, DAI/EIP-2612 <code>permit</code>,{" "}
              <code>setApprovalForAll</code>) and gasless <code>eth_signTypedData*</code> (
              <code>Permit2</code>, <code>Seaport</code> Dutch-zero/redirect,{" "}
              <code>EIP-3009</code> USDC) via <code>POST /api/web3/intercept</code>.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={submitting}
              onClick={() => handleRpcInterceptPreset("permit2")}
              className="rounded-xl border border-rose-200 bg-rose-50/80 px-3 py-1.5 text-[11px] font-semibold text-rose-900 transition hover:bg-rose-100 disabled:opacity-50"
            >
              Intercept Permit2 Gasless Drain
            </button>
            <button
              type="button"
              disabled={submitting}
              onClick={() => handleRpcInterceptPreset("permit2_sig")}
              className="rounded-xl border border-amber-200 bg-amber-50/80 px-3 py-1.5 text-[11px] font-semibold text-amber-900 transition hover:bg-amber-100 disabled:opacity-50"
            >
              Permit2 SigTransfer (Nonce Invalidate)
            </button>
            <button
              type="button"
              disabled={submitting}
              onClick={() => handleRpcInterceptPreset("seaport_dutch")}
              className="rounded-xl border border-fuchsia-200 bg-fuchsia-50/80 px-3 py-1.5 text-[11px] font-semibold text-fuchsia-900 transition hover:bg-fuchsia-100 disabled:opacity-50"
            >
              Seaport Dutch-Zero NFT Drain
            </button>
            <button
              type="button"
              disabled={submitting}
              onClick={() => handleRpcInterceptPreset("eip3009")}
              className="rounded-xl border border-sky-200 bg-sky-50/80 px-3 py-1.5 text-[11px] font-semibold text-sky-900 transition hover:bg-sky-100 disabled:opacity-50"
            >
              EIP-3009 USDC Auth (STEP_UP)
            </button>
            <button
              type="button"
              disabled={submitting}
              onClick={() => handleRpcInterceptPreset("approve_raw")}
              className="rounded-xl border border-violet-200 bg-violet-50/80 px-3 py-1.5 text-[11px] font-semibold text-violet-900 transition hover:bg-violet-100 disabled:opacity-50"
            >
              Intercept Raw 0x095ea7b3 Bytecode
            </button>
            <button
              type="button"
              disabled={submitting}
              onClick={() => handleRpcInterceptPreset("cold_vault")}
              className="rounded-xl border border-emerald-200 bg-emerald-50/80 px-3 py-1.5 text-[11px] font-semibold text-emerald-900 transition hover:bg-emerald-100 disabled:opacity-50"
            >
              Test Safe Cold-Vault RPC
            </button>
          </div>
        </div>

        {lastRpcResult && (
          <div className="mt-3 rounded-xl border border-slate-200 bg-white p-3.5 shadow-sm">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                <span className="rounded bg-slate-100 px-2 py-0.5 font-bold text-slate-800">
                  {lastRpcResult.method}
                </span>
                {lastRpcResult.decoded && (
                  <span className="rounded bg-indigo-50 px-2 py-0.5 font-semibold text-indigo-800">
                    {lastRpcResult.decoded.protocol} · {lastRpcResult.decoded.selector}
                  </span>
                )}
                {lastRpcResult.rpcCode !== null && (
                  <span className="rounded bg-rose-50 px-2 py-0.5 font-semibold text-rose-700">
                    JSON-RPC {lastRpcResult.rpcCode}
                  </span>
                )}
              </div>
              <span
                className={`rounded-lg px-2.5 py-0.5 font-mono text-xs font-bold ${badgeClass(
                  lastRpcResult.decision
                )}`}
              >
                {lastRpcResult.decision} · {lastRpcResult.riskScore}/100
              </span>
            </div>
            {lastRpcResult.decoded && (
              <p className="mt-2 text-[11px] text-slate-700">
                <strong>Decoded Intent:</strong> {lastRpcResult.decoded.risk_summary}
              </p>
            )}
            {lastRpcResult.counterCalldata && (
              <div className="mt-2 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-rose-200 bg-rose-50/50 px-2.5 py-1.5 font-mono text-[11px]">
                <span className="truncate text-rose-900">
                  <strong>{lastRpcResult.decoded?.countermeasure_kind || "REVOKE"}:</strong>{" "}
                  {lastRpcResult.counterCalldata}
                </span>
                <button
                  type="button"
                  onClick={() => copyCalldata("rpc_cm", lastRpcResult.counterCalldata || "")}
                  className="inline-flex shrink-0 items-center gap-1 rounded bg-white px-2 py-0.5 text-[10px] font-semibold text-rose-800 ring-1 ring-rose-200 hover:bg-rose-50"
                >
                  <Copy className="h-3 w-3" />
                  {copiedId === "rpc_cm" ? "Copied" : "Copy Hex"}
                </button>
              </div>
            )}
          </div>
        )}
      </div>

      <div className="space-y-3">
        {decoratedEvents.length === 0 ? (
          <div className="rounded-2xl border border-slate-200/80 bg-white p-8 text-center text-xs text-slate-500 shadow-card">
            No live sandbox events recorded yet. Select one of the 4 guided scenarios or submit a custom signal above.
          </div>
        ) : (
          decoratedEvents.map(({ ev, parsed, retrievalChips }) => {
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

                {retrievalChips.length > 0 && (
                  <div className="mt-2.5 flex flex-wrap gap-1.5">
                    {retrievalChips.map((chip, ri) => (
                      <span
                        key={ri}
                        className="rounded-lg border border-slate-200 bg-slate-50 px-2 py-1 font-mono text-[11px] text-slate-700"
                      >
                        [{chip.datapack}] {chip.title}
                      </span>
                    ))}
                  </div>
                )}

                {(ev.revoke_calldata || ev.decision !== "ALLOW") && (
                  <div className="mt-3 space-y-2 border-t border-slate-100 pt-3">
                    {ev.revoke_calldata && (
                      <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rose-200 bg-rose-50/50 p-2.5">
                        <div className="min-w-0 flex-1">
                          <div className="text-[11px] font-bold text-rose-900">
                            {describeCountermeasureCalldata(ev.revoke_calldata).title}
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
