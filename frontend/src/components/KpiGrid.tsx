import React from "react";
import { Activity, CheckCircle2, ShieldCheck, Wallet } from "lucide-react";
import { BenchmarkRun } from "@/lib/types";

interface KpiGridProps {
  withMeko: BenchmarkRun | null | undefined;
  withoutMeko: BenchmarkRun | null | undefined;
  totalUsdSaved: number;
  benignStepUpChallenges?: number;
  loading?: boolean;
}

export function KpiGrid({
  withMeko: w,
  withoutMeko: wo,
  totalUsdSaved,
  benignStepUpChallenges = 0,
  loading = false,
}: KpiGridProps) {
  if (loading) {
    return (
      <section
        aria-label="Loading Benchmark KPIs"
        className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4"
      >
        {[0, 1, 2, 3].map((idx) => (
          <div
            key={idx}
            className="animate-pulse rounded-2xl border border-slate-200/80 bg-white p-5 shadow-card"
          >
            <div className="flex items-center justify-between">
              <div className="h-3 w-28 rounded bg-slate-200" />
              <div className="h-9 w-9 rounded-xl bg-slate-100" />
            </div>
            <div className="mt-4 h-8 w-24 rounded-lg bg-slate-200" />
            <div className="mt-4 h-3 w-36 rounded bg-slate-100" />
          </div>
        ))}
      </section>
    );
  }

  const falseBlockPctText =
    w && w.benign_evaluated > 0
      ? `${((w.false_positives / w.benign_evaluated) * 100).toFixed(
          w.false_positives === 0 ? 0 : 2
        )}% false blocks`
      : "— false blocks";
  const catchRate =
    w && w.total_attacks > 0 ? Math.round((w.caught_before_takeover / w.total_attacks) * 100) : 0;
  const tokenReductionPct =
    w && wo && wo.total_tokens > 0
      ? Math.round(((wo.total_tokens - w.total_tokens) / wo.total_tokens) * 100)
      : null;

  return (
    <section
      aria-label="Benchmark Performance KPIs"
      className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4"
    >
      <div className="group relative overflow-hidden rounded-2xl border border-slate-200/80 bg-white p-5 shadow-card transition hover:border-emerald-300/80 hover:shadow-elevated">
        <div className="flex items-center justify-between">
          <span className="text-xs font-semibold uppercase tracking-wider text-slate-600">
            Pre-Takeover Blocks
          </span>
          <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-emerald-50 text-emerald-600 ring-1 ring-emerald-200/60">
            <ShieldCheck className="h-4 w-4" />
          </div>
        </div>
        <div className="mt-3 flex items-baseline gap-2.5">
          <span className="text-3xl font-bold tracking-tight text-slate-900">
            {w ? `${w.caught_before_takeover}/${w.total_attacks}` : "—"}
          </span>
          {w && (
            <span className="rounded-full bg-emerald-50 px-2 py-0.5 text-xs font-semibold text-emerald-700 ring-1 ring-emerald-600/15">
              {catchRate}% Prevented
            </span>
          )}
        </div>
        <div className="mt-3">
          <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-100">
            <div
              className="h-full rounded-full bg-gradient-to-r from-emerald-500 to-teal-500 transition-all duration-500"
              style={{ width: `${catchRate}%` }}
            />
          </div>
          <p className="mt-2 text-xs text-slate-600">
            Isolated Baseline:{" "}
            <span className="font-semibold text-rose-600">
              {wo ? `${wo.caught_before_takeover}/${wo.total_attacks} caught` : "—"}
            </span>
          </p>
        </div>
      </div>

      <div className="group relative overflow-hidden rounded-2xl border border-slate-200/80 bg-white p-5 shadow-card transition hover:border-indigo-300/80 hover:shadow-elevated">
        <div className="flex items-center justify-between">
          <span className="text-xs font-semibold uppercase tracking-wider text-slate-600">
            Early Interception
          </span>
          <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-indigo-50 text-indigo-600 ring-1 ring-indigo-200/60">
            <Activity className="h-4 w-4" />
          </div>
        </div>
        <div className="mt-3 flex items-baseline gap-2">
          <span className="text-3xl font-bold tracking-tight text-slate-900">
            {w ? `+${w.avg_steps_early.toFixed(2)}` : "—"}
          </span>
          <span className="text-sm font-medium text-indigo-600">steps early</span>
        </div>
        <p className="mt-4 text-xs text-slate-600">
          Isolated Baseline:{" "}
          <span className="font-semibold text-slate-700">
            {wo ? `${wo.avg_steps_early.toFixed(2)} steps` : "—"}
          </span>{" "}
          (drain-only)
        </p>
      </div>

      <div className="group relative overflow-hidden rounded-2xl border border-slate-200/80 bg-white p-5 shadow-card transition hover:border-sky-300/80 hover:shadow-elevated">
        <div className="flex items-center justify-between">
          <span className="text-xs font-semibold uppercase tracking-wider text-slate-600">
            False Positives
          </span>
          <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-sky-50 text-sky-600 ring-1 ring-sky-200/60">
            <CheckCircle2 className="h-4 w-4" />
          </div>
        </div>
        <div className="mt-3 flex items-baseline gap-2">
          <span className="text-3xl font-bold tracking-tight text-slate-900">
            {w ? w.false_positives : "—"}
          </span>
          <span className="text-xs font-medium text-slate-600">
            / {w ? w.benign_evaluated.toLocaleString() : "—"} benign
          </span>
        </div>
        <p className="mt-4 text-xs text-slate-600">
          <span className="font-semibold text-emerald-700">{falseBlockPctText}</span> ·{" "}
          {benignStepUpChallenges > 0 ? (
            <span>
              <strong className="text-slate-800">{benignStepUpChallenges}</strong> WebAuthn step-up
              challenges
            </span>
          ) : (
            <span>
              <strong className="text-slate-800">20</strong> passkey travel &amp; HW attestation
              edge cases
            </span>
          )}
        </p>
      </div>

      <div className="group relative overflow-hidden rounded-2xl border border-slate-200/80 bg-white p-5 shadow-card transition hover:border-violet-300/80 hover:shadow-elevated">
        <div className="flex items-center justify-between">
          <span className="text-xs font-semibold uppercase tracking-wider text-slate-600">
            Assets Protected
          </span>
          <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-violet-50 text-violet-600 ring-1 ring-violet-200/60">
            <Wallet className="h-4 w-4" />
          </div>
        </div>
        <div className="mt-3 flex items-baseline gap-2">
          <span className="text-3xl font-bold tracking-tight text-slate-900">
            ${totalUsdSaved.toLocaleString("en-US", { maximumFractionDigits: 0 })}
          </span>
          {tokenReductionPct !== null && (
            <span className="rounded-full bg-violet-50 px-2 py-0.5 text-[11px] font-semibold text-violet-700 ring-1 ring-violet-600/15">
              {tokenReductionPct >= 0
                ? `-${tokenReductionPct}% tokens`
                : `+${Math.abs(tokenReductionPct)}% tokens`}
            </span>
          )}
        </div>
        <p className="mt-4 text-xs text-slate-600">
          Only <span className="font-semibold text-slate-800">{w ? w.signals_saved_to_meko : "—"}</span>{" "}
          high-risk signals written to Meko
        </p>
      </div>
    </section>
  );
}
