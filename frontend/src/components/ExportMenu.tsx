"use client";

import React, { useEffect, useRef, useState } from "react";
import {
  ChevronDown,
  CloudUpload,
  FileCode2,
  FileDown,
  FileJson,
  FileSpreadsheet,
  FileText,
  FileType,
} from "lucide-react";
import {
  ALL_EXPORT_FORMATS,
  downloadExportFile,
  ExportFormat,
  ExportScope,
} from "@/lib/exportClient";
import { apiFetch } from "@/lib/demoApi";
import { adminMutationHeaders } from "@/lib/types";

interface ExportMenuProps {
  apiBase: string;
  disabled?: boolean;
  onStatus: (msg: string) => void;
}

export function ExportMenu({ apiBase, disabled, onStatus }: ExportMenuProps) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const containerRef = useRef<HTMLDivElement | null>(null);
  const triggerRef = useRef<HTMLButtonElement | null>(null);

  useEffect(() => {
    if (!open) return;
    const handleOutside = (e: MouseEvent) => {
      if (
        containerRef.current &&
        !containerRef.current.contains(e.target as Node)
      ) {
        setOpen(false);
      }
    };
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setOpen(false);
        triggerRef.current?.focus();
        return;
      }
      if (!["ArrowDown", "ArrowUp", "Home", "End"].includes(e.key)) return;
      const items = Array.from(
        containerRef.current?.querySelectorAll<HTMLButtonElement>('[role="menuitem"]') || []
      );
      if (items.length === 0) return;
      e.preventDefault();
      const idx = items.indexOf(document.activeElement as HTMLButtonElement);
      if (e.key === "Home") items[0].focus();
      else if (e.key === "End") items[items.length - 1].focus();
      else if (e.key === "ArrowDown") items[(idx + 1 + items.length) % items.length].focus();
      else if (e.key === "ArrowUp") items[(idx - 1 + items.length) % items.length].focus();
    };
    document.addEventListener("mousedown", handleOutside);
    document.addEventListener("keydown", handleKey);
    return () => {
      document.removeEventListener("mousedown", handleOutside);
      document.removeEventListener("keydown", handleKey);
    };
  }, [open]);

  const handleDownload = async (format: ExportFormat, scope: ExportScope) => {
    if (busy) return;
    setBusy(true);
    try {
      const filename = await downloadExportFile(apiBase, format, scope);
      setOpen(false);
      onStatus(`Exported ${filename} (${format.toUpperCase()}) successfully.`);
    } catch (err) {
      onStatus(`Export failed (${format.toUpperCase()}): ${String(err)}`);
    } finally {
      setBusy(false);
    }
  };

  const handleMekoArtifact = async (format: ExportFormat) => {
    if (busy) return;
    setBusy(true);
    try {
      const res = await apiFetch(apiBase, "/api/artifacts/export", {
        method: "POST",
        headers: adminMutationHeaders(),
        body: JSON.stringify({ format, scope: "full" }),
      });
      if (!res.ok) throw new Error(await res.text());
      const data = await res.json();
      setOpen(false);
      onStatus(
        `Uploaded ${data.filename || `audit.${format}`} to Meko Cloud Datapack (web3-confirmed-patterns)!`
      );
    } catch (err) {
      onStatus(`Meko artifact upload failed: ${String(err)}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div ref={containerRef} className="relative">
      <button
        ref={triggerRef}
        onClick={() => setOpen((v) => !v)}
        disabled={disabled || busy}
        aria-expanded={open}
        aria-haspopup="menu"
        aria-label="Export Results"
        className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs font-semibold text-slate-700 shadow-sm transition hover:bg-slate-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500 disabled:opacity-40 md:min-h-0"
      >
        <FileDown className="h-3.5 w-3.5 text-emerald-600" />
        <span>{busy ? "Exporting..." : "Export"}</span>
        <ChevronDown className="h-3.5 w-3.5 text-slate-500" />
      </button>

      {open && (
        <div
          role="menu"
          aria-label="Export Formats"
          className="animate-menu-pop absolute right-0 z-40 mt-2 w-72 overflow-hidden rounded-2xl border border-slate-200/90 bg-white p-2 shadow-2xl ring-1 ring-slate-900/5"
        >
          {/* Full Audit Bundle */}
          <div className="px-2.5 py-1.5 text-[11px] font-bold uppercase tracking-wider text-slate-500">
            Download Full Audit Report
          </div>
          <div className="space-y-1">
            <button
              role="menuitem"
              onClick={() => handleDownload("pdf", "full")}
              className="flex w-full items-center justify-between rounded-xl px-2.5 py-2 text-left text-xs font-medium text-slate-700 transition hover:bg-rose-50/70 hover:text-rose-900 focus-visible:bg-rose-50 focus-visible:outline-none"
            >
              <span className="inline-flex items-center gap-2">
                <FileText className="h-4 w-4 text-rose-600" />
                Download PDF Report (.pdf)
              </span>
              <span className="font-mono text-[11px] text-slate-500">Multi-Page</span>
            </button>
            <button
              role="menuitem"
              onClick={() => handleDownload("txt", "full")}
              className="flex w-full items-center justify-between rounded-xl px-2.5 py-2 text-left text-xs font-medium text-slate-700 transition hover:bg-amber-50/70 hover:text-amber-900 focus-visible:bg-amber-50 focus-visible:outline-none"
            >
              <span className="inline-flex items-center gap-2">
                <FileType className="h-4 w-4 text-amber-600" />
                Download Text Report (.txt)
              </span>
              <span className="font-mono text-[11px] text-slate-500">Plain Text</span>
            </button>
            <button
              role="menuitem"
              onClick={() => handleDownload("csv", "full")}
              className="flex w-full items-center justify-between rounded-xl px-2.5 py-2 text-left text-xs font-medium text-slate-700 transition hover:bg-emerald-50/70 hover:text-emerald-900 focus-visible:bg-emerald-50 focus-visible:outline-none"
            >
              <span className="inline-flex items-center gap-2">
                <FileSpreadsheet className="h-4 w-4 text-emerald-600" />
                Download CSV (.csv)
              </span>
              <span className="font-mono text-[11px] text-slate-500">RFC-4180</span>
            </button>
            <button
              role="menuitem"
              onClick={() => handleDownload("json", "full")}
              className="flex w-full items-center justify-between rounded-xl px-2.5 py-2 text-left text-xs font-medium text-slate-700 transition hover:bg-indigo-50/70 hover:text-indigo-900 focus-visible:bg-indigo-50 focus-visible:outline-none"
            >
              <span className="inline-flex items-center gap-2">
                <FileJson className="h-4 w-4 text-indigo-600" />
                Download JSON (.json)
              </span>
              <span className="font-mono text-[11px] text-slate-500">Structured</span>
            </button>
            <button
              role="menuitem"
              onClick={() => handleDownload("xml", "full")}
              className="flex w-full items-center justify-between rounded-xl px-2.5 py-2 text-left text-xs font-medium text-slate-700 transition hover:bg-sky-50/70 hover:text-sky-900 focus-visible:bg-sky-50 focus-visible:outline-none"
            >
              <span className="inline-flex items-center gap-2">
                <FileCode2 className="h-4 w-4 text-sky-600" />
                Download XML (.xml)
              </span>
              <span className="font-mono text-[11px] text-slate-500">UTF-8 Schema</span>
            </button>
          </div>

          <div className="my-2 border-t border-slate-100" />

          {/* Decision Logs Slice */}
          <div className="px-2.5 py-1 text-[11px] font-bold uppercase tracking-wider text-slate-500">
            Decision Logs Only
          </div>
          <div className="grid grid-cols-5 gap-1 px-1.5 pb-1">
            {ALL_EXPORT_FORMATS.map((fmt) => (
              <button
                key={`dec-${fmt}`}
                role="menuitem"
                aria-label={`Download decision logs as ${fmt.toUpperCase()}`}
                onClick={() => handleDownload(fmt, "decisions")}
                className="rounded-lg border border-slate-200/80 bg-slate-50/80 py-1.5 font-mono text-[11px] font-semibold uppercase text-slate-700 transition hover:border-indigo-300 hover:bg-indigo-50 hover:text-indigo-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500"
              >
                {fmt}
              </button>
            ))}
          </div>

          <div className="my-2 border-t border-slate-100" />

          {/* Upload to Meko Cloud Artifact */}
          <div className="flex items-center gap-1 px-2.5 py-1 text-[11px] font-bold uppercase tracking-wider text-violet-700">
            <CloudUpload className="h-3.5 w-3.5" />
            Archive to Meko Artifact
          </div>
          <div className="grid grid-cols-5 gap-1 px-1.5 pb-1">
            {ALL_EXPORT_FORMATS.map((fmt) => (
              <button
                key={`meko-${fmt}`}
                role="menuitem"
                aria-label={`Upload ${fmt.toUpperCase()} artifact to Meko`}
                onClick={() => handleMekoArtifact(fmt)}
                className="rounded-lg border border-violet-200/80 bg-violet-50/60 py-1.5 font-mono text-[11px] font-semibold uppercase text-violet-800 transition hover:bg-violet-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500"
              >
                {fmt}
              </button>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
