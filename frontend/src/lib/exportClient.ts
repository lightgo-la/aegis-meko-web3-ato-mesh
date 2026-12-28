import { apiFetch } from "./demoApi";

export type ExportFormat = "csv" | "json" | "xml" | "txt" | "pdf";
export type ExportScope = "full" | "cases" | "decisions";

export const ALL_EXPORT_FORMATS: ExportFormat[] = [
  "pdf",
  "txt",
  "csv",
  "json",
  "xml",
];

const MIME_BY_FORMAT: Record<ExportFormat, string> = {
  pdf: "application/pdf",
  txt: "text/plain;charset=utf-8;",
  csv: "text/csv;charset=utf-8;",
  json: "application/json;charset=utf-8;",
  xml: "application/xml;charset=utf-8;",
};

export async function downloadExportFile(
  apiBase: string,
  format: ExportFormat,
  scope: ExportScope
): Promise<string> {
  const path = `/api/export?format=${format}&scope=${scope}`;
  const res = await apiFetch(apiBase, path);
  if (!res.ok) {
    const errTxt = (await res.text()).trim();
    const cleanMsg =
      errTxt && !errTxt.startsWith("<")
        ? errTxt.slice(0, 180)
        : `Export download failed (HTTP ${res.status})`;
    throw new Error(cleanMsg);
  }
  const rawBlob = await res.blob();
  const blob =
    rawBlob.type === MIME_BY_FORMAT[format]
      ? rawBlob
      : new Blob([rawBlob], { type: MIME_BY_FORMAT[format] });
  const filename = `aegis_meko_${scope}.${format}`;

  const objectUrl = URL.createObjectURL(blob);
  try {
    const a = document.createElement("a");
    a.href = objectUrl;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
  } finally {
    window.setTimeout(() => URL.revokeObjectURL(objectUrl), 10_000);
  }
  return filename;
}
