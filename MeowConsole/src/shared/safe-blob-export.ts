/**
 * Safe Client-Side Blob Export Utilities (CSV Formula-Injection Defense + Filename Sanitization).
 *
 * Powers:
 * - A2UI `export_card` declarative download cards
 * - SafeMarkdown GFM table 1-click CSV export
 * - MeowWiki `SKILL.md` genuine browser file download
 */

export type ExportFormat = "csv" | "json" | "markdown" | "txt";

export interface ExportBlobPayload {
  readonly filename: string;
  readonly mimeType: string;
  readonly content: string;
  readonly byteLength: number;
}

const MIME_BY_FORMAT: Record<ExportFormat, string> = {
  csv: "text/csv;charset=utf-8",
  json: "application/json;charset=utf-8",
  markdown: "text/markdown;charset=utf-8",
  txt: "text/plain;charset=utf-8",
};

const EXT_BY_FORMAT: Record<ExportFormat, string> = {
  csv: ".csv",
  json: ".json",
  markdown: ".md",
  txt: ".txt",
};

const PURE_NUMBER_RE = /^-?\d+(?:\.\d+)?$/;
const CSV_FORMULA_PREFIX_RE = /^[=+\-@\t\r]/;

/** Sanitize user/model-supplied export filenames against traversal and control characters. */
export function sanitizeExportFilename(raw: string, format: ExportFormat = "csv"): string {
  const base = raw
    .replace(/[\u0000-\u001F\u007F/\\:*?"<>|]/g, "_")
    .replace(/\.\.+/g, ".")
    .replace(/^[._]+/, "")
    .trim()
    .slice(0, 96);
  const ext = EXT_BY_FORMAT[format];
  if (!base || base === "." || base === "_") {
    return `export${ext}`;
  }
  return base.toLowerCase().endsWith(ext) ? base : `${base}${ext}`;
}

/**
 * Escape a single CSV cell per RFC 4180 while neutralizing OWASP CSV Formula Injection
 * (`=`, `+`, `-`, `@`, `\t`, `\r` prefixes — keeping pure negative numbers intact).
 */
export function escapeCsvCell(rawValue: unknown): string {
  let text = rawValue === null || rawValue === undefined ? "" : String(rawValue);
  if (CSV_FORMULA_PREFIX_RE.test(text) && !PURE_NUMBER_RE.test(text.trim())) {
    text = `'${text}`;
  }
  if (/[",\r\n]/.test(text)) {
    return `"${text.replace(/"/g, '""')}"`;
  }
  return text;
}

/** Serialize headers + rows into UTF-8 BOM CSV with formula-injection neutralization. */
export function serializeTableToCsv(
  columns: readonly string[],
  rows: readonly unknown[][],
): string {
  const lines: string[] = [];
  if (columns.length > 0) {
    lines.push(columns.map((c) => escapeCsvCell(c)).join(","));
  }
  for (const row of rows) {
    lines.push(row.map((cell) => escapeCsvCell(cell)).join(","));
  }
  return `\uFEFF${lines.join("\r\n")}`;
}

export function buildExportBlobPayload(params: {
  readonly filename: string;
  readonly format: ExportFormat;
  readonly content?: string;
  readonly columns?: readonly string[];
  readonly rows?: readonly unknown[][];
}): ExportBlobPayload {
  const filename = sanitizeExportFilename(params.filename, params.format);
  const mimeType = MIME_BY_FORMAT[params.format];
  let content = params.content ?? "";

  if (!content && params.format === "csv" && (params.columns || params.rows)) {
    content = serializeTableToCsv(params.columns ?? [], params.rows ?? []);
  } else if (!content && params.format === "json" && (params.columns || params.rows)) {
    const cols = params.columns ?? [];
    const objs = (params.rows ?? []).map((row) => {
      const rec: Record<string, unknown> = {};
      row.forEach((val, idx) => {
        rec[cols[idx] ?? `col_${idx + 1}`] = val;
      });
      return rec;
    });
    content = JSON.stringify(objs, null, 2);
  }

  const byteLength = new TextEncoder().encode(content).byteLength;
  return { filename, mimeType, content, byteLength };
}

/** Trigger an immediate browser Blob download (returns false safely in SSR/non-DOM envs). */
export function triggerSafeBlobDownload(payload: ExportBlobPayload): boolean {
  if (
    typeof window === "undefined" ||
    typeof document === "undefined" ||
    typeof URL === "undefined" ||
    typeof URL.createObjectURL !== "function"
  ) {
    return false;
  }
  const blob = new Blob([payload.content], { type: payload.mimeType });
  const objectUrl = URL.createObjectURL(blob);
  try {
    const anchor = document.createElement("a");
    anchor.href = objectUrl;
    anchor.download = payload.filename;
    anchor.rel = "noopener noreferrer";
    anchor.style.display = "none";
    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);
    return true;
  } finally {
    URL.revokeObjectURL(objectUrl);
  }
}
