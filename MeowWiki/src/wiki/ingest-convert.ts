/**
 * Zero-Heavy-Dependency Heterogeneous Document Converter for `raw/` Ingest.
 *
 * - Converts Markdown / HTML / CSV / JSON / Plain Text into clean normalized Markdown.
 * - Uses `@meowai/core` FIDES & SSRF guards (`stripInvisibleUnicode`, `validateUrlSsrfAsync`, `pinnedHttpFetch`).
 * - Localizes external or data-URI images into `<vaultDir>/raw/assets/` and appends
 *   SHA-256 tamper-evidence records into `<vaultDir>/raw/manifest.jsonl`.
 */

import crypto from "node:crypto";
import fsp from "node:fs/promises";
import path from "node:path";

import {
  pinnedHttpFetch,
  stripInvisibleUnicode,
  validateUrlSsrfAsync,
} from "@meowai/core";

import { resolveWithinRoot, safeUtf8Filename } from "./raw-store.js";

export type SupportedSourceFormat = "markdown" | "html" | "text" | "csv" | "json";

export interface RawManifestRecord {
  readonly rel_path: string;
  readonly sha256: string;
  readonly bytes: number;
  readonly kind: "source" | "asset";
  readonly source_url?: string;
  readonly recorded_at: string;
}

export interface AssetFetchResult {
  readonly bytes: Buffer;
  readonly contentType?: string;
}

export type SafeAssetFetcher = (url: string) => Promise<AssetFetchResult>;

export interface ConvertDocumentOptions {
  readonly inputPath?: string;
  readonly content?: string;
  readonly format?: SupportedSourceFormat;
  readonly title?: string;
  readonly sourceId?: string;
  readonly vaultDir: string;
  readonly localizeRemoteImages?: boolean;
  readonly maxAssetBytes?: number;
  readonly fetcher?: SafeAssetFetcher;
}

export interface ConvertDocumentResult {
  readonly source_rel_path: string;
  readonly source_sha256: string;
  readonly markdown: string;
  readonly localized_assets: readonly RawManifestRecord[];
  readonly blocked_urls: readonly string[];
  readonly manifest_path: string;
}

const MD_IMAGE_RE = /!\[([^\]]*)\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g;
const DATA_IMAGE_RE = /^data:image\/(png|jpeg|jpg|webp|gif);base64,([A-Za-z0-9+/=]+)$/i;
const SCRIPT_STYLE_RE = /<(script|style|noscript|iframe|object|embed)\b[^>]*>[\s\S]*?<\/\1>/gi;
const HTML_IMG_RE = /<img\b[^>]*\bsrc\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))[^>]*>/gi;

function detectFormat(inputPath?: string, explicit?: SupportedSourceFormat): SupportedSourceFormat {
  if (explicit) return explicit;
  const ext = (inputPath ? path.extname(inputPath) : "").toLowerCase();
  if (ext === ".html" || ext === ".htm") return "html";
  if (ext === ".csv") return "csv";
  if (ext === ".json") return "json";
  if (ext === ".txt" || ext === ".log") return "text";
  return "markdown";
}

function decodeHtmlEntities(text: string): string {
  return text
    .replaceAll("&nbsp;", " ")
    .replaceAll("&amp;", "&")
    .replaceAll("&lt;", "<")
    .replaceAll("&gt;", ">")
    .replaceAll("&quot;", '"')
    .replaceAll("&#39;", "'");
}

function htmlToMarkdown(html: string): string {
  let out = html.replace(SCRIPT_STYLE_RE, "");
  out = out.replace(HTML_IMG_RE, (_m, q1?: string, q2?: string, q3?: string) => {
    const src = (q1 ?? q2 ?? q3 ?? "").trim();
    return src ? `![image](${src})` : "";
  });
  out = out.replace(/<h([1-6])\b[^>]*>([\s\S]*?)<\/h\1>/gi, (_m, lvl: string, inner: string) => {
    const hashes = "#".repeat(Math.min(6, Math.max(1, Number(lvl))));
    return `\n${hashes} ${decodeHtmlEntities(inner.replace(/<[^>]+>/g, "")).trim()}\n`;
  });
  out = out.replace(/<li\b[^>]*>([\s\S]*?)<\/li>/gi, (_m, inner: string) => {
    return `- ${decodeHtmlEntities(inner.replace(/<[^>]+>/g, "")).trim()}\n`;
  });
  out = out.replace(/<br\s*\/?>/gi, "\n");
  out = out.replace(/<\/(p|div|section|article|tr)>/gi, "\n\n");
  out = out.replace(/<[^>]+>/g, "");
  out = decodeHtmlEntities(out);
  return out.replace(/\n{3,}/g, "\n\n").trim();
}

function csvToMarkdownTable(csv: string): string {
  const lines = csv
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  if (lines.length === 0) return "";
  const rows = lines.map((ln) => ln.split(",").map((c) => c.trim().replaceAll("|", "\\|")));
  const header = rows[0]!;
  const sep = header.map(() => "---");
  const out = [`| ${header.join(" | ")} |`, `| ${sep.join(" | ")} |`];
  for (const row of rows.slice(1)) {
    const padded = header.map((_, idx) => row[idx] ?? "");
    out.push(`| ${padded.join(" | ")} |`);
  }
  return out.join("\n");
}

function jsonToMarkdown(rawJson: string): string {
  try {
    const parsed: unknown = JSON.parse(rawJson);
    return `\`\`\`json\n${JSON.stringify(parsed, null, 2)}\n\`\`\``;
  } catch {
    return `\`\`\`text\n${rawJson.trim()}\n\`\`\``;
  }
}

function extFromContentType(ct?: string, url?: string): string {
  const low = (ct ?? "").toLowerCase();
  if (low.includes("png")) return ".png";
  if (low.includes("jpeg") || low.includes("jpg")) return ".jpg";
  if (low.includes("webp")) return ".webp";
  if (low.includes("gif")) return ".gif";
  if (url) {
    const clean = url.split(/[?#]/, 1)[0] ?? "";
    const ext = path.extname(clean).toLowerCase();
    if ([".png", ".jpg", ".jpeg", ".webp", ".gif"].includes(ext)) {
      return ext === ".jpeg" ? ".jpg" : ext;
    }
  }
  return ".png";
}

async function defaultSsrfSafeFetcher(url: string, maxBytes: number): Promise<AssetFetchResult> {
  await validateUrlSsrfAsync(url);
  const resp = await pinnedHttpFetch(url, {
    method: "GET",
    timeoutMs: 10_000,
  });
  if (resp.status_code < 200 || resp.status_code >= 300) {
    throw new Error(`HTTP ${resp.status_code} while fetching asset ${url}`);
  }
  const buf = Buffer.from(resp.body);
  if (buf.length > maxBytes) {
    throw new Error(`Asset exceeds maxAssetBytes (${maxBytes})`);
  }
  const ct = resp.headers["content-type"] ?? "";
  return { bytes: buf, contentType: ct };
}

export async function appendRawManifestRecord(
  vaultDir: string,
  record: RawManifestRecord,
): Promise<string> {
  const root = await fsp.realpath(path.resolve(vaultDir));
  const manifestPath = resolveWithinRoot(root, "raw/manifest.jsonl");
  await fsp.mkdir(path.dirname(manifestPath), { recursive: true });
  await fsp.appendFile(manifestPath, `${JSON.stringify(record)}\n`, "utf8");
  return manifestPath;
}

export async function convertDocumentToRawMarkdown(
  options: ConvertDocumentOptions,
): Promise<ConvertDocumentResult> {
  let rawText = options.content;
  if (rawText === undefined) {
    if (!options.inputPath) {
      throw new Error("Either `content` or `inputPath` must be provided.");
    }
    rawText = await fsp.readFile(options.inputPath, "utf8");
  }

  const fmt = detectFormat(options.inputPath, options.format);
  let converted: string;
  if (fmt === "html") {
    converted = htmlToMarkdown(rawText);
  } else if (fmt === "csv") {
    converted = csvToMarkdownTable(rawText);
  } else if (fmt === "json") {
    converted = jsonToMarkdown(rawText);
  } else {
    converted = rawText.trim();
  }

  // FIDES Unicode sanitization
  converted = stripInvisibleUnicode(stripInvisibleUnicode(converted).normalize("NFKC"));

  const rootDir = path.resolve(options.vaultDir);
  await fsp.mkdir(rootDir, { recursive: true });
  const realRoot = await fsp.realpath(rootDir);

  const localizeRemote = options.localizeRemoteImages ?? true;
  const maxAssetBytes = Math.max(1024, options.maxAssetBytes ?? 5 * 1024 * 1024);
  const fetcher: SafeAssetFetcher =
    options.fetcher ?? ((url) => defaultSsrfSafeFetcher(url, maxAssetBytes));

  const localizedAssets: RawManifestRecord[] = [];
  const blockedUrls: string[] = [];
  const nowIso = new Date().toISOString();

  const matches = [...converted.matchAll(MD_IMAGE_RE)];
  for (const m of matches) {
    const fullMatch = m[0];
    const alt = m[1] ?? "image";
    const targetUrl = (m[2] ?? "").trim().replace(/^<|>$/g, "");
    if (!targetUrl) continue;

    // 1. Localize base64 data:image/... URIs
    const dataMatch = DATA_IMAGE_RE.exec(targetUrl);
    if (dataMatch) {
      const ext = dataMatch[1]!.toLowerCase() === "jpeg" ? ".jpg" : `.${dataMatch[1]!.toLowerCase()}`;
      const buf = Buffer.from(dataMatch[2]!, "base64");
      if (buf.length > maxAssetBytes) {
        blockedUrls.push("data:image/oversized");
        converted = converted.replace(fullMatch, `[blocked oversized image: ${alt}]`);
        continue;
      }
      const sha256 = crypto.createHash("sha256").update(buf).digest("hex");
      const assetFile = safeUtf8Filename(`asset_${sha256.slice(0, 16)}`, { suffix: ext });
      const relAssetPath = `raw/assets/${assetFile}`;
      const absAssetPath = resolveWithinRoot(realRoot, relAssetPath);
      await fsp.mkdir(path.dirname(absAssetPath), { recursive: true });
      await fsp.writeFile(absAssetPath, buf);
      const rec: RawManifestRecord = {
        rel_path: relAssetPath,
        sha256,
        bytes: buf.length,
        kind: "asset",
        recorded_at: nowIso,
      };
      localizedAssets.push(rec);
      await appendRawManifestRecord(realRoot, rec);
      converted = converted.replace(fullMatch, `![${alt}](${relAssetPath})`);
      continue;
    }

    // 2. Localize external HTTP/HTTPS images via SSRF-guarded fetcher
    if (/^https?:\/\//i.test(targetUrl)) {
      if (!localizeRemote) {
        blockedUrls.push(targetUrl);
        converted = converted.replace(fullMatch, `[external image stripped: ${alt}]`);
        continue;
      }
      try {
        // Always run SSRF validation even when a custom fetcher is supplied
        await validateUrlSsrfAsync(targetUrl);
        const fetched = await fetcher(targetUrl);
        if (fetched.bytes.length > maxAssetBytes) {
          throw new Error("Asset exceeds maxAssetBytes");
        }
        const sha256 = crypto.createHash("sha256").update(fetched.bytes).digest("hex");
        const ext = extFromContentType(fetched.contentType, targetUrl);
        const assetFile = safeUtf8Filename(`asset_${sha256.slice(0, 16)}`, { suffix: ext });
        const relAssetPath = `raw/assets/${assetFile}`;
        const absAssetPath = resolveWithinRoot(realRoot, relAssetPath);
        await fsp.mkdir(path.dirname(absAssetPath), { recursive: true });
        await fsp.writeFile(absAssetPath, fetched.bytes);
        const rec: RawManifestRecord = {
          rel_path: relAssetPath,
          sha256,
          bytes: fetched.bytes.length,
          kind: "asset",
          source_url: targetUrl,
          recorded_at: nowIso,
        };
        localizedAssets.push(rec);
        await appendRawManifestRecord(realRoot, rec);
        converted = converted.replace(fullMatch, `![${alt}](${relAssetPath})`);
      } catch {
        // Fail-closed: strip blocked/SSRF/unreachable remote image reference
        blockedUrls.push(targetUrl);
        converted = converted.replace(fullMatch, `[blocked external image: ${alt}]`);
      }
    }
  }

  const titleLine = options.title ? `# ${stripInvisibleUnicode(options.title).trim()}\n\n` : "";
  const finalMarkdown = `${titleLine}${converted}\n`;
  const sourceId =
    options.sourceId ??
    (options.inputPath ? path.basename(options.inputPath, path.extname(options.inputPath)) : `converted_${crypto.randomBytes(4).toString("hex")}`);
  const sourceFname = safeUtf8Filename(sourceId, { suffix: ".md" });
  const sourceRelPath = `raw/sources/${sourceFname}`;
  const sourceAbsPath = resolveWithinRoot(realRoot, sourceRelPath);
  await fsp.mkdir(path.dirname(sourceAbsPath), { recursive: true });
  const mdBuf = Buffer.from(finalMarkdown, "utf8");
  await fsp.writeFile(sourceAbsPath, mdBuf);

  const sourceSha = crypto.createHash("sha256").update(mdBuf).digest("hex");
  const manifestPath = await appendRawManifestRecord(realRoot, {
    rel_path: sourceRelPath,
    sha256: sourceSha,
    bytes: mdBuf.length,
    kind: "source",
    recorded_at: nowIso,
  });

  return {
    source_rel_path: sourceRelPath,
    source_sha256: sourceSha,
    markdown: finalMarkdown,
    localized_assets: localizedAssets,
    blocked_urls: blockedUrls,
    manifest_path: manifestPath,
  };
}
