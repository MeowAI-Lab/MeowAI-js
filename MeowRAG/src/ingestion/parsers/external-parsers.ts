/**
 * Wave 4 (P1): External Heavy Document Parsers (Docling HTTP sidecar + Remote MinerU HTTP client).
 */

import crypto from "node:crypto";

import {
  SsrfBlockedError,
  pinnedFetch,
  validateUrlSsrfAsync as coreValidateUrlSsrfAsync,
} from "@meowai/core";

import { ContentStatus } from "../../domain/models.js";
import type { DocumentParserProtocol } from "../../domain/protocols.js";
import {
  IngestionSecurityError,
  stripDocumentMetadata,
  validateIngestionUrlSsrfAsync,
} from "../security.js";
import { HybridDocumentParser } from "./hybrid-parser.js";

const NULL_BODY_STATUSES: ReadonlySet<number> = new Set([101, 204, 205, 304]);

export async function materializePinnedResponse(response: Response): Promise<Response> {
  if (NULL_BODY_STATUSES.has(response.status)) {
    await response.body?.cancel().catch(() => undefined);
    return new Response(null, {
      status: response.status,
      statusText: response.statusText,
      headers: response.headers,
    });
  }
  const text = await response.text();
  return new Response(text, {
    status: response.status,
    statusText: response.statusText,
    headers: response.headers,
  });
}

function sanitizeMultipartFilename(filename: string): string {
  return filename.replace(/[\r\n"\\]/g, "_").slice(0, 256) || "upload.bin";
}

function buildMultipartBody(params: {
  filename: string;
  fileBytes: Buffer;
  fields?: Record<string, string>;
}): { body: Buffer; contentType: string } {
  const boundary = `----MeowRAGBoundary${crypto.randomBytes(12).toString("hex")}`;
  const chunks: Buffer[] = [];
  const safeName = sanitizeMultipartFilename(params.filename);

  chunks.push(
    Buffer.from(
      `--${boundary}\r\n` +
        `Content-Disposition: form-data; name="file"; filename="${safeName}"\r\n` +
        "Content-Type: application/octet-stream\r\n\r\n",
      "utf8",
    ),
  );
  chunks.push(params.fileBytes);
  chunks.push(Buffer.from("\r\n", "utf8"));

  for (const [key, val] of Object.entries(params.fields ?? {})) {
    const safeKey = key.replace(/[\r\n"\\]/g, "_");
    chunks.push(
      Buffer.from(
        `--${boundary}\r\nContent-Disposition: form-data; name="${safeKey}"\r\n\r\n${val}\r\n`,
        "utf8",
      ),
    );
  }
  chunks.push(Buffer.from(`--${boundary}--\r\n`, "utf8"));
  return {
    body: Buffer.concat(chunks),
    contentType: `multipart/form-data; boundary=${boundary}`,
  };
}

async function dispatchParserPost(params: {
  targetUrl: string;
  allowPrivate: boolean;
  fetchImpl: ParserFetchLike | null;
  headers?: Record<string, string>;
  filename: string;
  fileBytes: Buffer;
  fields?: Record<string, string>;
  timeoutMs: number;
}): Promise<Response> {
  if (params.fetchImpl) {
    if (!params.allowPrivate) {
      await validateIngestionUrlSsrfAsync(params.targetUrl);
    }
    const form = new FormData();
    form.append(
      "file",
      new Blob([new Uint8Array(params.fileBytes)], { type: "application/octet-stream" }),
      sanitizeMultipartFilename(params.filename),
    );
    for (const [k, v] of Object.entries(params.fields ?? {})) {
      form.append(k, v);
    }
    return params.fetchImpl(params.targetUrl, {
      method: "POST",
      headers: params.headers,
      body: form,
      redirect: "manual",
      signal: AbortSignal.timeout(params.timeoutMs),
    });
  }

  if (!params.allowPrivate) {
    // Dial-time IP-pinned fetch via @meowai/core (eliminates DNS Rebinding TOCTOU)
    let pinned;
    try {
      pinned = await coreValidateUrlSsrfAsync(params.targetUrl);
    } catch (err) {
      if (err instanceof SsrfBlockedError) {
        throw new IngestionSecurityError(err.message);
      }
      throw new IngestionSecurityError(err instanceof Error ? err.message : String(err));
    }
    const { body, contentType } = buildMultipartBody({
      filename: params.filename,
      fileBytes: params.fileBytes,
      fields: params.fields,
    });
    const { response, close } = await pinnedFetch(params.targetUrl, {
      method: "POST",
      headers: {
        ...(params.headers ?? {}),
        "Content-Type": contentType,
      },
      body,
      timeoutMs: params.timeoutMs,
      redirect: "manual",
      pinnedTarget: pinned,
    });
    try {
      return await materializePinnedResponse(response);
    } finally {
      await close();
    }
  }

  const form = new FormData();
  form.append(
    "file",
    new Blob([new Uint8Array(params.fileBytes)], { type: "application/octet-stream" }),
    sanitizeMultipartFilename(params.filename),
  );
  for (const [k, v] of Object.entries(params.fields ?? {})) {
    form.append(k, v);
  }
  return globalThis.fetch(params.targetUrl, {
    method: "POST",
    headers: params.headers,
    body: form,
    redirect: "manual",
    signal: AbortSignal.timeout(params.timeoutMs),
  });
}

export type ParserFetchLike = (
  input: string | URL | Request,
  init?: RequestInit,
) => Promise<Response>;

export class DoclingDocumentParser implements DocumentParserProtocol {
  public readonly parser_name: string;
  private readonly sidecarUrl: string | null;
  private readonly allowPrivate: boolean;
  private readonly timeoutMs: number;
  private readonly fetchImpl: ParserFetchLike | null;

  public constructor(options: {
    parserName?: string;
    sidecarUrl?: string | null;
    allowPrivateEndpoint?: boolean;
    timeoutMs?: number;
    timeoutSeconds?: number;
    fetchImpl?: ParserFetchLike | null;
  } = {}) {
    this.parser_name = options.parserName ?? "docling_v2";
    this.sidecarUrl =
      options.sidecarUrl !== undefined
        ? options.sidecarUrl
        : (process.env["MEOWRAG_DOCLING_URL"] || null);
    this.allowPrivate = options.allowPrivateEndpoint ?? false;
    this.timeoutMs = Math.max(
      1000,
      options.timeoutMs ?? Math.round((options.timeoutSeconds ?? 120.0) * 1000),
    );
    this.fetchImpl = options.fetchImpl ?? null;
  }

  public async parseBytes(
    rawBytes: Buffer | Uint8Array,
    options: { filename: string; stripMetadata?: boolean },
  ): Promise<[string, Record<string, unknown>]> {
    if (!this.sidecarUrl) {
      throw new Error(
        "DOCLING_PARSER_UNAVAILABLE: Configure MEOWRAG_DOCLING_URL sidecar endpoint for Docling parsing.",
      );
    }

    const targetUrl = `${this.sidecarUrl.replace(/\/+$/, "")}/v1/convert/file`;

    let payload: Buffer = Buffer.from(rawBytes);
    let stripped = false;
    if (options.stripMetadata ?? true) {
      const [cleaned, info] = stripDocumentMetadata(payload, { filename: options.filename });
      payload = cleaned;
      stripped = info.stripped;
    }

    const resp = await dispatchParserPost({
      targetUrl,
      allowPrivate: this.allowPrivate,
      fetchImpl: this.fetchImpl,
      filename: options.filename,
      fileBytes: payload,
      timeoutMs: this.timeoutMs,
    });
    if (!resp.ok) {
      throw new Error(`DOCLING_HTTP_ERROR: HTTP ${resp.status}`);
    }
    const data = (await resp.json()) as Record<string, unknown>;
    const markdown = String(data["markdown"] ?? data["md_content"] ?? "").trim();
    return [
      markdown,
      {
        parser: this.parser_name,
        filename: options.filename,
        metadata_stripped: stripped,
        status: ContentStatus.READY,
        route: "docling_sidecar",
      },
    ];
  }
}

export class RemoteMinerUHttpParser implements DocumentParserProtocol {
  public readonly parser_name = "mineru_remote_http_v1";
  private readonly baseUrl: string;
  private readonly endpointPath: string;
  private readonly apiKey: string | null;
  private readonly timeoutSeconds: number;
  private readonly allowPrivate: boolean;
  private readonly fetchImpl: ParserFetchLike | null;

  public constructor(
    baseUrl: string,
    options: {
      apiKey?: string | null;
      endpointPath?: string;
      timeoutSeconds?: number;
      allowPrivateEndpoint?: boolean;
      fetchImpl?: ParserFetchLike | null;
    } = {},
  ) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.endpointPath = `/${(options.endpointPath ?? "/file_parse").replace(/^\/+/, "")}`;
    this.apiKey = options.apiKey ?? null;
    this.timeoutSeconds = options.timeoutSeconds ?? 120.0;
    this.allowPrivate = options.allowPrivateEndpoint ?? false;
    this.fetchImpl = options.fetchImpl ?? null;
  }

  public async parseBytes(
    rawBytes: Buffer | Uint8Array,
    options: { filename: string; stripMetadata?: boolean },
  ): Promise<[string, Record<string, unknown>]> {
    const targetUrl = `${this.baseUrl}${this.endpointPath}`;

    let payload: Buffer = Buffer.from(rawBytes);
    let stripped = false;
    if (options.stripMetadata ?? true) {
      const [cleaned, info] = stripDocumentMetadata(payload, { filename: options.filename });
      payload = cleaned;
      stripped = info.stripped;
    }

    const headers: Record<string, string> = { Accept: "application/json" };
    if (this.apiKey) headers["Authorization"] = `Bearer ${this.apiKey}`;

    const resp = await dispatchParserPost({
      targetUrl,
      allowPrivate: this.allowPrivate,
      fetchImpl: this.fetchImpl,
      headers,
      filename: options.filename,
      fileBytes: payload,
      fields: { parse_method: "auto", return_md: "true" },
      timeoutMs: Math.max(1000, Math.round(this.timeoutSeconds * 1000)),
    });
    if (!resp.ok) {
      throw new Error(`MINERU_HTTP_ERROR: HTTP ${resp.status}`);
    }
    const data = (await resp.json()) as Record<string, unknown>;

    let markdown = "";
    if (typeof data["markdown"] === "string") {
      markdown = data["markdown"];
    } else if (typeof data["md_content"] === "string") {
      markdown = data["md_content"];
    } else if (data["results"] && typeof data["results"] === "object") {
      const parts: string[] = [];
      for (const v of Object.values(data["results"] as Record<string, unknown>)) {
        if (v && typeof v === "object") {
          const obj = v as Record<string, unknown>;
          const piece = String(obj["md_content"] ?? obj["markdown"] ?? "");
          if (piece.trim()) parts.push(piece);
        }
      }
      markdown = parts.join("\n\n");
    }

    if (!markdown.trim()) {
      throw new Error(
        `MINERU_EMPTY_RESPONSE: Remote parser at ${targetUrl} returned empty markdown.`,
      );
    }

    return [
      markdown.trim(),
      {
        parser: this.parser_name,
        filename: options.filename,
        metadata_stripped: stripped,
        status: ContentStatus.READY,
        route: "mineru_remote_http",
        page_count: Number(data["page_count"] ?? 0),
      },
    ];
  }
}

export function buildDocumentParserFromEnv(
  env: NodeJS.ProcessEnv = process.env,
): DocumentParserProtocol {
  const mode = (env["MEOWRAG_PARSER_MODE"] ?? "hybrid").trim().toLowerCase();
  const mineruUrl = (env["MEOWRAG_MINERU_URL"] ?? "").trim();
  if (mode === "mineru" || (mode === "auto" && mineruUrl)) {
    if (!mineruUrl) {
      throw new Error("MEOWRAG_MINERU_URL must be set when MEOWRAG_PARSER_MODE=mineru");
    }
    const allowPriv = ["1", "true", "yes"].includes(
      (env["MEOWRAG_MINERU_ALLOW_PRIVATE"] ?? "false").trim().toLowerCase(),
    );
    return new RemoteMinerUHttpParser(mineruUrl, {
      apiKey: env["MEOWRAG_MINERU_API_KEY"] || null,
      allowPrivateEndpoint: allowPriv,
    });
  }
  if (mode === "docling") {
    const allowPriv = ["1", "true", "yes"].includes(
      (env["MEOWRAG_DOCLING_ALLOW_PRIVATE"] ?? "false").trim().toLowerCase(),
    );
    return new DoclingDocumentParser({
      sidecarUrl: env["MEOWRAG_DOCLING_URL"] || null,
      allowPrivateEndpoint: allowPriv,
    });
  }
  return new HybridDocumentParser();
}
