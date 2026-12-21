/**
 * Wave 4 (P1): External Heavy Document Parsers (Docling HTTP sidecar + Remote MinerU HTTP client).
 */

import { ContentStatus } from "../../domain/models.js";
import type { DocumentParserProtocol } from "../../domain/protocols.js";
import { stripDocumentMetadata, validateIngestionUrlSsrfAsync } from "../security.js";
import { HybridDocumentParser } from "./hybrid-parser.js";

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
    if (!this.allowPrivate) {
      await validateIngestionUrlSsrfAsync(targetUrl);
    }

    let payload: Buffer = Buffer.from(rawBytes);
    let stripped = false;
    if (options.stripMetadata ?? true) {
      const [cleaned, info] = stripDocumentMetadata(payload, { filename: options.filename });
      payload = cleaned;
      stripped = info.stripped;
    }

    const form = new FormData();
    form.append("file", new Blob([new Uint8Array(payload)], { type: "application/octet-stream" }), options.filename);
    const doFetch = this.fetchImpl ?? globalThis.fetch.bind(globalThis);
    const resp = await doFetch(targetUrl, {
      method: "POST",
      body: form,
      redirect: "manual",
      signal: AbortSignal.timeout(this.timeoutMs),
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
    if (!this.allowPrivate && !this.fetchImpl) {
      await validateIngestionUrlSsrfAsync(targetUrl);
    }

    let payload: Buffer = Buffer.from(rawBytes);
    let stripped = false;
    if (options.stripMetadata ?? true) {
      const [cleaned, info] = stripDocumentMetadata(payload, { filename: options.filename });
      payload = cleaned;
      stripped = info.stripped;
    }

    const headers: Record<string, string> = { Accept: "application/json" };
    if (this.apiKey) headers["Authorization"] = `Bearer ${this.apiKey}`;

    const form = new FormData();
    form.append("file", new Blob([new Uint8Array(payload)], { type: "application/octet-stream" }), options.filename);
    form.append("parse_method", "auto");
    form.append("return_md", "true");

    const doFetch = this.fetchImpl ?? globalThis.fetch.bind(globalThis);
    const resp = await doFetch(targetUrl, {
      method: "POST",
      headers,
      body: form,
      redirect: "manual",
      signal: AbortSignal.timeout(Math.max(1000, Math.round(this.timeoutSeconds * 1000))),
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
      (env["MEOWRAG_MINERU_ALLOW_PRIVATE"] ?? "true").trim().toLowerCase(),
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
