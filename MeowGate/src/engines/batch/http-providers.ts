/**
 * Wave 4 P4: Real 50%-Discount Async HTTP Batch Adapters (OpenAI / Anthropic / Gemini).
 *
 * Implements `ProviderBatchProtocol` over native `fetch` with:
 * - Zero hidden inner retries (`inner_llm_max_retries == 0`).
 * - `redirect: "manual"` + explicit 3xx rejection to prevent cross-host credential leakage.
 * - Injectable `fetchImpl` for 100% deterministic offline contract tests.
 * - Explicit env selector (`MEOWGATE_BATCH_PROVIDER_MODE=scripted|http`, default `scripted`).
 */

import { safeJsonParseAndRepair, validateUrlSsrfAsync } from "@meowai/core";

import {
  MeowGateError,
  PolicyDeniedError,
  TerminalBusinessError,
  TransientInfraError,
} from "../../domain/errors.js";
import {
  type BatchItemRequest,
  type BatchItemResult,
  type BatchJobRecord,
  BatchJobStatus,
  ProviderName,
  ServiceTier,
  createBatchItemResult,
} from "../../domain/models.js";
import type { ProviderBatchProtocol } from "../../domain/protocols.js";
import { ScriptedBatchProvider } from "../../testing/scripted.js";

export type BatchFetchLike = typeof fetch;

export const PROVIDER_BATCH_LIMITS: Readonly<Record<string, readonly [number, number]>> =
  Object.freeze({
    [ProviderName.OPENAI]: [50_000, 200 * 1024 * 1024] as const,
    [ProviderName.ANTHROPIC]: [100_000, 256 * 1024 * 1024] as const,
    [ProviderName.GEMINI]: [10_000, 20 * 1024 * 1024] as const,
  });

function parseBatchItemJson(content: string): Record<string, unknown> {
  try {
    const [parsed] = safeJsonParseAndRepair(content, {
      allowSingleQuotedLiteralFallback: false,
    });
    if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
    return { text: content, parsed };
  } catch {
    return { text: content };
  }
}

const MAX_REMOTE_BATCH_IDS = 10_000;

function setBoundedMapEntry(map: Map<string, string>, key: string, value: string): void {
  if (!map.has(key) && map.size >= MAX_REMOTE_BATCH_IDS) {
    const oldest = map.keys().next().value;
    if (oldest !== undefined) {
      map.delete(oldest);
    }
  }
  map.set(key, value);
}

function mapStatus(raw: string): BatchJobStatus {
  const norm = raw.trim().toLowerCase();
  if (
    norm === "completed" ||
    norm === "ended" ||
    norm === "succeeded" ||
    norm === "job_state_succeeded"
  ) {
    return BatchJobStatus.COMPLETED;
  }
  if (
    norm === "cancelled" ||
    norm === "canceled" ||
    norm === "cancelling" ||
    norm === "job_state_cancelled"
  ) {
    return BatchJobStatus.CANCELLED;
  }
  if (
    norm === "failed" ||
    norm === "expired" ||
    norm === "job_state_failed" ||
    norm === "job_state_expired"
  ) {
    return BatchJobStatus.FAILED;
  }
  if (
    norm === "in_progress" ||
    norm === "finalizing" ||
    norm === "running" ||
    norm === "processing" ||
    norm === "job_state_running"
  ) {
    return BatchJobStatus.RUNNING;
  }
  return BatchJobStatus.QUEUED;
}

function isReasoningSeriesModel(model: string): boolean {
  const low = model.trim().toLowerCase();
  return /(?:^|[-/])o[134](?:$|-)/.test(low) || low.includes("gpt-5");
}

function isPrivateOrLocalHostname(rawHost: string): boolean {
  const host = rawHost.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (
    !host ||
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host === "::1" ||
    host === "::" ||
    host === "0:0:0:0:0:0:0:1" ||
    host === "0:0:0:0:0:0:0:0"
  ) {
    return true;
  }
  // IPv6 private/link-local/mapped ranges
  if (host.includes(":")) {
    if (
      host.startsWith("fc") ||
      host.startsWith("fd") ||
      host.startsWith("fe8") ||
      host.startsWith("fe9") ||
      host.startsWith("fea") ||
      host.startsWith("feb")
    ) {
      return true;
    }
    if (host.startsWith("::ffff:")) {
      const mapped = host.slice("::ffff:".length);
      if (isPrivateOrLocalHostname(mapped)) return true;
    }
    return false;
  }
  // IPv4 literal check
  const parts = host.split(".");
  if (parts.length === 4 && parts.every((p) => /^\d{1,3}$/.test(p))) {
    const octets = parts.map((p) => Number.parseInt(p, 10));
    if (octets.some((o) => o < 0 || o > 255)) return true;
    const [a, b] = octets as [number, number, number, number];
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
  }
  return false;
}

export function validateBatchBaseUrl(
  rawUrl: string,
  options: { allowInsecureHttp?: boolean; enforceSsrfGuard?: boolean } = {},
): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new PolicyDeniedError(`Invalid batch provider baseUrl: '${rawUrl}'.`, {
      ruleId: "INVALID_BATCH_BASE_URL",
    });
  }
  if (parsed.username || parsed.password) {
    throw new PolicyDeniedError("Batch provider baseUrl must not embed userinfo credentials.", {
      ruleId: "BATCH_BASE_URL_USERINFO_FORBIDDEN",
    });
  }
  const allowInsecure = options.allowInsecureHttp ?? false;
  if (parsed.protocol !== "https:" && !(allowInsecure && parsed.protocol === "http:")) {
    throw new PolicyDeniedError(
      `Batch provider baseUrl must use https: (got '${parsed.protocol}').`,
      { ruleId: "BATCH_BASE_URL_HTTPS_REQUIRED" },
    );
  }
  const enforceSsrf = options.enforceSsrfGuard ?? true;
  if (enforceSsrf && isPrivateOrLocalHostname(parsed.hostname)) {
    throw new PolicyDeniedError(
      `Batch provider baseUrl targets private/local host '${parsed.hostname}' (SSRF blocked).`,
      { ruleId: "BATCH_BASE_URL_SSRF_BLOCKED" },
    );
  }
  return rawUrl.replace(/\/+$/, "");
}

const ENCODED_TRAVERSAL_RE = /%(?:2e|2f|5c)/i;

function hasControlChar(str: string): boolean {
  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return true;
  }
  return false;
}

function assertSafePathSegment(seg: string, label = "path segment"): string {
  if (
    !seg ||
    seg === "." ||
    seg === ".." ||
    seg.includes("/") ||
    seg.includes("\\") ||
    hasControlChar(seg) ||
    ENCODED_TRAVERSAL_RE.test(seg)
  ) {
    throw new PolicyDeniedError(`Unsafe ${label} rejected (path traversal blocked): '${seg}'.`, {
      ruleId: "BATCH_PATH_TRAVERSAL_BLOCKED",
    });
  }
  return seg;
}

function encodeSinglePathSegment(seg: string, label = "path segment"): string {
  return encodeURIComponent(assertSafePathSegment(seg, label));
}

function encodePathSegments(pathStr: string): string {
  if (!pathStr || hasControlChar(pathStr) || pathStr.includes("\\")) {
    throw new PolicyDeniedError(`Unsafe batch path rejected: '${pathStr}'.`, {
      ruleId: "BATCH_PATH_TRAVERSAL_BLOCKED",
    });
  }
  const segments = pathStr.split("/").filter((seg) => seg.length > 0);
  if (segments.length === 0) {
    throw new PolicyDeniedError("Empty batch path rejected.", {
      ruleId: "BATCH_PATH_TRAVERSAL_BLOCKED",
    });
  }
  return segments.map((seg) => encodeSinglePathSegment(seg, "path segment")).join("/");
}

async function raiseForHttpError(provider: string, resp: Response): Promise<void> {
  if (resp.status >= 300 && resp.status < 400) {
    await resp.body?.cancel().catch(() => undefined);
    throw new TerminalBusinessError(
      `${provider} batch redirect HTTP ${resp.status} blocked (redirect="manual")`,
      { errorCode: `${provider.toUpperCase()}_BATCH_REDIRECT_${resp.status}` },
    );
  }
  if (resp.status < 400) {
    return;
  }
  await resp.body?.cancel().catch(() => undefined);
  if (resp.status === 408 || resp.status === 429 || resp.status >= 500) {
    throw new TransientInfraError(`${provider} batch HTTP ${resp.status}`, {
      statusCode: resp.status,
      errorCode: `${provider.toUpperCase()}_BATCH_HTTP_${resp.status}`,
    });
  }
  throw new TerminalBusinessError(`${provider} batch HTTP ${resp.status}`, {
    statusCode: resp.status,
    errorCode: `${provider.toUpperCase()}_BATCH_HTTP_${resp.status}`,
  });
}

function wrapBatchFetchError(
  provider: string,
  err: unknown,
  timedOut: boolean,
): TransientInfraError {
  const errName = err instanceof Error ? err.name : "";
  const errMsg = err instanceof Error ? err.message : String(err);
  const isTimeout =
    timedOut || errName === "AbortError" || errName === "TimeoutError" || /timeout/i.test(errMsg);
  return new TransientInfraError(
    `${provider} batch ${isTimeout ? "timeout" : "network error"}: ${errMsg}`,
    {
      statusCode: isTimeout ? 408 : 503,
      errorCode: `${provider.toUpperCase()}_BATCH_${isTimeout ? "TIMEOUT" : "NETWORK_ERROR"}`,
    },
  );
}

async function fetchJsonNoRedirect(
  fetchImpl: BatchFetchLike,
  provider: string,
  url: string,
  init: RequestInit,
  timeoutSeconds: number,
  enforceSsrfGuard = true,
): Promise<Record<string, unknown>> {
  if (enforceSsrfGuard && fetchImpl === fetch) {
    await validateUrlSsrfAsync(url);
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), Math.max(100, timeoutSeconds * 1000));
  try {
    const resp = await fetchImpl(url, {
      ...init,
      redirect: "manual",
      signal: controller.signal,
    });
    await raiseForHttpError(provider, resp);
    return (await resp.json()) as Record<string, unknown>;
  } catch (err) {
    if (err instanceof MeowGateError) {
      throw err;
    }
    throw wrapBatchFetchError(provider, err, controller.signal.aborted);
  } finally {
    clearTimeout(timer);
  }
}

async function fetchTextNoRedirect(
  fetchImpl: BatchFetchLike,
  provider: string,
  url: string,
  init: RequestInit,
  timeoutSeconds: number,
  enforceSsrfGuard = true,
): Promise<string> {
  if (enforceSsrfGuard && fetchImpl === fetch) {
    await validateUrlSsrfAsync(url);
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), Math.max(100, timeoutSeconds * 1000));
  try {
    const resp = await fetchImpl(url, {
      ...init,
      redirect: "manual",
      signal: controller.signal,
    });
    await raiseForHttpError(provider, resp);
    return await resp.text();
  } catch (err) {
    if (err instanceof MeowGateError) {
      throw err;
    }
    throw wrapBatchFetchError(provider, err, controller.signal.aborted);
  } finally {
    clearTimeout(timer);
  }
}

async function fetchVoidNoRedirect(
  fetchImpl: BatchFetchLike,
  provider: string,
  url: string,
  init: RequestInit,
  timeoutSeconds: number,
  enforceSsrfGuard = true,
): Promise<void> {
  if (enforceSsrfGuard && fetchImpl === fetch) {
    await validateUrlSsrfAsync(url);
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), Math.max(100, timeoutSeconds * 1000));
  try {
    const resp = await fetchImpl(url, {
      ...init,
      redirect: "manual",
      signal: controller.signal,
    });
    await raiseForHttpError(provider, resp);
    await resp.body?.cancel().catch(() => undefined);
  } catch (err) {
    if (err instanceof MeowGateError) {
      throw err;
    }
    throw wrapBatchFetchError(provider, err, controller.signal.aborted);
  } finally {
    clearTimeout(timer);
  }
}

export class OpenAIBatchHttpAdapter implements ProviderBatchProtocol {
  public readonly provider_name = ProviderName.OPENAI;
  private readonly apiKey: string;
  private readonly baseUrl: string;
  private readonly timeoutSeconds: number;
  private readonly fetchImpl: BatchFetchLike;
  private readonly enforceSsrfGuard: boolean;
  private readonly remoteIds = new Map<string, string>();

  public constructor(options: {
    apiKey: string;
    baseUrl?: string;
    timeoutSeconds?: number;
    fetchImpl?: BatchFetchLike;
    enforceSsrfGuard?: boolean;
    allowInsecureHttp?: boolean;
  }) {
    this.apiKey = options.apiKey;
    this.enforceSsrfGuard = options.enforceSsrfGuard ?? true;
    this.baseUrl = validateBatchBaseUrl(options.baseUrl ?? "https://api.openai.com/v1", {
      enforceSsrfGuard: this.enforceSsrfGuard,
      allowInsecureHttp: options.allowInsecureHttp ?? false,
    });
    this.timeoutSeconds = options.timeoutSeconds ?? 60.0;
    this.fetchImpl = options.fetchImpl ?? fetch;
  }

  private authHeaders(extra: Record<string, string> = {}): Record<string, string> {
    const headers: Record<string, string> = { ...extra };
    if (this.apiKey) {
      headers["Authorization"] = `Bearer ${this.apiKey}`;
    }
    return headers;
  }

  public async startBatch(params: {
    batchId: string;
    model: string;
    items: readonly BatchItemRequest[];
    systemPrompt: string;
    jsonSchema?: Record<string, unknown> | null;
  }): Promise<BatchJobRecord> {
    const lines: string[] = [];
    const omitTemp = isReasoningSeriesModel(params.model);
    for (const it of params.items) {
      const body: Record<string, unknown> = {
        model: params.model,
        messages: [
          { role: "system", content: params.systemPrompt },
          { role: "user", content: JSON.stringify(it.payload) },
        ],
      };
      if (!omitTemp) {
        body["temperature"] = 0;
      }
      if (params.jsonSchema != null) {
        body["response_format"] = {
          type: "json_schema",
          json_schema: { name: "batch_item", strict: true, schema: params.jsonSchema },
        };
      }
      lines.push(
        JSON.stringify({
          custom_id: it.item_id,
          method: "POST",
          url: "/v1/chat/completions",
          body,
        }),
      );
    }
    const jsonlContent = `${lines.join("\n")}\n`;
    const form = new FormData();
    form.append("purpose", "batch");
    form.append(
      "file",
      new Blob([jsonlContent], { type: "application/jsonl" }),
      `${params.batchId}.jsonl`,
    );

    const uploadData = await fetchJsonNoRedirect(
      this.fetchImpl,
      "openai",
      `${this.baseUrl}/files`,
      { method: "POST", headers: this.authHeaders(), body: form },
      this.timeoutSeconds,
    );
    const fileId = String(uploadData["id"] ?? "");

    const data = await fetchJsonNoRedirect(
      this.fetchImpl,
      "openai",
      `${this.baseUrl}/batches`,
      {
        method: "POST",
        headers: this.authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          input_file_id: fileId,
          endpoint: "/v1/chat/completions",
          completion_window: "24h",
          metadata: { client_batch_id: params.batchId },
        }),
      },
      this.timeoutSeconds,
    );

    const remoteId = String(data["id"] ?? params.batchId);
    setBoundedMapEntry(this.remoteIds, params.batchId, remoteId);
    const counts = (data["request_counts"] as Record<string, unknown> | undefined) ?? {};
    return Object.freeze({
      batch_id: params.batchId,
      provider: ProviderName.OPENAI,
      service_tier: ServiceTier.BATCH,
      status: mapStatus(String(data["status"] ?? "in_progress")),
      total_items: Number(counts["total"] ?? params.items.length),
      completed_items: Number(counts["completed"] ?? 0),
      failed_items: Number(counts["failed"] ?? 0),
      created_at_utc: new Date().toISOString(),
      estimated_discount_pct: 50,
      metadata: {
        remote_batch_id: remoteId,
        input_file_id: fileId,
        output_file_id: data["output_file_id"] ?? null,
      },
    });
  }

  public async getBatchStatus(batchId: string): Promise<BatchJobRecord> {
    const remoteId = this.remoteIds.get(batchId) ?? batchId;
    const data = await fetchJsonNoRedirect(
      this.fetchImpl,
      "openai",
      `${this.baseUrl}/batches/${encodeSinglePathSegment(remoteId, "remote_batch_id")}`,
      { method: "GET", headers: this.authHeaders() },
      this.timeoutSeconds,
      this.enforceSsrfGuard,
    );
    const counts = (data["request_counts"] as Record<string, unknown> | undefined) ?? {};
    return Object.freeze({
      batch_id: batchId,
      provider: ProviderName.OPENAI,
      service_tier: ServiceTier.BATCH,
      status: mapStatus(String(data["status"] ?? "in_progress")),
      total_items: Number(counts["total"] ?? 0),
      completed_items: Number(counts["completed"] ?? 0),
      failed_items: Number(counts["failed"] ?? 0),
      created_at_utc: new Date().toISOString(),
      estimated_discount_pct: 50,
      metadata: {
        remote_batch_id: remoteId,
        output_file_id: data["output_file_id"] ?? null,
        error_file_id: data["error_file_id"] ?? null,
      },
    });
  }

  public rehydrateRemoteBatchId(batchId: string, remoteId: string): void {
    const trimmed = remoteId.trim();
    if (trimmed && !this.remoteIds.has(batchId)) {
      setBoundedMapEntry(this.remoteIds, batchId, trimmed);
    }
  }

  private static parseOpenAiBatchJsonl(
    rawText: string,
    options: { forceError?: boolean } = {},
  ): BatchItemResult[] {
    const parsedResults: BatchItemResult[] = [];
    const lines = rawText.split(/\r?\n/);
    for (let idx = 0; idx < lines.length; idx += 1) {
      const line = lines[idx]!;
      if (!line.trim()) continue;
      let row: Record<string, unknown>;
      try {
        row = JSON.parse(line) as Record<string, unknown>;
      } catch (parseErr) {
        parsedResults.push(
          createBatchItemResult({
            item_id: `malformed_line_${idx}`,
            ok: false,
            error_code: "MALFORMED_BATCH_JSONL",
            error_message: parseErr instanceof Error ? parseErr.message : String(parseErr),
            dlq: true,
          }),
        );
        continue;
      }
      const itemId = String(row["custom_id"] ?? "");
      const err = row["error"] as Record<string, unknown> | null | undefined;
      if (err && Object.keys(err).length > 0) {
        parsedResults.push(
          createBatchItemResult({
            item_id: itemId,
            ok: false,
            error_code: String(err["code"] ?? "BATCH_ITEM_ERROR"),
            error_message: String(err["message"] ?? ""),
            dlq: true,
          }),
        );
        continue;
      }
      const respObj = (row["response"] as Record<string, unknown> | undefined) ?? {};
      const itemStatusCode = Number(respObj["status_code"] ?? (options.forceError ? 500 : 200));
      if (options.forceError || (Number.isFinite(itemStatusCode) && itemStatusCode >= 400)) {
        const errBody = (respObj["body"] as Record<string, unknown> | undefined) ?? {};
        const innerErr = (errBody["error"] as Record<string, unknown> | undefined) ?? {};
        parsedResults.push(
          createBatchItemResult({
            item_id: itemId,
            ok: false,
            error_code: String(innerErr["code"] ?? `HTTP_${itemStatusCode}`),
            error_message: String(
              innerErr["message"] ?? `Batch item failed with HTTP ${itemStatusCode}`,
            ),
            dlq: true,
          }),
        );
        continue;
      }
      const body = (respObj["body"] as Record<string, unknown> | undefined) ?? {};
      const choices = Array.isArray(body["choices"])
        ? (body["choices"] as Array<Record<string, unknown>>)
        : [];
      if (choices.length === 0) {
        parsedResults.push(
          createBatchItemResult({
            item_id: itemId,
            ok: false,
            error_code: "EMPTY_CHOICES",
            error_message: "OpenAI batch item returned empty choices array.",
            dlq: true,
          }),
        );
        continue;
      }
      const firstChoice = choices[0]!;
      const firstMsg = (firstChoice["message"] as Record<string, unknown> | undefined) ?? {};
      const refusal = typeof firstMsg["refusal"] === "string" ? firstMsg["refusal"].trim() : "";
      const finishReason = String(firstChoice["finish_reason"] ?? "").toLowerCase();
      if (refusal || finishReason === "content_filter" || finishReason === "refusal") {
        parsedResults.push(
          createBatchItemResult({
            item_id: itemId,
            ok: false,
            error_code: "MODEL_REFUSAL",
            error_message: refusal || `OpenAI batch item blocked (finish_reason=${finishReason}).`,
            dlq: true,
          }),
        );
        continue;
      }
      if (finishReason === "length") {
        parsedResults.push(
          createBatchItemResult({
            item_id: itemId,
            ok: false,
            error_code: "OUTPUT_TRUNCATED",
            error_message: "OpenAI batch item output truncated (finish_reason=length).",
            dlq: true,
          }),
        );
        continue;
      }
      const content = String(firstMsg["content"] ?? "");
      const parsed = parseBatchItemJson(content);
      parsedResults.push(createBatchItemResult({ item_id: itemId, ok: true, data: parsed }));
    }
    return parsedResults;
  }

  public async getBatchResults(batchId: string): Promise<BatchItemResult[]> {
    const status = await this.getBatchStatus(batchId);
    const outputFileId =
      typeof status.metadata["output_file_id"] === "string"
        ? status.metadata["output_file_id"].trim()
        : "";
    const errorFileId =
      typeof status.metadata["error_file_id"] === "string"
        ? status.metadata["error_file_id"].trim()
        : "";
    if (!outputFileId && !errorFileId) {
      return [];
    }

    const results: BatchItemResult[] = [];
    const seenIds = new Set<string>();

    if (outputFileId) {
      const rawText = await fetchTextNoRedirect(
        this.fetchImpl,
        "openai",
        `${this.baseUrl}/files/${encodeSinglePathSegment(outputFileId, "output_file_id")}/content`,
        { method: "GET", headers: this.authHeaders() },
        this.timeoutSeconds,
        this.enforceSsrfGuard,
      );
      for (const item of OpenAIBatchHttpAdapter.parseOpenAiBatchJsonl(rawText)) {
        results.push(item);
        if (item.item_id) seenIds.add(item.item_id);
      }
    }

    if (errorFileId && errorFileId !== outputFileId) {
      const rawErrText = await fetchTextNoRedirect(
        this.fetchImpl,
        "openai",
        `${this.baseUrl}/files/${encodeSinglePathSegment(errorFileId, "error_file_id")}/content`,
        { method: "GET", headers: this.authHeaders() },
        this.timeoutSeconds,
        this.enforceSsrfGuard,
      );
      for (const item of OpenAIBatchHttpAdapter.parseOpenAiBatchJsonl(rawErrText, {
        forceError: true,
      })) {
        if (!item.item_id || !seenIds.has(item.item_id)) {
          results.push(item);
          if (item.item_id) seenIds.add(item.item_id);
        }
      }
    }

    return results;
  }

  public async cancelBatch(batchId: string): Promise<BatchJobRecord> {
    const remoteId = this.remoteIds.get(batchId) ?? batchId;
    const data = await fetchJsonNoRedirect(
      this.fetchImpl,
      "openai",
      `${this.baseUrl}/batches/${encodeSinglePathSegment(remoteId, "remote_batch_id")}/cancel`,
      { method: "POST", headers: this.authHeaders() },
      this.timeoutSeconds,
      this.enforceSsrfGuard,
    );
    const counts = (data["request_counts"] as Record<string, unknown> | undefined) ?? {};
    return Object.freeze({
      batch_id: batchId,
      provider: ProviderName.OPENAI,
      service_tier: ServiceTier.BATCH,
      status: mapStatus(String(data["status"] ?? "cancelled")),
      total_items: Number(counts["total"] ?? 0),
      completed_items: Number(counts["completed"] ?? 0),
      failed_items: Number(counts["failed"] ?? 0),
      created_at_utc: new Date().toISOString(),
      estimated_discount_pct: 50,
      metadata: { remote_batch_id: remoteId },
    });
  }
}

export class AnthropicBatchHttpAdapter implements ProviderBatchProtocol {
  public readonly provider_name = ProviderName.ANTHROPIC;
  private readonly apiKey: string;
  private readonly baseUrl: string;
  private readonly anthropicVersion: string;
  private readonly maxTokens: number;
  private readonly timeoutSeconds: number;
  private readonly fetchImpl: BatchFetchLike;
  private readonly enforceSsrfGuard: boolean;
  private readonly remoteIds = new Map<string, string>();

  public constructor(options: {
    apiKey: string;
    baseUrl?: string;
    anthropicVersion?: string;
    maxTokens?: number;
    timeoutSeconds?: number;
    fetchImpl?: BatchFetchLike;
    enforceSsrfGuard?: boolean;
    allowInsecureHttp?: boolean;
  }) {
    this.apiKey = options.apiKey;
    this.enforceSsrfGuard = options.enforceSsrfGuard ?? true;
    this.baseUrl = validateBatchBaseUrl(options.baseUrl ?? "https://api.anthropic.com/v1", {
      enforceSsrfGuard: this.enforceSsrfGuard,
      allowInsecureHttp: options.allowInsecureHttp ?? false,
    });
    this.anthropicVersion = options.anthropicVersion ?? "2023-06-01";
    this.maxTokens = options.maxTokens ?? 1024;
    this.timeoutSeconds = options.timeoutSeconds ?? 60.0;
    this.fetchImpl = options.fetchImpl ?? fetch;
  }

  private headers(): Record<string, string> {
    const h: Record<string, string> = {
      "anthropic-version": this.anthropicVersion,
      "content-type": "application/json",
    };
    if (this.apiKey) {
      h["x-api-key"] = this.apiKey;
    }
    return h;
  }

  public async startBatch(params: {
    batchId: string;
    model: string;
    items: readonly BatchItemRequest[];
    systemPrompt: string;
    jsonSchema?: Record<string, unknown> | null;
  }): Promise<BatchJobRecord> {
    const schemaHint =
      params.jsonSchema != null
        ? `\nRespond ONLY with JSON conforming to: ${JSON.stringify(params.jsonSchema)}`
        : "";
    const requestsPayload = params.items.map((it) => ({
      custom_id: it.item_id,
      params: {
        model: params.model,
        max_tokens: this.maxTokens,
        system: params.systemPrompt + schemaHint,
        messages: [{ role: "user", content: JSON.stringify(it.payload) }],
      },
    }));

    const data = await fetchJsonNoRedirect(
      this.fetchImpl,
      "anthropic",
      `${this.baseUrl}/messages/batches`,
      {
        method: "POST",
        headers: this.headers(),
        body: JSON.stringify({ requests: requestsPayload }),
      },
      this.timeoutSeconds,
    );

    const remoteId = String(data["id"] ?? params.batchId);
    setBoundedMapEntry(this.remoteIds, params.batchId, remoteId);
    const counts = (data["request_counts"] as Record<string, unknown> | undefined) ?? {};
    const succeeded = Number(counts["succeeded"] ?? 0);
    const errored = Number(counts["errored"] ?? 0) + Number(counts["expired"] ?? 0);
    const total =
      succeeded + errored + Number(counts["processing"] ?? 0) + Number(counts["canceled"] ?? 0);
    return Object.freeze({
      batch_id: params.batchId,
      provider: ProviderName.ANTHROPIC,
      service_tier: ServiceTier.BATCH,
      status: mapStatus(String(data["processing_status"] ?? "in_progress")),
      total_items: total || params.items.length,
      completed_items: succeeded,
      failed_items: errored,
      created_at_utc: new Date().toISOString(),
      estimated_discount_pct: 50,
      metadata: { remote_batch_id: remoteId, results_url: data["results_url"] ?? null },
    });
  }

  public rehydrateRemoteBatchId(batchId: string, remoteId: string): void {
    const trimmed = remoteId.trim();
    if (trimmed && !this.remoteIds.has(batchId)) {
      setBoundedMapEntry(this.remoteIds, batchId, trimmed);
    }
  }

  public async getBatchStatus(batchId: string): Promise<BatchJobRecord> {
    const remoteId = this.remoteIds.get(batchId) ?? batchId;
    const data = await fetchJsonNoRedirect(
      this.fetchImpl,
      "anthropic",
      `${this.baseUrl}/messages/batches/${encodeSinglePathSegment(remoteId, "remote_batch_id")}`,
      { method: "GET", headers: this.headers() },
      this.timeoutSeconds,
      this.enforceSsrfGuard,
    );
    const counts = (data["request_counts"] as Record<string, unknown> | undefined) ?? {};
    const succeeded = Number(counts["succeeded"] ?? 0);
    const errored = Number(counts["errored"] ?? 0) + Number(counts["expired"] ?? 0);
    const total =
      succeeded + errored + Number(counts["processing"] ?? 0) + Number(counts["canceled"] ?? 0);
    return Object.freeze({
      batch_id: batchId,
      provider: ProviderName.ANTHROPIC,
      service_tier: ServiceTier.BATCH,
      status: mapStatus(String(data["processing_status"] ?? "in_progress")),
      total_items: total,
      completed_items: succeeded,
      failed_items: errored,
      created_at_utc: new Date().toISOString(),
      estimated_discount_pct: 50,
      metadata: { remote_batch_id: remoteId, results_url: data["results_url"] ?? null },
    });
  }

  public async getBatchResults(batchId: string): Promise<BatchItemResult[]> {
    const remoteId = this.remoteIds.get(batchId) ?? batchId;
    const rawText = await fetchTextNoRedirect(
      this.fetchImpl,
      "anthropic",
      `${this.baseUrl}/messages/batches/${encodeSinglePathSegment(remoteId, "remote_batch_id")}/results`,
      { method: "GET", headers: this.headers() },
      this.timeoutSeconds,
      this.enforceSsrfGuard,
    );

    const results: BatchItemResult[] = [];
    const lines = rawText.split(/\r?\n/);
    for (let idx = 0; idx < lines.length; idx += 1) {
      const line = lines[idx]!;
      if (!line.trim()) continue;
      let row: Record<string, unknown>;
      try {
        row = JSON.parse(line) as Record<string, unknown>;
      } catch (parseErr) {
        results.push(
          createBatchItemResult({
            item_id: `malformed_line_${idx}`,
            ok: false,
            error_code: "MALFORMED_BATCH_JSONL",
            error_message: parseErr instanceof Error ? parseErr.message : String(parseErr),
            dlq: true,
          }),
        );
        continue;
      }
      const itemId = String(row["custom_id"] ?? "");
      const resObj = (row["result"] as Record<string, unknown> | undefined) ?? {};
      if (resObj["type"] !== "succeeded") {
        const err = (resObj["error"] as Record<string, unknown> | undefined) ?? {};
        results.push(
          createBatchItemResult({
            item_id: itemId,
            ok: false,
            error_code: String(err["type"] ?? resObj["type"] ?? "BATCH_ERROR"),
            error_message: String(err["message"] ?? ""),
            dlq: true,
          }),
        );
        continue;
      }
      const msg = (resObj["message"] as Record<string, unknown> | undefined) ?? {};
      const stopReason = String(msg["stop_reason"] ?? "").toLowerCase();
      if (stopReason === "refusal") {
        results.push(
          createBatchItemResult({
            item_id: itemId,
            ok: false,
            error_code: "MODEL_REFUSAL",
            error_message: "Anthropic batch item refused (stop_reason=refusal).",
            dlq: true,
          }),
        );
        continue;
      }
      if (stopReason === "max_tokens") {
        results.push(
          createBatchItemResult({
            item_id: itemId,
            ok: false,
            error_code: "OUTPUT_TRUNCATED",
            error_message: "Anthropic batch item output truncated (stop_reason=max_tokens).",
            dlq: true,
          }),
        );
        continue;
      }
      const blocks = Array.isArray(msg["content"]) ? msg["content"] : [];
      const textParts = blocks
        .filter(
          (b): b is Record<string, unknown> =>
            Boolean(b) && typeof b === "object" && (b as Record<string, unknown>)["type"] === "text",
        )
        .map((b) => String(b["text"] ?? ""));
      if (textParts.length === 0) {
        results.push(
          createBatchItemResult({
            item_id: itemId,
            ok: false,
            error_code: "EMPTY_RESPONSE",
            error_message: "Anthropic batch item returned no text blocks.",
            dlq: true,
          }),
        );
        continue;
      }
      const joined = textParts.join("\n");
      const parsed = parseBatchItemJson(joined);
      results.push(createBatchItemResult({ item_id: itemId, ok: true, data: parsed }));
    }
    return results;
  }

  public async cancelBatch(batchId: string): Promise<BatchJobRecord> {
    const remoteId = this.remoteIds.get(batchId) ?? batchId;
    const data = await fetchJsonNoRedirect(
      this.fetchImpl,
      "anthropic",
      `${this.baseUrl}/messages/batches/${encodeSinglePathSegment(remoteId, "remote_batch_id")}/cancel`,
      { method: "POST", headers: this.headers() },
      this.timeoutSeconds,
      this.enforceSsrfGuard,
    );
    const counts = (data["request_counts"] as Record<string, unknown> | undefined) ?? {};
    const total = Object.values(counts).reduce<number>(
      (acc, v) => (typeof v === "number" ? acc + Math.trunc(v) : acc),
      0,
    );
    return Object.freeze({
      batch_id: batchId,
      provider: ProviderName.ANTHROPIC,
      service_tier: ServiceTier.BATCH,
      status: mapStatus(String(data["processing_status"] ?? "cancelling")),
      total_items: total,
      completed_items: Number(counts["succeeded"] ?? 0),
      failed_items: Number(counts["errored"] ?? 0),
      created_at_utc: new Date().toISOString(),
      estimated_discount_pct: 50,
      metadata: { remote_batch_id: remoteId },
    });
  }
}

export class GeminiBatchHttpAdapter implements ProviderBatchProtocol {
  public readonly provider_name = ProviderName.GEMINI;
  private readonly apiKey: string;
  private readonly baseUrl: string;
  private readonly timeoutSeconds: number;
  private readonly fetchImpl: BatchFetchLike;
  private readonly enforceSsrfGuard: boolean;
  private readonly remoteNames = new Map<string, string>();

  public constructor(options: {
    apiKey: string;
    baseUrl?: string;
    timeoutSeconds?: number;
    fetchImpl?: BatchFetchLike;
    enforceSsrfGuard?: boolean;
    allowInsecureHttp?: boolean;
  }) {
    this.apiKey = options.apiKey;
    this.enforceSsrfGuard = options.enforceSsrfGuard ?? true;
    this.baseUrl = validateBatchBaseUrl(
      options.baseUrl ?? "https://generativelanguage.googleapis.com/v1beta",
      {
        enforceSsrfGuard: this.enforceSsrfGuard,
        allowInsecureHttp: options.allowInsecureHttp ?? false,
      },
    );
    this.timeoutSeconds = options.timeoutSeconds ?? 60.0;
    this.fetchImpl = options.fetchImpl ?? fetch;
  }

  private headers(): Record<string, string> {
    const h: Record<string, string> = { "Content-Type": "application/json" };
    if (this.apiKey) {
      h["x-goog-api-key"] = this.apiKey;
    }
    return h;
  }

  public async startBatch(params: {
    batchId: string;
    model: string;
    items: readonly BatchItemRequest[];
    systemPrompt: string;
    jsonSchema?: Record<string, unknown> | null;
  }): Promise<BatchJobRecord> {
    const inlinedRequests = params.items.map((it) => {
      const genCfg: Record<string, unknown> = { temperature: 0 };
      if (params.jsonSchema != null) {
        genCfg["responseMimeType"] = "application/json";
        genCfg["responseSchema"] = params.jsonSchema;
      }
      return {
        metadata: { key: it.item_id },
        request: {
          systemInstruction: { parts: [{ text: params.systemPrompt }] },
          contents: [{ role: "user", parts: [{ text: JSON.stringify(it.payload) }] }],
          generationConfig: genCfg,
        },
      };
    });
    const payload = {
      batch: {
        displayName: params.batchId,
        inputConfig: { requests: { requests: inlinedRequests } },
      },
    };
    const normalizedModel = params.model.trim().replace(/^models\//, "");
    const data = await fetchJsonNoRedirect(
      this.fetchImpl,
      "gemini",
      `${this.baseUrl}/models/${encodeSinglePathSegment(normalizedModel, "model")}:batchGenerateContent`,
      { method: "POST", headers: this.headers(), body: JSON.stringify(payload) },
      this.timeoutSeconds,
      this.enforceSsrfGuard,
    );

    const remoteName = String(data["name"] ?? `batches/${params.batchId}`);
    setBoundedMapEntry(this.remoteNames, params.batchId, remoteName);
    const meta = (data["metadata"] as Record<string, unknown> | undefined) ?? {};
    const state = String(meta["state"] || data["state"] || "JOB_STATE_PENDING");
    const stats = (meta["batchStats"] as Record<string, unknown> | undefined) ?? {};
    return Object.freeze({
      batch_id: params.batchId,
      provider: ProviderName.GEMINI,
      service_tier: ServiceTier.BATCH,
      status: mapStatus(state),
      total_items: Number(stats["requestCount"] ?? params.items.length),
      completed_items: Number(stats["successfulRequestCount"] ?? 0),
      failed_items: Number(stats["failedRequestCount"] ?? 0),
      created_at_utc: new Date().toISOString(),
      estimated_discount_pct: 50,
      metadata: { remote_batch_name: remoteName },
    });
  }

  public rehydrateRemoteBatchId(batchId: string, remoteId: string): void {
    const trimmed = remoteId.trim();
    if (trimmed && !this.remoteNames.has(batchId)) {
      setBoundedMapEntry(this.remoteNames, batchId, trimmed);
    }
  }

  public async getBatchStatus(batchId: string): Promise<BatchJobRecord> {
    const remoteName = (this.remoteNames.get(batchId) ?? `batches/${batchId}`).replace(/^\/+/, "");
    const data = await fetchJsonNoRedirect(
      this.fetchImpl,
      "gemini",
      `${this.baseUrl}/${encodePathSegments(remoteName)}`,
      { method: "GET", headers: this.headers() },
      this.timeoutSeconds,
    );
    const meta = (data["metadata"] as Record<string, unknown> | undefined) ?? {};
    const hasError =
      data["error"] !== undefined &&
      data["error"] !== null &&
      (typeof data["error"] !== "object" || Object.keys(data["error"] as object).length > 0);
    const state = String(
      hasError
        ? "JOB_STATE_FAILED"
        : meta["state"] ||
            data["state"] ||
            (data["done"] ? "JOB_STATE_SUCCEEDED" : "JOB_STATE_RUNNING"),
    );
    const stats = (meta["batchStats"] as Record<string, unknown> | undefined) ?? {};
    return Object.freeze({
      batch_id: batchId,
      provider: ProviderName.GEMINI,
      service_tier: ServiceTier.BATCH,
      status: mapStatus(state),
      total_items: Number(stats["requestCount"] ?? 0),
      completed_items: Number(stats["successfulRequestCount"] ?? 0),
      failed_items: Number(stats["failedRequestCount"] ?? 0),
      created_at_utc: new Date().toISOString(),
      estimated_discount_pct: 50,
      metadata: { remote_batch_name: remoteName, done: Boolean(data["done"]) },
    });
  }

  public async getBatchResults(batchId: string): Promise<BatchItemResult[]> {
    const remoteName = (this.remoteNames.get(batchId) ?? `batches/${batchId}`).replace(/^\/+/, "");
    const data = await fetchJsonNoRedirect(
      this.fetchImpl,
      "gemini",
      `${this.baseUrl}/${encodePathSegments(remoteName)}`,
      { method: "GET", headers: this.headers() },
      this.timeoutSeconds,
    );

    const responseObj = (data["response"] as Record<string, unknown> | undefined) ?? {};
    const inlinedWrapper =
      (responseObj["inlinedResponses"] as Record<string, unknown> | undefined) ?? {};
    const inlined = Array.isArray(inlinedWrapper["inlinedResponses"])
      ? (inlinedWrapper["inlinedResponses"] as Array<Record<string, unknown>>)
      : [];

    const results: BatchItemResult[] = [];
    for (let idx = 0; idx < inlined.length; idx += 1) {
      const row = inlined[idx]!;
      const meta = (row["metadata"] as Record<string, unknown> | undefined) ?? {};
      const itemId = String(meta["key"] ?? `item_${idx}`);
      const err = row["error"] as Record<string, unknown> | null | undefined;
      if (err && Object.keys(err).length > 0) {
        results.push(
          createBatchItemResult({
            item_id: itemId,
            ok: false,
            error_code: String(err["code"] ?? "GEMINI_BATCH_ERROR"),
            error_message: String(err["message"] ?? ""),
            dlq: true,
          }),
        );
        continue;
      }
      const respRow = (row["response"] as Record<string, unknown> | undefined) ?? {};
      const promptFeedback =
        (respRow["promptFeedback"] as Record<string, unknown> | undefined) ?? {};
      const blockReason = String(promptFeedback["blockReason"] ?? "").toUpperCase();
      if (blockReason && blockReason !== "BLOCK_REASON_UNSPECIFIED") {
        results.push(
          createBatchItemResult({
            item_id: itemId,
            ok: false,
            error_code: "MODEL_REFUSAL",
            error_message: `Gemini batch item blocked (blockReason=${blockReason}).`,
            dlq: true,
          }),
        );
        continue;
      }
      const cands = Array.isArray(respRow["candidates"])
        ? (respRow["candidates"] as Array<Record<string, unknown>>)
        : [];
      if (cands.length === 0) {
        results.push(
          createBatchItemResult({
            item_id: itemId,
            ok: false,
            error_code: "EMPTY_CANDIDATES",
            error_message: "Gemini batch item returned no candidates.",
            dlq: true,
          }),
        );
        continue;
      }
      const finishReason = String(cands[0]?.["finishReason"] ?? "").toUpperCase();
      if (
        finishReason === "SAFETY" ||
        finishReason === "RECITATION" ||
        finishReason === "PROHIBITED_CONTENT" ||
        finishReason === "BLOCKLIST" ||
        finishReason === "SPII" ||
        finishReason === "REFUSAL"
      ) {
        results.push(
          createBatchItemResult({
            item_id: itemId,
            ok: false,
            error_code: "MODEL_REFUSAL",
            error_message: `Gemini batch item refused (finishReason=${finishReason}).`,
            dlq: true,
          }),
        );
        continue;
      }
      if (finishReason === "MAX_TOKENS") {
        results.push(
          createBatchItemResult({
            item_id: itemId,
            ok: false,
            error_code: "OUTPUT_TRUNCATED",
            error_message: "Gemini batch item output truncated (finishReason=MAX_TOKENS).",
            dlq: true,
          }),
        );
        continue;
      }
      const content = (cands[0]?.["content"] as Record<string, unknown> | undefined) ?? {};
      const parts = Array.isArray(content["parts"]) ? content["parts"] : [];
      if (parts.length === 0) {
        results.push(
          createBatchItemResult({
            item_id: itemId,
            ok: false,
            error_code: "EMPTY_RESPONSE",
            error_message: "Gemini batch item returned empty content parts.",
            dlq: true,
          }),
        );
        continue;
      }
      const joined = parts
        .filter((p): p is Record<string, unknown> => Boolean(p) && typeof p === "object")
        .map((p) => String(p["text"] ?? ""))
        .join("\n");
      const parsed = parseBatchItemJson(joined);
      results.push(createBatchItemResult({ item_id: itemId, ok: true, data: parsed }));
    }
    return results;
  }

  public async cancelBatch(batchId: string): Promise<BatchJobRecord> {
    const remoteName = (this.remoteNames.get(batchId) ?? `batches/${batchId}`).replace(/^\/+/, "");
    await fetchVoidNoRedirect(
      this.fetchImpl,
      "gemini",
      `${this.baseUrl}/${encodePathSegments(remoteName)}:cancel`,
      { method: "POST", headers: this.headers() },
      this.timeoutSeconds,
    );
    return Object.freeze({
      batch_id: batchId,
      provider: ProviderName.GEMINI,
      service_tier: ServiceTier.BATCH,
      status: BatchJobStatus.CANCELLED,
      total_items: 0,
      completed_items: 0,
      failed_items: 0,
      created_at_utc: new Date().toISOString(),
      estimated_discount_pct: 50,
      metadata: { remote_batch_name: remoteName },
    });
  }
}

export function buildOfflineBatchProvidersFromEnv(options: {
  mode?: string | null;
} = {}): Map<ProviderName, ProviderBatchProtocol> {
  const resolved = (
    options.mode ??
    process.env["MEOWGATE_BATCH_PROVIDER_MODE"] ??
    "scripted"
  )
    .trim()
    .toLowerCase();
  if (resolved !== "http" && resolved !== "scripted") {
    throw new TerminalBusinessError(
      `Unsupported MEOWGATE_BATCH_PROVIDER_MODE '${resolved}'; expected 'scripted' or 'http'.`,
      { errorCode: "INVALID_BATCH_PROVIDER_MODE" },
    );
  }
  if (resolved === "scripted") {
    return new Map<ProviderName, ProviderBatchProtocol>([
      [ProviderName.OPENAI, new ScriptedBatchProvider(ProviderName.OPENAI)],
      [ProviderName.ANTHROPIC, new ScriptedBatchProvider(ProviderName.ANTHROPIC)],
      [ProviderName.GEMINI, new ScriptedBatchProvider(ProviderName.GEMINI)],
    ]);
  }
  return new Map<ProviderName, ProviderBatchProtocol>([
    [
      ProviderName.OPENAI,
      new OpenAIBatchHttpAdapter({
        apiKey: process.env["OPENAI_API_KEY"] ?? "",
        baseUrl: process.env["OPENAI_BASE_URL"] ?? "https://api.openai.com/v1",
      }),
    ],
    [
      ProviderName.ANTHROPIC,
      new AnthropicBatchHttpAdapter({
        apiKey: process.env["ANTHROPIC_API_KEY"] ?? "",
        baseUrl: process.env["ANTHROPIC_BASE_URL"] ?? "https://api.anthropic.com/v1",
      }),
    ],
    [
      ProviderName.GEMINI,
      new GeminiBatchHttpAdapter({
        apiKey: process.env["GEMINI_API_KEY"] ?? "",
        baseUrl:
          process.env["GEMINI_BASE_URL"] ?? "https://generativelanguage.googleapis.com/v1beta",
      }),
    ],
  ]);
}
