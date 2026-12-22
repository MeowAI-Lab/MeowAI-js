/**
 * Wave 4 P4: Real 50%-Discount Async HTTP Batch Adapters (OpenAI / Anthropic / Gemini).
 *
 * Implements `ProviderBatchProtocol` over native `fetch` with:
 * - Zero hidden inner retries (`inner_llm_max_retries == 0`).
 * - `redirect: "manual"` + explicit 3xx rejection to prevent cross-host credential leakage.
 * - Injectable `fetchImpl` for 100% deterministic offline contract tests.
 * - Explicit env selector (`MEOWGATE_BATCH_PROVIDER_MODE=scripted|http`, default `scripted`).
 */

import { MeowGateError, TerminalBusinessError, TransientInfraError } from "../../domain/errors.js";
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

function encodePathSegments(pathStr: string): string {
  return pathStr
    .split("/")
    .filter((seg) => seg.length > 0)
    .map((seg) => encodeURIComponent(seg))
    .join("/");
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
): Promise<Record<string, unknown>> {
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
): Promise<string> {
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
): Promise<void> {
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
  private readonly remoteIds = new Map<string, string>();

  public constructor(options: {
    apiKey: string;
    baseUrl?: string;
    timeoutSeconds?: number;
    fetchImpl?: BatchFetchLike;
  }) {
    this.apiKey = options.apiKey;
    this.baseUrl = (options.baseUrl ?? "https://api.openai.com/v1").replace(/\/+$/, "");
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
      `${this.baseUrl}/batches/${encodeURIComponent(remoteId)}`,
      { method: "GET", headers: this.authHeaders() },
      this.timeoutSeconds,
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
    for (const line of rawText.split(/\r?\n/)) {
      if (!line.trim()) continue;
      const row = JSON.parse(line) as Record<string, unknown>;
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
      const firstMsg = (choices[0]?.["message"] as Record<string, unknown> | undefined) ?? {};
      const content = String(firstMsg["content"] ?? "");
      let parsed: Record<string, unknown>;
      try {
        const maybe = JSON.parse(content) as unknown;
        parsed =
          maybe && typeof maybe === "object" && !Array.isArray(maybe)
            ? (maybe as Record<string, unknown>)
            : { text: content };
      } catch {
        parsed = { text: content };
      }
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
        `${this.baseUrl}/files/${encodeURIComponent(outputFileId)}/content`,
        { method: "GET", headers: this.authHeaders() },
        this.timeoutSeconds,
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
        `${this.baseUrl}/files/${encodeURIComponent(errorFileId)}/content`,
        { method: "GET", headers: this.authHeaders() },
        this.timeoutSeconds,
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
      `${this.baseUrl}/batches/${encodeURIComponent(remoteId)}/cancel`,
      { method: "POST", headers: this.authHeaders() },
      this.timeoutSeconds,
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
  private readonly remoteIds = new Map<string, string>();

  public constructor(options: {
    apiKey: string;
    baseUrl?: string;
    anthropicVersion?: string;
    maxTokens?: number;
    timeoutSeconds?: number;
    fetchImpl?: BatchFetchLike;
  }) {
    this.apiKey = options.apiKey;
    this.baseUrl = (options.baseUrl ?? "https://api.anthropic.com/v1").replace(/\/+$/, "");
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
      `${this.baseUrl}/messages/batches/${encodeURIComponent(remoteId)}`,
      { method: "GET", headers: this.headers() },
      this.timeoutSeconds,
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
      `${this.baseUrl}/messages/batches/${encodeURIComponent(remoteId)}/results`,
      { method: "GET", headers: this.headers() },
      this.timeoutSeconds,
    );

    const results: BatchItemResult[] = [];
    for (const line of rawText.split(/\r?\n/)) {
      if (!line.trim()) continue;
      const row = JSON.parse(line) as Record<string, unknown>;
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
      const blocks = Array.isArray(msg["content"]) ? msg["content"] : [];
      const textParts = blocks
        .filter(
          (b): b is Record<string, unknown> =>
            Boolean(b) && typeof b === "object" && (b as Record<string, unknown>)["type"] === "text",
        )
        .map((b) => String(b["text"] ?? ""));
      const joined = textParts.join("\n");
      let parsed: Record<string, unknown>;
      try {
        const maybe = JSON.parse(joined) as unknown;
        parsed =
          maybe && typeof maybe === "object" && !Array.isArray(maybe)
            ? (maybe as Record<string, unknown>)
            : { text: joined };
      } catch {
        parsed = { text: joined };
      }
      results.push(createBatchItemResult({ item_id: itemId, ok: true, data: parsed }));
    }
    return results;
  }

  public async cancelBatch(batchId: string): Promise<BatchJobRecord> {
    const remoteId = this.remoteIds.get(batchId) ?? batchId;
    const data = await fetchJsonNoRedirect(
      this.fetchImpl,
      "anthropic",
      `${this.baseUrl}/messages/batches/${encodeURIComponent(remoteId)}/cancel`,
      { method: "POST", headers: this.headers() },
      this.timeoutSeconds,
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
  private readonly remoteNames = new Map<string, string>();

  public constructor(options: {
    apiKey: string;
    baseUrl?: string;
    timeoutSeconds?: number;
    fetchImpl?: BatchFetchLike;
  }) {
    this.apiKey = options.apiKey;
    this.baseUrl = (
      options.baseUrl ?? "https://generativelanguage.googleapis.com/v1beta"
    ).replace(/\/+$/, "");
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
      `${this.baseUrl}/models/${encodeURIComponent(normalizedModel)}:batchGenerateContent`,
      { method: "POST", headers: this.headers(), body: JSON.stringify(payload) },
      this.timeoutSeconds,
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
      const cands = Array.isArray(respRow["candidates"])
        ? (respRow["candidates"] as Array<Record<string, unknown>>)
        : [{}];
      const content = (cands[0]?.["content"] as Record<string, unknown> | undefined) ?? {};
      const parts = Array.isArray(content["parts"]) ? content["parts"] : [];
      const joined = parts
        .filter((p): p is Record<string, unknown> => Boolean(p) && typeof p === "object")
        .map((p) => String(p["text"] ?? ""))
        .join("\n");
      let parsed: Record<string, unknown>;
      try {
        const maybe = JSON.parse(joined) as unknown;
        parsed =
          maybe && typeof maybe === "object" && !Array.isArray(maybe)
            ? (maybe as Record<string, unknown>)
            : { text: joined };
      } catch {
        parsed = { text: joined };
      }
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
