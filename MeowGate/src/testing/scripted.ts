/**
 * Protocol-isomorphic scripted test doubles for zero-cost deterministic CI.
 */

import {
  type BatchItemRequest,
  type BatchItemResult,
  type BatchJobRecord,
  BatchJobStatus,
  type ProviderName,
  type RawModelResponse,
  ServiceTier,
  createBatchItemResult,
} from "../domain/models.js";
import { type ClockPort, SystemClock } from "../domain/ports.js";
import type {
  ModelGatewayInvokeParams,
  ModelGatewayProtocol,
  ProviderBatchProtocol,
} from "../domain/protocols.js";

export interface RecordedGatewayCall {
  readonly provider: ProviderName;
  readonly model: string;
  readonly system_prompt: string;
  readonly user_prompt: string;
  readonly json_schema: Record<string, unknown> | null;
  readonly strict_schema: boolean;
  readonly temperature: number | null;
  readonly max_tokens: number;
  readonly reasoning_effort: string;
  readonly service_tier: ServiceTier;
  readonly provider_options: Record<string, unknown>;
  readonly request_logprobs: boolean;
  readonly tool_free: boolean;
}

export class ScriptedGateway implements ModelGatewayProtocol {
  private readonly queue: Array<RawModelResponse | Error>;
  private readonly dynamicHandler: ((call: RecordedGatewayCall) => RawModelResponse) | null;
  private readonly maxRecordedCalls: number;
  public readonly recorded_calls: RecordedGatewayCall[] = [];

  public constructor(
    responses: ReadonlyArray<RawModelResponse | Error> = [],
    options: {
      dynamicHandler?: ((call: RecordedGatewayCall) => RawModelResponse) | null;
      maxRecordedCalls?: number;
    } = {},
  ) {
    this.queue = [...responses];
    this.dynamicHandler = options.dynamicHandler ?? null;
    this.maxRecordedCalls = Math.max(100, options.maxRecordedCalls ?? 10_000);
  }

  public push(item: RawModelResponse | Error): void {
    this.queue.push(item);
  }

  public async invoke(params: ModelGatewayInvokeParams): Promise<RawModelResponse> {
    const call: RecordedGatewayCall = Object.freeze({
      provider: params.provider,
      model: params.model,
      system_prompt: params.systemPrompt,
      user_prompt: params.userPrompt,
      json_schema: params.jsonSchema ?? null,
      strict_schema: params.strictSchema ?? true,
      temperature: params.temperature !== undefined ? params.temperature : null,
      max_tokens: params.maxTokens ?? 512,
      reasoning_effort: params.reasoningEffort ?? "none",
      service_tier: params.serviceTier ?? ServiceTier.STANDARD,
      provider_options: { ...(params.providerOptions ?? {}) },
      request_logprobs: params.requestLogprobs ?? false,
      tool_free: params.toolFree ?? true,
    });
    this.recorded_calls.push(call);
    if (this.recorded_calls.length > this.maxRecordedCalls) {
      this.recorded_calls.splice(0, this.recorded_calls.length - this.maxRecordedCalls);
    }
    if (this.queue.length > 0) {
      const nxt = this.queue.shift()!;
      if (nxt instanceof Error) {
        throw nxt;
      }
      return nxt;
    }
    if (this.dynamicHandler !== null) {
      return this.dynamicHandler(call);
    }
    throw new Error("ScriptedGateway exhausted all scripted responses");
  }
}

export class ScriptedBatchProvider implements ProviderBatchProtocol {
  public readonly provider_name: ProviderName;
  private readonly itemFn: ((item: BatchItemRequest) => BatchItemResult) | null;
  private readonly clock: ClockPort;
  private readonly jobs = new Map<string, BatchJobRecord>();
  private readonly results = new Map<string, BatchItemResult[]>();

  public constructor(
    provider: ProviderName,
    options: {
      itemFn?: ((item: BatchItemRequest) => BatchItemResult) | null;
      clock?: ClockPort | null;
    } = {},
  ) {
    this.provider_name = provider;
    this.itemFn = options.itemFn ?? null;
    this.clock = options.clock ?? new SystemClock();
  }

  public async startBatch(params: {
    batchId: string;
    model: string;
    items: readonly BatchItemRequest[];
    systemPrompt: string;
    jsonSchema?: Record<string, unknown> | null;
  }): Promise<BatchJobRecord> {
    const results: BatchItemResult[] = [];
    let okCount = 0;
    let failCount = 0;
    for (const item of params.items) {
      const res = this.itemFn
        ? this.itemFn(item)
        : createBatchItemResult({
            item_id: item.item_id,
            ok: true,
            data: {
              item_id: item.item_id,
              provider: this.provider_name,
              model: params.model,
              cleaned: true,
            },
          });
      results.push(res);
      if (res.ok) okCount += 1;
      else failCount += 1;
    }
    const status = failCount === 0 ? BatchJobStatus.COMPLETED : BatchJobStatus.PARTIAL_FAILURE;
    const rec: BatchJobRecord = Object.freeze({
      batch_id: params.batchId,
      provider: this.provider_name,
      service_tier: ServiceTier.BATCH,
      status,
      total_items: params.items.length,
      completed_items: okCount,
      failed_items: failCount,
      created_at_utc: this.clock.nowUtc().toISOString(),
      estimated_discount_pct: 50,
      metadata: { model: params.model },
    });
    this.jobs.set(params.batchId, rec);
    this.results.set(params.batchId, results);
    return rec;
  }

  public async getBatchStatus(batchId: string): Promise<BatchJobRecord> {
    const rec = this.jobs.get(batchId);
    if (!rec) {
      throw new Error(`Unknown batch_id '${batchId}'`);
    }
    return rec;
  }

  public async getBatchResults(batchId: string): Promise<BatchItemResult[]> {
    const res = this.results.get(batchId);
    if (!res) {
      throw new Error(`Unknown batch_id '${batchId}'`);
    }
    return [...res];
  }

  public async cancelBatch(batchId: string): Promise<BatchJobRecord> {
    const prev = this.jobs.get(batchId);
    if (!prev) {
      throw new Error(`Unknown batch_id '${batchId}'`);
    }
    const cancelled: BatchJobRecord = Object.freeze({
      ...prev,
      status: BatchJobStatus.CANCELLED,
    });
    this.jobs.set(batchId, cancelled);
    return cancelled;
  }
}
