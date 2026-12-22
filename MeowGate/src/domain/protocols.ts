/**
 * Zero-framework structural Protocols decoupling MeowGate engines from vendors & storage.
 */

import type {
  BatchItemRequest,
  BatchItemResult,
  BatchJobRecord,
  ProviderName,
  RawModelResponse,
  ServiceTier,
} from "./models.js";

export interface ModelGatewayInvokeParams {
  provider: ProviderName;
  model: string;
  systemPrompt: string;
  userPrompt: string;
  jsonSchema?: Record<string, unknown> | null;
  schemaName?: string | null;
  strictSchema?: boolean;
  temperature?: number | null;
  maxTokens?: number;
  reasoningEffort?: string;
  serviceTier?: ServiceTier;
  providerOptions?: Record<string, unknown> | null;
  requestLogprobs?: boolean;
  toolFree?: boolean;
  tenantId?: string;
  runId?: string;
  signal?: AbortSignal;
}

export interface ModelGatewayProtocol {
  invoke(params: ModelGatewayInvokeParams): Promise<RawModelResponse>;
  resolveTargetModel?(logicalModel: string): string;
  aclose?(): Promise<void>;
}

export interface ProviderBatchProtocol {
  readonly provider_name: ProviderName;
  startBatch(params: {
    batchId: string;
    model: string;
    items: readonly BatchItemRequest[];
    systemPrompt: string;
    jsonSchema?: Record<string, unknown> | null;
  }): Promise<BatchJobRecord>;
  getBatchStatus(batchId: string): Promise<BatchJobRecord>;
  getBatchResults(batchId: string): Promise<BatchItemResult[]>;
  cancelBatch(batchId: string): Promise<BatchJobRecord>;
  rehydrateRemoteBatchId?(batchId: string, remoteId: string): void;
}
