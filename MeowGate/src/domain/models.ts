/**
 * Zero-framework domain models for MeowGate System-1 services and sidecars.
 */

export enum ProviderName {
  OPENAI = "openai",
  ANTHROPIC = "anthropic",
  GEMINI = "gemini",
  LOCAL = "local",
  DECISIONS = "decisions",
  SCRIPTED = "scripted",
}

export enum ServiceTier {
  BATCH = "batch",
  FLEX = "flex",
  STANDARD = "standard",
  PRIORITY = "priority",
}

export enum ModelSlot {
  LLM_FAST = "llm_fast",
  LLM_STRONG = "llm_strong",
  SYSTEM1_DECISION = "system1_decision",
  EMBEDDING = "embedding",
  RERANK = "rerank",
  VLM = "vlm",
}

export enum StopReason {
  COMPLETED = "completed",
  LENGTH = "length",
  REFUSAL = "refusal",
  TOOL_USE = "tool_use",
  CONTENT_FILTER = "content_filter",
  ERROR = "error",
}

export enum RouteTarget {
  DIRECT_ANSWER = "direct_answer",
  MEOWWIKI = "meowwiki",
  MEOWRAG = "meowrag",
  MEOWFLOW = "meowflow",
  MEOWHARNESS = "meowharness",
  HUMAN_REVIEW = "human_review",
}

export enum RiskTier {
  LOW = "low",
  MEDIUM = "medium",
  HIGH = "high",
}

export enum FailMode {
  CLOSED = "closed",
  OPEN = "open",
}

export enum DecisionQuestionType {
  NOUL = "noul",
  CHOICE = "choice",
  SCORE = "score",
  BOX = "box",
}

export enum BatchJobStatus {
  QUEUED = "queued",
  RUNNING = "running",
  COMPLETED = "completed",
  PARTIAL_FAILURE = "partial_failure",
  CANCELLED = "cancelled",
  FAILED = "failed",
}

export interface Principal {
  readonly tenant_id: string;
  readonly user_id: string;
  readonly roles: readonly string[];
  readonly scopes: readonly string[];
}

export function createPrincipal(input: {
  tenant_id: string;
  user_id: string;
  roles?: readonly string[];
  scopes?: readonly string[];
}): Principal {
  return Object.freeze({
    tenant_id: input.tenant_id,
    user_id: input.user_id,
    roles: Object.freeze([...(input.roles ?? ["user"])]),
    scopes: Object.freeze([...(input.scopes ?? ["read"])]),
  });
}

export interface NormalizedUsage {
  readonly input_uncached_tokens: number;
  readonly cache_read_tokens: number;
  readonly cache_write_tokens: number;
  readonly output_tokens: number;
  readonly reasoning_tokens: number;
  readonly discarded_retry_input_tokens: number;
  readonly discarded_retry_output_tokens: number;
  readonly full_input_tokens: number;
  readonly cache_hit_ratio: number;
}

export function createNormalizedUsage(
  input: {
    input_uncached_tokens?: number;
    cache_read_tokens?: number;
    cache_write_tokens?: number;
    output_tokens?: number;
    reasoning_tokens?: number;
    discarded_retry_input_tokens?: number;
    discarded_retry_output_tokens?: number;
  } = {},
): NormalizedUsage {
  const inputUncached = input.input_uncached_tokens ?? 0;
  const cacheRead = input.cache_read_tokens ?? 0;
  const cacheWrite = input.cache_write_tokens ?? 0;
  const fullIn = inputUncached + cacheRead + cacheWrite;
  return Object.freeze({
    input_uncached_tokens: inputUncached,
    cache_read_tokens: cacheRead,
    cache_write_tokens: cacheWrite,
    output_tokens: input.output_tokens ?? 0,
    reasoning_tokens: input.reasoning_tokens ?? 0,
    discarded_retry_input_tokens: input.discarded_retry_input_tokens ?? 0,
    discarded_retry_output_tokens: input.discarded_retry_output_tokens ?? 0,
    full_input_tokens: fullIn,
    cache_hit_ratio: fullIn > 0 ? cacheRead / fullIn : 0.0,
  });
}

export function normalizedUsageFromProvider(options: {
  inputTokens: number;
  outputTokens: number;
  cacheReadTokens?: number;
  cacheWriteTokens?: number;
  reasoningTokens?: number;
  reasoningIncludedInOutput?: boolean;
}): NormalizedUsage {
  const cacheRead = options.cacheReadTokens ?? 0;
  const cacheWrite = options.cacheWriteTokens ?? 0;
  const reasoning = options.reasoningTokens ?? 0;
  const inclusive = options.reasoningIncludedInOutput ?? true;
  let totalOut: number;
  if (inclusive) {
    if (reasoning > options.outputTokens) {
      throw new Error("reasoning_tokens cannot exceed output_tokens when inclusive");
    }
    totalOut = options.outputTokens;
  } else {
    totalOut = options.outputTokens + reasoning;
  }
  const uncached = Math.max(0, options.inputTokens - cacheRead - cacheWrite);
  return createNormalizedUsage({
    input_uncached_tokens: uncached,
    cache_read_tokens: cacheRead,
    cache_write_tokens: cacheWrite,
    output_tokens: totalOut,
    reasoning_tokens: reasoning,
  });
}

export interface RawModelResponse {
  readonly response_id: string;
  readonly provider: ProviderName;
  readonly model: string;
  readonly text: string;
  readonly candidate_texts?: readonly string[];
  readonly tool_arguments: unknown;
  readonly stop_reason: StopReason;
  readonly usage: NormalizedUsage;
  readonly first_token_logprobs: Record<string, number>;
  readonly iterations: number;
  readonly metadata: Record<string, unknown>;
}

export function createRawModelResponse(input: {
  response_id: string;
  provider: ProviderName;
  model: string;
  text?: string;
  candidate_texts?: readonly string[];
  tool_arguments?: unknown;
  stop_reason?: StopReason;
  usage?: NormalizedUsage;
  first_token_logprobs?: Record<string, number>;
  iterations?: number;
  metadata?: Record<string, unknown>;
}): RawModelResponse {
  return Object.freeze({
    response_id: input.response_id,
    provider: input.provider,
    model: input.model,
    text: input.text ?? "",
    candidate_texts: Object.freeze([...(input.candidate_texts ?? [])]),
    tool_arguments: input.tool_arguments !== undefined ? input.tool_arguments : null,
    stop_reason: input.stop_reason ?? StopReason.COMPLETED,
    usage: input.usage ?? createNormalizedUsage(),
    first_token_logprobs: { ...(input.first_token_logprobs ?? {}) },
    iterations: input.iterations ?? 1,
    metadata: { ...(input.metadata ?? {}) },
  });
}

export interface DecisionVerdict {
  readonly evidence: string;
  readonly reason: string;
  readonly question_type: DecisionQuestionType;
  readonly label: string;
  readonly raw_probability: number;
  readonly calibrated_probability: number;
  readonly margin_top2: number;
  readonly probabilities: Record<string, number>;
  readonly abstained: boolean;
  readonly model_used: string;
  readonly expected_score?: number | null;
  readonly tier_used?: string;
  readonly box_value?: unknown;
}

export interface EscalationPayload {
  readonly verified_facts: readonly string[];
  readonly blocker: string;
  readonly options: readonly [string, string];
  readonly anonymized: boolean;
}

export interface RouteDecision {
  readonly target: RouteTarget;
  readonly stage_resolved: string;
  readonly category: string;
  readonly calibrated_confidence: number;
  readonly margin_top2: number;
  readonly reason: string;
  readonly model_tier: string;
  readonly effort: "none" | "minimal" | "low" | "medium" | "high";
  readonly direct_payload: Record<string, unknown> | null;
  readonly requires_clarification: boolean;
  readonly escalation: EscalationPayload | null;
  readonly top_candidates?: ReadonlyArray<readonly [string, number]>;
  readonly feedback_case_id?: string | null;
  readonly cascade_upgraded?: boolean;
}

export interface ExtractionOutcome {
  readonly status: "extracted" | "needs_review" | "refused" | "failed";
  readonly data: Record<string, unknown> | null;
  readonly extraction_tier: string;
  readonly repairs_used: number;
  readonly violations: readonly string[];
  readonly evidence_refs: readonly string[];
  readonly metadata_stripped: boolean;
  readonly cost_usd: string;
}

export interface GuardrailVerdict {
  readonly action: "allow" | "ask" | "deny";
  readonly risk_tier: RiskTier;
  readonly fail_mode: FailMode;
  readonly rule_id: string;
  readonly reason: string;
  readonly redacted_text: string | null;
  readonly triggered_categories: readonly string[];
  readonly args_sha256: string | null;
  readonly blind_to_tool_output: boolean;
}

export interface JudgeCriterionVerdict {
  readonly criterion_id: string;
  readonly verbatim_evidence: string;
  readonly reason: string;
  readonly passed: boolean;
  readonly weight: number;
}

export interface JudgeVerdict {
  readonly passed: boolean;
  readonly score: number;
  readonly path_used:
    | "deterministic"
    | "cache_first"
    | "isolated_low_effort"
    | "pairwise_flipped";
  readonly criteria: readonly JudgeCriterionVerdict[];
  readonly gotchas: readonly string[];
  readonly prompt_injection_detected: boolean;
  readonly contested: boolean;
  readonly stop_block_cap_reached: boolean;
  readonly reward_valid?: boolean;
}

export interface BatchItemRequest {
  readonly item_id: string;
  readonly payload: Record<string, unknown>;
  readonly priority: number;
  readonly idempotency_key: string | null;
}

export function createBatchItemRequest(input: {
  item_id: string;
  payload: Record<string, unknown>;
  priority?: number;
  idempotency_key?: string | null;
}): BatchItemRequest {
  return Object.freeze({
    item_id: input.item_id,
    payload: { ...input.payload },
    priority: input.priority ?? 2,
    idempotency_key: input.idempotency_key ?? null,
  });
}

export interface BatchItemResult {
  readonly item_id: string;
  readonly ok: boolean;
  readonly from_journal: boolean;
  readonly data: Record<string, unknown> | null;
  readonly error_code: string | null;
  readonly error_message: string | null;
  readonly dlq: boolean;
}

export function createBatchItemResult(input: {
  item_id: string;
  ok: boolean;
  from_journal?: boolean;
  data?: Record<string, unknown> | null;
  error_code?: string | null;
  error_message?: string | null;
  dlq?: boolean;
}): BatchItemResult {
  return Object.freeze({
    item_id: input.item_id,
    ok: input.ok,
    from_journal: input.from_journal ?? false,
    data: input.data ?? null,
    error_code: input.error_code ?? null,
    error_message: input.error_message ?? null,
    dlq: input.dlq ?? false,
  });
}

export interface BatchJobRecord {
  readonly batch_id: string;
  readonly provider: ProviderName;
  readonly service_tier: ServiceTier;
  readonly status: BatchJobStatus;
  readonly total_items: number;
  readonly completed_items: number;
  readonly failed_items: number;
  readonly created_at_utc: string;
  readonly estimated_discount_pct: number;
  readonly metadata: Record<string, unknown>;
}
