/**
 * M2 Shared Foundation: ThreeStateCircuitBreaker, TimeoutPolicy, ModelSlotRegistry, Fallback Hygiene & Tool Pairing.
 */

export enum BreakerState {
  CLOSED = "closed",
  OPEN = "open",
  HALF_OPEN = "half_open",
}

export class CircuitOpenError extends Error {
  public readonly remainingSeconds: number;

  public constructor(message: string, remainingSeconds = 0) {
    super(message);
    this.name = "CircuitOpenError";
    this.remainingSeconds = remainingSeconds;
  }
}

export class ThreeStateCircuitBreaker {
  public readonly failureThreshold: number;
  public readonly cooldownSeconds: number;
  private readonly clock: () => number;
  private _state: BreakerState = BreakerState.CLOSED;
  private failures = 0;
  private openedAt = 0;

  public constructor(options: {
    failureThreshold?: number;
    cooldownSeconds?: number;
    clock?: () => number;
  } = {}) {
    this.failureThreshold = Math.max(1, options.failureThreshold ?? 3);
    this.cooldownSeconds = Math.max(0.1, options.cooldownSeconds ?? 60.0);
    this.clock = options.clock ?? (() => Date.now() / 1000);
  }

  public get state(): BreakerState {
    if (this._state === BreakerState.OPEN && this.clock() - this.openedAt >= this.cooldownSeconds) {
      this._state = BreakerState.HALF_OPEN;
    }
    return this._state;
  }

  public allowRequest(): boolean {
    return this.state !== BreakerState.OPEN;
  }

  public recordSuccess(): BreakerState {
    this.failures = 0;
    this._state = BreakerState.CLOSED;
    return this._state;
  }

  public recordFailure(): BreakerState {
    this.failures += 1;
    if (this.failures >= this.failureThreshold || this._state === BreakerState.HALF_OPEN) {
      this._state = BreakerState.OPEN;
      this.openedAt = this.clock();
    }
    return this._state;
  }
}

export interface TimeoutPolicy {
  readonly connect_seconds: number;
  readonly first_byte_seconds: number;
  readonly total_seconds: number;
}

export enum CoreModelSlot {
  LLM = "llm",
  EMBEDDING = "embedding",
  RERANK = "rerank",
  STT = "stt",
  TTS = "tts",
}

export interface ModelSlotBinding {
  readonly slot: CoreModelSlot;
  readonly provider: string;
  readonly model_id: string;
  readonly is_reasoning: boolean;
}

export class CoreModelSlotRegistry {
  private readonly slots = new Map<CoreModelSlot, ModelSlotBinding>();

  public bind(binding: ModelSlotBinding): void {
    if (binding.slot === CoreModelSlot.EMBEDDING && binding.is_reasoning) {
      throw new Error(`Reasoning model '${binding.model_id}' cannot be bound to EMBEDDING slot`);
    }
    this.slots.set(binding.slot, binding);
  }

  public get(slot: CoreModelSlot): ModelSlotBinding {
    const b = this.slots.get(slot);
    if (!b) throw new Error(`Model slot '${slot}' is not bound`);
    return b;
  }
}

const INCOMPATIBLE_OPTION_KEYS = new Set([
  "cache_control",
  "cache-control",
  "cache_breakpoints",
  "cache_point_indices",
  "ttl_order",
  "prompt_cache_key",
  "prompt_cache_retention",
  "single_chunk_filler",
  "anthropic-beta",
  "x-session-affinity",
  "x-openai-organization",
  "thinking_signature",
  "encrypted_reasoning",
  "encrypted_content",
  "thought_signature",
  "verbosity",
]);

export function cleanOptionsForFallback(
  options: Record<string, unknown>,
): [Record<string, unknown>, string[]] {
  const cleaned: Record<string, unknown> = {};
  const stripped: string[] = [];
  for (const [k, v] of Object.entries(options)) {
    if (INCOMPATIBLE_OPTION_KEYS.has(k.toLowerCase())) {
      stripped.push(k);
    } else {
      cleaned[k] = v;
    }
  }
  return [cleaned, stripped];
}

export function cleanMessagesForFallback(
  messages: ReadonlyArray<Record<string, unknown>>,
  targetProvider = "",
): Array<Record<string, unknown>> {
  const targetLow = targetProvider.trim().toLowerCase();
  return messages.map((raw) => {
    const msg: Record<string, unknown> = { ...raw };
    if (Array.isArray(msg["reasoning_blocks"])) {
      const kept = (msg["reasoning_blocks"] as unknown[]).filter((b) => {
        if (!b || typeof b !== "object" || Array.isArray(b)) return false;
        const rec = b as Record<string, unknown>;
        if (rec["redacted"]) return false;
        return !targetLow || String(rec["provider"] ?? "").toLowerCase() === targetLow;
      });
      if (kept.length > 0) {
        msg["reasoning_blocks"] = kept;
      } else {
        delete msg["reasoning_blocks"];
      }
    }
    delete msg["thought_signature"];
    delete msg["thinking_signature"];
    delete msg["encrypted_content"];
    delete msg["raw_assistant_blocks"];
    delete msg["pause_turn_continuation"];
    if (Array.isArray(msg["tool_calls"])) {
      const validTcs = (msg["tool_calls"] as unknown[]).filter((tc) => {
        if (!tc || typeof tc !== "object" || Array.isArray(tc)) return false;
        const rec = tc as Record<string, unknown>;
        return !rec["malformed_json"] && !rec["truncated"];
      });
      if (validTcs.length > 0) {
        msg["tool_calls"] = validTcs;
      } else {
        delete msg["tool_calls"];
      }
    }
    return msg;
  });
}

export function validateToolCallPairing(
  messages: ReadonlyArray<{
    role: string;
    tool_calls?: ReadonlyArray<{ call_id?: string; id?: string }>;
    tool_call_id?: string | null;
    tool_result?: { call_id?: string } | null;
  }>,
): { valid: boolean; orphan_call_ids: string[]; orphan_result_ids: string[] } {
  const expected = new Set<string>();
  const seenResults = new Set<string>();
  for (const m of messages) {
    for (const tc of m.tool_calls ?? []) {
      const cid = tc.call_id ?? tc.id;
      if (cid) expected.add(cid);
    }
    const rid = m.tool_call_id ?? m.tool_result?.call_id ?? null;
    if (rid) seenResults.add(rid);
  }
  const orphanCalls = [...expected].filter((id) => !seenResults.has(id));
  const orphanResults = [...seenResults].filter((id) => !expected.has(id));
  return {
    valid: orphanCalls.length === 0 && orphanResults.length === 0,
    orphan_call_ids: orphanCalls,
    orphan_result_ids: orphanResults,
  };
}

export const CONTINUATION_PROMPT =
  "<system-reminder>Your previous response hit the max_tokens output limit. " +
  "Continue strictly from where you stopped without repeating prior text.</system-reminder>";

export const LAST_CALL_CONVERGENCE_REMINDER =
  "<system-reminder>Last-call budget warning: only 1 tool round remains before forced wrap-up. " +
  "Avoid exploratory calls and converge on verified evidence.</system-reminder>";

export const WRAP_UP_FINAL_REMINDER =
  "<system-reminder>Tool budget exhausted (tool_choice=none). Produce a clear, grounded final " +
  "summary strictly based on verified evidence already gathered; do not fabricate unverified results.</system-reminder>";

export function repairToolCallPairingMessages(
  messages: ReadonlyArray<Record<string, unknown>>,
): Array<Record<string, unknown>> {
  const seenResults = new Set<string>();
  for (const msg of messages) {
    if (String(msg["role"] ?? "") === "tool") {
      const cid = String(msg["tool_call_id"] ?? msg["call_id"] ?? "");
      if (cid) seenResults.add(cid);
    }
  }
  const repaired: Array<Record<string, unknown>> = [];
  for (const msg of messages) {
    repaired.push({ ...msg });
    if (String(msg["role"] ?? "") === "assistant" && Array.isArray(msg["tool_calls"])) {
      for (const rawTc of msg["tool_calls"] as unknown[]) {
        if (!rawTc || typeof rawTc !== "object" || Array.isArray(rawTc)) continue;
        const tc = rawTc as Record<string, unknown>;
        const cid = String(tc["id"] ?? tc["call_id"] ?? "");
        const fnObj = tc["function"] as Record<string, unknown> | undefined;
        const tname = String(tc["name"] ?? fnObj?.["name"] ?? "unknown_tool");
        if (cid && !seenResults.has(cid)) {
          seenResults.add(cid);
          repaired.push({
            role: "tool",
            tool_call_id: cid,
            name: tname,
            content:
              '{"status":"error","ok":false,"error_code":"ORPHAN_TOOL_CALL_REPAIRED",' +
              '"hint":"Prior turn ended before tool completed; inspect state before retrying."}',
          });
        }
      }
    }
  }
  return repaired;
}

export interface FallbackDecision {
  readonly should_fallback: boolean;
  readonly reason: string;
  readonly target_provider: string | null;
  readonly target_model: string | null;
}

export class BidirectionalFallbackPolicy {
  public readonly fallbackProvider: string;
  public readonly fallbackModel: string;
  public readonly consecutive5xxThreshold: number;

  public constructor(options: {
    fallbackProvider?: string;
    fallbackModel?: string;
    consecutive5xxThreshold?: number;
  } = {}) {
    this.fallbackProvider = options.fallbackProvider ?? "fallback";
    this.fallbackModel = options.fallbackModel ?? "fallback-frontier";
    this.consecutive5xxThreshold = Math.max(1, options.consecutive5xxThreshold ?? 2);
  }

  public evaluate(params: {
    stopReason?: string | null;
    consecutive5xx?: number;
    alreadyUsedFallback?: boolean;
  }): FallbackDecision {
    if (params.alreadyUsedFallback) {
      return { should_fallback: false, reason: "already_used_fallback", target_provider: null, target_model: null };
    }
    if (params.stopReason === "refusal") {
      return {
        should_fallback: true,
        reason: "http200_refusal_bidirectional_fallback",
        target_provider: this.fallbackProvider,
        target_model: this.fallbackModel,
      };
    }
    if ((params.consecutive5xx ?? 0) >= this.consecutive5xxThreshold) {
      return {
        should_fallback: true,
        reason: `consecutive_5xx:${params.consecutive5xx}`,
        target_provider: this.fallbackProvider,
        target_model: this.fallbackModel,
      };
    }
    return { should_fallback: false, reason: "no_fallback", target_provider: null, target_model: null };
  }
}
