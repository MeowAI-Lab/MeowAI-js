/**
 * Stage 3 Bidirectional Classifier Fallback: Server `fallbacks` + Client `BetaRefusalFallbackMiddleware`.
 */

import { type ModelPricing, Rational } from "@meowai/core";

export const REQUIRED_OUTBOUND_CALL_PATHS: ReadonlySet<string> = new Set([
  "retry",
  "regenerate",
  "tool_continuation",
  "subagent",
]);

export interface ServerFallbackConfig {
  readonly primary_model: string;
  readonly fallback_models: readonly string[];
  readonly enable_on_refusal: boolean;
}

export interface UsageIterationRecord {
  readonly model_id: string;
  readonly provider: string;
  readonly input_uncached_tokens: number;
  readonly output_tokens: number;
  readonly cache_read_tokens?: number;
  readonly cache_write_tokens?: number;
  readonly stop_reason?: string;
}

export interface ModelTurnOutcome {
  readonly content: string;
  readonly stop_reason: string;
  readonly active_model: string;
  readonly active_provider: string;
  readonly tool_calls?: ReadonlyArray<Record<string, unknown>>;
  readonly usage_iterations?: readonly UsageIterationRecord[];
  readonly partial_tool_calls_cleaned?: number;
  readonly fell_back_from_refusal?: boolean;
}

export interface BetaFallbackState {
  readonly session_id: string;
  sticky_fallback_model: string | null;
  sticky_fallback_provider: string | null;
  refusal_count: number;
  readonly refused_turn_ids: string[];
}

export function auditOutboundFallbackPaths(
  pathPolicies: Record<string, ServerFallbackConfig | null | undefined>,
): { ok: boolean; missing: readonly string[] } {
  const missing: string[] = [];
  for (const reqPath of Array.from(REQUIRED_OUTBOUND_CALL_PATHS).sort()) {
    const cfg = pathPolicies[reqPath];
    if (!cfg || cfg.fallback_models.length === 0) {
      missing.push(`MISSING_PER_REQUEST_FALLBACK_POLICY:${reqPath}`);
    }
  }
  return { ok: missing.length === 0, missing };
}

export function stripRefusedHistory(
  messages: ReadonlyArray<Record<string, unknown>>,
): Array<Record<string, unknown>> {
  return messages
    .filter((m) => {
      const role = String(m["role"] ?? "").toLowerCase();
      if (role !== "assistant") return true;
      return String(m["stop_reason"] ?? "").toLowerCase() !== "refusal" && !m["refused"];
    })
    .map((m) => ({ ...m }));
}

export function cleanupPartialToolCalls(
  toolCalls: ReadonlyArray<Record<string, unknown>> = [],
): { kept: Array<Record<string, unknown>>; cleaned: number } {
  const kept: Array<Record<string, unknown>> = [];
  let cleaned = 0;
  for (const tc of toolCalls) {
    const isPartial =
      Boolean(tc["partial"]) ||
      Boolean(tc["truncated"]) ||
      Boolean(tc["malformed_json"]) ||
      !String(tc["id"] ?? tc["call_id"] ?? "").trim() ||
      !String(tc["name"] ?? "").trim();
    if (isPartial) {
      cleaned += 1;
    } else {
      kept.push({ ...tc });
    }
  }
  return { kept, cleaned };
}

export function attributeUsageIterations(
  iterations: readonly UsageIterationRecord[],
  pricing: Readonly<Record<string, ModelPricing>>,
): {
  total_usd_fraction: string;
  total_usd_float: number;
  iterations_count: number;
  by_model_usd_fraction: Record<string, string>;
} {
  let total = Rational.ZERO;
  const byModel = new Map<string, Rational>();
  const oneMillion = 1_000_000n;
  for (const it of iterations) {
    const price = pricing[it.model_id];
    if (!price) {
      throw new Error(`UNPRICED_ITERATION_MODEL:${it.model_id}`);
    }
    const cost = Rational.of(BigInt(Math.max(0, it.input_uncached_tokens)), oneMillion)
      .mul(price.input_per_1m)
      .add(
        Rational.of(BigInt(Math.max(0, it.cache_write_tokens ?? 0)), oneMillion).mul(
          price.cache_write_per_1m,
        ),
      )
      .add(
        Rational.of(BigInt(Math.max(0, it.cache_read_tokens ?? 0)), oneMillion).mul(
          price.cache_read_per_1m,
        ),
      )
      .add(Rational.of(BigInt(Math.max(0, it.output_tokens)), oneMillion).mul(price.output_per_1m));
    total = total.add(cost);
    byModel.set(it.model_id, (byModel.get(it.model_id) ?? Rational.ZERO).add(cost));
  }
  const byModelStr: Record<string, string> = {};
  for (const [k, v] of byModel.entries()) {
    byModelStr[k] = v.toString();
  }
  return {
    total_usd_fraction: total.toString(),
    total_usd_float: Number(total.toNumber().toFixed(6)),
    iterations_count: iterations.length,
    by_model_usd_fraction: byModelStr,
  };
}

export type InvokeModelFn = (
  provider: string,
  model: string,
  messages: Array<Record<string, unknown>>,
) => Promise<ModelTurnOutcome>;

export class BetaRefusalFallbackMiddleware {
  private readonly _states = new Map<string, BetaFallbackState>();

  public getState(sessionId: string): BetaFallbackState {
    let st = this._states.get(sessionId);
    if (!st) {
      st = {
        session_id: sessionId,
        sticky_fallback_model: null,
        sticky_fallback_provider: null,
        refusal_count: 0,
        refused_turn_ids: [],
      };
      this._states.set(sessionId, st);
    }
    return st;
  }

  public async execute(input: {
    session_id: string;
    turn_id: string;
    primary_provider: string;
    fallback_config: ServerFallbackConfig;
    fallback_provider_map: Record<string, string>;
    messages: ReadonlyArray<Record<string, unknown>>;
    invoke_fn: InvokeModelFn;
  }): Promise<ModelTurnOutcome> {
    if (input.fallback_config.fallback_models.length === 0) {
      throw new Error("EXPLICIT_PER_REQUEST_FALLBACK_MODELS_REQUIRED");
    }
    const state = this.getState(input.session_id);
    const sanitized = stripRefusedHistory(input.messages);
    const collected: UsageIterationRecord[] = [];

    if (state.sticky_fallback_model && state.sticky_fallback_provider) {
      const out = await input.invoke_fn(
        state.sticky_fallback_provider,
        state.sticky_fallback_model,
        sanitized,
      );
      const { kept, cleaned } = cleanupPartialToolCalls(out.tool_calls);
      return {
        ...out,
        tool_calls: kept,
        partial_tool_calls_cleaned: cleaned,
        fell_back_from_refusal: true,
      };
    }

    const first = await input.invoke_fn(
      input.primary_provider,
      input.fallback_config.primary_model,
      sanitized,
    );
    if (first.usage_iterations) collected.push(...first.usage_iterations);

    if (first.stop_reason !== "refusal" || !input.fallback_config.enable_on_refusal) {
      return first;
    }

    const { cleaned: partialCleaned } = cleanupPartialToolCalls(first.tool_calls);
    state.refusal_count += 1;
    state.refused_turn_ids.push(input.turn_id);

    let last = first;
    for (const fbModel of input.fallback_config.fallback_models) {
      const fbProvider = input.fallback_provider_map[fbModel] ?? input.primary_provider;
      const cand = await input.invoke_fn(fbProvider, fbModel, sanitized);
      if (cand.usage_iterations) collected.push(...cand.usage_iterations);
      last = cand;
      if (cand.stop_reason !== "refusal") {
        state.sticky_fallback_model = fbModel;
        state.sticky_fallback_provider = fbProvider;
        const { kept, cleaned: extra } = cleanupPartialToolCalls(cand.tool_calls);
        return {
          ...cand,
          tool_calls: kept,
          usage_iterations: collected,
          partial_tool_calls_cleaned: partialCleaned + extra,
          fell_back_from_refusal: true,
        };
      }
    }

    const { kept, cleaned: extra } = cleanupPartialToolCalls(last.tool_calls);
    return {
      ...last,
      tool_calls: kept,
      usage_iterations: collected,
      partial_tool_calls_cleaned: partialCleaned + extra,
      fell_back_from_refusal: true,
    };
  }
}
