/**
 * Engine 2A: Cross-provider Strict JSON Schema transformer, safe state-machine repair, bounded retry & JSONL.
 *
 * Delegates canonical Stage-1 schema/repair/validation primitives to `@meowai/core` while preserving
 * `MeowGate` error classes (`LengthTruncatedError`, `SchemaValidationError`) and System-1 pipeline semantics.
 */

import {
  JsonSchemaTransformer as CoreJsonSchemaTransformer,
  SchemaFlowPostGuards,
  StructuredContractError,
  TruncatedStructuredOutputError,
  type TypedSchemaContract,
  hasUnterminatedJsonString,
  isOptionalSchema,
  lintAbstentionCapableSchema,
  lintNoAssistantPrefill,
  lintStrictSchema as coreLintStrictSchema,
  normalizeToolArguments as coreNormalizeToolArguments,
  rejectBoolAsNumber,
  repairInvalidJsonEscapes,
  resolveModelCapabilities,
  reverseNullToUndefined,
  safeExtractNonFalsy,
  safeJsonParseAndRepair as coreSafeJsonParseAndRepair,
  sanitizeModelParameters,
  stripThinkAndHarmonyChannels,
  stripThinkTags,
  validateFieldOrdering as coreValidateFieldOrdering,
  validateTypedPayload as coreValidateTypedPayload,
} from "@meowai/core";

import {
  LengthTruncatedError,
  ModelRefusalError,
  SchemaValidationError,
  TerminalBusinessError,
} from "../../domain/errors.js";
import {
  ProviderName,
  type RawModelResponse,
  ServiceTier,
  StopReason,
} from "../../domain/models.js";
import type { ModelGatewayProtocol } from "../../domain/protocols.js";

export {
  SchemaFlowPostGuards,
  type TypedSchemaContract,
  isOptionalSchema,
  lintAbstentionCapableSchema,
  lintNoAssistantPrefill,
  rejectBoolAsNumber,
  repairInvalidJsonEscapes,
  reverseNullToUndefined,
  safeExtractNonFalsy,
  stripThinkTags,
};

export type StructuredMode = "native_strict" | "forced_tool" | "no_think" | "prompted_repair";

const TOOL_BEARING_KEYS = new Set([
  "tools",
  "tool_choice",
  "mcp_servers",
  "functions",
  "function_call",
]);

function stripToolKeysRecursive(obj: unknown): unknown {
  if (Array.isArray(obj)) {
    return obj.map(stripToolKeysRecursive);
  }
  if (obj !== null && typeof obj === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
      if (!TOOL_BEARING_KEYS.has(k)) {
        out[k] = stripToolKeysRecursive(v);
      }
    }
    return out;
  }
  return obj;
}

export function toolFreeSettings(
  providerOptions?: Record<string, unknown> | null,
): Record<string, unknown> {
  const cleaned = stripToolKeysRecursive(structuredClone(providerOptions ?? {}));
  return cleaned !== null && typeof cleaned === "object" && !Array.isArray(cleaned)
    ? (cleaned as Record<string, unknown>)
    : {};
}

export function lintStrictSchema(
  schema: Record<string, unknown>,
  options: { path?: string; depth?: number; maxDepth?: number } = {},
): string[] {
  const depth = options.depth ?? 0;
  const maxDepth = options.maxDepth ?? 5;
  const adjustedDepth = depth + Math.max(0, 5 - maxDepth);
  return coreLintStrictSchema(schema, adjustedDepth);
}

export function validateFieldOrdering(
  schema: Record<string, unknown>,
  options: {
    evidenceFields?: readonly string[];
    verdictFields?: readonly string[];
    recursive?: boolean;
  } = {},
): string[] {
  return coreValidateFieldOrdering(schema, {
    evidenceFields: options.evidenceFields,
    decisionFields: options.verdictFields,
    recursive: options.recursive,
  });
}

export class JsonSchemaTransformer {
  private readonly maxNodes: number;
  private readonly maxDepth: number;

  public constructor(options: { maxNodes?: number; maxDepth?: number } = {}) {
    this.maxNodes = options.maxNodes ?? 256;
    this.maxDepth = options.maxDepth ?? 5;
  }

  public transform(
    schema: Record<string, unknown>,
    options: { provider: ProviderName; strictBudget?: boolean },
  ): Record<string, unknown> {
    try {
      return CoreJsonSchemaTransformer.transform(schema, {
        provider: options.provider,
        maxDepth: this.maxDepth,
        maxNodes: this.maxNodes,
        strictBudget: options.strictBudget,
      });
    } catch (err) {
      if (err instanceof StructuredContractError) {
        throw new SchemaValidationError(err.message, { violations: err.violations });
      }
      throw err;
    }
  }
}

export function negotiateStructuredMode(options: {
  provider: ProviderName;
  model: string;
  reasoningEnabled?: boolean;
}): StructuredMode {
  const low = options.model.toLowerCase();
  if (
    options.provider === ProviderName.OPENAI ||
    options.provider === ProviderName.ANTHROPIC ||
    options.provider === ProviderName.GEMINI ||
    options.provider === ProviderName.SCRIPTED
  ) {
    if (low.includes("legacy")) return "forced_tool";
    if (options.reasoningEnabled && low.includes("deepseek-r1")) return "no_think";
    return "native_strict";
  }
  if (options.provider === ProviderName.LOCAL) {
    if (["qwen", "llama", "gemma"].some((k) => low.includes(k))) {
      return "prompted_repair";
    }
    return "forced_tool";
  }
  return "native_strict";
}

export function buildProviderWirePayload(options: {
  provider: ProviderName;
  model: string;
  schema: Record<string, unknown>;
  schemaName: string;
  maxTokens: number;
  temperature?: number | null;
  topP?: number | null;
  seed?: number | null;
  repetitionPenalty?: number | null;
  textVerbosity?: "low" | "medium" | "high" | null;
  reasoningEffort?: string;
  useResponsesApi?: boolean;
  grammar?: string | null;
  messages?: ReadonlyArray<Record<string, unknown>> | null;
}): Record<string, unknown> {
  if (options.messages) {
    const prefillErrs = lintNoAssistantPrefill(options.messages);
    if (prefillErrs.length > 0) {
      throw new SchemaValidationError(prefillErrs.join("; "), { violations: prefillErrs });
    }
  }

  const transformer = new JsonSchemaTransformer();
  const adaptedSchema = transformer.transform(options.schema, { provider: options.provider });
  const useResponsesApi = options.useResponsesApi ?? true;
  const sanProv =
    options.provider === ProviderName.OPENAI && useResponsesApi
      ? "openai_responses"
      : options.provider === ProviderName.OPENAI
        ? "openai_compat"
        : options.provider === ProviderName.ANTHROPIC
          ? "anthropic"
          : options.provider === ProviderName.GEMINI
            ? "gemini"
            : "local";

  const sanitized = sanitizeModelParameters({
    provider: sanProv,
    model: options.model,
    maxTokens: options.maxTokens,
    temperature: options.temperature !== undefined ? options.temperature : 0.0,
    topP: options.topP ?? null,
    seed: options.seed ?? null,
    repetitionPenalty: options.repetitionPenalty ?? null,
    textVerbosity: options.textVerbosity ?? null,
    reasoningEffort: options.reasoningEffort ?? "none",
    strictStructuredOrCode: true,
  });

  const wireParams = { ...sanitized.wire_params };
  const verbosity = wireParams["text_verbosity"];
  delete wireParams["text_verbosity"];

  const payload: Record<string, unknown> = {
    model: options.model,
    ...wireParams,
  };

  if (options.provider === ProviderName.OPENAI) {
    if (useResponsesApi) {
      const textObj: Record<string, unknown> = {};
      if (verbosity !== undefined) textObj["verbosity"] = verbosity;
      if (options.grammar) {
        textObj["format"] = { type: "grammar", syntax: "lark", definition: options.grammar };
      } else {
        textObj["format"] = {
          type: "json_schema",
          name: options.schemaName,
          strict: true,
          schema: adaptedSchema,
        };
      }
      payload["text"] = textObj;
    } else if (options.grammar) {
      payload["guided_grammar"] = options.grammar;
    } else {
      payload["response_format"] = {
        type: "json_schema",
        json_schema: { name: options.schemaName, strict: true, schema: adaptedSchema },
      };
    }
  } else if (options.provider === ProviderName.ANTHROPIC) {
    payload["output_config"] = { format: { type: "json_schema", schema: adaptedSchema } };
  } else if (options.provider === ProviderName.GEMINI) {
    const genCfg: Record<string, unknown> = {};
    if ("maxOutputTokens" in payload) {
      genCfg["maxOutputTokens"] = payload["maxOutputTokens"];
      delete payload["maxOutputTokens"];
    }
    if ("temperature" in payload) {
      genCfg["temperature"] = payload["temperature"];
      delete payload["temperature"];
    }
    if ("top_p" in payload) {
      genCfg["topP"] = payload["top_p"];
      delete payload["top_p"];
    }
    genCfg["responseMimeType"] = "application/json";
    genCfg["responseSchema"] = adaptedSchema;
    payload["generationConfig"] = genCfg;
    payload["response_mime_type"] = "application/json";
    payload["response_schema"] = adaptedSchema;
  } else if (options.grammar) {
    payload["guided_grammar"] = options.grammar;
  }
  return payload;
}

export function hasUnterminatedString(text: string): boolean {
  return hasUnterminatedJsonString(text);
}

export function safeJsonParseAndRepair(
  rawText: string,
  options: {
    expectedKeys?: ReadonlySet<string> | null;
    allowSingleQuotedLiteralFallback?: boolean;
  } = {},
): [unknown, boolean, string] {
  try {
    return coreSafeJsonParseAndRepair(rawText, options);
  } catch (err) {
    if (err instanceof TruncatedStructuredOutputError) {
      throw new LengthTruncatedError(err.message, { partialText: err.partial_text });
    }
    if (err instanceof StructuredContractError) {
      throw new SchemaValidationError(err.message, { violations: err.violations });
    }
    throw err;
  }
}

export function validateTypedPayload<T extends Record<string, unknown>>(
  data: unknown,
  contract: TypedSchemaContract<T>,
): T {
  try {
    return coreValidateTypedPayload(data, contract);
  } catch (err) {
    if (err instanceof StructuredContractError) {
      throw new SchemaValidationError(err.message, { violations: err.violations });
    }
    throw err;
  }
}

export function normalizeToolArguments(
  rawArgs: unknown,
  options: { allowSingleQuotedLiteralFallback?: boolean } = {},
): Record<string, unknown> {
  try {
    return coreNormalizeToolArguments(rawArgs, options);
  } catch (err) {
    if (err instanceof TruncatedStructuredOutputError) {
      throw new LengthTruncatedError(err.message, { partialText: err.partial_text });
    }
    if (err instanceof StructuredContractError) {
      throw new SchemaValidationError(err.message, { violations: err.violations });
    }
    throw err;
  }
}

export interface StructuredCallResult<T extends Record<string, unknown>> {
  readonly parsed: T;
  readonly raw_response: RawModelResponse;
  readonly mode_used: StructuredMode;
  readonly repairs_used: number;
  readonly thinking_trace: string;
  readonly post_guard_ok: boolean;
}

export interface SelfConsistencyStructuredResult<T extends Record<string, unknown>> {
  readonly winner: T;
  readonly agreement_ratio: number;
  readonly valid_samples: number;
  readonly total_samples: number;
  readonly api_calls_used: number;
  readonly shared_prefill_used: boolean;
  readonly candidates: readonly T[];
}

export class StructuredOutputPipeline {
  private readonly gateway: ModelGatewayProtocol;
  public readonly max_repair_retries: number;
  public readonly max_length_escalations: number;

  public constructor(
    gateway: ModelGatewayProtocol,
    options: { maxRepairRetries?: number; maxLengthEscalations?: number } = {},
  ) {
    this.gateway = gateway;
    this.max_repair_retries = Math.min(Math.max(0, options.maxRepairRetries ?? 2), 2);
    this.max_length_escalations = Math.min(Math.max(0, options.maxLengthEscalations ?? 2), 2);
  }

  public async extractTyped<T extends Record<string, unknown>>(options: {
    provider: ProviderName;
    model: string;
    systemPrompt: string;
    userPrompt: string;
    contract: TypedSchemaContract<T>;
    reasoningEffort?: string;
    textVerbosity?: "low" | "medium" | "high" | null;
    repetitionPenalty?: number | null;
    serviceTier?: ServiceTier;
    maxTokens?: number;
    postGuards?: SchemaFlowPostGuards | null;
    enforceEvidenceFirst?: boolean;
    recursiveFieldOrder?: boolean;
    enforceStrictSchemaLint?: boolean;
    enforceAbstentionSchema?: boolean;
    providerOptions?: Record<string, unknown> | null;
    allowSingleQuotedLiteralFallback?: boolean | null;
    tenantId?: string;
  }): Promise<StructuredCallResult<T>> {
    if (options.repetitionPenalty != null && options.repetitionPenalty > 1.05) {
      throw new SchemaValidationError(
        `High repetition_penalty=${options.repetitionPenalty} (>1.05) is forbidden for strict structured JSON output.`,
        { violations: [`high_repetition_penalty:${options.repetitionPenalty}`] },
      );
    }
    const rawSchema = options.contract.jsonSchema;
    if (options.enforceEvidenceFirst) {
      const orderIssues = validateFieldOrdering(rawSchema, { recursive: options.recursiveFieldOrder });
      if (orderIssues.length > 0) {
        throw new SchemaValidationError(orderIssues.join("; "), { violations: orderIssues });
      }
    }

    const transformer = new JsonSchemaTransformer();
    const adapted = transformer.transform(rawSchema, { provider: options.provider });
    if (options.enforceStrictSchemaLint && options.provider !== ProviderName.GEMINI) {
      const lintIssues = lintStrictSchema(adapted);
      if (lintIssues.length > 0) {
        throw new SchemaValidationError(lintIssues.join("; "), { violations: lintIssues });
      }
    }
    if (options.enforceAbstentionSchema) {
      const absIssues = lintAbstentionCapableSchema(adapted);
      if (absIssues.length > 0) {
        throw new SchemaValidationError(absIssues.join("; "), { violations: absIssues });
      }
    }
    const effort = options.reasoningEffort ?? "none";
    const mode = negotiateStructuredMode({
      provider: options.provider,
      model: options.model,
      reasoningEnabled: effort !== "none",
    });
    const enableLiteralFallback =
      options.allowSingleQuotedLiteralFallback !== undefined &&
      options.allowSingleQuotedLiteralFallback !== null
        ? options.allowSingleQuotedLiteralFallback
        : mode === "prompted_repair";
    const safeOpts = toolFreeSettings(options.providerOptions);
    if (options.textVerbosity != null) safeOpts["text_verbosity"] = options.textVerbosity;
    if (options.repetitionPenalty != null) safeOpts["repetition_penalty"] = options.repetitionPenalty;

    const caps = resolveModelCapabilities(options.provider, options.model);
    const effTemp = caps.supports_temperature ? 0.0 : null;

    let curUserPrompt = options.userPrompt;
    let curMaxTokens = Math.max(16, options.maxTokens ?? 512);
    let repairsUsed = 0;
    let lengthEscalations = 0;
    let lastViolations: readonly string[] = [];

    for (;;) {
      const resp = await this.gateway.invoke({
        provider: options.provider,
        model: options.model,
        systemPrompt: options.systemPrompt,
        userPrompt: curUserPrompt,
        jsonSchema: adapted,
        schemaName: options.contract.name,
        strictSchema: mode === "native_strict",
        temperature: effTemp,
        maxTokens: curMaxTokens,
        reasoningEffort: mode === "no_think" ? "none" : effort,
        serviceTier: options.serviceTier ?? ServiceTier.STANDARD,
        providerOptions: safeOpts,
        toolFree: true,
        tenantId: options.tenantId,
      });

      if (
        resp.stop_reason === StopReason.REFUSAL ||
        resp.stop_reason === StopReason.CONTENT_FILTER
      ) {
        throw new ModelRefusalError(
          `Model refused structured request (${resp.stop_reason}): ${resp.text.slice(0, 200)}`,
          { refusalReason: resp.stop_reason },
        );
      }

      if (resp.stop_reason === StopReason.LENGTH) {
        if (lengthEscalations < this.max_length_escalations) {
          lengthEscalations += 1;
          curMaxTokens = Math.min(curMaxTokens * 2, 16_384);
          continue;
        }
        throw new LengthTruncatedError(
          `Structured output truncated at max_tokens=${curMaxTokens} after ${lengthEscalations} escalations.`,
          { partialText: resp.text },
        );
      }

      try {
        let rawObj: unknown;
        let thinking = "";
        if (resp.tool_arguments !== null && resp.tool_arguments !== undefined) {
          rawObj = normalizeToolArguments(resp.tool_arguments, {
            allowSingleQuotedLiteralFallback: enableLiteralFallback,
          });
        } else {
          const [obj, , think] = safeJsonParseAndRepair(resp.text, {
            allowSingleQuotedLiteralFallback: enableLiteralFallback,
          });
          rawObj = obj;
          thinking = think;
        }

        const parsed = validateTypedPayload(rawObj, options.contract);
        if (options.postGuards) {
          const pgErrs = options.postGuards.check(parsed);
          if (pgErrs.length > 0) {
            throw new SchemaValidationError(pgErrs.join("; "), { violations: pgErrs });
          }
        }
        return Object.freeze({
          parsed,
          raw_response: resp,
          mode_used: mode,
          repairs_used: repairsUsed,
          thinking_trace: thinking,
          post_guard_ok: true,
        });
      } catch (err) {
        if (err instanceof LengthTruncatedError) {
          if (lengthEscalations < this.max_length_escalations) {
            lengthEscalations += 1;
            curMaxTokens = Math.min(curMaxTokens * 2, 16_384);
            continue;
          }
          throw err;
        }
        if (err instanceof SchemaValidationError) {
          lastViolations = err.violations.length > 0 ? err.violations : [err.message];
          if (repairsUsed >= this.max_repair_retries) {
            throw new SchemaValidationError(
              `Bounded repair cap (${this.max_repair_retries}) exhausted: ${lastViolations.join("; ")}`,
              { violations: lastViolations },
            );
          }
          repairsUsed += 1;
          curUserPrompt =
            `${options.userPrompt}\n\n` +
            `[VIOLATION] ${lastViolations.join("; ")} | ` +
            `[FIX] Return a single valid JSON object strictly matching ${options.contract.name}.`;
          continue;
        }
        throw err;
      }
    }
  }

  public async extractWithGrammar(options: {
    provider: ProviderName;
    model: string;
    systemPrompt: string;
    userPrompt: string;
    grammar: string;
    grammarMode?: "lark_cfg" | "guided_grammar";
    textVerbosity?: "low" | "medium" | "high" | null;
    repetitionPenalty?: number | null;
    reasoningEffort?: string;
    serviceTier?: ServiceTier;
    maxTokens?: number;
    validator?: ((output: string) => string | null) | null;
    providerOptions?: Record<string, unknown> | null;
    tenantId?: string;
  }): Promise<readonly [string, RawModelResponse]> {
    if (!options.grammar.trim()) {
      throw new SchemaValidationError("Grammar definition must be non-empty.", {
        violations: ["empty_grammar"],
      });
    }
    if (options.repetitionPenalty != null && options.repetitionPenalty > 1.05) {
      throw new SchemaValidationError(
        `High repetition_penalty=${options.repetitionPenalty} (>1.05) is forbidden under grammar-constrained generation.`,
        { violations: [`high_repetition_penalty:${options.repetitionPenalty}`] },
      );
    }
    const safeOpts = toolFreeSettings(options.providerOptions);
    safeOpts["grammar"] = options.grammar;
    safeOpts["grammar_mode"] = options.grammarMode ?? "lark_cfg";
    if (options.textVerbosity !== undefined && options.textVerbosity !== null) {
      safeOpts["text_verbosity"] = options.textVerbosity;
    } else if (options.textVerbosity === undefined) {
      safeOpts["text_verbosity"] = "low";
    }
    if (options.repetitionPenalty != null) safeOpts["repetition_penalty"] = options.repetitionPenalty;

    const caps = resolveModelCapabilities(options.provider, options.model);
    const effTemp = caps.supports_temperature ? 0.0 : null;
    let curPrompt = options.userPrompt;
    let curMaxTokens = Math.max(16, options.maxTokens ?? 512);
    let repairsUsed = 0;
    let lengthEscalations = 0;

    for (;;) {
      const resp = await this.gateway.invoke({
        provider: options.provider,
        model: options.model,
        systemPrompt: options.systemPrompt,
        userPrompt: curPrompt,
        jsonSchema: null,
        strictSchema: false,
        temperature: effTemp,
        maxTokens: curMaxTokens,
        reasoningEffort: options.reasoningEffort ?? "none",
        serviceTier: options.serviceTier ?? ServiceTier.STANDARD,
        providerOptions: safeOpts,
        toolFree: true,
        tenantId: options.tenantId,
      });
      if (
        resp.stop_reason === StopReason.REFUSAL ||
        resp.stop_reason === StopReason.CONTENT_FILTER
      ) {
        throw new ModelRefusalError(
          `Model refused grammar request (${resp.stop_reason}): ${resp.text.slice(0, 200)}`,
          { refusalReason: resp.stop_reason },
        );
      }
      if (resp.stop_reason === StopReason.LENGTH) {
        if (lengthEscalations < this.max_length_escalations) {
          lengthEscalations += 1;
          curMaxTokens = Math.min(curMaxTokens * 2, 16_384);
          continue;
        }
        throw new LengthTruncatedError(
          `Grammar-constrained output truncated at max_tokens=${curMaxTokens}.`,
          { partialText: resp.text },
        );
      }
      const visible = stripThinkAndHarmonyChannels(resp.text).visible_text.trim();
      const err = options.validator ? options.validator(visible) : null;
      if (err === null) {
        return [visible, resp] as const;
      }
      if (repairsUsed >= this.max_repair_retries) {
        throw new SchemaValidationError(`Grammar output failed validator: ${err}`, {
          violations: [err],
        });
      }
      repairsUsed += 1;
      curPrompt = `${options.userPrompt}\n\n[VIOLATION] ${err} | [FIX] Emit strictly valid output matching the grammar.`;
    }
  }

  public async extractSelfConsistent<T extends Record<string, unknown>>(options: {
    provider: ProviderName;
    model: string;
    systemPrompt: string;
    userPrompt: string;
    contract: TypedSchemaContract<T>;
    n?: number;
    temperature?: number;
    textVerbosity?: "low" | "medium" | "high" | null;
    reasoningEffort?: string;
    serviceTier?: ServiceTier;
    maxTokens?: number;
    postGuards?: SchemaFlowPostGuards | null;
    enforceEvidenceFirst?: boolean;
    providerOptions?: Record<string, unknown> | null;
    tenantId?: string;
  }): Promise<SelfConsistencyStructuredResult<T>> {
    const n = options.n ?? 3;
    const temperature = options.temperature ?? 0.7;
    if (temperature <= 0.0) {
      throw new TerminalBusinessError(
        "Self-consistency structured voting requires temperature > 0.0 (recommended 0.6~0.8).",
        { errorCode: "ZERO_TEMP_VOTING_FORBIDDEN" },
      );
    }
    if (n < 2 || n > 16) {
      throw new TerminalBusinessError(
        `Self-consistency voting requires 2 <= n <= 16 (got ${n}).`,
        { errorCode: "INVALID_VOTE_N" },
      );
    }
    const rawSchema = options.contract.jsonSchema;
    if (options.enforceEvidenceFirst) {
      const orderIssues = validateFieldOrdering(rawSchema);
      if (orderIssues.length > 0) {
        throw new SchemaValidationError(orderIssues.join("; "), { violations: orderIssues });
      }
    }
    const adapted = new JsonSchemaTransformer().transform(rawSchema, { provider: options.provider });
    const effort = options.reasoningEffort ?? "none";
    const mode = negotiateStructuredMode({
      provider: options.provider,
      model: options.model,
      reasoningEnabled: effort !== "none",
    });
    const safeOpts = toolFreeSettings(options.providerOptions);
    safeOpts["n"] = n;
    safeOpts["text_verbosity"] = options.textVerbosity !== undefined ? options.textVerbosity : "low";

    const firstResp = await this.gateway.invoke({
      provider: options.provider,
      model: options.model,
      systemPrompt: options.systemPrompt,
      userPrompt: options.userPrompt,
      jsonSchema: adapted,
      schemaName: options.contract.name,
      strictSchema: mode === "native_strict",
      temperature,
      maxTokens: Math.max(16, options.maxTokens ?? 512),
      reasoningEffort: mode === "no_think" ? "none" : effort,
      serviceTier: options.serviceTier ?? ServiceTier.STANDARD,
      providerOptions: safeOpts,
      toolFree: true,
      tenantId: options.tenantId,
    });
    if (
      firstResp.stop_reason === StopReason.REFUSAL ||
      firstResp.stop_reason === StopReason.CONTENT_FILTER
    ) {
      throw new ModelRefusalError(
        `Model refused self-consistency request (${firstResp.stop_reason}).`,
        { refusalReason: firstResp.stop_reason },
      );
    }

    let rawTexts: string[];
    let apiCallsUsed = 1;
    let sharedPrefillUsed = false;
    const cands = firstResp.candidate_texts ?? [];
    if (cands.length >= 2) {
      rawTexts = cands.slice(0, n);
      sharedPrefillUsed = true;
    } else {
      rawTexts = [firstResp.text];
      const singleOpts = { ...safeOpts };
      delete singleOpts["n"];
      const extras = await Promise.all(
        Array.from({ length: n - 1 }, () =>
          this.gateway.invoke({
            provider: options.provider,
            model: options.model,
            systemPrompt: options.systemPrompt,
            userPrompt: options.userPrompt,
            jsonSchema: adapted,
            schemaName: options.contract.name,
            strictSchema: mode === "native_strict",
            temperature,
            maxTokens: Math.max(16, options.maxTokens ?? 512),
            reasoningEffort: mode === "no_think" ? "none" : effort,
            serviceTier: options.serviceTier ?? ServiceTier.STANDARD,
            providerOptions: singleOpts,
            toolFree: true,
            tenantId: options.tenantId,
          }),
        ),
      );
      apiCallsUsed += extras.length;
      for (const ex of extras) {
        if (
          ex.stop_reason !== StopReason.REFUSAL &&
          ex.stop_reason !== StopReason.CONTENT_FILTER &&
          ex.stop_reason !== StopReason.LENGTH
        ) {
          rawTexts.push(ex.text);
        }
      }
    }

    const parsedModels: T[] = [];
    const canonicalMap = new Map<string, T>();
    const counts = new Map<string, number>();
    for (const rawTxt of rawTexts) {
      try {
        const [obj] = safeJsonParseAndRepair(rawTxt, {
          allowSingleQuotedLiteralFallback: mode === "prompted_repair",
        });
        const modelObj = validateTypedPayload(obj, options.contract);
        if (options.postGuards && options.postGuards.check(modelObj).length > 0) {
          continue;
        }
        const sortedKeys = Object.keys(modelObj).sort();
        const canon = JSON.stringify(modelObj, sortedKeys);
        parsedModels.push(modelObj);
        if (!canonicalMap.has(canon)) canonicalMap.set(canon, modelObj);
        counts.set(canon, (counts.get(canon) ?? 0) + 1);
      } catch {
        continue;
      }
    }
    if (parsedModels.length === 0) {
      throw new SchemaValidationError(
        `All ${rawTexts.length} self-consistency samples failed schema/post-guard validation.`,
        { violations: ["all_samples_invalid"] },
      );
    }
    let winCanon = "";
    let winCount = -1;
    for (const [k, cnt] of counts.entries()) {
      if (cnt > winCount) {
        winCount = cnt;
        winCanon = k;
      }
    }
    return Object.freeze({
      winner: canonicalMap.get(winCanon)!,
      agreement_ratio: Number((winCount / parsedModels.length).toFixed(4)),
      valid_samples: parsedModels.length,
      total_samples: rawTexts.length,
      api_calls_used: apiCallsUsed,
      shared_prefill_used: sharedPrefillUsed,
      candidates: Object.freeze(parsedModels),
    });
  }
}

export async function* parseJsonlStream<T extends Record<string, unknown>>(
  lines: AsyncIterable<string>,
  contract: TypedSchemaContract<T>,
): AsyncGenerator<[number, T | null, string | null]> {
  let lineNo = 0;
  for await (const rawLine of lines) {
    lineNo += 1;
    const stripped = rawLine.trim();
    if (!stripped) {
      continue;
    }
    try {
      const [obj] = safeJsonParseAndRepair(stripped);
      const parsed = validateTypedPayload(obj, contract);
      yield [lineNo, parsed, null];
    } catch (err) {
      yield [lineNo, null, err instanceof Error ? err.message : String(err)];
    }
  }
}

export function isFiniteScore(value: unknown): boolean {
  return typeof value === "number" && Number.isFinite(value);
}
