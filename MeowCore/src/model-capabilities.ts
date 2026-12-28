/**
 * Declarative Cross-Vendor Model Capabilities Matrix (Single Source of Truth).
 *
 * 1:1 mirror of `MeowAI-python/MeowCore/src/meowcore/model_capabilities.py`.
 */

export type ModelSlotKind = "llm" | "embedding" | "rerank" | "stt" | "tts";

export type ReasoningPassbackMode =
  | "none"
  | "anthropic_thinking_signature"
  | "openai_encrypted_content"
  | "gemini_thought_signature"
  | "reasoning_content";

export type MaxTokensWireKey =
  | "max_tokens"
  | "max_completion_tokens"
  | "max_output_tokens"
  | "maxOutputTokens";

export interface ModelCapabilities {
  readonly model_pattern: string;
  readonly provider_family: string;
  readonly slot: ModelSlotKind;
  readonly is_reasoning_model: boolean;
  readonly supports_temperature: boolean;
  readonly supports_top_p: boolean;
  readonly supports_seed: boolean;
  readonly supports_text_verbosity: boolean;
  readonly supports_reasoning_effort: boolean;
  readonly supports_repetition_penalty: boolean;
  readonly reasoning_passback_mode: ReasoningPassbackMode;
  readonly strips_inline_think_tags: boolean;
  readonly supports_strict_json_schema: boolean;
  readonly supports_lark_cfg: boolean;
  readonly supports_tool_calling: boolean;
  readonly supports_parallel_tool_calls: boolean;
  readonly supports_prompt_cache: boolean;
  readonly min_reasoning_max_tokens: number;
  readonly max_tokens_wire_key: MaxTokensWireKey;
}

export type ModelCapabilitiesInput = {
  model_pattern: string;
  provider_family?: string;
  slot?: ModelSlotKind;
  is_reasoning_model?: boolean;
  supports_temperature?: boolean;
  supports_top_p?: boolean;
  supports_seed?: boolean;
  supports_text_verbosity?: boolean;
  supports_reasoning_effort?: boolean;
  supports_repetition_penalty?: boolean;
  reasoning_passback_mode?: ReasoningPassbackMode;
  strips_inline_think_tags?: boolean;
  supports_strict_json_schema?: boolean;
  supports_lark_cfg?: boolean;
  supports_tool_calling?: boolean;
  supports_parallel_tool_calls?: boolean;
  supports_prompt_cache?: boolean;
  min_reasoning_max_tokens?: number;
  max_tokens_wire_key?: MaxTokensWireKey;
};

export function createModelCapabilities(input: ModelCapabilitiesInput): ModelCapabilities {
  return Object.freeze({
    model_pattern: input.model_pattern,
    provider_family: input.provider_family ?? "generic",
    slot: input.slot ?? "llm",
    is_reasoning_model: input.is_reasoning_model ?? false,
    supports_temperature: input.supports_temperature ?? true,
    supports_top_p: input.supports_top_p ?? true,
    supports_seed: input.supports_seed ?? false,
    supports_text_verbosity: input.supports_text_verbosity ?? false,
    supports_reasoning_effort: input.supports_reasoning_effort ?? false,
    supports_repetition_penalty: input.supports_repetition_penalty ?? false,
    reasoning_passback_mode: input.reasoning_passback_mode ?? "none",
    strips_inline_think_tags: input.strips_inline_think_tags ?? false,
    supports_strict_json_schema: input.supports_strict_json_schema ?? true,
    supports_lark_cfg: input.supports_lark_cfg ?? false,
    supports_tool_calling: input.supports_tool_calling ?? true,
    supports_parallel_tool_calls: input.supports_parallel_tool_calls ?? true,
    supports_prompt_cache: input.supports_prompt_cache ?? true,
    min_reasoning_max_tokens: input.min_reasoning_max_tokens ?? 0,
    max_tokens_wire_key: input.max_tokens_wire_key ?? "max_tokens",
  });
}

function normalizeModelId(model: string): string {
  return model.trim().toLowerCase();
}

function normalizeProvider(provider: string): string {
  return provider.trim().toLowerCase();
}

function wildcardToRegExp(pattern: string): RegExp {
  const escaped = pattern.replace(/[.+^${}()|[\]\\]/g, "\\$&");
  const regexStr = `^${escaped.replace(/\*/g, ".*").replace(/\?/g, ".")}$`;
  return new RegExp(regexStr);
}

function matchesModelPattern(normModel: string, pattern: string): boolean {
  const p = pattern.trim().toLowerCase();
  if (!p) return false;
  if (p === "*") return true;
  const slashIdx = normModel.lastIndexOf("/");
  const bareModel = slashIdx >= 0 ? normModel.slice(slashIdx + 1) : normModel;
  if (p.includes("*") || p.includes("?")) {
    const re = wildcardToRegExp(p);
    return re.test(normModel) || re.test(bareModel);
  }
  return normModel === p || bareModel === p;
}

function applyProviderWireProfile(caps: ModelCapabilities, provider: string): ModelCapabilities {
  const prov = normalizeProvider(provider);
  if (caps.slot !== "llm") return caps;

  let wireKey: MaxTokensWireKey = caps.max_tokens_wire_key;
  let supportsSeed = caps.supports_seed;
  let supportsRepPen = caps.supports_repetition_penalty;
  let supportsVerbosity = caps.supports_text_verbosity;
  let supportsEffort = caps.supports_reasoning_effort;
  let passback: ReasoningPassbackMode = caps.reasoning_passback_mode;
  let supportsLark = caps.supports_lark_cfg;

  if (prov === "openai_responses") {
    wireKey = "max_output_tokens";
    supportsSeed = false;
    supportsRepPen = false;
    supportsVerbosity = true;
    supportsEffort = true;
    if (caps.is_reasoning_model) {
      passback = "openai_encrypted_content";
      supportsLark = true;
    }
  } else if (prov === "openai" || prov === "openai_compat") {
    wireKey = caps.is_reasoning_model ? "max_completion_tokens" : "max_tokens";
    supportsSeed = !caps.is_reasoning_model;
    supportsRepPen = prov === "openai_compat";
    supportsEffort = true;
    if (caps.is_reasoning_model && passback === "none") {
      passback = "reasoning_content";
    }
  } else if (prov === "local") {
    wireKey = "max_tokens";
    supportsSeed = false;
    supportsRepPen = true;
    supportsLark = true;
  } else if (prov === "anthropic" || prov === "claude") {
    wireKey = "max_tokens";
    supportsSeed = false;
    supportsRepPen = false;
    supportsVerbosity = false;
    supportsEffort = false;
    passback = "anthropic_thinking_signature";
    supportsLark = false;
  } else if (prov === "gemini" || prov === "google") {
    wireKey = "maxOutputTokens";
    supportsSeed = false;
    supportsRepPen = false;
    supportsVerbosity = false;
    supportsEffort = false;
    passback = "gemini_thought_signature";
    supportsLark = false;
  }

  return Object.freeze({
    ...caps,
    max_tokens_wire_key: wireKey,
    supports_seed: supportsSeed,
    supports_repetition_penalty: supportsRepPen,
    supports_text_verbosity: supportsVerbosity,
    supports_reasoning_effort: supportsEffort,
    reasoning_passback_mode: passback,
    supports_lark_cfg: supportsLark,
  });
}

const BUILTIN_CAPABILITY_RULES: readonly ModelCapabilities[] = [
  createModelCapabilities({
    model_pattern: "gpt-4o-mini-tts*",
    provider_family: "openai",
    slot: "tts",
    supports_strict_json_schema: false,
    supports_tool_calling: false,
    supports_parallel_tool_calls: false,
    supports_prompt_cache: false,
  }),
  createModelCapabilities({
    model_pattern: "tts-*",
    provider_family: "openai",
    slot: "tts",
    supports_strict_json_schema: false,
    supports_tool_calling: false,
    supports_parallel_tool_calls: false,
    supports_prompt_cache: false,
  }),
  createModelCapabilities({
    model_pattern: "*tts*",
    provider_family: "generic",
    slot: "tts",
    supports_strict_json_schema: false,
    supports_tool_calling: false,
    supports_parallel_tool_calls: false,
    supports_prompt_cache: false,
  }),
  createModelCapabilities({
    model_pattern: "gpt-4o*transcribe*",
    provider_family: "openai",
    slot: "stt",
    supports_strict_json_schema: false,
    supports_tool_calling: false,
    supports_parallel_tool_calls: false,
    supports_prompt_cache: false,
  }),
  createModelCapabilities({
    model_pattern: "whisper*",
    provider_family: "openai",
    slot: "stt",
    supports_strict_json_schema: false,
    supports_tool_calling: false,
    supports_parallel_tool_calls: false,
    supports_prompt_cache: false,
  }),
  createModelCapabilities({
    model_pattern: "*stt*",
    provider_family: "generic",
    slot: "stt",
    supports_strict_json_schema: false,
    supports_tool_calling: false,
    supports_parallel_tool_calls: false,
    supports_prompt_cache: false,
  }),
  createModelCapabilities({
    model_pattern: "*rerank*",
    provider_family: "generic",
    slot: "rerank",
    supports_strict_json_schema: false,
    supports_tool_calling: false,
    supports_parallel_tool_calls: false,
    supports_prompt_cache: false,
  }),
  createModelCapabilities({
    model_pattern: "text-embedding*",
    provider_family: "openai",
    slot: "embedding",
    supports_strict_json_schema: false,
    supports_tool_calling: false,
    supports_parallel_tool_calls: false,
    supports_prompt_cache: false,
  }),
  createModelCapabilities({
    model_pattern: "*embed*",
    provider_family: "generic",
    slot: "embedding",
    supports_strict_json_schema: false,
    supports_tool_calling: false,
    supports_parallel_tool_calls: false,
    supports_prompt_cache: false,
  }),
  createModelCapabilities({
    model_pattern: "o1*",
    provider_family: "openai",
    slot: "llm",
    is_reasoning_model: true,
    supports_temperature: false,
    supports_top_p: false,
    supports_seed: false,
    supports_text_verbosity: false,
    supports_reasoning_effort: true,
    reasoning_passback_mode: "openai_encrypted_content",
    min_reasoning_max_tokens: 4096,
    max_tokens_wire_key: "max_completion_tokens",
  }),
  createModelCapabilities({
    model_pattern: "o3*",
    provider_family: "openai",
    slot: "llm",
    is_reasoning_model: true,
    supports_temperature: false,
    supports_top_p: false,
    supports_seed: false,
    supports_text_verbosity: false,
    supports_reasoning_effort: true,
    reasoning_passback_mode: "openai_encrypted_content",
    min_reasoning_max_tokens: 4096,
    max_tokens_wire_key: "max_completion_tokens",
  }),
  createModelCapabilities({
    model_pattern: "o4*",
    provider_family: "openai",
    slot: "llm",
    is_reasoning_model: true,
    supports_temperature: false,
    supports_top_p: false,
    supports_seed: false,
    supports_text_verbosity: false,
    supports_reasoning_effort: true,
    reasoning_passback_mode: "openai_encrypted_content",
    min_reasoning_max_tokens: 4096,
    max_tokens_wire_key: "max_completion_tokens",
  }),
  createModelCapabilities({
    model_pattern: "gpt-5*",
    provider_family: "openai",
    slot: "llm",
    is_reasoning_model: true,
    supports_temperature: false,
    supports_top_p: true,
    supports_seed: false,
    supports_text_verbosity: true,
    supports_reasoning_effort: true,
    reasoning_passback_mode: "openai_encrypted_content",
    supports_lark_cfg: true,
    min_reasoning_max_tokens: 4096,
    max_tokens_wire_key: "max_completion_tokens",
  }),
  createModelCapabilities({
    model_pattern: "gpt-4*",
    provider_family: "openai",
    slot: "llm",
    supports_temperature: true,
    supports_top_p: true,
    supports_seed: true,
    max_tokens_wire_key: "max_tokens",
  }),
  createModelCapabilities({
    model_pattern: "claude*",
    provider_family: "anthropic",
    slot: "llm",
    supports_temperature: true,
    supports_top_p: true,
    supports_seed: false,
    reasoning_passback_mode: "anthropic_thinking_signature",
    max_tokens_wire_key: "max_tokens",
  }),
  createModelCapabilities({
    model_pattern: "gemini*",
    provider_family: "gemini",
    slot: "llm",
    supports_temperature: true,
    supports_top_p: true,
    supports_seed: false,
    reasoning_passback_mode: "gemini_thought_signature",
    max_tokens_wire_key: "maxOutputTokens",
  }),
  createModelCapabilities({
    model_pattern: "deepseek-r1*",
    provider_family: "deepseek",
    slot: "llm",
    supports_repetition_penalty: true,
    reasoning_passback_mode: "reasoning_content",
    strips_inline_think_tags: true,
    supports_lark_cfg: true,
  }),
  createModelCapabilities({
    model_pattern: "deepseek-reasoner*",
    provider_family: "deepseek",
    slot: "llm",
    supports_repetition_penalty: true,
    reasoning_passback_mode: "reasoning_content",
    strips_inline_think_tags: true,
  }),
  createModelCapabilities({
    model_pattern: "qwq*",
    provider_family: "qwen",
    slot: "llm",
    supports_repetition_penalty: true,
    reasoning_passback_mode: "reasoning_content",
    strips_inline_think_tags: true,
    supports_lark_cfg: true,
  }),
  createModelCapabilities({
    model_pattern: "gpt-oss*",
    provider_family: "openai_compat",
    slot: "llm",
    supports_repetition_penalty: true,
    reasoning_passback_mode: "reasoning_content",
    strips_inline_think_tags: true,
    supports_lark_cfg: true,
  }),
];

export class ModelCapabilityRegistry {
  private readonly exact = new Map<string, ModelCapabilities>();
  private readonly customRules: ModelCapabilities[] = [];
  private readonly builtinRules: readonly ModelCapabilities[];

  public constructor(options: { includeDefaults?: boolean } = {}) {
    this.builtinRules = options.includeDefaults === false ? [] : BUILTIN_CAPABILITY_RULES;
  }

  public register(capabilities: ModelCapabilitiesInput | ModelCapabilities): void {
    const normalized = createModelCapabilities(capabilities);
    const pat = normalizeModelId(normalized.model_pattern);
    if (!pat) {
      throw new Error("ModelCapabilities.model_pattern must be non-empty");
    }
    if (!pat.includes("*") && !pat.includes("?")) {
      this.exact.set(pat, normalized);
    } else {
      this.customRules.unshift(normalized);
    }
  }

  public resolve(provider: string, model: string): ModelCapabilities {
    const normModel = normalizeModelId(model);
    let base: ModelCapabilities | undefined = this.exact.get(normModel);
    if (!base) {
      for (const rule of this.customRules) {
        if (matchesModelPattern(normModel, rule.model_pattern)) {
          base = rule;
          break;
        }
      }
    }
    if (!base) {
      for (const rule of this.builtinRules) {
        if (matchesModelPattern(normModel, rule.model_pattern)) {
          base = rule;
          break;
        }
      }
    }
    if (!base) {
      base = createModelCapabilities({
        model_pattern: model || "*",
        provider_family: normalizeProvider(provider) || "generic",
      });
    }
    return applyProviderWireProfile(base, provider);
  }
}

export const DEFAULT_MODEL_CAPABILITY_REGISTRY = new ModelCapabilityRegistry({ includeDefaults: true });

export function resolveModelCapabilities(
  provider: string,
  model: string,
  registry?: ModelCapabilityRegistry,
): ModelCapabilities {
  return (registry ?? DEFAULT_MODEL_CAPABILITY_REGISTRY).resolve(provider, model);
}
