/**
 * MeowRAG ServiceSettings inheriting MeowCore fail-closed MeowBaseSettings.
 */

import {
  MeowBaseSettings,
  loadPrefixedBaseSettingsEnv,
  parseEnvBool,
  parseEnvIntStrict,
  type MeowBaseSettingsInput,
} from "@meowai/core";

export type ChunkStrategyKind = "recursive" | "parent_child" | "sentence_window" | "semantic";
export type EmbeddingTaskTypeMode = "prefix" | "gemini_task_type" | "input_type";
export type PostRetrievalRefinementMode = "mmr" | "rse";
export type SynthesisModeKind = "stuff" | "refine" | "compact" | "tree_summarize" | "auto";

const VALID_CHUNK_STRATEGIES = new Set<ChunkStrategyKind>([
  "recursive",
  "parent_child",
  "sentence_window",
  "semantic",
]);
const VALID_REFINEMENT_MODES = new Set<PostRetrievalRefinementMode>(["mmr", "rse"]);
const VALID_SYNTHESIS_MODES = new Set<SynthesisModeKind>([
  "stuff",
  "refine",
  "compact",
  "tree_summarize",
  "auto",
]);
const VALID_TASK_TYPE_MODES = new Set<EmbeddingTaskTypeMode>([
  "prefix",
  "gemini_task_type",
  "input_type",
]);

function clampFiniteInt(
  value: number | undefined,
  defaultVal: number,
  min: number,
  max: number,
  fieldName: string,
): number {
  const resolved = value === undefined ? defaultVal : value;
  if (typeof resolved !== "number" || !Number.isFinite(resolved)) {
    throw new RangeError(`RAGSettings.${fieldName} must be a finite number, got ${String(resolved)}`);
  }
  return Math.max(min, Math.min(max, Math.trunc(resolved)));
}

function clampFiniteFloat(
  value: number | undefined,
  defaultVal: number,
  min: number,
  max: number,
  fieldName: string,
): number {
  const resolved = value === undefined ? defaultVal : value;
  if (typeof resolved !== "number" || !Number.isFinite(resolved)) {
    throw new RangeError(`RAGSettings.${fieldName} must be a finite number, got ${String(resolved)}`);
  }
  return Math.max(min, Math.min(max, resolved));
}

function assertEnumMember<T extends string>(
  value: T | undefined,
  defaultVal: T,
  allowed: ReadonlySet<T>,
  fieldName: string,
): T {
  const resolved = value === undefined ? defaultVal : value;
  if (!allowed.has(resolved)) {
    throw new RangeError(
      `Invalid RAGSettings.${fieldName}: ${JSON.stringify(resolved)}. Allowed: ${[...allowed].join(", ")}`,
    );
  }
  return resolved;
}

function parseEnvFloatStrict(raw: string, fieldName: string): number {
  const trimmed = raw.trim();
  if (!trimmed || !/^[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?$/.test(trimmed)) {
    throw new RangeError(`INVALID_ENV_FLOAT:${fieldName}=${JSON.stringify(raw)}`);
  }
  const parsed = Number.parseFloat(trimmed);
  if (!Number.isFinite(parsed)) {
    throw new RangeError(`INVALID_ENV_FLOAT:${fieldName}=${JSON.stringify(raw)}`);
  }
  return parsed;
}

function readOptionalEnvString(env: NodeJS.ProcessEnv, ...keys: string[]): string | null {
  for (const key of keys) {
    const val = env[key];
    if (val !== undefined && val.trim() !== "") {
      return val.trim();
    }
  }
  return null;
}

export interface RAGSettingsInput extends MeowBaseSettingsInput {
  host?: string;
  port?: number;
  chunk_max_tokens?: number;
  chunk_overlap_tokens?: number;
  chunk_strategy?: ChunkStrategyKind;
  split_on_page_boundary?: boolean;
  faq_cache_threshold?: number;
  faq_cache_ttl_seconds?: number;
  enable_self_query?: boolean;
  enable_hyde?: boolean;
  rerank_candidate_pool?: number;
  post_retrieval_refinement?: PostRetrievalRefinementMode;
  enable_pre_rerank_dedup?: boolean;
  enable_contextual_compression?: boolean;
  compression_trigger_tokens?: number;
  max_chunks_per_doc?: number | null;
  enable_pre_llm_refusal_gate?: boolean;
  enable_nli_faithfulness_gate?: boolean;
  synthesis_mode?: SynthesisModeKind;
  strict_xml_fence_all_tools?: boolean;
  allowed_egress_domains?: string;
  embedding_dimension?: number;
  embedding_query_instruction?: string;
  embedding_document_instruction?: string;
  embedding_task_type_mode?: EmbeddingTaskTypeMode;
  spill_dir?: string | null;
  state_dir?: string | null;
  sqlite_path?: string | null;
  database_url?: string | null;
  redis_url?: string | null;
  meowwiki_url?: string | null;
  meowontology_url?: string | null;
  enable_tc_rag_stack?: boolean;
  enable_atomic_apis?: boolean;
}

export class RAGSettings extends MeowBaseSettings {
  public readonly host: string;
  public readonly port: number;
  public readonly chunk_max_tokens: number;
  public readonly chunk_overlap_tokens: number;
  public readonly chunk_strategy: ChunkStrategyKind;
  public readonly split_on_page_boundary: boolean;
  public readonly faq_cache_threshold: number;
  public readonly faq_cache_ttl_seconds: number;
  public readonly enable_self_query: boolean;
  public readonly enable_hyde: boolean;
  public readonly rerank_candidate_pool: number;
  public readonly post_retrieval_refinement: PostRetrievalRefinementMode;
  public readonly enable_pre_rerank_dedup: boolean;
  public readonly enable_contextual_compression: boolean;
  public readonly compression_trigger_tokens: number;
  public readonly max_chunks_per_doc: number | null;
  public readonly enable_pre_llm_refusal_gate: boolean;
  public readonly enable_nli_faithfulness_gate: boolean;
  public readonly synthesis_mode: SynthesisModeKind;
  public readonly strict_xml_fence_all_tools: boolean;
  public readonly allowed_egress_domains: string;
  public readonly embedding_dimension: number;
  public readonly embedding_query_instruction: string;
  public readonly embedding_document_instruction: string;
  public readonly embedding_task_type_mode: EmbeddingTaskTypeMode;
  public readonly spill_dir: string | null;
  public readonly state_dir: string | null;
  public readonly sqlite_path: string | null;
  public readonly database_url: string | null;
  public readonly redis_url: string | null;
  public readonly meowwiki_url: string | null;
  public readonly meowontology_url: string | null;
  public readonly enable_tc_rag_stack: boolean;
  public readonly enable_atomic_apis: boolean;

  public constructor(input: RAGSettingsInput = {}) {
    super({
      ...input,
      service_name: input.service_name ?? "meowrag",
    });
    this.host = input.host ?? "127.0.0.1";
    const resolvedPort = input.port ?? 8000;
    if (
      typeof resolvedPort !== "number" ||
      !Number.isSafeInteger(resolvedPort) ||
      resolvedPort < 0 ||
      resolvedPort > 65535
    ) {
      throw new RangeError(`RAGSettings.port must be an integer in 0..65535, got ${String(resolvedPort)}`);
    }
    this.port = resolvedPort;
    this.chunk_max_tokens = clampFiniteInt(input.chunk_max_tokens, 512, 64, 4096, "chunk_max_tokens");
    this.chunk_overlap_tokens = clampFiniteInt(
      input.chunk_overlap_tokens,
      64,
      0,
      512,
      "chunk_overlap_tokens",
    );
    this.chunk_strategy = assertEnumMember(
      input.chunk_strategy,
      "recursive",
      VALID_CHUNK_STRATEGIES,
      "chunk_strategy",
    );
    this.split_on_page_boundary = input.split_on_page_boundary ?? true;
    this.faq_cache_threshold = clampFiniteFloat(
      input.faq_cache_threshold,
      0.93,
      0.5,
      1.0,
      "faq_cache_threshold",
    );
    this.faq_cache_ttl_seconds = clampFiniteInt(
      input.faq_cache_ttl_seconds,
      3600,
      10,
      86400,
      "faq_cache_ttl_seconds",
    );
    this.enable_self_query = input.enable_self_query ?? false;
    this.enable_hyde = input.enable_hyde ?? false;
    this.rerank_candidate_pool = clampFiniteInt(
      input.rerank_candidate_pool,
      18,
      4,
      100,
      "rerank_candidate_pool",
    );
    this.post_retrieval_refinement = assertEnumMember(
      input.post_retrieval_refinement,
      "mmr",
      VALID_REFINEMENT_MODES,
      "post_retrieval_refinement",
    );
    this.enable_pre_rerank_dedup = input.enable_pre_rerank_dedup ?? true;
    this.enable_contextual_compression = input.enable_contextual_compression ?? false;
    this.compression_trigger_tokens = clampFiniteInt(
      input.compression_trigger_tokens,
      6000,
      200,
      64000,
      "compression_trigger_tokens",
    );
    this.max_chunks_per_doc =
      input.max_chunks_per_doc != null
        ? clampFiniteInt(input.max_chunks_per_doc, 1, 1, 20, "max_chunks_per_doc")
        : null;
    this.enable_pre_llm_refusal_gate = input.enable_pre_llm_refusal_gate ?? false;
    this.enable_nli_faithfulness_gate = input.enable_nli_faithfulness_gate ?? true;
    this.synthesis_mode = assertEnumMember(
      input.synthesis_mode,
      "stuff",
      VALID_SYNTHESIS_MODES,
      "synthesis_mode",
    );
    this.strict_xml_fence_all_tools = input.strict_xml_fence_all_tools ?? false;
    this.allowed_egress_domains = input.allowed_egress_domains ?? "";
    this.embedding_dimension = clampFiniteInt(
      input.embedding_dimension,
      1536,
      8,
      16000,
      "embedding_dimension",
    );
    this.embedding_query_instruction = input.embedding_query_instruction ?? "";
    this.embedding_document_instruction = input.embedding_document_instruction ?? "";
    this.embedding_task_type_mode = assertEnumMember(
      input.embedding_task_type_mode,
      "prefix",
      VALID_TASK_TYPE_MODES,
      "embedding_task_type_mode",
    );
    this.spill_dir = input.spill_dir ?? null;
    this.state_dir = input.state_dir ?? null;
    this.sqlite_path = input.sqlite_path ?? null;
    this.database_url = input.database_url ?? null;
    this.redis_url = input.redis_url ?? null;
    this.meowwiki_url = input.meowwiki_url ?? null;
    this.meowontology_url = input.meowontology_url ?? null;
    this.enable_tc_rag_stack = input.enable_tc_rag_stack ?? false;
    this.enable_atomic_apis = input.enable_atomic_apis ?? true;
  }

  public withUpdates(updates: Partial<RAGSettingsInput>): RAGSettings {
    return new RAGSettings({
      service_name: updates.service_name ?? this.service_name,
      environment: updates.environment ?? this.environment,
      telemetry_privacy_mode: updates.telemetry_privacy_mode ?? this.telemetry_privacy_mode,
      inner_llm_max_retries: updates.inner_llm_max_retries ?? this.inner_llm_max_retries,
      cors_allowed_origins: updates.cors_allowed_origins ?? this.cors_allowed_origins,
      cors_allow_credentials: updates.cors_allow_credentials ?? this.cors_allow_credentials,
      hmac_secret: updates.hmac_secret ?? this.hmac_secret,
      zdr_enforced: updates.zdr_enforced ?? this.zdr_enforced,
      inference_geo: updates.inference_geo ?? this.inference_geo,
      host: updates.host ?? this.host,
      port: updates.port ?? this.port,
      chunk_max_tokens: updates.chunk_max_tokens ?? this.chunk_max_tokens,
      chunk_overlap_tokens: updates.chunk_overlap_tokens ?? this.chunk_overlap_tokens,
      chunk_strategy: updates.chunk_strategy ?? this.chunk_strategy,
      split_on_page_boundary: updates.split_on_page_boundary ?? this.split_on_page_boundary,
      faq_cache_threshold: updates.faq_cache_threshold ?? this.faq_cache_threshold,
      faq_cache_ttl_seconds: updates.faq_cache_ttl_seconds ?? this.faq_cache_ttl_seconds,
      enable_self_query: updates.enable_self_query ?? this.enable_self_query,
      enable_hyde: updates.enable_hyde ?? this.enable_hyde,
      rerank_candidate_pool: updates.rerank_candidate_pool ?? this.rerank_candidate_pool,
      post_retrieval_refinement:
        updates.post_retrieval_refinement ?? this.post_retrieval_refinement,
      enable_pre_rerank_dedup: updates.enable_pre_rerank_dedup ?? this.enable_pre_rerank_dedup,
      enable_contextual_compression:
        updates.enable_contextual_compression ?? this.enable_contextual_compression,
      compression_trigger_tokens:
        updates.compression_trigger_tokens ?? this.compression_trigger_tokens,
      max_chunks_per_doc:
        updates.max_chunks_per_doc !== undefined
          ? updates.max_chunks_per_doc
          : this.max_chunks_per_doc,
      enable_pre_llm_refusal_gate:
        updates.enable_pre_llm_refusal_gate ?? this.enable_pre_llm_refusal_gate,
      enable_nli_faithfulness_gate:
        updates.enable_nli_faithfulness_gate ?? this.enable_nli_faithfulness_gate,
      synthesis_mode: updates.synthesis_mode ?? this.synthesis_mode,
      strict_xml_fence_all_tools:
        updates.strict_xml_fence_all_tools ?? this.strict_xml_fence_all_tools,
      allowed_egress_domains: updates.allowed_egress_domains ?? this.allowed_egress_domains,
      embedding_dimension: updates.embedding_dimension ?? this.embedding_dimension,
      embedding_query_instruction:
        updates.embedding_query_instruction ?? this.embedding_query_instruction,
      embedding_document_instruction:
        updates.embedding_document_instruction ?? this.embedding_document_instruction,
      embedding_task_type_mode: updates.embedding_task_type_mode ?? this.embedding_task_type_mode,
      spill_dir: updates.spill_dir !== undefined ? updates.spill_dir : this.spill_dir,
      state_dir: updates.state_dir !== undefined ? updates.state_dir : this.state_dir,
      sqlite_path: updates.sqlite_path !== undefined ? updates.sqlite_path : this.sqlite_path,
      database_url: updates.database_url !== undefined ? updates.database_url : this.database_url,
      redis_url: updates.redis_url !== undefined ? updates.redis_url : this.redis_url,
      meowwiki_url: updates.meowwiki_url !== undefined ? updates.meowwiki_url : this.meowwiki_url,
      meowontology_url:
        updates.meowontology_url !== undefined ? updates.meowontology_url : this.meowontology_url,
      enable_tc_rag_stack: updates.enable_tc_rag_stack ?? this.enable_tc_rag_stack,
      enable_atomic_apis: updates.enable_atomic_apis ?? this.enable_atomic_apis,
    });
  }

  public static override fromEnv(env: NodeJS.ProcessEnv = process.env): RAGSettings {
    const baseInput = loadPrefixedBaseSettingsEnv("MEOWRAG_", env, { fallbackToMeow: true });
    const optInt = (key: string): number | undefined => {
      const raw = env[key];
      return raw !== undefined && raw.trim() !== "" ? parseEnvIntStrict(raw, key) : undefined;
    };
    const optBool = (key: string): boolean | undefined => {
      const raw = env[key];
      return raw !== undefined && raw.trim() !== "" ? parseEnvBool(raw, key) : undefined;
    };
    const optFloat = (key: string): number | undefined => {
      const raw = env[key];
      return raw !== undefined && raw.trim() !== "" ? parseEnvFloatStrict(raw, key) : undefined;
    };

    const portRaw = env["MEOWRAG_PORT"];
    const port =
      portRaw !== undefined && portRaw.trim() !== ""
        ? parseEnvIntStrict(portRaw, "MEOWRAG_PORT")
        : 8000;
    if (port < 0 || port > 65535) {
      throw new Error(`INVALID_ENV_PORT:MEOWRAG_PORT=${portRaw}`);
    }

    const embDimRaw =
      env["MEOWRAG_EMBEDDING_DIMENSION"] ?? env["MEOW_LLM_EMBEDDING_DIMENSION"];
    const embDimKey =
      env["MEOWRAG_EMBEDDING_DIMENSION"] !== undefined
        ? "MEOWRAG_EMBEDDING_DIMENSION"
        : "MEOW_LLM_EMBEDDING_DIMENSION";
    const embeddingDimension =
      embDimRaw !== undefined && embDimRaw.trim() !== ""
        ? parseEnvIntStrict(embDimRaw, embDimKey)
        : undefined;

    const chunkStrategyRaw = env["MEOWRAG_CHUNK_STRATEGY"]?.trim();
    const refinementRaw = env["MEOWRAG_POST_RETRIEVAL_REFINEMENT"]?.trim();
    const synthesisRaw = env["MEOWRAG_SYNTHESIS_MODE"]?.trim();
    const taskTypeModeRaw = env["MEOWRAG_EMBEDDING_TASK_TYPE_MODE"]?.trim();

    return new RAGSettings({
      ...baseInput,
      service_name: baseInput.service_name ?? "meowrag",
      host: env["MEOWRAG_HOST"]?.trim() || "127.0.0.1",
      port,
      chunk_max_tokens: optInt("MEOWRAG_CHUNK_MAX_TOKENS"),
      chunk_overlap_tokens: optInt("MEOWRAG_CHUNK_OVERLAP_TOKENS"),
      chunk_strategy: chunkStrategyRaw ? (chunkStrategyRaw as ChunkStrategyKind) : undefined,
      split_on_page_boundary: optBool("MEOWRAG_SPLIT_ON_PAGE_BOUNDARY"),
      faq_cache_threshold: optFloat("MEOWRAG_FAQ_CACHE_THRESHOLD"),
      faq_cache_ttl_seconds: optInt("MEOWRAG_FAQ_CACHE_TTL_SECONDS"),
      enable_self_query: optBool("MEOWRAG_ENABLE_SELF_QUERY"),
      enable_hyde: optBool("MEOWRAG_ENABLE_HYDE"),
      rerank_candidate_pool: optInt("MEOWRAG_RERANK_CANDIDATE_POOL"),
      post_retrieval_refinement: refinementRaw
        ? (refinementRaw as PostRetrievalRefinementMode)
        : undefined,
      enable_pre_rerank_dedup: optBool("MEOWRAG_ENABLE_PRE_RERANK_DEDUP"),
      enable_contextual_compression: optBool("MEOWRAG_ENABLE_CONTEXTUAL_COMPRESSION"),
      compression_trigger_tokens: optInt("MEOWRAG_COMPRESSION_TRIGGER_TOKENS"),
      max_chunks_per_doc: optInt("MEOWRAG_MAX_CHUNKS_PER_DOC") ?? null,
      enable_pre_llm_refusal_gate: optBool("MEOWRAG_ENABLE_PRE_LLM_REFUSAL_GATE"),
      enable_nli_faithfulness_gate: optBool("MEOWRAG_ENABLE_NLI_FAITHFULNESS_GATE"),
      synthesis_mode: synthesisRaw ? (synthesisRaw as SynthesisModeKind) : undefined,
      strict_xml_fence_all_tools: optBool("MEOWRAG_STRICT_XML_FENCE_ALL_TOOLS"),
      allowed_egress_domains: env["MEOWRAG_ALLOWED_EGRESS_DOMAINS"] ?? "",
      embedding_dimension: embeddingDimension,
      embedding_query_instruction: env["MEOWRAG_EMBEDDING_QUERY_INSTRUCTION"] ?? "",
      embedding_document_instruction: env["MEOWRAG_EMBEDDING_DOCUMENT_INSTRUCTION"] ?? "",
      embedding_task_type_mode: taskTypeModeRaw
        ? (taskTypeModeRaw as EmbeddingTaskTypeMode)
        : undefined,
      spill_dir: readOptionalEnvString(env, "MEOWRAG_SPILL_DIR"),
      state_dir: readOptionalEnvString(env, "MEOWRAG_STATE_DIR"),
      sqlite_path: readOptionalEnvString(env, "MEOWRAG_SQLITE_PATH"),
      database_url: readOptionalEnvString(env, "MEOWRAG_DATABASE_URL", "DATABASE_URL"),
      redis_url: readOptionalEnvString(env, "MEOWRAG_REDIS_URL", "REDIS_URL"),
      meowwiki_url: readOptionalEnvString(env, "MEOWRAG_MEOWWIKI_URL", "MEOWWIKI_URL"),
      meowontology_url: readOptionalEnvString(env, "MEOWRAG_MEOWONTOLOGY_URL", "MEOWONTOLOGY_URL"),
      enable_tc_rag_stack: optBool("MEOWRAG_ENABLE_TC_RAG_STACK") ?? false,
      enable_atomic_apis: optBool("MEOWRAG_ENABLE_ATOMIC_APIS") ?? true,
    });
  }
}
