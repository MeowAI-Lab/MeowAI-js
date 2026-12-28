/**
 * Core domain models & Zod schemas for MeowRAG (zero external framework imports).
 */

import crypto from "node:crypto";

import { z } from "zod";

export enum ContentStatus {
  QUEUED = "QUEUED",
  PARSING = "PARSING",
  EMBEDDING = "EMBEDDING",
  READY = "READY",
  PARTIAL = "PARTIAL",
  FAILED = "FAILED",
}

export enum PermissionLevel {
  L0_PUBLIC = "L0_PUBLIC",
  L1_READONLY = "L1_READONLY",
  L2_APPROVAL = "L2_APPROVAL",
  L3_FORBIDDEN = "L3_FORBIDDEN",
}

export enum TaintLevel {
  TRUSTED = "TRUSTED",
  UNTRUSTED = "UNTRUSTED",
}

export function computeSha256(text: string): string {
  return crypto.createHash("sha256").update(text, "utf8").digest("hex");
}

export interface DocumentInput {
  doc_id: string;
  tenant_id: string;
  title: string;
  category?: string;
  content: string;
  acl_roles?: Iterable<string>;
  version?: number;
  updated_at?: Date;
  content_hash?: string;
  status?: ContentStatus;
  taint_level?: TaintLevel;
  metadata?: Record<string, unknown>;
}

export interface Document {
  doc_id: string;
  tenant_id: string;
  title: string;
  category: string;
  content: string;
  acl_roles: ReadonlySet<string>;
  version: number;
  updated_at: Date;
  content_hash: string;
  status: ContentStatus;
  taint_level: TaintLevel;
  metadata: Record<string, unknown>;
}

export function createDocument(input: DocumentInput): Document {
  if (!input.doc_id) throw new Error("Document.doc_id required");
  if (!input.tenant_id) throw new Error("Document.tenant_id required");
  if (!input.title) throw new Error("Document.title required");
  if (!input.content) throw new Error("Document.content required");
  const version = input.version ?? 1;
  if (!Number.isFinite(version) || !Number.isInteger(version) || version < 1) {
    throw new RangeError(`Document.version must be a positive finite integer, got ${String(version)}`);
  }
  return {
    doc_id: input.doc_id,
    tenant_id: input.tenant_id,
    title: input.title,
    category: input.category ?? "general",
    content: input.content,
    acl_roles: new Set(input.acl_roles ?? ["public"]),
    version,
    updated_at: input.updated_at ?? new Date(),
    content_hash: input.content_hash || computeSha256(input.content),
    status: input.status ?? ContentStatus.READY,
    taint_level: input.taint_level ?? TaintLevel.UNTRUSTED,
    metadata: { ...(input.metadata ?? {}) },
  };
}

export interface ChunkInput {
  chunk_id: string;
  doc_id: string;
  tenant_id: string;
  parent_chunk_id?: string | null;
  title?: string;
  section_path?: string;
  content: string;
  index_text?: string;
  start_line?: number;
  end_line?: number;
  page_no?: number | null;
  acl_roles?: Iterable<string>;
  updated_at?: Date;
  content_hash?: string;
  embedding?: number[] | null;
  taint_level?: TaintLevel;
  metadata?: Record<string, unknown>;
}

export interface Chunk {
  chunk_id: string;
  doc_id: string;
  tenant_id: string;
  parent_chunk_id: string | null;
  title: string;
  section_path: string;
  content: string;
  index_text: string;
  start_line: number;
  end_line: number;
  page_no: number | null;
  acl_roles: ReadonlySet<string>;
  updated_at: Date;
  content_hash: string;
  embedding: number[] | null;
  taint_level: TaintLevel;
  metadata: Record<string, unknown>;
}

export function createChunk(input: ChunkInput): Chunk {
  if (!input.chunk_id || !input.doc_id || !input.tenant_id || !input.content) {
    throw new Error("Chunk requires chunk_id, doc_id, tenant_id, content");
  }
  const rawStart = input.start_line ?? 1;
  if (!Number.isFinite(rawStart)) {
    throw new RangeError(`Chunk.start_line must be a finite number, got ${String(rawStart)}`);
  }
  const startLine = Math.max(1, Math.trunc(rawStart));
  const rawEnd = input.end_line ?? startLine;
  if (!Number.isFinite(rawEnd)) {
    throw new RangeError(`Chunk.end_line must be a finite number, got ${String(rawEnd)}`);
  }
  const endLine = Math.max(1, Math.trunc(rawEnd));
  if (endLine < startLine) {
    throw new RangeError(`Chunk.end_line (${endLine}) must be >= start_line (${startLine})`);
  }
  if (input.page_no !== undefined && input.page_no !== null && !Number.isFinite(input.page_no)) {
    throw new RangeError(`Chunk.page_no must be a finite number or null, got ${String(input.page_no)}`);
  }
  return {
    chunk_id: input.chunk_id,
    doc_id: input.doc_id,
    tenant_id: input.tenant_id,
    parent_chunk_id: input.parent_chunk_id ?? null,
    title: input.title ?? "",
    section_path: input.section_path ?? "",
    content: input.content,
    index_text: input.index_text ?? "",
    start_line: startLine,
    end_line: endLine,
    page_no: input.page_no ?? null,
    acl_roles: new Set(input.acl_roles ?? ["public"]),
    updated_at: input.updated_at ?? new Date(),
    content_hash: input.content_hash || computeSha256(input.content),
    embedding: input.embedding ?? null,
    taint_level: input.taint_level ?? TaintLevel.UNTRUSTED,
    metadata: { ...(input.metadata ?? {}) },
  };
}

export interface RetrievedEvidence {
  chunk: Chunk;
  score: number;
  source_engine: string;
  artifact_hash: string;
}

export function createRetrievedEvidence(input: {
  chunk: Chunk;
  score: number;
  source_engine?: string;
  artifact_hash?: string;
}): RetrievedEvidence {
  if (typeof input.score !== "number" || !Number.isFinite(input.score)) {
    throw new RangeError(`RetrievedEvidence.score must be a finite number, got ${String(input.score)}`);
  }
  const raw = `${input.chunk.tenant_id}:${input.chunk.doc_id}:${input.chunk.chunk_id}:${input.chunk.content_hash}`;
  return {
    chunk: input.chunk,
    score: input.score,
    source_engine: input.source_engine ?? "hybrid",
    artifact_hash: input.artifact_hash || computeSha256(raw).slice(0, 16),
  };
}

export interface ImageAssetRef {
  asset_id: string;
  asset_uri: string;
  image_url?: string | null;
  mime_type: string;
  page_no?: number | null;
  caption: string;
  tier: "hot_curated" | "long_tail";
}

export interface Citation {
  doc_id: string;
  chunk_id: string;
  verbatim_quote: string;
  page_no?: number | null;
  line_range?: string | null;
  image_assets?: ImageAssetRef[];
}

export interface ToolDefinition {
  readonly name: string;
  readonly description: string;
  readonly input_schema: Record<string, unknown>;
  readonly permission_level: PermissionLevel;
  readonly read_only: boolean;
  readonly destructive: boolean;
  readonly idempotent: boolean;
}

export function createToolDefinition(input: {
  name: string;
  description: string;
  input_schema: Record<string, unknown>;
  permission_level?: PermissionLevel;
  read_only?: boolean;
  destructive?: boolean;
  idempotent?: boolean;
}): ToolDefinition {
  return Object.freeze({
    name: input.name,
    description: input.description,
    input_schema: input.input_schema,
    permission_level: input.permission_level ?? PermissionLevel.L1_READONLY,
    read_only: input.read_only ?? true,
    destructive: input.destructive ?? false,
    idempotent: input.idempotent ?? true,
  });
}

export interface ToolCall {
  call_id: string;
  name: string;
  arguments: Record<string, unknown>;
}

export interface ToolResult {
  call_id: string;
  name: string;
  content: string;
  is_error: boolean;
  truncated: boolean;
  spill_uri: string | null;
  next_cursor: string | null;
  taint_level: TaintLevel;
  evidence_items: RetrievedEvidence[];
}

export function createToolResult(input: {
  call_id: string;
  name: string;
  content: string;
  is_error?: boolean;
  truncated?: boolean;
  spill_uri?: string | null;
  next_cursor?: string | null;
  taint_level?: TaintLevel;
  evidence_items?: RetrievedEvidence[];
}): ToolResult {
  return {
    call_id: input.call_id,
    name: input.name,
    content: input.content,
    is_error: input.is_error ?? false,
    truncated: input.truncated ?? false,
    spill_uri: input.spill_uri ?? null,
    next_cursor: input.next_cursor ?? null,
    taint_level: input.taint_level ?? TaintLevel.UNTRUSTED,
    evidence_items: input.evidence_items ?? [],
  };
}

export type MessageRole = "system" | "user" | "assistant" | "tool";

export interface Message {
  role: MessageRole;
  content: string;
  tool_calls: ToolCall[];
  tool_call_id: string | null;
  tool_name: string | null;
  thinking_blocks: Array<Record<string, unknown>>;
  compaction_checkpoint: boolean;
  pinned: boolean;
  metadata: Record<string, unknown>;
}

export function createMessage(input: {
  role: MessageRole;
  content?: string;
  tool_calls?: ToolCall[];
  tool_call_id?: string | null;
  tool_name?: string | null;
  thinking_blocks?: Array<Record<string, unknown>>;
  compaction_checkpoint?: boolean;
  pinned?: boolean;
  metadata?: Record<string, unknown>;
}): Message {
  return {
    role: input.role,
    content: input.content ?? "",
    tool_calls: input.tool_calls ?? [],
    tool_call_id: input.tool_call_id ?? null,
    tool_name: input.tool_name ?? null,
    thinking_blocks: input.thinking_blocks ?? [],
    compaction_checkpoint: input.compaction_checkpoint ?? false,
    pinned: input.pinned ?? false,
    metadata: { ...(input.metadata ?? {}) },
  };
}

/**
 * Unified token usage accounting.
 * CRITICAL BILLING INVARIANT: `output_tokens` ALREADY includes `reasoning_tokens`.
 */
export class TokenUsage {
  public readonly input_tokens: number;
  public readonly output_tokens: number;
  public readonly cache_read_input_tokens: number;
  public readonly cache_creation_input_tokens: number;
  public readonly reasoning_tokens: number;

  public constructor(input: {
    input_tokens?: number;
    output_tokens?: number;
    cache_read_input_tokens?: number;
    cache_creation_input_tokens?: number;
    reasoning_tokens?: number;
  } = {}) {
    const toNonNegFiniteInt = (val: number | undefined, field: string): number => {
      const resolved = val ?? 0;
      if (typeof resolved !== "number" || !Number.isFinite(resolved)) {
        throw new RangeError(`TokenUsage.${field} must be a finite number, got ${String(resolved)}`);
      }
      return Math.max(0, Math.trunc(resolved));
    };
    this.input_tokens = toNonNegFiniteInt(input.input_tokens, "input_tokens");
    this.output_tokens = toNonNegFiniteInt(input.output_tokens, "output_tokens");
    this.cache_read_input_tokens = toNonNegFiniteInt(
      input.cache_read_input_tokens,
      "cache_read_input_tokens",
    );
    this.cache_creation_input_tokens = toNonNegFiniteInt(
      input.cache_creation_input_tokens,
      "cache_creation_input_tokens",
    );
    this.reasoning_tokens = toNonNegFiniteInt(input.reasoning_tokens, "reasoning_tokens");
    Object.freeze(this);
  }

  public get totalContextTokens(): number {
    return this.input_tokens + this.cache_read_input_tokens;
  }

  public get billableOutputTokens(): number {
    return this.output_tokens;
  }
}

export interface LLMRequest {
  model_id: string;
  messages: Message[];
  tools: ToolDefinition[];
  allowed_tools: string[] | null;
  tool_choice: "auto" | "none" | "required";
  max_output_tokens: number;
  temperature: number;
  prompt_cache_key: string | null;
  effort: "low" | "medium" | "high" | null;
}

export function createLLMRequest(input: {
  model_id: string;
  messages: Message[];
  tools?: ToolDefinition[];
  allowed_tools?: string[] | null;
  tool_choice?: "auto" | "none" | "required";
  max_output_tokens?: number;
  temperature?: number;
  prompt_cache_key?: string | null;
  effort?: "low" | "medium" | "high" | null;
}): LLMRequest {
  return {
    model_id: input.model_id,
    messages: input.messages,
    tools: input.tools ?? [],
    allowed_tools: input.allowed_tools ?? null,
    tool_choice: input.tool_choice ?? "auto",
    max_output_tokens: input.max_output_tokens ?? 1024,
    temperature: input.temperature ?? 0.0,
    prompt_cache_key: input.prompt_cache_key ?? null,
    effort: input.effort ?? null,
  };
}

export class LLMResponse {
  public readonly content: string;
  public readonly tool_calls: ToolCall[];
  public readonly stop_reason: string;
  public readonly status: "completed" | "incomplete" | "refusal" | "error";
  public readonly usage: TokenUsage;
  public readonly model_id: string;
  public readonly thinking_blocks: Array<Record<string, unknown>>;
  public readonly citations: Citation[];

  public constructor(input: {
    content?: string;
    tool_calls?: ToolCall[];
    stop_reason?: string;
    status?: "completed" | "incomplete" | "refusal" | "error";
    usage?: TokenUsage;
    model_id?: string;
    thinking_blocks?: Array<Record<string, unknown>>;
    citations?: Citation[];
  } = {}) {
    this.content = input.content ?? "";
    this.tool_calls = input.tool_calls ?? [];
    this.stop_reason = input.stop_reason ?? "end_turn";
    this.status = input.status ?? "completed";
    this.usage = input.usage ?? new TokenUsage();
    this.model_id = input.model_id ?? "";
    this.thinking_blocks = input.thinking_blocks ?? [];
    this.citations = input.citations ?? [];
  }

  public get hasToolUse(): boolean {
    return this.tool_calls.length > 0;
  }
}

export interface OutlineItem {
  level: number;
  heading: string;
  start_line: number;
  end_line: number;
}

export interface ParsedPage {
  page_no: number;
  text: string;
  route: string;
  failed: boolean;
  image_area_ratio: number;
  metadata?: Record<string, unknown>;
}

export interface GrepMatch {
  doc_id: string;
  title: string;
  line_no: number;
  line_text: string;
}

export interface RunEvent {
  seq: number;
  run_id: string;
  event_type: string;
  payload: Record<string, unknown>;
  timestamp: Date;
}

export const QueryRequestSchema = z
  .object({
    question: z.string().min(1).max(8000),
    mode: z.enum(["auto", "fast", "deep"]).default("auto"),
    top_k: z.number().int().min(1).max(20).default(6),
    category_filter: z.string().nullable().optional().default(null),
    metadata_filter: z.record(z.string(), z.unknown()).nullable().optional().default(null),
  })
  .strict();

export type QueryRequestInput = z.input<typeof QueryRequestSchema>;
export type QueryRequest = z.output<typeof QueryRequestSchema>;

export interface QueryResponse {
  run_id: string;
  answer: string;
  citations: Citation[];
  refused: boolean;
  refusal_reason: string | null;
  route: string;
  turns_used: number;
  cost_usd_exact: string;
  evidence_count: number;
  events: RunEvent[];
  retrieval_ledger: Record<string, unknown>;
}
