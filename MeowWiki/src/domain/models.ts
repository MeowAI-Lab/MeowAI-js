/**
 * Core domain models for MeowWiki (zero external framework imports).
 */

import crypto from "node:crypto";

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
  if (!input.doc_id || !input.tenant_id || !input.title || !input.content) {
    throw new Error("Document requires doc_id, tenant_id, title, content");
  }
  return {
    doc_id: input.doc_id,
    tenant_id: input.tenant_id,
    title: input.title,
    category: input.category ?? "general",
    content: input.content,
    acl_roles: new Set(input.acl_roles ?? ["public"]),
    version: input.version ?? 1,
    updated_at: input.updated_at ?? new Date(),
    content_hash: input.content_hash || computeSha256(input.content),
    status: input.status ?? ContentStatus.READY,
    taint_level: input.taint_level ?? TaintLevel.TRUSTED,
    metadata: { ...(input.metadata ?? {}) },
  };
}

export interface ChunkInput {
  chunk_id: string;
  doc_id: string;
  tenant_id: string;
  title?: string;
  section_path?: string;
  content: string;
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
  title: string;
  section_path: string;
  content: string;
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
  return {
    chunk_id: input.chunk_id,
    doc_id: input.doc_id,
    tenant_id: input.tenant_id,
    title: input.title ?? "",
    section_path: input.section_path ?? "",
    content: input.content,
    start_line: Math.max(1, input.start_line ?? 1),
    end_line: Math.max(1, input.end_line ?? 1),
    page_no: input.page_no ?? null,
    acl_roles: new Set(input.acl_roles ?? ["public"]),
    updated_at: input.updated_at ?? new Date(),
    content_hash: input.content_hash || computeSha256(input.content),
    embedding: input.embedding ?? null,
    taint_level: input.taint_level ?? TaintLevel.TRUSTED,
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
  const raw = `${input.chunk.tenant_id}:${input.chunk.doc_id}:${input.chunk.chunk_id}:${input.chunk.content_hash}`;
  return {
    chunk: input.chunk,
    score: input.score,
    source_engine: input.source_engine ?? "hybrid",
    artifact_hash: input.artifact_hash || computeSha256(raw).slice(0, 16),
  };
}

export interface Citation {
  doc_id: string;
  chunk_id: string;
  verbatim_quote: string;
  page_no?: number | null;
  line_range?: string | null;
}

export interface Message {
  role: "system" | "user" | "assistant" | "tool";
  content: string;
  tool_call_id?: string | null;
  tool_name?: string | null;
  pinned?: boolean;
  metadata?: Record<string, unknown>;
}
