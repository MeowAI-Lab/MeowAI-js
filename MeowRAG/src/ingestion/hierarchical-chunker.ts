/**
 * Stage 2B: Hierarchical Parent-Child Chunking, Sentence-Window & Context Expansion.
 *
 * - `chunkParentChild`: Indexes fine-grained child chunks (~128-192 tokens) linked via
 *   `parent_chunk_id` to full parent blocks (512-1024 tokens).
 * - `chunkSentenceWindow`: Indexes individual sentences while attaching contiguous
 *   `+-N` surrounding sentences (`window_content`).
 * - `expandRetrievedContext`: Deduplicates & folds Parent-Child, Multi-Vector (Q2P/Summary),
 *   and Sentence-Window hits back to verbatim parent/window text while preserving
 *   `VerbatimCitationGate` exact substring fidelity.
 */

import { estimateCjkAwareTokens } from "@meowai/core";

import {
  createChunk,
  createDocument,
  createRetrievedEvidence,
  type Chunk,
  type Document,
  type RetrievedEvidence,
} from "../domain/models.js";
import { chunkMarkdownDocument } from "./chunking.js";

const SENT_SPLIT_RE = /(?<=[。！？!?；;])|(?<=[.!?])\s+/;

export function chunkParentChild(
  doc: Document,
  options: {
    parentMaxTokens?: number;
    childMaxTokens?: number;
    childOverlapTokens?: number;
    splitOnPageBoundary?: boolean;
  } = {},
): Chunk[] {
  const safeParent = Math.max(128, Math.trunc(options.parentMaxTokens ?? 768));
  const safeChild = Math.max(48, Math.min(Math.trunc(options.childMaxTokens ?? 160), Math.floor(safeParent / 2)));
  const safeOverlap = Math.max(0, Math.min(Math.trunc(options.childOverlapTokens ?? 24), Math.floor(safeChild / 2)));

  const parents = chunkMarkdownDocument(doc, {
    maxTokens: safeParent,
    overlapTokens: 0,
    splitOnPageBoundary: options.splitOnPageBoundary ?? true,
  });
  const children: Chunk[] = [];

  for (let pIdx = 0; pIdx < parents.length; pIdx += 1) {
    const parent = parents[pIdx]!;
    const parentId = `${doc.doc_id}::p${String(pIdx + 1).padStart(3, "0")}`;
    const subDoc = createDocument({
      doc_id: parentId,
      tenant_id: doc.tenant_id,
      title: doc.title,
      category: doc.category,
      content: parent.content,
      acl_roles: doc.acl_roles,
      version: doc.version,
      updated_at: doc.updated_at,
      taint_level: doc.taint_level,
      metadata: { ...parent.metadata },
    });
    const rawChildren = chunkMarkdownDocument(subDoc, {
      maxTokens: safeChild,
      overlapTokens: safeOverlap,
      splitOnPageBoundary: false,
    });
    for (let cIdx = 0; cIdx < rawChildren.length; cIdx += 1) {
      const ch = rawChildren[cIdx]!;
      const meta: Record<string, unknown> = {
        ...parent.metadata,
        chunk_strategy: "parent_child",
        parent_chunk_id: parentId,
        parent_content: parent.content,
        parent_start_line: parent.start_line,
        parent_end_line: parent.end_line,
      };
      children.push(
        createChunk({
          chunk_id: `${parentId}::ch${String(cIdx + 1).padStart(3, "0")}`,
          doc_id: doc.doc_id,
          tenant_id: doc.tenant_id,
          parent_chunk_id: parentId,
          title: doc.title,
          section_path: parent.section_path,
          content: ch.content,
          index_text: `[上下文路径: ${parent.section_path}]\n${ch.content}`,
          start_line: parent.start_line + Math.max(0, ch.start_line - 1),
          end_line: Math.min(parent.end_line, parent.start_line + Math.max(0, ch.end_line - 1)),
          page_no: parent.page_no,
          acl_roles: doc.acl_roles,
          updated_at: doc.updated_at,
          taint_level: doc.taint_level,
          metadata: meta,
        }),
      );
    }
  }
  return children;
}

export function chunkSentenceWindow(
  doc: Document,
  options: { windowSentences?: number; maxSectionTokens?: number } = {},
): Chunk[] {
  const win = Math.max(1, Math.trunc(options.windowSentences ?? 2));
  const baseSections = chunkMarkdownDocument(doc, {
    maxTokens: Math.max(256, Math.trunc(options.maxSectionTokens ?? 1024)),
    overlapTokens: 0,
    splitOnPageBoundary: true,
  });
  const out: Chunk[] = [];
  let seq = 0;

  for (const sec of baseSections) {
    const stripped = sec.content.trimStart();
    if (
      stripped.startsWith("```") ||
      stripped.toLowerCase().includes("<table") ||
      stripped.startsWith("|")
    ) {
      seq += 1;
      out.push({
        ...sec,
        chunk_id: `${doc.doc_id}::sw${String(seq).padStart(4, "0")}`,
        metadata: { ...sec.metadata, chunk_strategy: "sentence_window" },
      });
      continue;
    }

    const rawSents = sec.content
      .split(SENT_SPLIT_RE)
      .map((s) => s.trim())
      .filter(Boolean);
    if (rawSents.length <= 1) {
      seq += 1;
      out.push({
        ...sec,
        chunk_id: `${doc.doc_id}::sw${String(seq).padStart(4, "0")}`,
        metadata: { ...sec.metadata, chunk_strategy: "sentence_window" },
      });
      continue;
    }

    for (let idx = 0; idx < rawSents.length; idx += 1) {
      const sent = rawSents[idx]!;
      if (estimateCjkAwareTokens(sent) < 2 && rawSents.length > 1) continue;
      seq += 1;
      const lo = Math.max(0, idx - win);
      const hi = Math.min(rawSents.length, idx + win + 1);
      const startAnchor = rawSents[lo]!;
      const endAnchor = rawSents[hi - 1]!;
      const startPos = sec.content.indexOf(startAnchor);
      const endPos = sec.content.indexOf(endAnchor, Math.max(0, startPos));
      const windowText =
        startPos >= 0 && endPos >= startPos
          ? sec.content.slice(startPos, endPos + endAnchor.length)
          : rawSents.slice(lo, hi).join(" ");

      const meta: Record<string, unknown> = {
        ...sec.metadata,
        chunk_strategy: "sentence_window",
        window_content: windowText,
        window_start_line: sec.start_line,
        window_end_line: sec.end_line,
        sentence_index: idx,
        window_radius: win,
      };
      out.push(
        createChunk({
          chunk_id: `${doc.doc_id}::sw${String(seq).padStart(4, "0")}`,
          doc_id: doc.doc_id,
          tenant_id: doc.tenant_id,
          title: doc.title,
          section_path: sec.section_path,
          content: sent,
          index_text: `[上下文路径: ${sec.section_path}]\n${sent}`,
          start_line: sec.start_line,
          end_line: sec.end_line,
          page_no: sec.page_no,
          acl_roles: doc.acl_roles,
          updated_at: doc.updated_at,
          taint_level: doc.taint_level,
          metadata: meta,
        }),
      );
    }
  }
  return out;
}

export function expandRetrievedContext(evidences: readonly RetrievedEvidence[]): RetrievedEvidence[] {
  const folded: RetrievedEvidence[] = [];
  const seenParentPos = new Map<string, number>();

  for (const ev of evidences) {
    const ch = ev.chunk;
    const meta = ch.metadata;
    const parentId =
      ch.parent_chunk_id ??
      (typeof meta["parent_chunk_id"] === "string" ? meta["parent_chunk_id"] : null);
    const parentContent = meta["parent_content"];
    const windowContent = meta["window_content"];

    if (parentId && typeof parentContent === "string" && parentContent.trim()) {
      const dedupKey = `${ch.tenant_id}\0${parentId}`;
      const pStart = Number(meta["parent_start_line"] ?? ch.start_line);
      const pEnd = Number(meta["parent_end_line"] ?? ch.end_line);
      const expandedChunk: Chunk = {
        ...ch,
        chunk_id: parentId,
        content: parentContent,
        start_line: Math.max(1, Math.trunc(pStart)),
        end_line: Math.max(1, Math.trunc(pEnd)),
        metadata: {
          ...meta,
          context_expanded: true,
          matched_child_chunk_id: ch.chunk_id,
        },
      };
      const expandedEv = createRetrievedEvidence({
        chunk: expandedChunk,
        score: ev.score,
        source_engine: ev.source_engine,
      });
      const existingPos = seenParentPos.get(dedupKey);
      if (existingPos !== undefined) {
        if (expandedEv.score > folded[existingPos]!.score) {
          folded[existingPos] = expandedEv;
        }
      } else {
        seenParentPos.set(dedupKey, folded.length);
        folded.push(expandedEv);
      }
      continue;
    }

    if (typeof windowContent === "string" && windowContent.trim()) {
      const wStart = Number(meta["window_start_line"] ?? ch.start_line);
      const wEnd = Number(meta["window_end_line"] ?? ch.end_line);
      const expandedChunk: Chunk = {
        ...ch,
        content: windowContent,
        start_line: Math.max(1, Math.trunc(wStart)),
        end_line: Math.max(1, Math.trunc(wEnd)),
        metadata: {
          ...meta,
          context_expanded: true,
        },
      };
      folded.push(
        createRetrievedEvidence({
          chunk: expandedChunk,
          score: ev.score,
          source_engine: ev.source_engine,
        }),
      );
      continue;
    }

    folded.push(ev);
  }

  folded.sort((a, b) => b.score - a.score);
  return folded;
}
