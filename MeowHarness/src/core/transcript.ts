/**
 * Immutable Event-Sourced Transcript Store (session.vN.jsonl + SQLite FTS5 + fork + rewind + orphan repair).
 */

import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

import { buildRewindBoundaryNotice } from "@meowai/core";

import { PolicyDeniedError, ToolResultEnvelope, type ToolResultEnvelopeInput } from "../domain/errors.js";
import {
  ConfidentialityLabel,
  IntegrityLabel,
  type Message,
  type MessageRole,
  type ReasoningBlock,
  TaintLabels,
  type ToolCall,
  createMessage,
  createReasoningBlock,
  createToolCall,
  createToolResult,
} from "../domain/models.js";
import { DeterministicEnv, canonicalJsonBytes } from "../domain/ports.js";
import { assertPathContained, assertSafeStorageId } from "../vehicles/workspace/fs-and-repomap.js";

export type TranscriptEntryKind = "message" | "progress" | "compact_boundary" | "rewind_marker";

export interface TranscriptEntry {
  readonly schema_version: number;
  readonly entry_id: string;
  readonly parent_uuid: string | null;
  readonly session_id: string;
  readonly tenant_id: string;
  readonly kind: TranscriptEntryKind;
  readonly timestamp_utc: Date;
  readonly message: Message | null;
  readonly metadata: Record<string, unknown>;
}

function serializeMessage(msg: Message): Record<string, unknown> {
  return {
    message_id: msg.message_id,
    role: msg.role,
    content: msg.content,
    reasoning_blocks: msg.reasoning_blocks.map((b) => ({ ...b })),
    tool_calls: msg.tool_calls.map((tc) => ({
      call_id: tc.call_id,
      name: tc.name,
      arguments: tc.arguments,
    })),
    tool_result: msg.tool_result
      ? {
          call_id: msg.tool_result.call_id,
          tool_name: msg.tool_result.tool_name,
          envelope: msg.tool_result.envelope.toJSON(),
          is_error: msg.tool_result.is_error,
          taint: msg.tool_result.taint.toJSON(),
        }
      : null,
    taint: msg.taint.toJSON(),
    pinned: msg.pinned,
  };
}

function deserializeTaint(raw: unknown): TaintLabels {
  if (!raw || typeof raw !== "object") return new TaintLabels();
  const obj = raw as Record<string, unknown>;
  return new TaintLabels({
    integrity: (obj["integrity"] as IntegrityLabel | undefined) ?? IntegrityLabel.TRUSTED,
    confidentiality:
      (obj["confidentiality"] as ConfidentialityLabel | undefined) ?? ConfidentialityLabel.PUBLIC,
    source: typeof obj["source"] === "string" ? obj["source"] : "system",
  });
}

function deserializeMessage(raw: Record<string, unknown>): Message {
  const rbRaw = Array.isArray(raw["reasoning_blocks"]) ? raw["reasoning_blocks"] : [];
  const reasoningBlocks: ReasoningBlock[] = rbRaw.map((r) =>
    createReasoningBlock(r as Partial<ReasoningBlock>),
  );
  const tcRaw = Array.isArray(raw["tool_calls"]) ? raw["tool_calls"] : [];
  const toolCalls: ToolCall[] = tcRaw.map((c) => {
    const obj = c as Record<string, unknown>;
    return createToolCall({
      call_id: String(obj["call_id"]),
      name: String(obj["name"]),
      arguments: (obj["arguments"] as Record<string, unknown> | undefined) ?? {},
    });
  });

  const trRaw = raw["tool_result"] as Record<string, unknown> | null | undefined;
  const toolResult = trRaw
    ? createToolResult({
        call_id: String(trRaw["call_id"]),
        tool_name: String(trRaw["tool_name"]),
        envelope: new ToolResultEnvelope(trRaw["envelope"] as ToolResultEnvelopeInput),
        is_error: Boolean(trRaw["is_error"]),
        taint: deserializeTaint(trRaw["taint"]),
      })
    : null;

  return createMessage({
    message_id: String(raw["message_id"]),
    role: String(raw["role"]) as MessageRole,
    content: typeof raw["content"] === "string" ? raw["content"] : "",
    reasoning_blocks: reasoningBlocks,
    tool_calls: toolCalls,
    tool_result: toolResult,
    taint: deserializeTaint(raw["taint"]),
    pinned: Boolean(raw["pinned"]),
  });
}

function serializeEntry(entry: TranscriptEntry): Record<string, unknown> {
  return {
    schema_version: entry.schema_version,
    entry_id: entry.entry_id,
    parent_uuid: entry.parent_uuid,
    session_id: entry.session_id,
    tenant_id: entry.tenant_id,
    kind: entry.kind,
    timestamp_utc: entry.timestamp_utc.toISOString(),
    message: entry.message ? serializeMessage(entry.message) : null,
    metadata: entry.metadata,
  };
}

function deserializeEntry(raw: Record<string, unknown>): TranscriptEntry {
  return Object.freeze({
    schema_version: typeof raw["schema_version"] === "number" ? raw["schema_version"] : 1,
    entry_id: String(raw["entry_id"]),
    parent_uuid: raw["parent_uuid"] === null || raw["parent_uuid"] === undefined ? null : String(raw["parent_uuid"]),
    session_id: String(raw["session_id"]),
    tenant_id: String(raw["tenant_id"]),
    kind: (raw["kind"] as TranscriptEntryKind | undefined) ?? "message",
    timestamp_utc: new Date(String(raw["timestamp_utc"])),
    message: raw["message"] ? deserializeMessage(raw["message"] as Record<string, unknown>) : null,
    metadata:
      raw["metadata"] && typeof raw["metadata"] === "object"
        ? { ...(raw["metadata"] as Record<string, unknown>) }
        : {},
  });
}

/**
 * Append-only versioned JSONL + SQLite FTS5 BM25 store with lossless fork & orphan tool repair.
 */
export class EventSourcedTranscriptStore {
  private readonly dir: string;
  private readonly env: DeterministicEnv;
  private readonly db: DatabaseSync;

  public constructor(storeDir: string, options: { env?: DeterministicEnv | null } = {}) {
    this.dir = path.resolve(storeDir);
    fs.mkdirSync(this.dir, { recursive: true });
    this.env = options.env ?? new DeterministicEnv();
    this.db = new DatabaseSync(path.join(this.dir, "sessions_fts.sqlite3"));
    this.db.exec(`
      PRAGMA busy_timeout = 5000;
      PRAGMA journal_mode=WAL;
      CREATE VIRTUAL TABLE IF NOT EXISTS session_messages_fts USING fts5(
        tenant_id UNINDEXED,
        session_id UNINDEXED,
        entry_id UNINDEXED,
        role UNINDEXED,
        content
      );
      CREATE TABLE IF NOT EXISTS session_tombstones (
        tenant_id TEXT NOT NULL,
        session_id TEXT NOT NULL,
        PRIMARY KEY(tenant_id, session_id)
      );
      CREATE TABLE IF NOT EXISTS session_owners (
        tenant_id TEXT NOT NULL,
        session_id TEXT NOT NULL,
        PRIMARY KEY(tenant_id, session_id)
      );
    `);
  }

  public close(): void {
    this.db.close();
  }

  public [Symbol.dispose](): void {
    this.close();
  }

  public isTombstoned(tenantId: string, sessionId: string): boolean {
    const row = this.db
      .prepare(
        "SELECT 1 AS hit FROM session_tombstones WHERE tenant_id = ? AND session_id = ? LIMIT 1",
      )
      .get(tenantId, sessionId) as Record<string, unknown> | undefined;
    return row !== undefined;
  }

  private jsonlPath(tenantId: string, sessionId: string): string {
    const safeTenant = assertSafeStorageId(tenantId, "tenant_id");
    const safeId = assertSafeStorageId(sessionId, "session_id");
    const tenantDir = assertPathContained(this.dir, path.join(this.dir, safeTenant));
    return assertPathContained(tenantDir, path.join(tenantDir, `${safeId}.v1.jsonl`));
  }

  private resolveTenantForRead(sessionId: string, tenantId?: string): string | null {
    assertSafeStorageId(sessionId, "session_id");
    if (tenantId !== undefined && tenantId !== "") {
      assertSafeStorageId(tenantId, "tenant_id");
      return tenantId;
    }
    const rows = this.db
      .prepare("SELECT tenant_id FROM session_owners WHERE session_id = ?")
      .all(sessionId) as Array<Record<string, unknown>>;
    if (rows.length === 0) {
      return null;
    }
    if (rows.length > 1) {
      throw new PolicyDeniedError("AMBIGUOUS_TENANT_SESSION: tenantId is required");
    }
    return String(rows[0]!["tenant_id"]);
  }

  public append(options: {
    sessionId: string;
    tenantId: string;
    message?: Message | null;
    kind?: TranscriptEntryKind;
    parentUuid?: string | null;
    metadata?: Record<string, unknown> | null;
  }): TranscriptEntry {
    const filePath = this.jsonlPath(options.tenantId, options.sessionId);
    if (this.isTombstoned(options.tenantId, options.sessionId)) {
      throw new PolicyDeniedError(
        `SESSION_TOMBSTONED: cannot append to deleted session '${options.sessionId}'`,
      );
    }
    const entry: TranscriptEntry = Object.freeze({
      schema_version: 1,
      entry_id: this.env.id_gen.nextId("ent"),
      parent_uuid: options.parentUuid ?? null,
      session_id: options.sessionId,
      tenant_id: options.tenantId,
      kind: options.kind ?? "message",
      timestamp_utc: this.env.clock.nowUtc(),
      message: options.message ?? null,
      metadata: { ...(options.metadata ?? {}) },
    });
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    const line = `${canonicalJsonBytes(serializeEntry(entry)).toString("utf8")}\n`;
    const fd = fs.openSync(filePath, "a");
    try {
      fs.writeSync(fd, line, undefined, "utf8");
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }

    this.db
      .prepare("INSERT OR IGNORE INTO session_owners (tenant_id, session_id) VALUES (?, ?)")
      .run(options.tenantId, options.sessionId);

    if (entry.message !== null && entry.message.content) {
      this.db
        .prepare(
          "INSERT INTO session_messages_fts (tenant_id, session_id, entry_id, role, content) VALUES (?, ?, ?, ?, ?)",
        )
        .run(
          options.tenantId,
          options.sessionId,
          entry.entry_id,
          entry.message.role,
          entry.message.content,
        );
    }
    return entry;
  }

  public loadEntries(sessionId: string, tenantId?: string): TranscriptEntry[] {
    const resolvedTenant = this.resolveTenantForRead(sessionId, tenantId);
    if (resolvedTenant === null) {
      return [];
    }
    if (this.isTombstoned(resolvedTenant, sessionId)) {
      return [];
    }
    const filePath = this.jsonlPath(resolvedTenant, sessionId);
    if (!fs.existsSync(filePath)) {
      return [];
    }
    const rawText = fs.readFileSync(filePath, "utf8");
    const rawLines = rawText.split(/\r?\n/);
    const entries: TranscriptEntry[] = [];
    for (let idx = 0; idx < rawLines.length; idx += 1) {
      const rawLine = rawLines[idx]!;
      if (!rawLine.trim()) continue;
      try {
        const parsed = deserializeEntry(JSON.parse(rawLine) as Record<string, unknown>);
        if (parsed.tenant_id !== resolvedTenant) {
          throw new PolicyDeniedError("CROSS_TENANT_TRANSCRIPT_TAMPER_DETECTED");
        }
        entries.push(parsed);
      } catch (err) {
        if (err instanceof PolicyDeniedError) {
          throw err;
        }
        // Tolerate torn trailing JSON line after crash/power loss
        if (idx === rawLines.length - 1 || (idx === rawLines.length - 2 && !rawLines[rawLines.length - 1]!.trim())) {
          break;
        }
        throw err;
      }
    }
    return entries;
  }

  /**
   * Pure projection deriving live model messages, halting at rewind_marker & repairing orphan tool_calls.
   */
  public deriveMessages(sessionId: string, tenantId?: string): Message[] {
    const entries = this.loadEntries(sessionId, tenantId);
    if (entries.length === 0) {
      return [];
    }

    // Apply rewind_markers chronologically so messages appended AFTER a rewind remain visible!
    const rawMsgs: Message[] = [];
    for (const ent of entries) {
      if (ent.kind === "progress") {
        continue;
      }
      if (ent.kind === "rewind_marker") {
        const targetId = String(ent.metadata["up_to_message_id"] ?? "");
        if (targetId) {
          const cutIdx = rawMsgs.findIndex((m) => m.message_id === targetId);
          if (cutIdx !== -1) {
            rawMsgs.length = cutIdx + 1;
          }
        }
        continue;
      }
      if (ent.message !== null) {
        rawMsgs.push(ent.message);
      }
    }

    return repairOrphanedToolCalls(rawMsgs);
  }

  /**
   * Lossless fork rewriting parent_uuid chain and skipping volatile progress entries.
   */
  public forkSession(options: {
    sourceSessionId: string;
    targetSessionId: string;
    tenantId: string;
    upToMessageId?: string | null;
  }): TranscriptEntry[] {
    if (this.isTombstoned(options.tenantId, options.sourceSessionId)) {
      throw new PolicyDeniedError(
        `SESSION_TOMBSTONED: cannot fork deleted session '${options.sourceSessionId}'`,
      );
    }
    if (this.isTombstoned(options.tenantId, options.targetSessionId)) {
      throw new PolicyDeniedError(
        `SESSION_TOMBSTONED: cannot fork into deleted session '${options.targetSessionId}'`,
      );
    }
    const targetPath = this.jsonlPath(options.tenantId, options.targetSessionId);
    if (fs.existsSync(targetPath)) {
      throw new Error(`Target session '${options.targetSessionId}' already exists`);
    }
    const srcEntries = this.loadEntries(options.sourceSessionId, options.tenantId);
    if (srcEntries.length === 0) {
      throw new Error(`Source session '${options.sourceSessionId}' not found`);
    }

    const upTo = options.upToMessageId ?? null;
    // Validate tenant ownership & target message existence BEFORE writing any files or FTS rows
    const selected: TranscriptEntry[] = [];
    let found = upTo === null;
    for (const ent of srcEntries) {
      if (ent.tenant_id !== options.tenantId) {
        throw new Error("Cross-tenant fork denied");
      }
      if (ent.kind === "progress") {
        continue;
      }
      selected.push(ent);
      if (upTo !== null && ent.message !== null && ent.message.message_id === upTo) {
        found = true;
        break;
      }
    }
    if (!found) {
      throw new Error(`Message '${upTo}' not found in '${options.sourceSessionId}'`);
    }

    const forked: TranscriptEntry[] = [];
    const messageIdMap = new Map<string, string>();
    let prevParent: string | null = null;
    for (const ent of selected) {
      let clonedMsg: Message | null = null;
      if (ent.message !== null) {
        const newMsgId = this.env.id_gen.nextId("fmsg");
        messageIdMap.set(ent.message.message_id, newMsgId);
        clonedMsg = createMessage({
          message_id: newMsgId,
          role: ent.message.role,
          content: ent.message.content,
          reasoning_blocks: ent.message.reasoning_blocks,
          tool_calls: ent.message.tool_calls,
          tool_result: ent.message.tool_result,
          taint: ent.message.taint,
          pinned: ent.message.pinned,
        });
      }

      let nextMeta: Record<string, unknown> = { ...ent.metadata };
      if (ent.kind === "rewind_marker" && typeof ent.metadata["up_to_message_id"] === "string") {
        const mapped = messageIdMap.get(ent.metadata["up_to_message_id"]);
        if (mapped) {
          nextMeta = { ...nextMeta, up_to_message_id: mapped };
        }
      }

      const newEnt = this.append({
        sessionId: options.targetSessionId,
        tenantId: options.tenantId,
        message: clonedMsg,
        kind: ent.kind,
        parentUuid: prevParent,
        metadata: nextMeta,
      });
      prevParent = newEnt.entry_id;
      forked.push(newEnt);
    }

    return forked;
  }

  /**
   * Append rewind marker (validates message exists & honestly declares Bash/DB/API external effects are NOT auto-reverted).
   */
  public rewindSession(options: {
    sessionId: string;
    tenantId: string;
    upToMessageId: string;
  }): Record<string, unknown> {
    if (this.isTombstoned(options.tenantId, options.sessionId)) {
      throw new PolicyDeniedError(
        `SESSION_TOMBSTONED: cannot rewind deleted session '${options.sessionId}'`,
      );
    }
    const activeMsgs = this.deriveMessages(options.sessionId, options.tenantId);
    const exists = activeMsgs.some((m) => m.message_id === options.upToMessageId);
    if (!exists) {
      throw new Error(
        `Message '${options.upToMessageId}' not found in session '${options.sessionId}' for tenant '${options.tenantId}'`,
      );
    }
    this.append({
      sessionId: options.sessionId,
      tenantId: options.tenantId,
      kind: "rewind_marker",
      metadata: { up_to_message_id: options.upToMessageId },
    });
    return {
      ...buildRewindBoundaryNotice({ mode: "conversation_only" }),
      session_id: options.sessionId,
      rewound_to: options.upToMessageId,
      warning:
        "Session transcript view rewound; /rewind does NOT revert external Bash/DB/API mutations (require Git Stash or Saga compensation) and has no redo; commit verified milestones with `git commit`.",
    };
  }

  /**
   * SQLite FTS5 BM25 search strictly pre-filtered by tenant_id & anti-resurrection tombstones.
   */
  public searchFts(options: {
    tenantId: string;
    query: string;
    limit?: number;
  }): Array<Record<string, string>> {
    const tokens = options.query
      .replace(/"/g, " ")
      .split(/\s+/)
      .filter((t) => t.length > 0)
      .slice(0, 32);
    if (tokens.length === 0) {
      return [];
    }
    const ftsQuery = tokens.map((t) => `"${t}"`).join(" OR ");
    const rawLimit = options.limit ?? 10;
    const limit = Number.isFinite(rawLimit)
      ? Math.max(1, Math.min(100, Math.floor(rawLimit)))
      : 10;
    const rows = this.db
      .prepare(
        `
        SELECT f.session_id, f.entry_id, f.role, f.content, bm25(session_messages_fts) AS rank
        FROM session_messages_fts AS f
        LEFT JOIN session_tombstones AS t
          ON f.tenant_id = t.tenant_id AND f.session_id = t.session_id
        WHERE f.tenant_id = ? AND t.session_id IS NULL AND session_messages_fts MATCH ?
        ORDER BY rank ASC
        LIMIT ?
        `,
      )
      .all(options.tenantId, ftsQuery, limit) as Array<Record<string, unknown>>;

    return rows.map((r) => ({
      session_id: String(r["session_id"]),
      entry_id: String(r["entry_id"]),
      role: String(r["role"]),
      snippet: String(r["content"]).slice(0, 200),
    }));
  }

  /**
   * Mark session deleted with anti-resurrection tombstone in SQLite FTS.
   */
  public tombstoneDeleteSession(options: { tenantId: string; sessionId: string }): void {
    this.db
      .prepare("INSERT OR IGNORE INTO session_tombstones (tenant_id, session_id) VALUES (?, ?)")
      .run(options.tenantId, options.sessionId);
  }
}

/**
 * Synthesize error ToolResults for any dangling assistant tool_calls after a crash (prevents HTTP 400).
 */
export function repairOrphanedToolCalls(messages: readonly Message[]): Message[] {
  const seenResultIds = new Set<string>();
  for (const m of messages) {
    if (m.tool_result !== null) {
      seenResultIds.add(m.tool_result.call_id);
    }
  }
  const repaired: Message[] = [];
  for (const msg of messages) {
    repaired.push(msg);
    if (msg.role === "assistant" && msg.tool_calls.length > 0) {
      for (const tc of msg.tool_calls) {
        if (!seenResultIds.has(tc.call_id)) {
          seenResultIds.add(tc.call_id);
          repaired.push(
            createMessage({
              message_id: `repaired_${tc.call_id}`,
              role: "tool",
              content:
                '{"status":"error","ok":false,"error_code":"ORPHAN_TOOL_CALL_REPAIRED"}',
              tool_result: createToolResult({
                call_id: tc.call_id,
                tool_name: tc.name,
                envelope: ToolResultEnvelope.failure({
                  errorCode: "ORPHAN_TOOL_CALL_REPAIRED",
                  hint: "Prior turn crashed before tool completed; inspect state before retrying.",
                }),
                is_error: true,
              }),
            }),
          );
        }
      }
    }
  }
  return repaired;
}
