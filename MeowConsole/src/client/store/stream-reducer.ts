/**
 * 3D Convergent-Replica Stream Reducer (`ts` / `seq` / `epoch`) + Monotonic `revision` Barge-In Guard.
 *
 * Enforces ALL streaming correctness invariants:
 * - Deduplicates reconnected frames via `seenSeqs` (LangGraph `_SeenEventIds` + Vercel Workflow dedup).
 * - Discards stale frames whose `revision < activeRevision` (Ch04 §4.4 Barge-In / Steer race guard).
 * - Enforces Mastra monotonic tool state rank (`canAdvanceToolState`) so stale deltas never clobber terminal state.
 * - Remaps colliding provider block IDs (`0`, `1`) with `runId` namespace to avoid cross-step text concatenation.
 * - Detects `textBytes` watermark gaps (Dify Builder) signaling snapshot resync.
 * - Enforces Open Notebook 3-State Cancel Settlement (`user-stop`/`timeout` keeps partial answer!).
 * - Flags LLMWiki/LightRAG `reasoningOnlyEmptyAnswer` when thinking emitted tokens but final text is empty!
 */

import {
  A2UIOperationSchema,
  applyA2UIOperations,
} from "@/shared/a2ui-validator";
import type { CitationRecord, ConflictRecord } from "@/shared/citation-types";
import type { ApprovalTicketView } from "@/shared/crypto-types";
import {
  canAdvanceToolState,
  type CanonicalStreamEvent,
  type FinishReason,
  type TokenUsageSnapshot,
  type ToolInvocationState,
  type TurnState,
  type UIMessage,
  type UIMessagePart,
} from "@/shared/protocol";
import {
  sanitizeInlineCiteTags,
  stripOrphanChunkHandles,
} from "@/shared/security-guards";
import { mergeSharedStatePatch } from "@/shared/shared-state-bridge";

export interface StreamingRunState {
  readonly runId: string;
  readonly sessionId: string;
  readonly turnState: TurnState;
  readonly activeRevision: number;
  readonly lastSeq: number;
  readonly lastEpoch: number;
  readonly seenSeqs: ReadonlySet<number>;
  readonly observedTextBytes: number;
  readonly gapDetected: boolean;
  readonly sharedState: Record<string, unknown>;
  readonly message: UIMessage;
}

export function createInitialRunState(params: {
  readonly runId: string;
  readonly sessionId: string;
  readonly backend: UIMessage["backend"];
  readonly traceId?: string;
}): StreamingRunState {
  return {
    runId: params.runId,
    sessionId: params.sessionId,
    turnState: "streaming",
    activeRevision: 0,
    lastSeq: 0,
    lastEpoch: 1,
    seenSeqs: new Set<number>(),
    observedTextBytes: 0,
    gapDetected: false,
    sharedState: {},
    message: {
      id: `msg_asst_${params.runId}`,
      role: "assistant",
      createdAt: new Date().toISOString(),
      runId: params.runId,
      backend: params.backend,
      traceId: params.traceId,
      parts: [],
      citations: [],
      conflicts: [],
      refused: false,
      reasoningOnlyEmptyAnswer: false,
      needsHumanVerification: false,
      degradedBadges: [],
    },
  };
}

/** Merge a bidirectional AG-UI or MCP App context state patch into live run state safely. */
export function applySharedStateUpdate(
  state: StreamingRunState,
  patch: Record<string, unknown>,
): StreamingRunState {
  return {
    ...state,
    sharedState: mergeSharedStatePatch(state.sharedState, patch),
  };
}

/** Bump local monotonic `revision` on user Abort or Mid-Flight Steer so late stale frames are discarded. */
export function bumpRunRevision(state: StreamingRunState): StreamingRunState {
  return {
    ...state,
    activeRevision: state.activeRevision + 1,
  };
}

function utf8ByteLength(str: string): number {
  return new TextEncoder().encode(str).length;
}

function formatLineRange(raw: unknown): string | undefined {
  if (typeof raw === "string" && raw.trim().length > 0) {
    return raw.trim();
  }
  if (Array.isArray(raw) && raw.length >= 2) {
    const start = Number(raw[0]);
    const end = Number(raw[1]);
    if (Number.isFinite(start) && Number.isFinite(end)) {
      return `L${start}-L${end}`;
    }
  }
  return undefined;
}

/**
 * Normalize camelCase or snake_case citation payloads from MeowRAG / MeowWiki / MeowVoice
 * into canonical `CitationRecord` objects (BOTH for array `payload.citations` AND single-object frames).
 */
export function normalizeCitationRecord(
  rawInput: unknown,
  fallbackIndex: number,
): CitationRecord | null {
  if (!rawInput || typeof rawInput !== "object" || Array.isArray(rawInput)) {
    return null;
  }
  const raw = rawInput as Record<string, unknown>;
  const hasCitationFields =
    typeof raw.handle === "string" ||
    typeof raw.docId === "string" ||
    typeof raw.doc_id === "string" ||
    typeof raw.chunkId === "string" ||
    typeof raw.chunk_id === "string" ||
    typeof raw.slug === "string" ||
    typeof raw.page_slug === "string" ||
    typeof raw.title === "string" ||
    typeof raw.verbatimQuote === "string" ||
    typeof raw.verbatim_quote === "string" ||
    typeof raw.quote === "string" ||
    typeof raw.excerpt === "string";
  if (!hasCitationFields) {
    return null;
  }

  const rawChunkId =
    typeof raw.chunkId === "string" && raw.chunkId.trim()
      ? raw.chunkId.trim()
      : typeof raw.chunk_id === "string" && raw.chunk_id.trim()
        ? raw.chunk_id.trim()
        : undefined;
  const rawSlug =
    typeof raw.slug === "string" && raw.slug.trim()
      ? raw.slug.trim()
      : typeof raw.page_slug === "string" && raw.page_slug.trim()
        ? raw.page_slug.trim()
        : undefined;

  let handle: string;
  if (typeof raw.handle === "string" && raw.handle.trim()) {
    handle = raw.handle.trim();
  } else if (rawChunkId) {
    handle = rawChunkId.startsWith("chunk://") ? rawChunkId : `chunk://${rawChunkId}`;
  } else if (rawSlug) {
    handle = `chunk://${rawSlug}`;
  } else {
    handle = `chunk://${fallbackIndex}`;
  }

  const docId = String(raw.docId ?? raw.doc_id ?? rawSlug ?? "doc_live");
  const chunkId = rawChunkId ?? rawSlug ?? handle;
  const title = String(raw.title ?? raw.doc_title ?? rawSlug ?? raw.doc_id ?? raw.docId ?? "Grounded Evidence");
  const lineRange = formatLineRange(raw.lineRange ?? raw.line_range);
  const rawSourceType = raw.sourceType ?? raw.source_type;
  const sourceType: CitationRecord["sourceType"] =
    rawSourceType === "wiki_page" ||
    rawSourceType === "raw_source" ||
    rawSourceType === "pdf_page" ||
    rawSourceType === "code_line" ||
    rawSourceType === "rag_chunk"
      ? rawSourceType
      : rawSlug
        ? "wiki_page"
        : "rag_chunk";

  const pageNoRaw = raw.pageNo ?? raw.page_no ?? raw.start_page_number;
  const pageNo =
    typeof pageNoRaw === "number" && Number.isInteger(pageNoRaw) && pageNoRaw > 0
      ? pageNoRaw
      : undefined;

  const charStartRaw = raw.charStart ?? raw.char_start ?? raw.start_char_index;
  const charEndRaw = raw.charEnd ?? raw.char_end ?? raw.end_char_index;
  const charStart =
    typeof charStartRaw === "number" && Number.isInteger(charStartRaw) && charStartRaw >= 0
      ? charStartRaw
      : undefined;
  const charEnd =
    typeof charEndRaw === "number" && Number.isInteger(charEndRaw) && charEndRaw >= 0
      ? charEndRaw
      : undefined;

  const blockStartRaw = raw.blockStart ?? raw.block_start ?? raw.start_block_index;
  const blockEndRaw = raw.blockEnd ?? raw.block_end ?? raw.end_block_index;
  const blockStart =
    typeof blockStartRaw === "number" && Number.isInteger(blockStartRaw) && blockStartRaw >= 0
      ? blockStartRaw
      : undefined;
  const blockEnd =
    typeof blockEndRaw === "number" && Number.isInteger(blockEndRaw) && blockEndRaw >= 0
      ? blockEndRaw
      : undefined;

  const rawLocType = raw.locationType ?? raw.location_type ?? raw.type;
  const locationType: CitationRecord["locationType"] =
    rawLocType === "char_location" ||
    rawLocType === "page_location" ||
    rawLocType === "content_block_location"
      ? rawLocType
      : charStart !== undefined && charEnd !== undefined
        ? "char_location"
        : blockStart !== undefined
          ? "content_block_location"
          : pageNo !== undefined
            ? "page_location"
            : undefined;

  return {
    handle,
    docId,
    chunkId,
    title,
    sectionPath:
      typeof raw.sectionPath === "string"
        ? raw.sectionPath
        : typeof raw.section_path === "string"
          ? raw.section_path
          : undefined,
    verbatimQuote: String(
      raw.verbatimQuote ?? raw.verbatim_quote ?? raw.quote ?? raw.excerpt ?? raw.cited_text ?? "",
    ),
    sourceContent:
      typeof raw.sourceContent === "string"
        ? raw.sourceContent
        : typeof raw.source_content === "string"
          ? raw.source_content
          : undefined,
    sourceUrl:
      typeof raw.sourceUrl === "string"
        ? raw.sourceUrl
        : typeof raw.source_url === "string"
          ? raw.source_url
          : undefined,
    pageNo,
    lineRange,
    locationType,
    charStart,
    charEnd,
    blockStart,
    blockEnd,
    bboxVisuallyVerified: Boolean(
      raw.bboxVisuallyVerified ?? raw.bbox_visually_verified ?? false,
    ),
    preBoostScore:
      typeof raw.preBoostScore === "number"
        ? raw.preBoostScore
        : typeof raw.pre_boost_score === "number"
          ? raw.pre_boost_score
          : undefined,
    compositeScore:
      typeof raw.compositeScore === "number"
        ? raw.compositeScore
        : typeof raw.composite_score === "number"
          ? raw.composite_score
          : undefined,
    verbatimVerified: Boolean(
      raw.verbatimVerified ?? raw.verbatim_verified ?? true,
    ),
    staleWarning: Boolean(raw.staleWarning ?? raw.stale_warning ?? false),
    sourceType,
  };
}

export function applyCanonicalStreamEvent(
  state: StreamingRunState,
  ev: CanonicalStreamEvent,
): StreamingRunState {
  // 1. Dedup replayed or duplicate SSE frames by monotonic seq
  if (state.seenSeqs.has(ev.seq)) {
    return state;
  }

  // 2. 3D Convergent Epoch / Revision guard: reject obsolete epochs or pre-steer stale deltas!
  if (ev.epoch < state.lastEpoch) {
    return state;
  }
  if (
    ev.revision < state.activeRevision &&
    ev.type !== "run_aborted" &&
    ev.type !== "run_completed" &&
    ev.type !== "steer_accepted"
  ) {
    // Advance observedTextBytes watermark for intentionally discarded old-revision frames
    // so subsequent new-revision text_delta frames don't trigger false-positive gapDetected!
    const nextSeen = new Set(state.seenSeqs);
    nextSeen.add(ev.seq);
    return {
      ...state,
      lastSeq: Math.max(state.lastSeq, ev.seq),
      seenSeqs: nextSeen,
      observedTextBytes:
        ev.textBytes > state.observedTextBytes ? ev.textBytes : state.observedTextBytes,
    };
  }

  const nextSeen = new Set(state.seenSeqs);
  nextSeen.add(ev.seq);

  let nextTurnState: TurnState = state.turnState;
  let nextRevision = Math.max(state.activeRevision, ev.revision);
  let observedTextBytes = state.observedTextBytes;
  let gapDetected = state.gapDetected;
  let sharedState = state.sharedState;
  const parts: UIMessagePart[] = state.message.parts.map((p) => ({ ...p }));
  let citations = [...state.message.citations];
  let conflicts = [...state.message.conflicts];
  let usage: TokenUsageSnapshot | undefined = state.message.usage;
  let finishReason: FinishReason | undefined = state.message.finishReason;
  let refused = state.message.refused;
  let refusalReason = state.message.refusalReason;
  let reasoningOnlyEmptyAnswer = state.message.reasoningOnlyEmptyAnswer;
  let needsHumanVerification = state.message.needsHumanVerification;
  const degradedBadges = [...state.message.degradedBadges];

  const payload = ev.payload;

  switch (ev.type) {
    case "run_started": {
      nextTurnState = "streaming";
      break;
    }

    case "thinking_start": {
      const blockId = `${ev.runId}:${String(payload.blockId ?? "think")}`;
      parts.push({
        type: "thinking",
        thinking: {
          blockId,
          summary: String(payload.summary ?? "深度推理中…"),
          safeDisplayText: "",
          redacted: Boolean(payload.redacted ?? false),
          opaqueSignature:
            typeof payload.opaqueSignature === "string" ? payload.opaqueSignature : undefined,
          startedAtMs: ev.ts,
        },
      });
      break;
    }

    case "thinking_delta": {
      const blockId = `${ev.runId}:${String(payload.blockId ?? "think")}`;
      const delta = String(payload.delta ?? "");
      const idx = parts.findIndex((p) => p.type === "thinking" && p.thinking.blockId === blockId);
      if (idx !== -1) {
        const cur = parts[idx]!;
        if (cur.type === "thinking") {
          parts[idx] = {
            type: "thinking",
            thinking: {
              ...cur.thinking,
              safeDisplayText: cur.thinking.safeDisplayText + delta,
            },
          };
        }
      } else {
        parts.push({
          type: "thinking",
          thinking: {
            blockId,
            summary: "思考过程",
            safeDisplayText: delta,
            redacted: false,
            startedAtMs: ev.ts,
          },
        });
      }
      break;
    }

    case "thinking_end": {
      const blockId = `${ev.runId}:${String(payload.blockId ?? "think")}`;
      const idx = parts.findIndex((p) => p.type === "thinking" && p.thinking.blockId === blockId);
      if (idx !== -1) {
        const cur = parts[idx]!;
        if (cur.type === "thinking") {
          parts[idx] = {
            type: "thinking",
            thinking: { ...cur.thinking, endedAtMs: ev.ts },
          };
        }
      }
      break;
    }

    case "text_start": {
      // Namespace provider numeric block IDs (`0`, `1`) with runId to prevent cross-step collisions (Mastra fix!)
      const partId = `${ev.runId}:${String(payload.partId ?? "0")}`;
      const phase = payload.phase === "commentary" ? "commentary" : "final";
      if (!parts.some((p) => p.type === "text" && p.partId === partId)) {
        parts.push({ type: "text", partId, text: "", phase });
      }
      break;
    }

    case "text_delta": {
      const phase: "commentary" | "final" =
        payload.phase === "commentary" ? "commentary" : "final";
      const basePartId = String(payload.partId ?? (phase === "commentary" ? "commentary" : "0"));
      const partId = `${ev.runId}:${basePartId}`;
      const delta = String(payload.delta ?? "");
      observedTextBytes += utf8ByteLength(delta);
      if (ev.textBytes > 0 && ev.textBytes !== observedTextBytes) {
        gapDetected = true;
      }
      const idx = parts.findIndex((p) => p.type === "text" && p.partId === partId);
      const buildInspectedPages = (): ReadonlySet<string> => {
        const set = new Set<string>();
        for (const c of citations) {
          if (c.bboxVisuallyVerified && c.docId && c.pageNo !== undefined) {
            set.add(`${c.docId}:${c.pageNo}`);
          }
        }
        return set;
      };
      if (idx !== -1) {
        const cur = parts[idx]!;
        if (cur.type === "text") {
          const nextText = cur.text + delta;
          const sanitizedText = nextText.includes("<cite")
            ? sanitizeInlineCiteTags(nextText, buildInspectedPages()).sanitized
            : nextText;
          parts[idx] = { ...cur, text: sanitizedText };
        }
      } else {
        const sanitizedDelta = delta.includes("<cite")
          ? sanitizeInlineCiteTags(delta, buildInspectedPages()).sanitized
          : delta;
        parts.push({ type: "text", partId, text: sanitizedDelta, phase });
      }
      break;
    }

    case "message_replace": {
      // Dify live moderation retraction: cleanly replaces streamed text part
      const replacement = String(payload.text ?? "[内容已被安全审核替换]");
      const idx = parts.findIndex((p) => p.type === "text");
      if (idx !== -1) {
        const cur = parts[idx]!;
        if (cur.type === "text") {
          parts[idx] = { ...cur, text: replacement };
        }
      } else {
        parts.push({ type: "text", partId: `${ev.runId}:replaced`, text: replacement, phase: "final" });
      }
      break;
    }

    case "tool_call_start": {
      const toolCallId = String(payload.toolCallId ?? `tc_${ev.seq}`);
      const initialState: ToolInvocationState =
        payload.state === "call" ? "call" : "partial-call";
      if (!parts.some((p) => p.type === "tool" && p.tool.toolCallId === toolCallId)) {
        parts.push({
          type: "tool",
          tool: {
            toolCallId,
            toolName: String(payload.toolName ?? "unknown_tool"),
            riskTier: (payload.riskTier as "L0_READ" | "L1_REVERSIBLE_WRITE" | "L2_HIGH_RISK_WRITE" | "L3_CRITICAL_RESTRICTED") ?? "L0_READ",
            state: initialState,
            argsRedacted:
              payload.argsRedacted && typeof payload.argsRedacted === "object"
                ? (payload.argsRedacted as Record<string, unknown>)
                : {},
            truncated: false,
            ...(payload.mcpApp && typeof payload.mcpApp === "object"
              ? {
                  mcpApp: payload.mcpApp as UIMessagePart & { type: "tool" } extends {
                    tool: infer T;
                  }
                    ? T extends { mcpApp?: infer M }
                      ? M
                      : never
                    : never,
                }
              : {}),
          },
        });
      }
      break;
    }

    case "tool_call_args_delta": {
      const toolCallId = String(payload.toolCallId ?? "");
      const delta = String(payload.delta ?? "");
      const idx = parts.findIndex((p) => p.type === "tool" && p.tool.toolCallId === toolCallId);
      if (idx !== -1) {
        const cur = parts[idx]!;
        if (cur.type === "tool" && canAdvanceToolState(cur.tool.state, "partial-call")) {
          parts[idx] = {
            type: "tool",
            tool: {
              ...cur.tool,
              argsPartialRaw: (cur.tool.argsPartialRaw ?? "") + delta,
            },
          };
        }
      }
      break;
    }

    case "tool_call_result": {
      const toolCallId = String(payload.toolCallId ?? "");
      const nextToolState: ToolInvocationState =
        (payload.state as ToolInvocationState | undefined) ?? "output-available";
      const idx = parts.findIndex((p) => p.type === "tool" && p.tool.toolCallId === toolCallId);
      if (idx !== -1) {
        const cur = parts[idx]!;
        if (cur.type === "tool" && canAdvanceToolState(cur.tool.state, nextToolState)) {
          parts[idx] = {
            type: "tool",
            tool: {
              ...cur.tool,
              state: nextToolState,
              durationMs: typeof payload.durationMs === "number" ? payload.durationMs : cur.tool.durationMs,
              outputPreview:
                typeof payload.outputPreview === "string"
                  ? payload.outputPreview
                  : cur.tool.outputPreview,
              truncated: Boolean(payload.truncated ?? cur.tool.truncated),
              spillUri: typeof payload.spillUri === "string" ? payload.spillUri : cur.tool.spillUri,
              errorCode: typeof payload.errorCode === "string" ? payload.errorCode : cur.tool.errorCode,
              selfHealHint:
                typeof payload.selfHealHint === "string" ? payload.selfHealHint : cur.tool.selfHealHint,
              mcpApp:
                payload.mcpApp && typeof payload.mcpApp === "object"
                  ? (payload.mcpApp as UIMessagePart & { type: "tool" } extends { tool: infer T }
                      ? T extends { mcpApp?: infer M }
                        ? M
                        : never
                      : never)
                  : cur.tool.mcpApp,
            },
          };
        }
      }
      break;
    }

    case "subagent_delta": {
      // Strictly attribute by executorId + taskId (NEVER array index — Ch11 §11.3!)
      const executorId = String(payload.executorId ?? `sub_${ev.seq}`);
      const taskId = String(payload.taskId ?? "default");
      const status =
        (payload.status as "running" | "completed" | "degraded" | "contested" | "failed") ??
        "running";
      const idx = parts.findIndex(
        (p) =>
          p.type === "subagent" &&
          p.subagent.executorId === executorId &&
          p.subagent.taskId === taskId,
      );
      const entry = {
        executorId,
        role: String(payload.role ?? "Subagent"),
        taskId,
        status,
        summary: String(payload.summary ?? ""),
        elapsedMs: typeof payload.elapsedMs === "number" ? payload.elapsedMs : 0,
      };
      if (idx !== -1) {
        parts[idx] = { type: "subagent", subagent: entry };
      } else {
        parts.push({ type: "subagent", subagent: entry });
      }
      if (status === "degraded" && !degradedBadges.includes(`DEGRADED:${entry.role}`)) {
        degradedBadges.push(`DEGRADED:${entry.role}`);
      }
      break;
    }

    case "citation_ready": {
      if (Array.isArray(payload.citations)) {
        const normalizedList: CitationRecord[] = [];
        for (let i = 0; i < payload.citations.length; i += 1) {
          const item = normalizeCitationRecord(payload.citations[i], i + 1);
          if (item) normalizedList.push(item);
        }
        citations = normalizedList;
      } else {
        const rawSingle =
          payload.citation && typeof payload.citation === "object" && !Array.isArray(payload.citation)
            ? payload.citation
            : payload;
        const normalized = normalizeCitationRecord(rawSingle, citations.length + 1);
        if (normalized) {
          const existingIdx = citations.findIndex((c) => c.handle === normalized.handle);
          if (existingIdx !== -1) {
            citations[existingIdx] = normalized;
          } else {
            citations.push(normalized);
          }
        }
      }
      break;
    }

    case "conflict_detected": {
      if (Array.isArray(payload.conflicts)) {
        conflicts = payload.conflicts as ConflictRecord[];
      }
      break;
    }

    case "approval_required": {
      if (payload.ticket && typeof payload.ticket === "object") {
        const ticket = payload.ticket as ApprovalTicketView;
        nextTurnState = "awaiting_approval";
        const idx = parts.findIndex(
          (p) => p.type === "approval" && p.ticket.ticketId === ticket.ticketId,
        );
        if (idx !== -1) {
          parts[idx] = { type: "approval", ticket };
        } else {
          parts.push({ type: "approval", ticket });
        }
      }
      break;
    }

    case "approval_resolved": {
      const ticketId = String(payload.ticketId ?? "");
      const idx = parts.findIndex((p) => p.type === "approval" && p.ticket.ticketId === ticketId);
      if (idx !== -1) {
        const cur = parts[idx]!;
        if (cur.type === "approval") {
          parts[idx] = {
            type: "approval",
            ticket: {
              ...cur.ticket,
              status:
                (payload.status as ApprovalTicketView["status"]) ?? "EXECUTED",
            },
          };
        }
      }
      break;
    }

    case "a2ui_surface":
    case "async_task_card": {
      const surfaceId = String(payload.surfaceId ?? `surf_${ev.seq}`);
      const incomingPayload = payload.payload ?? payload.card ?? payload;
      const rawOps = Array.isArray(payload.operations)
        ? payload.operations
        : incomingPayload &&
            typeof incomingPayload === "object" &&
            !Array.isArray(incomingPayload) &&
            Array.isArray((incomingPayload as Record<string, unknown>).operations)
          ? ((incomingPayload as Record<string, unknown>).operations as unknown[])
          : null;
      const existingIdx = parts.findIndex(
        (p) => p.type === "a2ui" && p.surfaceId === surfaceId,
      );

      if (existingIdx !== -1 && rawOps && rawOps.length > 0) {
        const validOps = rawOps
          .map((o) => A2UIOperationSchema.safeParse(o))
          .filter((r) => r.success)
          .map((r) => r.data);
        const existingPart = parts[existingIdx]!;
        if (existingPart.type === "a2ui" && validOps.length > 0) {
          const patched = applyA2UIOperations(existingPart.payload, validOps);
          parts[existingIdx] = {
            type: "a2ui",
            surfaceId,
            payload: patched.surface,
          };
          break;
        }
      }

      if (existingIdx !== -1) {
        parts[existingIdx] = {
          type: "a2ui",
          surfaceId,
          payload: incomingPayload,
        };
      } else {
        parts.push({
          type: "a2ui",
          surfaceId,
          payload: incomingPayload,
        });
      }
      break;
    }

    case "echo_brief": {
      const briefId = String(payload.briefId ?? payload.brief_id ?? `brief_${ev.seq}`);
      const verbatimQuotes = Array.isArray(payload.verbatimQuotes)
        ? (payload.verbatimQuotes as string[])
        : Array.isArray(payload.verbatim_quotes)
          ? (payload.verbatim_quotes as string[])
          : [];
      const modelInferences = Array.isArray(payload.modelInferences)
        ? (payload.modelInferences as string[])
        : Array.isArray(payload.model_inferences)
          ? (payload.model_inferences as string[])
          : payload.extracted_fields && typeof payload.extracted_fields === "object" && !Array.isArray(payload.extracted_fields)
            ? Object.entries(payload.extracted_fields as Record<string, unknown>).map(
                ([k, v]) => `${k}: ${String(v)}`,
              )
            : [];
      const proposedGoal = String(
        payload.proposedGoal ?? payload.proposed_goal ?? payload.proposed_action ?? "",
      );
      const constraints = Array.isArray(payload.constraints)
        ? (payload.constraints as string[])
        : [];
      const openQuestions = Array.isArray(payload.openQuestions)
        ? (payload.openQuestions as string[])
        : Array.isArray(payload.open_questions)
          ? (payload.open_questions as string[])
          : [];
      const revisionsDetected = Array.isArray(payload.revisionsDetected)
        ? (payload.revisionsDetected as string[])
        : Array.isArray(payload.revisions_detected)
          ? (payload.revisions_detected as string[])
          : [];
      const confirmed = Boolean(payload.confirmed ?? false);
      const confirmedAt =
        typeof payload.confirmedAt === "string" ? payload.confirmedAt : undefined;
      const revisedInput =
        typeof payload.revisedInput === "string" ? payload.revisedInput : undefined;
      const nextBrief: UIMessagePart = {
        type: "echo-brief",
        briefId,
        verbatimQuotes,
        modelInferences,
        proposedGoal,
        constraints,
        openQuestions,
        revisionsDetected,
        confirmed,
        ...(confirmedAt ? { confirmedAt } : {}),
        ...(revisedInput ? { revisedInput } : {}),
      };
      const existingIdx = parts.findIndex(
        (p) => p.type === "echo-brief" && p.briefId === briefId,
      );
      if (existingIdx !== -1) {
        parts[existingIdx] = nextBrief;
      } else {
        parts.push(nextBrief);
      }
      if (!confirmed) {
        nextTurnState = "awaiting_followup";
      }
      break;
    }

    case "artifact_updated": {
      const artifactId = String(payload.artifactId ?? payload.artifact_id ?? "");
      if (artifactId) {
        const rawKind = String(payload.kind ?? "markdown");
        const kind: "table" | "sql" | "report" | "markdown" | "code" =
          rawKind === "table" ||
          rawKind === "sql" ||
          rawKind === "report" ||
          rawKind === "code"
            ? rawKind
            : "markdown";
        const refPart: UIMessagePart = {
          type: "artifact-ref",
          artifactId,
          title: String(payload.title ?? artifactId),
          kind,
          version:
            typeof payload.version === "number" && Number.isInteger(payload.version) && payload.version > 0
              ? payload.version
              : 1,
          summary: typeof payload.summary === "string" ? payload.summary : undefined,
        };
        const existingIdx = parts.findIndex(
          (p) => p.type === "artifact-ref" && p.artifactId === artifactId,
        );
        if (existingIdx !== -1) {
          parts[existingIdx] = refPart;
        } else {
          parts.push(refPart);
        }
      }
      break;
    }

    case "usage_updated": {
      if (payload.usage && typeof payload.usage === "object") {
        usage = payload.usage as TokenUsageSnapshot;
      }
      break;
    }

    case "steer_accepted": {
      nextRevision = Math.max(nextRevision, ev.revision);
      parts.push({
        type: "notice",
        severity: "info",
        code: "STEER_INJECTED",
        message: `已注入中途中继转向指令（revision=${nextRevision}）：${String(
          payload.instruction ?? JSON.stringify(payload.instructions ?? ""),
        )}`,
        recoverable: true,
      });
      break;
    }

    case "run_completed": {
      finishReason = (payload.finishReason as FinishReason | undefined) ?? "stop";
      if (finishReason === "content-filter" || payload.refused === true) {
        refused = true;
        refusalReason = String(
          payload.refusalReason ??
            payload.refusal_reason ??
            payload.reason ??
            "Insufficient grounded evidence or safety policy refusal.",
        );
        parts.push({
          type: "notice",
          severity: "refusal",
          code: "GROUNDING_REFUSAL",
          message: refusalReason,
          recoverable: true,
        });
      }
      if (payload.needsHumanVerification === true || payload.needs_human_verification === true) {
        needsHumanVerification = true;
        if (!degradedBadges.includes("NEEDS_HUMAN_VERIFICATION")) {
          degradedBadges.push("NEEDS_HUMAN_VERIFICATION");
        }
      }
      const rawWarnings = payload.verificationWarnings ?? payload.verification_warnings;
      if (Array.isArray(rawWarnings)) {
        for (const w of rawWarnings) {
          if (typeof w === "string" && w.trim()) {
            const warningText = w.trim();
            if (!degradedBadges.includes(`WARN:${warningText}`)) {
              degradedBadges.push(`WARN:${warningText}`);
            }
            parts.push({
              type: "notice",
              severity: "warning",
              code: "VERIFICATION_WARNING",
              message: warningText,
              recoverable: true,
            });
          }
        }
      }
      // Strip hallucinated <cite box=.../> tags for uninspected PDF pages AND orphan [chunk://N] handles!
      const visuallyInspectedPages = new Set<string>();
      for (const c of citations) {
        if (c.bboxVisuallyVerified && c.docId && c.pageNo !== undefined) {
          visuallyInspectedPages.add(`${c.docId}:${c.pageNo}`);
        }
      }
      const served = citations.length > 0 ? new Set(citations.map((c) => c.handle)) : null;
      for (let i = 0; i < parts.length; i += 1) {
        const cur = parts[i]!;
        if (cur.type === "text") {
          let nextText = cur.text;
          if (nextText.includes("<cite")) {
            nextText = sanitizeInlineCiteTags(nextText, visuallyInspectedPages).sanitized;
          }
          if (served) {
            const check = stripOrphanChunkHandles(nextText, served);
            if (check.strippedHandles.length > 0) {
              nextText = check.cleaned;
            }
          }
          if (nextText !== cur.text) {
            parts[i] = { ...cur, text: nextText };
          }
        }
      }
      // LLMWiki / LightRAG Reasoning-Only Empty-Answer Detector!
      const hasThinking = parts.some(
        (p) => p.type === "thinking" && p.thinking.safeDisplayText.trim().length > 0,
      );
      const hasFinalText = parts.some(
        (p) => p.type === "text" && p.text.trim().length > 0,
      );
      const hasApprovalOrA2ui = parts.some(
        (p) => p.type === "approval" || p.type === "a2ui" || p.type === "tool",
      );
      if (hasThinking && !hasFinalText && !hasApprovalOrA2ui) {
        reasoningOnlyEmptyAnswer = true;
      }
      nextTurnState =
        finishReason === "approval-pending" ? "awaiting_approval" : "completed";
      break;
    }

    case "run_aborted": {
      // Open Notebook 3-State Settlement: USER_STOP keeps partial output intact!
      finishReason = "user-stop";
      nextTurnState = "resumable";
      parts.push({
        type: "notice",
        severity: "warning",
        code: "RUN_ABORTED_PARTIAL_PRESERVED",
        message: "已响应硬中断请求；此前已接收的流式内容与工具证据已完整保留。",
        recoverable: true,
      });
      break;
    }

    case "run_error": {
      finishReason = "error";
      nextTurnState = "error";
      parts.push({
        type: "notice",
        severity: "error",
        code: String(payload.errorCode ?? "STREAM_ERROR"),
        message: String(payload.message ?? "流式连接中断或后端执行失败。"),
        recoverable: true,
      });
      break;
    }

    case "mcp_progress": {
      const progressId = String(payload.progressId ?? payload.progress_id ?? `prog_${ev.seq}`);
      const entry = {
        progressId,
        toolName: typeof payload.toolName === "string" ? payload.toolName : undefined,
        progress: Number(payload.progress ?? 0) || 0,
        total:
          typeof payload.total === "number" && payload.total > 0 ? payload.total : undefined,
        etaSeconds:
          typeof payload.etaSeconds === "number" && payload.etaSeconds >= 0
            ? payload.etaSeconds
            : undefined,
        message: String(payload.message ?? ""),
        backgroundable: payload.backgroundable !== false,
      };
      const idx = parts.findIndex(
        (p) => p.type === "mcp-progress" && p.progress.progressId === progressId,
      );
      if (idx !== -1) {
        parts[idx] = { type: "mcp-progress", progress: entry };
      } else {
        parts.push({ type: "mcp-progress", progress: entry });
      }
      break;
    }

    case "mcp_elicit": {
      const elicitId = String(payload.elicitId ?? payload.elicit_id ?? `elicit_${ev.seq}`);
      const rawFields = Array.isArray(payload.fields) ? payload.fields : [];
      const fields = rawFields
        .filter((f): f is Record<string, unknown> => Boolean(f && typeof f === "object"))
        .map((f, i) => ({
          key: String(f.key ?? f.name ?? `field_${i + 1}`),
          label: String(f.label ?? f.title ?? f.key ?? `参数 ${i + 1}`),
          required: Boolean(f.required ?? false),
          placeholder: typeof f.placeholder === "string" ? f.placeholder : undefined,
        }));
      const entry = {
        elicitId,
        toolName: typeof payload.toolName === "string" ? payload.toolName : undefined,
        prompt: String(payload.prompt ?? "请补充继续执行所需信息"),
        fields,
        responded: Boolean(payload.responded ?? false),
        responseSummary:
          typeof payload.responseSummary === "string" ? payload.responseSummary : undefined,
      };
      const idx = parts.findIndex(
        (p) => p.type === "mcp-elicit" && p.elicit.elicitId === elicitId,
      );
      if (idx !== -1) {
        parts[idx] = { type: "mcp-elicit", elicit: entry };
      } else {
        parts.push({ type: "mcp-elicit", elicit: entry });
      }
      if (!entry.responded) {
        nextTurnState = "awaiting_followup";
      }
      break;
    }

    case "plan_updated": {
      type PlanStep = {
        stepId: string;
        label: string;
        status: "pending" | "running" | "completed" | "failed";
        detail?: string;
      };
      const normalizeStatus = (raw: unknown): PlanStep["status"] => {
        const s = String(raw ?? "").toLowerCase();
        if (s === "completed" || s === "done" || s === "node_completed") return "completed";
        if (s === "running" || s === "in_progress" || s === "node_started") return "running";
        if (s === "failed" || s === "error") return "failed";
        return "pending";
      };

      const existingIdx = parts.findIndex((p) => p.type === "plan");
      const currentSteps: PlanStep[] =
        existingIdx !== -1 && parts[existingIdx]?.type === "plan"
          ? [...parts[existingIdx]!.steps]
          : [];

      if (Array.isArray(payload.steps)) {
        const nextSteps: PlanStep[] = [];
        for (let i = 0; i < payload.steps.length; i += 1) {
          const item = payload.steps[i];
          if (typeof item === "string") {
            nextSteps.push({ stepId: `step_${i + 1}`, label: item, status: "pending" });
          } else if (item && typeof item === "object") {
            const rec = item as Record<string, unknown>;
            nextSteps.push({
              stepId: String(rec.stepId ?? rec.id ?? `step_${i + 1}`),
              label: String(rec.label ?? rec.title ?? rec.name ?? `步骤 ${i + 1}`),
              status: normalizeStatus(rec.status),
              detail: typeof rec.detail === "string" ? rec.detail : undefined,
            });
          }
        }
        if (nextSteps.length > 0) {
          if (existingIdx !== -1) parts[existingIdx] = { type: "plan", steps: nextSteps };
          else parts.push({ type: "plan", steps: nextSteps });
        }
      } else {
        const nodeId = String(payload.node ?? payload.node_id ?? payload.step_id ?? payload.stage ?? `step_${ev.seq}`);
        const label = String(payload.label ?? payload.node ?? payload.stage ?? nodeId);
        const status = normalizeStatus(payload.status ?? payload.stage);
        const detail = typeof payload.summary === "string" ? payload.summary : undefined;
        const stepIdx = currentSteps.findIndex((s) => s.stepId === nodeId);
        const stepObj: PlanStep = { stepId: nodeId, label, status, ...(detail ? { detail } : {}) };
        if (stepIdx !== -1) currentSteps[stepIdx] = stepObj;
        else currentSteps.push(stepObj);
        if (existingIdx !== -1) parts[existingIdx] = { type: "plan", steps: currentSteps };
        else parts.push({ type: "plan", steps: currentSteps });
      }
      break;
    }

    case "state_delta": {
      const patchObj =
        payload.statePatch && typeof payload.statePatch === "object" && !Array.isArray(payload.statePatch)
          ? (payload.statePatch as Record<string, unknown>)
          : payload.shared_state &&
              typeof payload.shared_state === "object" &&
              !Array.isArray(payload.shared_state)
            ? (payload.shared_state as Record<string, unknown>)
            : payload.state && typeof payload.state === "object" && !Array.isArray(payload.state)
              ? (payload.state as Record<string, unknown>)
              : null;
      if (patchObj) {
        sharedState = mergeSharedStatePatch(sharedState, patchObj);
      }
      break;
    }

    case "text_end":
      break;
  }

  return {
    ...state,
    turnState: nextTurnState,
    activeRevision: nextRevision,
    lastSeq: Math.max(state.lastSeq, ev.seq),
    lastEpoch: Math.max(state.lastEpoch, ev.epoch),
    seenSeqs: nextSeen,
    observedTextBytes,
    gapDetected,
    sharedState,
    message: {
      ...state.message,
      parts,
      citations,
      conflicts,
      usage,
      finishReason,
      refused,
      refusalReason,
      reasoningOnlyEmptyAnswer,
      needsHumanVerification,
      degradedBadges,
    },
  };
}
