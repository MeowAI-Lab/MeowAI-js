/**
 * Singleton Stateless-Ready BFF ConsoleRuntime (Pure Zero-Example Template, Tenant-Isolated).
 *
 * Starts with clean empty state (0 pre-seeded sessions, tickets, conflicts, memories, or wiki pages).
 * Every runtime store (runs, event metadata, sessions, approvals, receipts, conflicts, memories,
 * spill blobs, MCP Apps, wiki snapshots, spend caps & quotas) is strictly isolated by `tenantId`.
 */

import { createHash, randomUUID } from "node:crypto";
import type { ConflictRecord, MemoryItem } from "@/shared/citation-types";
import type { ApprovalTicketView } from "@/shared/crypto-types";
import {
  applyTargetedLineRewrite,
  validateArtifactContent,
  type ArtifactKind,
  type ArtifactRecord,
  type ArtifactVersion,
  type AsyncTaskRecord,
  type AsyncTaskStatus,
} from "@/shared/interaction-modes";
import type {
  BackendKind,
  KillSwitchLevel,
  SessionSummary,
  UIMessage,
  WikiWorkbenchSnapshot,
} from "@/shared/protocol";
import { validateSpendCapUpdate } from "@/shared/cost-math";
import { getHmacSecret, type SessionPrincipal } from "@/server/auth/session";
import {
  ApprovalControlPlane,
  PinnedKeyRegistry,
  type OpsControlSnapshot,
} from "@/server/crypto/receipts";
import { ConsoleSqliteStore } from "@/server/storage/console-sqlite-store";
import { DurableEventLog, type RunOwnershipMetadata } from "@/server/streaming/event-log";
import { TelemetryRecorder } from "@/server/telemetry/otel";

interface ActiveRunEntry {
  readonly runId: string;
  readonly sessionId: string;
  readonly tenantId: string;
  readonly ownerId: string;
  readonly backend: BackendKind;
  readonly controller: AbortController;
  revision: number;
  readonly steerQueue: string[];
  remoteRunId?: string;
  lastRemoteEventId?: string;
}

interface StoredSession extends SessionSummary {
  messages: UIMessage[];
}

export interface RegisteredMcpApp {
  readonly resourceUri: string;
  readonly title: string;
  readonly html: string;
  readonly sha256Fingerprint: string;
  readonly allowedTools: string[];
  readonly readOnlyTools?: string[];
  readonly tenantId: string;
  readonly ownerId: string;
}

/** Validate SEP-1865 MCP App resource URI scheme (`ui://` or legacy `mcp-app://`, no traversal/control chars). */
export function isValidMcpAppUri(rawUri: string): boolean {
  const trimmed = rawUri.trim();
  if (!trimmed || trimmed.length > 256) return false;
  if (/[\u0000-\u001F\u007F\s\\]/.test(trimmed)) return false;
  if (!trimmed.startsWith("ui://") && !trimmed.startsWith("mcp-app://")) return false;
  const rest = trimmed.slice(trimmed.indexOf("://") + 3);
  if (!rest || rest.includes("..")) return false;
  return true;
}

interface TenantScopedConflict {
  readonly tenantId: string;
  readonly ownerId: string;
  readonly record: ConflictRecord;
}

interface TenantScopedMemory {
  readonly tenantId: string;
  readonly ownerId: string;
  readonly item: MemoryItem;
}

interface TenantScopedSpillBlob {
  readonly tenantId: string;
  readonly ownerId: string;
  readonly content: string;
}

export interface PendingEchoBriefRecord {
  readonly briefId: string;
  readonly runId: string;
  readonly sessionId: string;
  readonly tenantId: string;
  readonly ownerId: string;
  readonly backend: BackendKind;
  readonly verbatimQuotes: string[];
  readonly modelInferences: string[];
  readonly proposedGoal: string;
  readonly constraints: string[];
  readonly openQuestions: string[];
  readonly revisionsDetected: string[];
  status: "pending" | "confirmed" | "revised" | "cancelled";
  confirmedAt?: string;
  revisedInput?: string;
}

const DEFAULT_SPEND_CAP_MICRO_USD = 5_000_000n; // $5.00 default cap per tenant

const EMPTY_WIKI_WORKBENCH: WikiWorkbenchSnapshot = {
  lintHealthScore: 100,
  obsidianSyncStatus: "idle (connect live MeowWiki :8020 to populate pages)",
  pages: [],
  views: {
    mindmap: "",
    timeline: [],
    cards: [],
    claims: [],
    indexTree: [],
  },
  graph: {
    nodes: [],
    edges: [],
  },
};

function tenantKey(tenantId: string, id: string): string {
  return `${tenantId}\u0000${id}`;
}

export interface OpsControlBroadcastEvent {
  readonly killSwitchLevel: KillSwitchLevel;
  readonly killSwitchReason: string;
  readonly sheddedTools: string[];
  readonly quotaHardExceeded: boolean;
  readonly activePolicyVersion: string;
  readonly updatedAt: string;
}

export class ConsoleRuntime {
  public readonly eventLog: DurableEventLog;
  public readonly approvals: ApprovalControlPlane;
  public readonly telemetry: TelemetryRecorder;
  private readonly store: ConsoleSqliteStore;

  private readonly sessions = new Map<string, StoredSession>();
  private readonly activeRuns = new Map<string, ActiveRunEntry>();
  private readonly conflicts = new Map<string, TenantScopedConflict>();
  private readonly memories = new Map<string, TenantScopedMemory>();
  private readonly spillBlobs = new Map<string, TenantScopedSpillBlob>();
  private readonly mcpApps = new Map<string, RegisteredMcpApp>();
  private readonly wikiWorkbenches = new Map<string, WikiWorkbenchSnapshot>();
  private readonly artifacts = new Map<string, ArtifactRecord>();
  private readonly asyncTasks = new Map<string, AsyncTaskRecord>();
  private readonly echoBriefs = new Map<string, PendingEchoBriefRecord>();
  private readonly webhookDedupFallback = new Set<string>();
  private readonly opsSubscribers = new Map<
    string,
    Set<(ev: OpsControlBroadcastEvent) => void>
  >();

  // 3-Level Ops Emergency Switches (Global platform_admin + Tenant-Isolated overrides)
  private globalKillSwitchLevel: KillSwitchLevel = "normal";
  private globalKillSwitchReason = "";
  private readonly globalSheddedTools = new Set<string>();
  private readonly killSwitchByTenant = new Map<string, { level: KillSwitchLevel; reason: string }>();
  private readonly sheddedToolsByTenant = new Map<string, Set<string>>();
  private activePolicyVersion = "policy-2026.12-v1";

  // Tenant-Scoped Live Spend Caps & Hard Quotas (BigInt micro-USD)
  private readonly spendCapByTenant = new Map<string, bigint>();
  private readonly quotaHardExceededByTenant = new Map<string, boolean>();

  // Tenant+Owner scoped remote MeowVoice WebRTC session mapping (`${tenantId}\0${ownerId}\0${localSessionId}` -> remoteSessionId)
  private readonly voiceRemoteSessions = new Map<string, string>();

  constructor(sqlitePath = ":memory:") {
    this.eventLog = new DurableEventLog(sqlitePath);
    this.store = new ConsoleSqliteStore(sqlitePath);
    this.approvals = new ApprovalControlPlane(
      PinnedKeyRegistry.fromEnvOrDev(),
      () => getHmacSecret(),
      this.store,
    );
    this.telemetry = new TelemetryRecorder();

    // Hydrate persisted sessions, decoupled artifacts & async tasks cleanly across restarts
    for (const sess of this.store.loadAllSessions()) {
      this.sessions.set(sess.sessionId, sess);
    }
    for (const art of this.store.loadAllArtifacts()) {
      this.artifacts.set(art.artifactId, art);
    }
    for (const task of this.store.loadAllAsyncTasks()) {
      this.asyncTasks.set(tenantKey(task.tenantId, task.taskId), task);
    }
  }

  // --- Ops 3-Level Emergency Switches & Tenant-Scoped Quota ---
  private static readonly KILL_SWITCH_SEVERITY: Record<KillSwitchLevel, number> = {
    normal: 0,
    tool_shedding: 1,
    human_fallback: 2,
    global_kill: 3,
  };

  getOpsSnapshot(tenantId = "tenant_default"): OpsControlSnapshot & {
    readonly killSwitchReason: string;
    readonly spendCapMicroUsd: string;
    readonly quotaHardExceeded: boolean;
  } {
    const cap = this.spendCapByTenant.get(tenantId) ?? DEFAULT_SPEND_CAP_MICRO_USD;
    const quotaExceeded = this.quotaHardExceededByTenant.get(tenantId) ?? false;
    const tenantKs = this.killSwitchByTenant.get(tenantId);
    const tenantShed = this.sheddedToolsByTenant.get(tenantId);
    const combinedShed = new Set<string>(this.globalSheddedTools);
    if (tenantShed) {
      for (const tool of tenantShed) combinedShed.add(tool);
    }

    let effectiveLevel = this.globalKillSwitchLevel;
    let effectiveReason = this.globalKillSwitchReason;
    if (
      tenantKs &&
      ConsoleRuntime.KILL_SWITCH_SEVERITY[tenantKs.level] >=
        ConsoleRuntime.KILL_SWITCH_SEVERITY[effectiveLevel]
    ) {
      effectiveLevel = tenantKs.level;
      if (tenantKs.reason || tenantKs.level !== "normal") {
        effectiveReason = tenantKs.reason;
      }
    }
    if (effectiveLevel === "normal" && combinedShed.size > 0) {
      effectiveLevel = "tool_shedding";
    }

    return {
      killSwitchLevel: effectiveLevel,
      killSwitchReason: effectiveReason,
      sheddedTools: combinedShed,
      activePolicyVersion: this.activePolicyVersion,
      spendCapMicroUsd: cap.toString(),
      quotaHardExceeded: quotaExceeded,
    };
  }

  subscribeOps(
    tenantId: string,
    listener: (ev: OpsControlBroadcastEvent) => void,
  ): () => void {
    let bucket = this.opsSubscribers.get(tenantId);
    if (!bucket) {
      bucket = new Set();
      this.opsSubscribers.set(tenantId, bucket);
    }
    bucket.add(listener);
    return () => {
      const current = this.opsSubscribers.get(tenantId);
      if (!current) return;
      current.delete(listener);
      if (current.size === 0) {
        this.opsSubscribers.delete(tenantId);
      }
    };
  }

  private emitOpsBroadcast(targetTenantId?: string): void {
    const nowIso = new Date().toISOString();
    const notifyTenant = (tid: string, listeners: Set<(ev: OpsControlBroadcastEvent) => void>) => {
      const snap = this.getOpsSnapshot(tid);
      const payload: OpsControlBroadcastEvent = {
        killSwitchLevel: snap.killSwitchLevel,
        killSwitchReason: snap.killSwitchReason,
        sheddedTools: Array.from(snap.sheddedTools),
        quotaHardExceeded: snap.quotaHardExceeded,
        activePolicyVersion: snap.activePolicyVersion,
        updatedAt: nowIso,
      };
      for (const fn of listeners) {
        try {
          fn(payload);
        } catch {
          // Ignore closed SSE subscriber
        }
      }
    };
    if (targetTenantId) {
      const bucket = this.opsSubscribers.get(targetTenantId);
      if (bucket) notifyTenant(targetTenantId, bucket);
      return;
    }
    for (const [tid, bucket] of this.opsSubscribers.entries()) {
      notifyTenant(tid, bucket);
    }
  }

  setKillSwitch(level: KillSwitchLevel, reason: string, tenantId?: string): void {
    if (tenantId) {
      if (level === "normal") {
        this.killSwitchByTenant.delete(tenantId);
      } else {
        this.killSwitchByTenant.set(tenantId, { level, reason });
      }
      this.emitOpsBroadcast(tenantId);
      return;
    }
    this.globalKillSwitchLevel = level;
    this.globalKillSwitchReason = reason;
    this.emitOpsBroadcast();
  }

  toggleToolShedding(toolName: string, shed: boolean, tenantId?: string): void {
    if (tenantId) {
      let bucket = this.sheddedToolsByTenant.get(tenantId);
      if (shed) {
        if (!bucket) {
          bucket = new Set<string>();
          this.sheddedToolsByTenant.set(tenantId, bucket);
        }
        bucket.add(toolName);
        const cur = this.killSwitchByTenant.get(tenantId);
        if (!cur || cur.level === "normal") {
          this.killSwitchByTenant.set(tenantId, {
            level: "tool_shedding",
            reason: cur?.reason ?? "",
          });
        }
      } else if (bucket) {
        bucket.delete(toolName);
        if (bucket.size === 0) {
          this.sheddedToolsByTenant.delete(tenantId);
          const cur = this.killSwitchByTenant.get(tenantId);
          if (cur?.level === "tool_shedding") {
            this.killSwitchByTenant.delete(tenantId);
          }
        }
      }
      this.emitOpsBroadcast(tenantId);
      return;
    }

    if (shed) {
      this.globalSheddedTools.add(toolName);
      if (this.globalKillSwitchLevel === "normal") {
        this.globalKillSwitchLevel = "tool_shedding";
      }
    } else {
      this.globalSheddedTools.delete(toolName);
      if (this.globalSheddedTools.size === 0 && this.globalKillSwitchLevel === "tool_shedding") {
        this.globalKillSwitchLevel = "normal";
      }
    }
    this.emitOpsBroadcast();
  }

  setQuotaHardExceeded(exceeded: boolean, tenantId = "tenant_default"): void {
    this.quotaHardExceededByTenant.set(tenantId, exceeded);
    this.emitOpsBroadcast(tenantId);
  }

  getVoiceRemoteSessionId(tenantId: string, ownerId: string, localSessionId: string): string | undefined {
    return this.voiceRemoteSessions.get(`${tenantId}\u0000${ownerId}\u0000${localSessionId}`);
  }

  setVoiceRemoteSessionId(
    tenantId: string,
    ownerId: string,
    localSessionId: string,
    remoteSessionId: string,
  ): void {
    this.voiceRemoteSessions.set(
      `${tenantId}\u0000${ownerId}\u0000${localSessionId}`,
      remoteSessionId,
    );
  }

  deleteVoiceRemoteSessionId(tenantId: string, ownerId: string, localSessionId: string): void {
    this.voiceRemoteSessions.delete(`${tenantId}\u0000${ownerId}\u0000${localSessionId}`);
  }

  updateSpendCap(tenantId: string, newCapMicroUsd: bigint) {
    const spent = this.telemetry.getTotalServerCostMicroUsd(tenantId);
    const check = validateSpendCapUpdate(spent, newCapMicroUsd);
    if (check.ok) {
      this.spendCapByTenant.set(tenantId, check.newCapMicroUsd);
    }
    return check;
  }

  // --- Active Runs (Hard Abort + Mid-Flight Steer + Monotonic Revision + Tenant/Owner Isolation) ---
  registerActiveRun(params: {
    readonly runId: string;
    readonly sessionId: string;
    readonly tenantId: string;
    readonly ownerId?: string;
    readonly backend: BackendKind;
  }): ActiveRunEntry {
    const ownerId = params.ownerId ?? "system";
    const entry: ActiveRunEntry = {
      ...params,
      ownerId,
      controller: new AbortController(),
      revision: 1,
      steerQueue: [],
    };
    this.activeRuns.set(params.runId, entry);
    this.eventLog.registerRunMetadata({
      runId: params.runId,
      tenantId: params.tenantId,
      ownerId,
      sessionId: params.sessionId,
      backend: params.backend,
    });
    return entry;
  }

  setActiveRunRemoteId(runId: string, remoteRunId: string): void {
    const r = this.activeRuns.get(runId);
    if (r) {
      r.remoteRunId = remoteRunId;
      this.eventLog.registerRunMetadata({
        runId: r.runId,
        tenantId: r.tenantId,
        ownerId: r.ownerId,
        sessionId: r.sessionId,
        backend: r.backend,
        remoteRunId,
      });
    }
  }

  setActiveRunLastRemoteEventId(runId: string, lastEventId: string): void {
    const r = this.activeRuns.get(runId);
    if (r && lastEventId.trim()) {
      r.lastRemoteEventId = lastEventId.trim();
    }
  }

  finishActiveRun(runId: string): void {
    this.activeRuns.delete(runId);
  }

  getActiveRun(runId: string, tenantId: string): ActiveRunEntry | null {
    const r = this.activeRuns.get(runId);
    if (!r || r.tenantId !== tenantId) return null;
    return r;
  }

  getRunMetadata(runId: string, tenantId: string): RunOwnershipMetadata | null {
    const active = this.activeRuns.get(runId);
    if (active) {
      if (active.tenantId !== tenantId) return null;
      return {
        runId: active.runId,
        tenantId: active.tenantId,
        ownerId: active.ownerId,
        sessionId: active.sessionId,
        backend: active.backend,
        remoteRunId: active.remoteRunId,
      };
    }
    const meta = this.eventLog.getRunMetadata(runId);
    if (!meta || meta.tenantId !== tenantId) return null;
    return meta;
  }

  canAccessRun(principal: SessionPrincipal, runId: string): boolean {
    const meta = this.getRunMetadata(runId, principal.tenantId);
    if (!meta) return false;
    if (meta.tenantId !== principal.tenantId) return false;
    if (meta.ownerId === "system") return true;
    return (
      meta.ownerId === principal.userId ||
      principal.roles.includes("admin") ||
      principal.roles.includes("approver")
    );
  }

  abortRun(runId: string, tenantId: string): boolean {
    const r = this.activeRuns.get(runId);
    if (!r || r.tenantId !== tenantId) return false;
    r.revision += 1;
    if (!this.eventLog.isTerminal(runId)) {
      this.eventLog.append({
        runId: r.runId,
        sessionId: r.sessionId,
        backend: r.backend,
        type: "run_aborted",
        payload: {
          finishReason: "user-stop",
          reason: "user_abort",
          revision: r.revision,
        },
        revision: r.revision,
        tenantId: r.tenantId,
        ownerId: r.ownerId,
      });
    }
    r.controller.abort();
    this.activeRuns.delete(runId);
    return true;
  }

  steerRun(runId: string, tenantId: string, instruction: string): { ok: boolean; revision: number; queued: number } {
    const r = this.activeRuns.get(runId);
    if (!r || r.tenantId !== tenantId) return { ok: false, revision: 0, queued: 0 };
    r.revision += 1;
    r.steerQueue.push(instruction);
    this.eventLog.append({
      runId: r.runId,
      sessionId: r.sessionId,
      backend: r.backend,
      type: "steer_accepted",
      payload: { instruction, revision: r.revision },
      revision: r.revision,
      tenantId: r.tenantId,
      ownerId: r.ownerId,
    });
    return { ok: true, revision: r.revision, queued: r.steerQueue.length };
  }

  // --- Session Browser 5 Primitives + Lossless Fork (Tenant + Owner/Admin isolated) ---
  private canAccessSession(principal: SessionPrincipal, s: StoredSession): boolean {
    if (s.tenantId !== principal.tenantId) return false;
    return s.ownerId === principal.userId || principal.roles.includes("admin");
  }

  /**
   * Verify caller is allowed to bind/access a local session ID for WebRTC voice signaling.
   * If the session exists in the authoritative store, enforce strict tenant + owner/admin access;
   * if it is a synthetic workspace voice ID not yet in `sessions`, allow provisioning scoped to caller.
   */
  canUseVoiceSessionId(principal: SessionPrincipal, sessionId: string): boolean {
    const existing = this.sessions.get(sessionId);
    if (!existing) return true;
    return this.canAccessSession(principal, existing);
  }

  listSessions(principal: SessionPrincipal, query = ""): SessionSummary[] {
    return this.listSessionsPaginated(principal, { q: query, limit: 500, offset: 0 }).items;
  }

  listSessionsPaginated(
    principal: SessionPrincipal,
    options?: {
      readonly q?: string;
      readonly tag?: string;
      readonly limit?: number;
      readonly offset?: number;
      readonly includeHidden?: boolean;
    },
  ): {
    readonly items: SessionSummary[];
    readonly total: number;
    readonly limit: number;
    readonly offset: number;
    readonly hasMore: boolean;
  } {
    const q = (options?.q ?? "").trim().toLowerCase();
    const tagFilter = (options?.tag ?? "").trim().toLowerCase();
    const includeHidden = Boolean(options?.includeHidden);
    const limit = Math.max(1, Math.min(200, Math.trunc(options?.limit ?? 20)));
    const offset = Math.max(0, Math.trunc(options?.offset ?? 0));

    const matched = Array.from(this.sessions.values())
      .filter((s) => this.canAccessSession(principal, s))
      .filter((s) => {
        const isHidden = s.deleted || s.tags.includes("__hidden");
        return includeHidden ? isHidden : !isHidden;
      })
      .filter(
        (s) =>
          !q ||
          s.title.toLowerCase().includes(q) ||
          s.tags.some((t) => t.toLowerCase().includes(q)),
      )
      .filter((s) => !tagFilter || s.tags.some((t) => t.toLowerCase() === tagFilter))
      .sort((a, b) => {
        const starDiff = Number(Boolean(b.starred)) - Number(Boolean(a.starred));
        if (starDiff !== 0) return starDiff;
        return Date.parse(b.updatedAt) - Date.parse(a.updatedAt);
      })
      .map(({ messages: _m, ...summary }) => ({
        ...summary,
        starred: Boolean(summary.starred),
      }));

    const items = matched.slice(offset, offset + limit);
    return {
      items,
      total: matched.length,
      limit,
      offset,
      hasMore: offset + items.length < matched.length,
    };
  }

  getOrCreateSession(
    principal: SessionPrincipal,
    sessionId?: string,
    backend: BackendKind = "meowrag",
    title = "新会话",
  ): StoredSession {
    if (sessionId) {
      const existing = this.sessions.get(sessionId);
      if (existing) {
        if (this.canAccessSession(principal, existing) && !existing.deleted) {
          return existing;
        }
        // Prevent session ID clobbering/hijacking across owners or tenants: mint a fresh ID!
        sessionId = undefined;
      }
    }
    const now = new Date().toISOString();
    const id = sessionId ?? `sess_${randomUUID().replace(/-/g, "").slice(0, 10)}`;
    const created: StoredSession = {
      sessionId: id,
      tenantId: principal.tenantId,
      ownerId: principal.userId,
      title: title.slice(0, 60),
      backend,
      tags: [],
      parentSessionId: null,
      forkedFromMessageId: null,
      messageCount: 0,
      createdAt: now,
      updatedAt: now,
      deleted: false,
      starred: false,
      messages: [],
    };
    this.sessions.set(id, created);
    this.store.saveSession(created);
    return created;
  }

  getSessionMessages(principal: SessionPrincipal, sessionId: string): UIMessage[] | null {
    const s = this.sessions.get(sessionId);
    if (!s || !this.canAccessSession(principal, s) || s.deleted) return null;
    return s.messages;
  }

  appendSessionMessage(principal: SessionPrincipal, sessionId: string, msg: UIMessage): void {
    const s = this.getOrCreateSession(principal, sessionId, msg.backend ?? "meowrag");
    s.messages.push(msg);
    s.messageCount = s.messages.length;
    s.updatedAt = new Date().toISOString();
    this.store.saveSession(s);
  }

  /**
   * Append a resumed assistant message into an existing tenant session without hijacking
   * ownership (used when an independent approver resumes another user's paused HITL run).
   */
  appendRunAssistantMessage(tenantId: string, sessionId: string, msg: UIMessage): boolean {
    const s = this.sessions.get(sessionId);
    if (!s || s.tenantId !== tenantId || s.deleted) return false;
    s.messages.push(msg);
    s.messageCount = s.messages.length;
    s.updatedAt = new Date().toISOString();
    this.store.saveSession(s);
    return true;
  }

  renameOrTagSession(
    principal: SessionPrincipal,
    sessionId: string,
    patch: { readonly title?: string; readonly tags?: string[]; readonly starred?: boolean },
  ): SessionSummary | null {
    const s = this.sessions.get(sessionId);
    if (!s || !this.canAccessSession(principal, s) || s.deleted) return null;
    if (patch.title !== undefined) s.title = patch.title.slice(0, 80);
    if (patch.tags !== undefined) {
      s.tags = patch.tags.filter((t) => t !== "__hidden").slice(0, 10);
    }
    if (patch.starred !== undefined) s.starred = patch.starred;
    s.updatedAt = new Date().toISOString();
    this.store.saveSession(s);
    const { messages: _m, ...summary } = s;
    return { ...summary, starred: Boolean(summary.starred) };
  }

  softDeleteSession(principal: SessionPrincipal, sessionId: string): boolean {
    const s = this.sessions.get(sessionId);
    if (!s || !this.canAccessSession(principal, s)) return false;
    s.deleted = true;
    if (!s.tags.includes("__hidden")) {
      s.tags = [...s.tags, "__hidden"];
    }
    s.updatedAt = new Date().toISOString();
    this.store.saveSession(s);
    return true;
  }

  restoreSession(principal: SessionPrincipal, sessionId: string): SessionSummary | null {
    const s = this.sessions.get(sessionId);
    if (!s || !this.canAccessSession(principal, s)) return null;
    s.deleted = false;
    s.tags = s.tags.filter((t) => t !== "__hidden");
    s.updatedAt = new Date().toISOString();
    this.store.saveSession(s);
    const { messages: _m, ...summary } = s;
    return { ...summary, starred: Boolean(summary.starred) };
  }

  /** Lossless `fork_session`: deep-copies up to anchor UUID & remaps fresh message UUIDs (zero parent mutation!). */
  forkSession(
    principal: SessionPrincipal,
    sourceSessionId: string,
    upToMessageId?: string,
  ): SessionSummary | null {
    const src = this.sessions.get(sourceSessionId);
    if (!src || !this.canAccessSession(principal, src) || src.deleted) return null;

    let cut = src.messages.length;
    if (upToMessageId) {
      const idx = src.messages.findIndex((m) => m.id === upToMessageId);
      if (idx !== -1) cut = idx + 1;
    }

    const now = new Date().toISOString();
    const forkedId = `sess_${randomUUID().replace(/-/g, "").slice(0, 10)}`;
    const remappedMessages: UIMessage[] = src.messages.slice(0, cut).map((m) => ({
      ...structuredClone(m),
      id: `msg_${randomUUID().replace(/-/g, "").slice(0, 10)}`,
    }));

    const forked: StoredSession = {
      sessionId: forkedId,
      tenantId: principal.tenantId,
      ownerId: principal.userId,
      title: `${src.title} (分支)`,
      backend: src.backend,
      tags: [...src.tags, "fork"],
      parentSessionId: src.sessionId,
      forkedFromMessageId: upToMessageId ?? src.messages[cut - 1]?.id ?? null,
      messageCount: remappedMessages.length,
      createdAt: now,
      updatedAt: now,
      deleted: false,
      starred: false,
      messages: remappedMessages,
    };
    this.sessions.set(forkedId, forked);
    this.store.saveSession(forked);
    const { messages: _m, ...summary } = forked;
    return summary;
  }

  private canAccessOwnedItem(
    entryTenantId: string,
    entryOwnerId: string,
    tenantId: string,
    principal?: Pick<SessionPrincipal, "userId" | "roles">,
  ): boolean {
    if (entryTenantId !== tenantId) return false;
    if (!principal) return true;
    if (principal.roles.includes("admin")) return true;
    if (entryOwnerId === "system") return true;
    return entryOwnerId === principal.userId;
  }

  // --- Conflicts (Durable Human Adjudication, Tenant + Owner Isolated) ---
  registerConflict(tenantId: string, record: ConflictRecord, ownerId = "system"): void {
    this.conflicts.set(tenantKey(tenantId, record.conflictId), { tenantId, ownerId, record });
  }

  listConflicts(
    tenantId: string,
    principal?: Pick<SessionPrincipal, "userId" | "roles">,
  ): ConflictRecord[] {
    const out: ConflictRecord[] = [];
    for (const entry of this.conflicts.values()) {
      if (this.canAccessOwnedItem(entry.tenantId, entry.ownerId, tenantId, principal)) {
        out.push(entry.record);
      }
    }
    return out;
  }

  resolveConflict(
    tenantId: string,
    conflictId: string,
    resolution: "resolved_a" | "resolved_b" | "marked_obsolete",
    resolvedBy: string,
    note: string,
    principal?: Pick<SessionPrincipal, "userId" | "roles">,
  ): ConflictRecord | null {
    const key = tenantKey(tenantId, conflictId);
    const existing = this.conflicts.get(key);
    if (!existing || !this.canAccessOwnedItem(existing.tenantId, existing.ownerId, tenantId, principal)) {
      return null;
    }
    const updated: ConflictRecord = {
      ...existing.record,
      status: resolution,
      resolvedBy,
      resolutionNote: note,
    };
    this.conflicts.set(key, { ...existing, record: updated });
    return updated;
  }

  // --- User Memory Privacy Panel (RTBF Physical Erase, Tenant + Owner Isolated) ---
  upsertMemory(tenantId: string, item: MemoryItem, ownerId = "system"): void {
    this.memories.set(tenantKey(tenantId, item.memoryId), { tenantId, ownerId, item });
  }

  listMemories(
    tenantId: string,
    principal?: Pick<SessionPrincipal, "userId" | "roles">,
  ): MemoryItem[] {
    const out: MemoryItem[] = [];
    for (const entry of this.memories.values()) {
      if (this.canAccessOwnedItem(entry.tenantId, entry.ownerId, tenantId, principal)) {
        out.push(entry.item);
      }
    }
    return out;
  }

  updateMemory(
    tenantId: string,
    memoryId: string,
    content: string,
    principal?: Pick<SessionPrincipal, "userId" | "roles">,
  ): MemoryItem | null {
    const key = tenantKey(tenantId, memoryId);
    const existing = this.memories.get(key);
    if (!existing || !this.canAccessOwnedItem(existing.tenantId, existing.ownerId, tenantId, principal)) {
      return null;
    }
    const next: MemoryItem = {
      ...existing.item,
      content,
      updatedAt: new Date().toISOString(),
    };
    this.memories.set(key, { ...existing, item: next });
    return next;
  }

  forgetMemory(
    tenantId: string,
    memoryId: string,
    principal?: Pick<SessionPrincipal, "userId" | "roles">,
  ): { deleted: boolean; receiptId: string } {
    const key = tenantKey(tenantId, memoryId);
    const existing = this.memories.get(key);
    if (!existing || !this.canAccessOwnedItem(existing.tenantId, existing.ownerId, tenantId, principal)) {
      return { deleted: false, receiptId: `rtbf_${randomUUID().slice(0, 10)}` };
    }
    const deleted = this.memories.delete(key);
    return { deleted, receiptId: `rtbf_${randomUUID().slice(0, 10)}` };
  }

  forgetAllMemories(
    tenantId: string,
    principal?: Pick<SessionPrincipal, "userId" | "roles">,
    options?: { readonly includeSpills?: boolean },
  ): {
    readonly deletedCount: number;
    readonly deletedSpillCount: number;
    readonly purgedTargets: string[];
    readonly receiptId: string;
  } {
    let deletedCount = 0;
    const purgedTargets: string[] = [];
    for (const [key, entry] of this.memories.entries()) {
      if (this.canAccessOwnedItem(entry.tenantId, entry.ownerId, tenantId, principal)) {
        this.memories.delete(key);
        deletedCount += 1;
        purgedTargets.push(`memory:${entry.item.memoryId}`);
      }
    }
    let deletedSpillCount = 0;
    if (options?.includeSpills) {
      for (const [key, entry] of this.spillBlobs.entries()) {
        if (this.canAccessOwnedItem(entry.tenantId, entry.ownerId, tenantId, principal)) {
          this.spillBlobs.delete(key);
          deletedSpillCount += 1;
          const uri = key.slice(key.indexOf("\u0000") + 1);
          purgedTargets.push(`spill:${uri}`);
        }
      }
    }
    return {
      deletedCount,
      deletedSpillCount,
      purgedTargets,
      receiptId: `rtbf_all_${randomUUID().slice(0, 10)}`,
    };
  }

  // --- Spill-URI Blob Store (for >30KB tool outputs & uploaded artifacts, Tenant + Owner Isolated) ---
  putSpillBlob(tenantId: string, uri: string, content: string, ownerId = "system"): void {
    this.spillBlobs.set(tenantKey(tenantId, uri), { tenantId, ownerId, content });
  }

  listSpillBlobs(
    tenantId: string,
    principal?: Pick<SessionPrincipal, "userId" | "roles">,
  ): Array<{ readonly uri: string; readonly sizeBytes: number; readonly preview: string }> {
    const out: Array<{ readonly uri: string; readonly sizeBytes: number; readonly preview: string }> = [];
    for (const [key, entry] of this.spillBlobs.entries()) {
      if (this.canAccessOwnedItem(entry.tenantId, entry.ownerId, tenantId, principal)) {
        const uri = key.slice(key.indexOf("\u0000") + 1);
        out.push({
          uri,
          sizeBytes: Buffer.byteLength(entry.content, "utf8"),
          preview: entry.content.slice(0, 120),
        });
      }
    }
    return out;
  }

  forgetSpillBlob(
    tenantId: string,
    uri: string,
    principal?: Pick<SessionPrincipal, "userId" | "roles">,
  ): { readonly deleted: boolean; readonly purgedTargets: string[]; readonly receiptId: string } {
    const key = tenantKey(tenantId, uri);
    const entry = this.spillBlobs.get(key);
    if (!entry || !this.canAccessOwnedItem(entry.tenantId, entry.ownerId, tenantId, principal)) {
      return { deleted: false, purgedTargets: [], receiptId: `rtbf_spill_${randomUUID().slice(0, 10)}` };
    }
    this.spillBlobs.delete(key);
    return {
      deleted: true,
      purgedTargets: [`spill:${uri}`, "runtime_cache:spill_blob"],
      receiptId: `rtbf_spill_${randomUUID().slice(0, 10)}`,
    };
  }

  getSpillBlob(
    tenantId: string,
    uri: string,
    principal?: Pick<SessionPrincipal, "userId" | "roles">,
  ): string {
    const entry = this.spillBlobs.get(tenantKey(tenantId, uri));
    if (!entry || !this.canAccessOwnedItem(entry.tenantId, entry.ownerId, tenantId, principal)) {
      return JSON.stringify({ spillUri: uri, status: "not_found", previewLines: [] }, null, 2);
    }
    return entry.content;
  }

  // --- MCP Apps (SEP-1865) Dynamic Registration Store (Tenant-Isolated) ---
  registerMcpApp(
    tenantId: string,
    app: Omit<RegisteredMcpApp, "sha256Fingerprint" | "tenantId" | "ownerId">,
    ownerId = "system",
  ): RegisteredMcpApp {
    if (!isValidMcpAppUri(app.resourceUri)) {
      throw new Error(
        `INVALID_MCP_APP_URI: '${app.resourceUri}' must use 'ui://' or 'mcp-app://' without path traversal.`,
      );
    }
    const readOnlyTools = Array.from(
      new Set((app.readOnlyTools ?? []).filter((t) => app.allowedTools.includes(t))),
    );
    const entry: RegisteredMcpApp = {
      ...app,
      readOnlyTools,
      tenantId,
      ownerId,
      sha256Fingerprint: createHash("sha256").update(app.html, "utf8").digest("hex"),
    };
    this.mcpApps.set(tenantKey(tenantId, entry.resourceUri), entry);
    return entry;
  }

  getMcpApp(tenantId: string, resourceUri: string): RegisteredMcpApp | null {
    const entry = this.mcpApps.get(tenantKey(tenantId, resourceUri));
    if (!entry || entry.tenantId !== tenantId) return null;
    return entry;
  }

  isMcpAppToolAllowed(tenantId: string, resourceUri: string, toolName: string): boolean {
    const app = this.getMcpApp(tenantId, resourceUri);
    return app !== null && app.allowedTools.includes(toolName);
  }

  isMcpAppToolReadOnly(tenantId: string, resourceUri: string, toolName: string): boolean {
    const app = this.getMcpApp(tenantId, resourceUri);
    return app !== null && (app.readOnlyTools ?? []).includes(toolName);
  }

  // --- Wiki Workbench Snapshot (Tenant-Isolated) ---
  setWikiWorkbench(tenantId: string, snapshot: WikiWorkbenchSnapshot): void {
    this.wikiWorkbenches.set(tenantId, snapshot);
  }

  getWikiWorkbench(tenantId: string): WikiWorkbenchSnapshot {
    return this.wikiWorkbenches.get(tenantId) ?? EMPTY_WIKI_WORKBENCH;
  }

  // --- Decoupled Canvas / Artifacts Store (4 Canvas Invariants, SQLite WAL Persisted) ---
  private canAccessArtifact(principal: SessionPrincipal, a: ArtifactRecord): boolean {
    if (a.tenantId !== principal.tenantId) return false;
    return (
      a.ownerId === principal.userId ||
      principal.roles.includes("admin") ||
      principal.roles.includes("approver")
    );
  }

  createArtifact(
    principal: SessionPrincipal,
    params: {
      readonly sessionId: string;
      readonly title: string;
      readonly kind: ArtifactKind;
      readonly content: string;
      readonly summary?: string;
      readonly createdBy?: "user" | "agent";
    },
  ): ArtifactRecord {
    const now = new Date().toISOString();
    const artifactId = `art_${randomUUID().replace(/-/g, "").slice(0, 12)}`;
    const validation = validateArtifactContent(params.kind, params.content);
    const v1: ArtifactVersion = {
      version: 1,
      content: params.content,
      summary: (params.summary ?? "初始版本").slice(0, 240),
      createdBy: params.createdBy ?? "user",
      createdAt: now,
      parentVersion: null,
    };
    const record: ArtifactRecord = {
      artifactId,
      tenantId: principal.tenantId,
      ownerId: principal.userId,
      sessionId: params.sessionId || "sess_canvas",
      title: params.title.trim().slice(0, 160) || "未命名画布产物",
      kind: params.kind,
      currentVersion: 1,
      validationStatus: validation.ok ? "valid" : "invalid",
      validationErrors: validation.errors,
      linkedApprovalTicketId: null,
      createdAt: now,
      updatedAt: now,
      versions: [v1],
    };
    this.artifacts.set(artifactId, record);
    this.store.saveArtifact(record);
    return record;
  }

  listArtifacts(principal: SessionPrincipal, sessionId?: string): ArtifactRecord[] {
    return Array.from(this.artifacts.values())
      .filter((a) => this.canAccessArtifact(principal, a))
      .filter((a) => !sessionId || a.sessionId === sessionId)
      .sort((a, b) => Date.parse(b.updatedAt) - Date.parse(a.updatedAt));
  }

  getArtifact(principal: SessionPrincipal, artifactId: string): ArtifactRecord | null {
    const a = this.artifacts.get(artifactId);
    if (!a || !this.canAccessArtifact(principal, a)) return null;
    return a;
  }

  updateArtifact(
    principal: SessionPrincipal,
    artifactId: string,
    patch: {
      readonly title?: string;
      readonly content?: string;
      readonly targetedRewrite?: {
        readonly lineStart: number;
        readonly lineEnd: number;
        readonly replacement: string;
      };
      readonly summary?: string;
      readonly createdBy?: "user" | "agent";
    },
  ): { readonly ok: true; readonly artifact: ArtifactRecord } | { readonly ok: false; readonly error: string; readonly status: number } {
    const existing = this.artifacts.get(artifactId);
    if (!existing || existing.tenantId !== principal.tenantId) {
      return { ok: false, error: "ARTIFACT_NOT_FOUND", status: 404 };
    }
    if (existing.ownerId !== principal.userId && !principal.roles.includes("admin")) {
      return { ok: false, error: "ARTIFACT_FORBIDDEN", status: 403 };
    }

    const latestVer =
      existing.versions.find((v) => v.version === existing.currentVersion) ??
      existing.versions[existing.versions.length - 1];
    const baseContent = latestVer?.content ?? "";
    let nextContent = patch.content ?? baseContent;
    let lineSelection: { lineStart: number; lineEnd: number } | undefined;

    if (patch.targetedRewrite) {
      const rw = applyTargetedLineRewrite(
        baseContent,
        patch.targetedRewrite.lineStart,
        patch.targetedRewrite.lineEnd,
        patch.targetedRewrite.replacement,
      );
      if (!rw.ok) {
        return { ok: false, error: rw.error ?? "INVALID_LINE_SELECTION", status: 400 };
      }
      nextContent = rw.content;
      lineSelection = {
        lineStart: patch.targetedRewrite.lineStart,
        lineEnd: patch.targetedRewrite.lineEnd,
      };
    }

    const now = new Date().toISOString();
    const nextVersionNo = existing.currentVersion + 1;
    const validation = validateArtifactContent(existing.kind, nextContent);
    const nextVersion: ArtifactVersion = {
      version: nextVersionNo,
      content: nextContent,
      summary: (
        patch.summary ??
        (lineSelection
          ? `局部改写 L${lineSelection.lineStart}-L${lineSelection.lineEnd}`
          : `更新至 v${nextVersionNo}`)
      ).slice(0, 240),
      createdBy: patch.createdBy ?? "user",
      createdAt: now,
      parentVersion: existing.currentVersion,
      ...(lineSelection ? { lineSelection } : {}),
    };

    const updated: ArtifactRecord = {
      ...existing,
      title: patch.title?.trim() ? patch.title.trim().slice(0, 160) : existing.title,
      currentVersion: nextVersionNo,
      validationStatus: validation.ok ? "valid" : "invalid",
      validationErrors: validation.errors,
      updatedAt: now,
      versions: [...existing.versions, nextVersion],
    };
    this.artifacts.set(artifactId, updated);
    this.store.saveArtifact(updated);
    return { ok: true, artifact: updated };
  }

  rollbackArtifact(
    principal: SessionPrincipal,
    artifactId: string,
    targetVersion: number,
  ): { readonly ok: true; readonly artifact: ArtifactRecord } | { readonly ok: false; readonly error: string; readonly status: number } {
    const existing = this.artifacts.get(artifactId);
    if (!existing || existing.tenantId !== principal.tenantId) {
      return { ok: false, error: "ARTIFACT_NOT_FOUND", status: 404 };
    }
    if (existing.ownerId !== principal.userId && !principal.roles.includes("admin")) {
      return { ok: false, error: "ARTIFACT_FORBIDDEN", status: 403 };
    }
    const target = existing.versions.find((v) => v.version === targetVersion);
    if (!target) {
      return { ok: false, error: "TARGET_VERSION_NOT_FOUND", status: 404 };
    }

    const now = new Date().toISOString();
    const nextVersionNo = existing.currentVersion + 1;
    const validation = validateArtifactContent(existing.kind, target.content);
    const rollbackVer: ArtifactVersion = {
      version: nextVersionNo,
      content: target.content,
      summary: `回退至历史版本 v${targetVersion}`,
      createdBy: "rollback",
      createdAt: now,
      parentVersion: existing.currentVersion,
    };
    const updated: ArtifactRecord = {
      ...existing,
      currentVersion: nextVersionNo,
      validationStatus: validation.ok ? "valid" : "invalid",
      validationErrors: validation.errors,
      updatedAt: now,
      versions: [...existing.versions, rollbackVer],
    };
    this.artifacts.set(artifactId, updated);
    this.store.saveArtifact(updated);
    return { ok: true, artifact: updated };
  }

  submitArtifactForApproval(
    principal: SessionPrincipal,
    artifactId: string,
    note = "",
  ):
    | { readonly ok: true; readonly artifact: ArtifactRecord; readonly ticket: ApprovalTicketView }
    | { readonly ok: false; readonly error: string; readonly details?: string[]; readonly status: number } {
    const existing = this.artifacts.get(artifactId);
    if (!existing || existing.tenantId !== principal.tenantId) {
      return { ok: false, error: "ARTIFACT_NOT_FOUND", status: 404 };
    }
    if (existing.ownerId !== principal.userId && !principal.roles.includes("admin")) {
      return { ok: false, error: "ARTIFACT_FORBIDDEN", status: 403 };
    }
    const latest =
      existing.versions.find((v) => v.version === existing.currentVersion) ??
      existing.versions[existing.versions.length - 1];
    const prev =
      existing.versions.length >= 2
        ? existing.versions[existing.versions.length - 2]
        : undefined;
    const currentContent = latest?.content ?? "";
    const validation = validateArtifactContent(existing.kind, currentContent);

    if (!validation.ok) {
      const failedRecord: ArtifactRecord = {
        ...existing,
        validationStatus: "invalid",
        validationErrors: validation.errors,
        updatedAt: new Date().toISOString(),
      };
      this.artifacts.set(artifactId, failedRecord);
      this.store.saveArtifact(failedRecord);
      return {
        ok: false,
        error: "ARTIFACT_VALIDATION_FAILED",
        details: validation.errors,
        status: 422,
      };
    }

    const ops = this.getOpsSnapshot(principal.tenantId);
    const ticket = this.approvals.createTicket({
      runId: `run_canvas_${artifactId}_v${existing.currentVersion}`,
      sessionId: existing.sessionId,
      backend: "canvas_artifact",
      localOnly: true,
      tenantId: principal.tenantId,
      requesterId: principal.userId,
      actionType: `canvas_${existing.kind}_commit`,
      toolName: `canvas_publish_${existing.kind}`,
      targetResourceId: `artifact:${artifactId}@v${existing.currentVersion}`,
      riskTier: "L2_HIGH_RISK_WRITE",
      irreversible: false,
      reversibleRollbackHint: `可随时在 Canvas 版本历史中回退至 v${prev?.version ?? 1}。`,
      rawSummary: `Canvas 产物「${existing.title}」(v${existing.currentVersion}, ${existing.kind}) 校验通过并请求签批${note.trim() ? `：${note.trim()}` : ""}。`,
      blastRadiusSummary: `影响单个 Canvas 产物 ${artifactId}（共 ${currentContent.split("\n").length} 行，已通过结构/BiDi 预检）。`,
      rawProposedArgs: {
        artifact_id: artifactId,
        kind: existing.kind,
        version: existing.currentVersion,
        title: existing.title,
        content_sha256: createHash("sha256").update(currentContent, "utf8").digest("hex"),
      },
      editableFields: ["title"],
      diffs: [
        {
          fieldOrPath: `${existing.title} (${existing.kind})`,
          before: prev?.content ?? "(初始空白草稿)",
          after: currentContent,
          irreversible: false,
        },
      ],
      expectedVersion: existing.currentVersion,
      policyVersion: ops.activePolicyVersion,
      slaTier: "async_4h",
    });

    const updated: ArtifactRecord = {
      ...existing,
      validationStatus: "valid",
      validationErrors: [],
      linkedApprovalTicketId: ticket.ticketId,
      updatedAt: new Date().toISOString(),
    };
    this.artifacts.set(artifactId, updated);
    this.store.saveArtifact(updated);
    return { ok: true, artifact: updated, ticket };
  }

  // --- Ambient Inbox Async Task Ledger (>15s background jobs, strictly tenant-keyed) ---
  upsertAsyncTask(task: AsyncTaskRecord): AsyncTaskRecord {
    const normalized: AsyncTaskRecord = {
      ...task,
      optimisticUpdateAllowed: false,
      updatedAt: new Date().toISOString(),
    };
    this.asyncTasks.set(tenantKey(normalized.tenantId, normalized.taskId), normalized);
    this.store.saveAsyncTask(normalized);
    return normalized;
  }

  listAsyncTasks(principal: SessionPrincipal): AsyncTaskRecord[] {
    return Array.from(this.asyncTasks.values())
      .filter((t) =>
        this.canAccessOwnedItem(t.tenantId, t.ownerId, principal.tenantId, principal),
      )
      .sort((a, b) => Date.parse(b.updatedAt) - Date.parse(a.updatedAt));
  }

  updateAsyncTasksForRun(
    runId: string,
    tenantId: string,
    status: AsyncTaskStatus,
  ): void {
    const now = new Date().toISOString();
    for (const [key, task] of this.asyncTasks.entries()) {
      if (task.runId === runId && task.tenantId === tenantId && task.status === "running_in_background") {
        const next: AsyncTaskRecord = { ...task, status, updatedAt: now };
        this.asyncTasks.set(key, next);
        this.store.saveAsyncTask(next);
      }
    }
  }

  cancelAsyncTask(principal: SessionPrincipal, taskId: string): AsyncTaskRecord | null {
    const key = tenantKey(principal.tenantId, taskId);
    const existing = this.asyncTasks.get(key);
    if (
      !existing ||
      !this.canAccessOwnedItem(existing.tenantId, existing.ownerId, principal.tenantId, principal)
    ) {
      return null;
    }
    this.abortRun(existing.runId, principal.tenantId);
    const updated: AsyncTaskRecord = {
      ...existing,
      status: "cancelled",
      updatedAt: new Date().toISOString(),
    };
    this.asyncTasks.set(key, updated);
    this.store.saveAsyncTask(updated);
    return updated;
  }

  // --- Echo Brief Confirm-Before-Execute Ledger ---
  registerEchoBrief(record: PendingEchoBriefRecord): PendingEchoBriefRecord {
    this.echoBriefs.set(tenantKey(record.tenantId, record.briefId), record);
    return record;
  }

  getEchoBrief(principal: SessionPrincipal, briefId: string): PendingEchoBriefRecord | null {
    const rec = this.echoBriefs.get(tenantKey(principal.tenantId, briefId));
    if (!rec || !this.canAccessOwnedItem(rec.tenantId, rec.ownerId, principal.tenantId, principal)) {
      return null;
    }
    return rec;
  }

  resolveEchoBrief(
    principal: SessionPrincipal,
    briefId: string,
    params: { readonly action: "confirm" | "revise" | "cancel"; readonly revisedInput?: string },
  ): PendingEchoBriefRecord | null {
    const key = tenantKey(principal.tenantId, briefId);
    const existing = this.echoBriefs.get(key);
    if (
      !existing ||
      !this.canAccessOwnedItem(existing.tenantId, existing.ownerId, principal.tenantId, principal)
    ) {
      return null;
    }
    const now = new Date().toISOString();
    const updated: PendingEchoBriefRecord = {
      ...existing,
      status:
        params.action === "confirm"
          ? "confirmed"
          : params.action === "revise"
            ? "revised"
            : "cancelled",
      confirmedAt: params.action === "cancel" ? undefined : now,
      revisedInput: params.revisedInput?.trim() || existing.revisedInput,
    };
    this.echoBriefs.set(key, updated);
    return updated;
  }

  /** Atomically claim `(turn_id, call_id)` for inbound webhook replay protection. */
  claimWebhookDedupKey(turnId: string, callId: string): boolean {
    const key = `${turnId}:${callId}`;
    const sqliteResult = this.store.tryClaimWebhookDedupKey(key);
    if (sqliteResult !== null) {
      return sqliteResult;
    }
    if (this.webhookDedupFallback.has(key)) {
      return false;
    }
    this.webhookDedupFallback.add(key);
    return true;
  }

  // --- Reversible Executed Approval Undo Ticket Generator (Audit-Safe Idempotent Rollback) ---
  createUndoTicketForExecutedApproval(
    principal: SessionPrincipal,
    sourceTicketId: string,
    reason = "",
  ):
    | { readonly ok: true; readonly ticket: ApprovalTicketView; readonly reused: boolean }
    | { readonly ok: false; readonly error: string; readonly status: number } {
    const source = this.approvals.getTicket(sourceTicketId, principal.tenantId);
    if (!source) {
      return { ok: false, error: "APPROVAL_TICKET_NOT_FOUND", status: 404 };
    }
    if (source.status !== "EXECUTED") {
      return { ok: false, error: "UNDO_REQUIRES_EXECUTED_STATUS", status: 409 };
    }
    if (source.irreversible) {
      return { ok: false, error: "IRREVERSIBLE_ACTION_CANNOT_UNDO", status: 422 };
    }
    const existingUndoId = this.approvals.getUndoTicketId(sourceTicketId, principal.tenantId);
    if (existingUndoId) {
      const existingUndo = this.approvals.getTicket(existingUndoId, principal.tenantId);
      if (existingUndo) {
        return { ok: true, ticket: existingUndo, reused: true };
      }
    }
    const ops = this.getOpsSnapshot(principal.tenantId);
    const undoTicket = this.approvals.createTicket({
      runId: source.runId,
      sessionId: source.sessionId,
      backend: "undo_compensation",
      localOnly: true,
      tenantId: principal.tenantId,
      requesterId: principal.userId,
      actionType: `undo_${source.actionType}`,
      toolName: `rollback_${source.toolName}`,
      targetResourceId: source.targetResourceId,
      riskTier: source.riskTier,
      irreversible: false,
      reversibleRollbackHint: `幂等补偿回滚工单，对应原工单 ${source.ticketId} (v${source.expectedVersion})。`,
      rawSummary: `申请撤销已执行动作「${source.toolName}」(${source.targetResourceId})${reason.trim() ? `：${reason.trim()}` : ""}。`,
      blastRadiusSummary: `补偿回滚原工单 ${source.ticketId} 的变更，基于乐观锁版本 v${source.expectedVersion + 1} 执行。`,
      rawProposedArgs: {
        source_ticket_id: source.ticketId,
        target_resource_id: source.targetResourceId,
        rollback_to_version: source.expectedVersion,
      },
      editableFields: [],
      diffs: source.diffs.map((d) => ({
        fieldOrPath: d.fieldOrPath,
        before: d.after,
        after: d.before,
        irreversible: false,
      })),
      expectedVersion: source.expectedVersion + 1,
      policyVersion: ops.activePolicyVersion,
      slaTier: "sync",
    });
    this.approvals.linkUndoTicket(source.ticketId, principal.tenantId, undoTicket.ticketId);
    return { ok: true, ticket: undoTicket, reused: false };
  }
}

// Persist singleton across Next.js dev hot reloads
const globalForRuntime = globalThis as unknown as { __meowConsoleRuntime?: ConsoleRuntime };

export function getConsoleRuntime(): ConsoleRuntime {
  if (!globalForRuntime.__meowConsoleRuntime) {
    const sqlitePath = (process.env.MEOWCONSOLE_SQLITE_PATH ?? "").trim() || ":memory:";
    globalForRuntime.__meowConsoleRuntime = new ConsoleRuntime(sqlitePath);
  }
  return globalForRuntime.__meowConsoleRuntime;
}
