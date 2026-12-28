/**
 * In-memory offline reference backend implementing `HubStateStoreProtocol`.
 */

import type { PrincipalRecord } from "../models.js";
import type {
  HubStateStoreProtocol,
  StoredAuditRecordRow,
  StoredBudgetPolicyRow,
  StoredFinopsEntryRow,
} from "./protocol.js";

function cloneObj<T>(val: T): T {
  return structuredClone(val);
}

export class InMemoryHubStore implements HubStateStoreProtocol {
  public readonly backendName = "memory";

  private readonly _sessions = new Map<string, { orgId: string; payload: Record<string, unknown> }>();
  private readonly _frames = new Map<
    string,
    Array<{ orgId: string; seq: number; frame: Record<string, unknown> }>
  >();
  private readonly _principals = new Map<string, PrincipalRecord>();
  private readonly _tickets = new Map<
    string,
    { sessionId: string; orgId: string; payload: Record<string, unknown> }
  >();
  private readonly _idempotencyKeys = new Map<string, string>();
  private readonly _budgets = new Map<string, StoredBudgetPolicyRow>();
  private readonly _finops: StoredFinopsEntryRow[] = [];
  private readonly _audits: StoredAuditRecordRow[] = [];
  private readonly _a2aTasks = new Map<
    string,
    { orgId: string; contextId: string; status: string; payload: Record<string, unknown> }
  >();
  private readonly _asyncJobs = new Map<
    string,
    { orgId: string; status: string; payload: Record<string, unknown> }
  >();
  private readonly _webhookDedup = new Map<string, string>();

  public saveSessionSnapshot(
    sessionId: string,
    orgId: string,
    payload: Record<string, unknown>,
  ): void {
    const existing = this._sessions.get(sessionId);
    if (existing && existing.orgId !== orgId) {
      throw new Error(`CROSS_ORG_SESSION_OVERWRITE_FORBIDDEN:${sessionId}`);
    }
    this._sessions.set(sessionId, { orgId, payload: cloneObj(payload) });
  }

  public getSessionSnapshot(
    sessionId: string,
    options: { orgId?: string | null } = {},
  ): Record<string, unknown> | null {
    const item = this._sessions.get(sessionId);
    if (!item) return null;
    if (options.orgId != null && item.orgId !== options.orgId) return null;
    return cloneObj(item.payload);
  }

  public listSessionSnapshots(
    options: { orgId?: string | null } = {},
  ): Array<Record<string, unknown>> {
    const out: Array<Record<string, unknown>> = [];
    for (const item of this._sessions.values()) {
      if (options.orgId != null && item.orgId !== options.orgId) continue;
      out.push(cloneObj(item.payload));
    }
    return out;
  }

  public appendEventFrame(
    sessionId: string,
    orgId: string,
    seq: number,
    frame: Record<string, unknown>,
  ): void {
    let list = this._frames.get(sessionId);
    if (!list) {
      list = [];
      this._frames.set(sessionId, list);
    }
    const idx = list.findIndex((f) => f.seq === seq);
    const entry = { orgId, seq, frame: cloneObj(frame) };
    if (idx >= 0) {
      list[idx] = entry;
    } else {
      list.push(entry);
    }
  }

  public listEventFrames(
    sessionId: string,
    options: { orgId?: string | null; sinceSeq?: number } = {},
  ): Array<Record<string, unknown>> {
    const sinceSeq = options.sinceSeq ?? 0;
    const list = this._frames.get(sessionId) ?? [];
    return list
      .filter((item) => item.seq > sinceSeq && (options.orgId == null || item.orgId === options.orgId))
      .sort((a, b) => a.seq - b.seq)
      .map((item) => cloneObj(item.frame));
  }

  public upsertPrincipal(principal: PrincipalRecord): PrincipalRecord {
    const existing = this._principals.get(principal.principal_id);
    const next: PrincipalRecord =
      existing && existing.disabled
        ? { ...cloneObj(principal), disabled: true }
        : cloneObj(principal);
    this._principals.set(next.principal_id, next);
    return cloneObj(next);
  }

  public getPrincipal(principalId: string): PrincipalRecord | null {
    const p = this._principals.get(principalId);
    return p ? cloneObj(p) : null;
  }

  public setPrincipalDisabled(principalId: string, disabled = true): boolean {
    const p = this._principals.get(principalId);
    if (!p) return false;
    this._principals.set(principalId, { ...p, disabled });
    return true;
  }

  public saveHitlTicket(
    ticketId: string,
    sessionId: string,
    orgId: string,
    payload: Record<string, unknown>,
  ): void {
    const existing = this._tickets.get(ticketId);
    if (existing && existing.orgId !== orgId) {
      throw new Error(`CROSS_ORG_TICKET_OVERWRITE_FORBIDDEN:${ticketId}`);
    }
    this._tickets.set(ticketId, { sessionId, orgId, payload: cloneObj(payload) });
  }

  public getHitlTicket(
    ticketId: string,
    options: { orgId?: string | null } = {},
  ): Record<string, unknown> | null {
    const item = this._tickets.get(ticketId);
    if (!item) return null;
    if (options.orgId != null && item.orgId !== options.orgId) return null;
    return cloneObj(item.payload);
  }

  public recordIdempotencyKeyOnce(idempotencyKey: string, orgId: string): boolean {
    if (this._idempotencyKeys.has(idempotencyKey)) return false;
    this._idempotencyKeys.set(idempotencyKey, orgId);
    return true;
  }

  public hasIdempotencyKey(idempotencyKey: string): boolean {
    return this._idempotencyKeys.has(idempotencyKey);
  }

  public saveBudgetPolicy(policy: StoredBudgetPolicyRow): void {
    this._budgets.set(`${policy.org_id}::${policy.team_id}`, { ...policy });
  }

  public getBudgetPolicy(orgId: string, teamId: string): StoredBudgetPolicyRow | null {
    const pol = this._budgets.get(`${orgId}::${teamId}`);
    return pol ? { ...pol } : null;
  }

  public appendFinopsEntry(entry: StoredFinopsEntryRow): void {
    if (this._finops.some((e) => e.entry_id === entry.entry_id)) return;
    this._finops.push(cloneObj(entry));
  }

  public listFinopsEntries(options: { orgId?: string | null } = {}): StoredFinopsEntryRow[] {
    return this._finops
      .filter((e) => options.orgId == null || e.org_id === options.orgId)
      .map((e) => cloneObj(e));
  }

  public appendAuditRecord(record: StoredAuditRecordRow): void {
    if (this._audits.some((a) => a.record_id === record.record_id)) return;
    this._audits.push(cloneObj(record));
  }

  public listAuditRecords(
    options: { orgId?: string | null; track?: string | null } = {},
  ): StoredAuditRecordRow[] {
    return this._audits
      .filter(
        (a) =>
          (options.orgId == null || a.org_id === options.orgId) &&
          (options.track == null || a.track === options.track),
      )
      .map((a) => cloneObj(a));
  }

  public saveA2aTask(
    taskId: string,
    orgId: string,
    contextId: string,
    status: string,
    payload: Record<string, unknown>,
  ): void {
    const existing = this._a2aTasks.get(taskId);
    if (existing && existing.orgId !== orgId) {
      throw new Error(`CROSS_ORG_A2A_TASK_OVERWRITE_FORBIDDEN:${taskId}`);
    }
    this._a2aTasks.set(taskId, { orgId, contextId, status, payload: cloneObj(payload) });
  }

  public getA2aTask(
    taskId: string,
    options: { orgId?: string | null } = {},
  ): Record<string, unknown> | null {
    const item = this._a2aTasks.get(taskId);
    if (!item) return null;
    if (options.orgId != null && item.orgId !== options.orgId) return null;
    return cloneObj(item.payload);
  }

  public listA2aTasks(
    options: { orgId?: string | null; contextId?: string | null } = {},
  ): Array<Record<string, unknown>> {
    const out: Array<Record<string, unknown>> = [];
    for (const item of this._a2aTasks.values()) {
      if (options.orgId != null && item.orgId !== options.orgId) continue;
      if (options.contextId != null && item.contextId !== options.contextId) continue;
      out.push(cloneObj(item.payload));
    }
    return out;
  }

  public saveAsyncJob(
    runId: string,
    orgId: string,
    status: string,
    payload: Record<string, unknown>,
  ): void {
    const existing = this._asyncJobs.get(runId);
    if (existing && existing.orgId !== orgId) {
      throw new Error(`CROSS_ORG_ASYNC_JOB_OVERWRITE_FORBIDDEN:${runId}`);
    }
    this._asyncJobs.set(runId, { orgId, status, payload: cloneObj(payload) });
  }

  public getAsyncJob(
    runId: string,
    options: { orgId?: string | null } = {},
  ): Record<string, unknown> | null {
    const item = this._asyncJobs.get(runId);
    if (!item) return null;
    if (options.orgId != null && item.orgId !== options.orgId) return null;
    return cloneObj(item.payload);
  }

  public listAsyncJobs(
    options: { orgId?: string | null } = {},
  ): Array<Record<string, unknown>> {
    const out: Array<Record<string, unknown>> = [];
    for (const item of this._asyncJobs.values()) {
      if (options.orgId != null && item.orgId !== options.orgId) continue;
      out.push(cloneObj(item.payload));
    }
    return out;
  }

  public recordWebhookDedupOnce(turnId: string, callId: string, orgId: string): boolean {
    const key = `${turnId}:${callId}`;
    if (this._webhookDedup.has(key)) return false;
    this._webhookDedup.set(key, orgId);
    return true;
  }

  public hasWebhookDedup(turnId: string, callId: string): boolean {
    return this._webhookDedup.has(`${turnId}:${callId}`);
  }

  public flush(): void {
    // no-op for in-memory store
  }

  public close(): void {
    // no-op for in-memory store
  }
}
