/**
 * Canonical Dual-Mode Storage Protocol shared across InMemory, SQLite WAL, and PostgreSQL 16 + RLS.
 */

import type { PrincipalRecord } from "../models.js";

export interface StoredBudgetPolicyRow {
  readonly org_id: string;
  readonly team_id: string;
  readonly cap_num: string;
  readonly cap_den: string;
  readonly warn_num: string;
  readonly warn_den: string;
  readonly downgrade_model_id: string;
}

export interface StoredFinopsEntryRow {
  readonly entry_id: string;
  readonly org_id: string;
  readonly team_id: string;
  readonly harness_id: string;
  readonly category: string;
  readonly cost_num: string;
  readonly cost_den: string;
  readonly payload: Record<string, unknown>;
}

export interface StoredAuditRecordRow {
  readonly record_id: string;
  readonly track: string;
  readonly org_id: string;
  readonly seq: number;
  readonly prev_hash: string;
  readonly record_hash: string;
  readonly payload: Record<string, unknown>;
}

export interface HubStateStoreProtocol {
  readonly backendName: string;

  saveSessionSnapshot(sessionId: string, orgId: string, payload: Record<string, unknown>): void;
  getSessionSnapshot(
    sessionId: string,
    options?: { orgId?: string | null },
  ): Record<string, unknown> | null;
  listSessionSnapshots(options?: { orgId?: string | null }): Array<Record<string, unknown>>;
  appendEventFrame(
    sessionId: string,
    orgId: string,
    seq: number,
    frame: Record<string, unknown>,
  ): void;
  listEventFrames(
    sessionId: string,
    options?: { orgId?: string | null; sinceSeq?: number },
  ): Array<Record<string, unknown>>;

  upsertPrincipal(principal: PrincipalRecord): PrincipalRecord;
  getPrincipal(principalId: string): PrincipalRecord | null;
  setPrincipalDisabled(principalId: string, disabled?: boolean): boolean;

  saveHitlTicket(
    ticketId: string,
    sessionId: string,
    orgId: string,
    payload: Record<string, unknown>,
  ): void;
  getHitlTicket(
    ticketId: string,
    options?: { orgId?: string | null },
  ): Record<string, unknown> | null;
  recordIdempotencyKeyOnce(idempotencyKey: string, orgId: string): boolean;
  hasIdempotencyKey(idempotencyKey: string): boolean;

  saveBudgetPolicy(policy: StoredBudgetPolicyRow): void;
  getBudgetPolicy(orgId: string, teamId: string): StoredBudgetPolicyRow | null;
  appendFinopsEntry(entry: StoredFinopsEntryRow): void;
  listFinopsEntries(options?: { orgId?: string | null }): StoredFinopsEntryRow[];

  appendAuditRecord(record: StoredAuditRecordRow): void;
  listAuditRecords(options?: {
    orgId?: string | null;
    track?: string | null;
  }): StoredAuditRecordRow[];

  saveA2aTask(
    taskId: string,
    orgId: string,
    contextId: string,
    status: string,
    payload: Record<string, unknown>,
  ): void;
  getA2aTask(
    taskId: string,
    options?: { orgId?: string | null },
  ): Record<string, unknown> | null;
  listA2aTasks(options?: {
    orgId?: string | null;
    contextId?: string | null;
  }): Array<Record<string, unknown>>;

  saveAsyncJob(
    runId: string,
    orgId: string,
    status: string,
    payload: Record<string, unknown>,
  ): void;
  getAsyncJob(
    runId: string,
    options?: { orgId?: string | null },
  ): Record<string, unknown> | null;
  listAsyncJobs(options?: { orgId?: string | null }): Array<Record<string, unknown>>;

  recordWebhookDedupOnce(turnId: string, callId: string, orgId: string): boolean;
  hasWebhookDedup(turnId: string, callId: string): boolean;

  flush(): void;
  close(): void;
}
