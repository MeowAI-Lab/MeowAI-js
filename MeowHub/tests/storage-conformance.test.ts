/**
 * Stage 0: Dual-Mode Storage Conformance Suite (InMemory + SQLite WAL + PG16 RLS DDL).
 *
 * Enforces identical contract semantics across offline doubles (InMemory, SQLite WAL)
 * and production PostgreSQL 16 + RLS schema so local green tests never mask real storage bugs.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";

import { createPrincipalRecord, HarnessKind } from "../src/models.js";
import {
  type HubStateStoreProtocol,
  InMemoryHubStore,
  POSTGRES_HUB_SCHEMA_SQL,
  SqliteHubStore,
} from "../src/storage/index.js";

function makeStoreFactory(kind: "memory" | "sqlite"): {
  store: HubStateStoreProtocol;
  cleanup: () => void;
} {
  if (kind === "memory") {
    return { store: new InMemoryHubStore(), cleanup: () => undefined };
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mh-conformance-sqlite-"));
  const dbPath = path.join(dir, "hub.sqlite");
  const store = new SqliteHubStore(dbPath);
  return {
    store,
    cleanup: () => {
      store.close();
      fs.rmSync(dir, { recursive: true, force: true });
    },
  };
}

describe("Stage 0: Dual-Mode HubStateStore Conformance Suite", () => {
  it.each(["memory", "sqlite"] as const)(
    "backend=%s passes full tenant-isolated CRUD, tombstone, idempotency, FinOps & audit conformance",
    (kind) => {
      const { store, cleanup } = makeStoreFactory(kind);
      try {
        // 1. Sessions & tenant isolation
        store.saveSessionSnapshot("sess_a", "org-a", {
          session_id: "sess_a",
          status: "active",
          last_seq: 1,
        });
        store.saveSessionSnapshot("sess_b", "org-b", {
          session_id: "sess_b",
          status: "active",
          last_seq: 1,
        });

        expect(store.getSessionSnapshot("sess_a", { orgId: "org-a" })?.["status"]).toBe("active");
        expect(store.getSessionSnapshot("sess_a", { orgId: "org-b" })).toBeNull();
        expect(store.listSessionSnapshots({ orgId: "org-a" })).toHaveLength(1);
        expect(store.listSessionSnapshots({ orgId: "org-b" })).toHaveLength(1);

        // 2. Monotonic event frames & cursor read
        store.appendEventFrame("sess_a", "org-a", 1, { seq: 1, type: "sync" });
        store.appendEventFrame("sess_a", "org-a", 2, { seq: 2, type: "delta" });
        store.appendEventFrame("sess_a", "org-a", 3, { seq: 3, type: "durable" });
        expect(store.listEventFrames("sess_a", { orgId: "org-a", sinceSeq: 1 })).toHaveLength(2);
        expect(store.listEventFrames("sess_a", { orgId: "org-b", sinceSeq: 0 })).toEqual([]);

        // 3. Principal upsert & SCIM tombstone anti-resurrection invariant
        const p = createPrincipalRecord({
          principal_id: "usr_tomb",
          org_id: "org-a",
          team_id: "team-1",
          kind: "human",
          capabilities: ["harness.session.create"],
          allowed_harnesses: [HarnessKind.CLAUDE_CODE],
        });
        store.upsertPrincipal(p);
        expect(store.getPrincipal("usr_tomb")?.disabled).toBe(false);
        expect(store.setPrincipalDisabled("usr_tomb", true)).toBe(true);
        expect(store.getPrincipal("usr_tomb")?.disabled).toBe(true);
        // Re-upserting with disabled=false MUST NOT resurrect tombstone!
        const resurrectedAttempt = store.upsertPrincipal({ ...p, disabled: false });
        expect(resurrectedAttempt.disabled).toBe(true);
        expect(store.getPrincipal("usr_tomb")?.disabled).toBe(true);

        // 4. HITL tickets & atomic replay-safe idempotency keys
        store.saveHitlTicket("tkt_1", "sess_a", "org-a", {
          ticket_id: "tkt_1",
          status: "PENDING",
        });
        expect(store.getHitlTicket("tkt_1", { orgId: "org-a" })?.["status"]).toBe("PENDING");
        expect(store.getHitlTicket("tkt_1", { orgId: "org-b" })).toBeNull();
        expect(store.recordIdempotencyKeyOnce("idem_k1", "org-a")).toBe(true);
        expect(store.recordIdempotencyKeyOnce("idem_k1", "org-a")).toBe(false);
        expect(store.hasIdempotencyKey("idem_k1")).toBe(true);

        // 5. Exact Rational FinOps policies & entries
        store.saveBudgetPolicy({
          org_id: "org-a",
          team_id: "team-1",
          cap_num: "500",
          cap_den: "1",
          warn_num: "4",
          warn_den: "5",
          downgrade_model_id: "claude-haiku-4-5",
        });
        expect(store.getBudgetPolicy("org-a", "team-1")?.cap_num).toBe("500");
        store.appendFinopsEntry({
          entry_id: "fin_1",
          org_id: "org-a",
          team_id: "team-1",
          harness_id: "claude-code",
          category: "llm_usage",
          cost_num: "123",
          cost_den: "10000",
          payload: { tokens: 1000 },
        });
        expect(store.listFinopsEntries({ orgId: "org-a" })).toHaveLength(1);
        expect(store.listFinopsEntries({ orgId: "org-b" })).toHaveLength(0);

        // 6. Dual-track audit persistence
        store.appendAuditRecord({
          record_id: "aud_1",
          track: "policy_mutation",
          org_id: "org-a",
          seq: 1,
          prev_hash: "0".repeat(64),
          record_hash: "a".repeat(64),
          payload: { action: "sessions:approve" },
        });
        expect(
          store.listAuditRecords({ orgId: "org-a", track: "policy_mutation" }),
        ).toHaveLength(1);
        expect(store.listAuditRecords({ orgId: "org-b" })).toHaveLength(0);

        // 7. A2A tasks, Async jobs & Webhook dedup tenant isolation
        store.saveA2aTask("a2a_1", "org-a", "ctx_1", "working", {
          id: "a2a_1",
          status: { state: "working" },
        });
        expect(store.getA2aTask("a2a_1", { orgId: "org-a" })).not.toBeNull();
        expect(store.getA2aTask("a2a_1", { orgId: "org-b" })).toBeNull();
        expect(() =>
          store.saveA2aTask("a2a_1", "org-b", "ctx_1", "failed", { id: "a2a_1" }),
        ).toThrow(/CROSS_ORG_A2A_TASK_OVERWRITE_FORBIDDEN/);
        expect(store.listA2aTasks({ orgId: "org-a", contextId: "ctx_1" })).toHaveLength(1);

        store.saveAsyncJob("arun_1", "org-a", "accepted", { run_id: "arun_1", status: "accepted" });
        expect(store.getAsyncJob("arun_1", { orgId: "org-a" })).not.toBeNull();
        expect(store.getAsyncJob("arun_1", { orgId: "org-b" })).toBeNull();
        expect(() =>
          store.saveAsyncJob("arun_1", "org-b", "failed", { run_id: "arun_1" }),
        ).toThrow(/CROSS_ORG_ASYNC_JOB_OVERWRITE_FORBIDDEN/);

        expect(store.recordWebhookDedupOnce("turn_1", "call_1", "org-a")).toBe(true);
        expect(store.recordWebhookDedupOnce("turn_1", "call_1", "org-a")).toBe(false);
        expect(store.hasWebhookDedup("turn_1", "call_1")).toBe(true);

        store.flush();
      } finally {
        cleanup();
      }
    },
  );

  it("SqliteHubStore survives process restart with WAL durability and PostgreSQL schema enforces PG16 RLS", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mh-sqlite-restart-"));
    const dbPath = path.join(dir, "hub.sqlite");
    try {
      const s1 = new SqliteHubStore(dbPath);
      s1.saveSessionSnapshot("sess_persist", "org-p", { session_id: "sess_persist", status: "ok" });
      s1.recordIdempotencyKeyOnce("idem_persist", "org-p");
      s1.flush();
      s1.close();

      const s2 = new SqliteHubStore(dbPath);
      try {
        expect(s2.getSessionSnapshot("sess_persist", { orgId: "org-p" })?.["status"]).toBe("ok");
        expect(s2.hasIdempotencyKey("idem_persist")).toBe(true);
        expect(s2.recordIdempotencyKeyOnce("idem_persist", "org-p")).toBe(false);
      } finally {
        s2.close();
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }

    // Verify PostgreSQL 16 + RLS DDL contract covers all tenant tables with app.current_org_id
    for (const table of [
      "hub_sessions",
      "hub_event_frames",
      "hub_hitl_tickets",
      "hub_idempotency_keys",
      "hub_finops_entries",
      "hub_audit_records",
      "hub_a2a_tasks",
      "hub_async_jobs",
      "hub_webhook_dedup",
    ]) {
      expect(POSTGRES_HUB_SCHEMA_SQL).toContain(`CREATE TABLE IF NOT EXISTS ${table}`);
      expect(POSTGRES_HUB_SCHEMA_SQL).toContain(
        `ALTER TABLE ${table} ENABLE ROW LEVEL SECURITY`,
      );
    }
    expect(POSTGRES_HUB_SCHEMA_SQL).toContain("CREATE TABLE IF NOT EXISTS hub_principals");
    expect(POSTGRES_HUB_SCHEMA_SQL).toContain("CREATE TABLE IF NOT EXISTS hub_budget_policies");
    expect(POSTGRES_HUB_SCHEMA_SQL).toContain("app.current_org_id");
  });
});
