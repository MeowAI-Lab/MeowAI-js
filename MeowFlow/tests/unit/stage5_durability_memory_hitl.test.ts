/**
 * Stage 5 unit tests: CheckpointFieldCipher, prod durability gate, agetStateHistory,
 * PostgresVectorStore (PG16+pgvector SQL & offline Principal scope), attachHitlApprovalFlow,
 * assignment_version guard, Edit Verifier + plan_hash, SLA Checkpointer seal & WorkflowJournal.runCached.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

import { ProductionDurabilityError } from "@meowai/core";
import { describe, expect, it } from "vitest";

import { PolicyDeniedError, WorkflowBlockedError } from "../../src/domain/errors.js";
import { ApprovalDecisionType, Principal } from "../../src/domain/models.js";
import { DeterministicEnv, FrozenClock } from "../../src/domain/ports.js";
import { CheckpointFieldCipher, createCheckpointRecord } from "../../src/graph/durable/base.js";
import {
  PGVECTOR_SCHEMA_SQL,
  type PgPoolLike,
  PostgresVectorStore,
} from "../../src/graph/durable/dbos-pg.js";
import {
  SQLiteCheckpointer,
  WorkflowJournal,
  journalStepCacheKey,
} from "../../src/graph/durable/sqlite-journal.js";
import { type CompiledGraph, END, START, StateGraph } from "../../src/graph/engine.js";
import { createResumeCommand } from "../../src/graph/hitl.js";
import { attachHitlApprovalFlow } from "../../src/graph/patterns.js";
import { LastValue, StateSchema } from "../../src/graph/state.js";
import { MeowFlowService } from "../../src/transports/service.js";

function makePrincipal(
  tenantId = "t1",
  userId = "u1",
  roles: readonly string[] = ["operator"],
): Principal {
  return new Principal({
    tenant_id: tenantId,
    user_id: userId,
    roles: [...roles],
    scopes: ["read", "write"],
  });
}

describe("Stage 5: Durability, Dual-Layer Memory & HITL", () => {
  it("enforces production durability gate, field-level AEAD checkpoint encryption, and agetStateHistory", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowflow-stage5-enc-"));
    try {
      const schema = new StateSchema([
        new LastValue("secret_ssn", ""),
        new LastValue("public_note", ""),
      ]);
      const g = new StateGraph(schema);
      g.addNode("step1", (s) => ({
        secret_ssn: s["secret_ssn"],
        public_note: "done",
      }));
      g.addEdge(START, "step1");
      g.addEdge("step1", END);

      // 1. Production environment forbids implicit or :memory: checkpointer
      expect(() => g.compile({ environment: "production" })).toThrow(ProductionDurabilityError);
      const memCp = new SQLiteCheckpointer(":memory:");
      try {
        expect(() => g.compile({ runtime: memCp, environment: "production" })).toThrow(
          ProductionDurabilityError,
        );
      } finally {
        memCp.close();
      }

      // 2. Field-level AEAD encryption hides sensitive fields in SQLite while decrypting cleanly
      const cipher = new CheckpointFieldCipher({
        key32Bytes: Buffer.alloc(32, 0x4b),
        encryptedFields: ["secret_ssn"],
      });
      const dbFile = path.join(tmpDir, "encrypted_cp.sqlite3");
      const cp = new SQLiteCheckpointer(dbFile, { fieldCipher: cipher });
      try {
        const compiled = g.compile({ runtime: cp, environment: "production" });
        const res = await compiled.ainvoke(
          { secret_ssn: "123-45-6789", public_note: "init" },
          { threadId: "th_enc_1" },
        );
        expect(res.status).toBe("completed");
        expect(res.state["secret_ssn"]).toBe("123-45-6789");

        // Verify plaintext SSN never touches raw SQLite storage
        const rawConn = new DatabaseSync(dbFile);
        const rawRows = rawConn
          .prepare("SELECT state_json FROM checkpoints")
          .all() as Array<{ state_json: string }>;
        rawConn.close();
        expect(rawRows.length).toBeGreaterThanOrEqual(1);
        expect(rawRows.every((r) => !String(r.state_json).includes("123-45-6789"))).toBe(true);
        expect(rawRows.some((r) => String(r.state_json).includes("__meow_enc__"))).toBe(true);

        // First-class agetState / agetStateHistory decrypt transparently
        const latest = await compiled.agetState({ threadId: "th_enc_1" });
        expect(latest).not.toBeNull();
        expect(latest?.state["secret_ssn"]).toBe("123-45-6789");
        const history = await compiled.agetStateHistory({ threadId: "th_enc_1" });
        expect(history.length).toBeGreaterThanOrEqual(1);
        expect(history[history.length - 1]?.state["secret_ssn"]).toBe("123-45-6789");

        // Cross-thread ciphertext transplant fails AEAD AAD check!
        const encRec = cipher.encryptRecord(latest!);
        const tampered = createCheckpointRecord({
          ...encRec,
          thread_id: "th_attacker",
        });
        expect(() => cipher.decryptRecord(tampered)).toThrow();
      } finally {
        cp.close();
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("isolates PostgresVectorStore by verified Principal tenant offline and executes PG16+pgvector SQL online", async () => {
    expect(PGVECTOR_SCHEMA_SQL).toContain("FORCE ROW LEVEL SECURITY");
    expect(PGVECTOR_SCHEMA_SQL).toContain("NULLIF(current_setting('app.current_tenant_id', true), '')");

    // 1. Offline PrincipalScopedVectorStore: identical namespace+key strictly isolated by verified tenant
    const offlineStore = new PostgresVectorStore();
    const s1 = offlineStore.forPrincipal(makePrincipal("tenant_a", "u1"));
    const s2 = offlineStore.forPrincipal(makePrincipal("tenant_b", "u2"));
    await s1.put({
      namespace: "prefs",
      key: "tone",
      value: { style: "concise" },
      embedding: [1.0, 0.0],
    });
    await s2.put({
      namespace: "prefs",
      key: "tone",
      value: { style: "verbose" },
      embedding: [1.0, 0.0],
    });

    expect(await s1.get({ namespace: "prefs", key: "tone" })).toEqual({ style: "concise" });
    expect(await s2.get({ namespace: "prefs", key: "tone" })).toEqual({ style: "verbose" });
    const hitsA = await s1.search({ namespace: "prefs", queryEmbedding: [1.0, 0.0], topK: 5 });
    expect(hitsA).toHaveLength(1);
    expect(hitsA[0]?.value).toEqual({ style: "concise" });
    expect(await s1.delete({ namespace: "prefs", key: "tone" })).toBe(true);
    expect(await s1.get({ namespace: "prefs", key: "tone" })).toBeNull();
    expect(await s2.get({ namespace: "prefs", key: "tone" })).toEqual({ style: "verbose" });

    // 2. Live PG pool path executes transaction-scoped set_config + pgvector SQL
    const executed: Array<readonly [string, readonly unknown[] | undefined]> = [];
    const fakePool: PgPoolLike = {
      async connect() {
        return {
          async query(text: string, values?: readonly unknown[]) {
            executed.push([text.trim(), values]);
            if (text.includes("SELECT metadata_json")) {
              return { rows: [{ metadata_json: '{"style":"pg_saved"}' }], rowCount: 1 };
            }
            if (text.includes("SELECT doc_id")) {
              return {
                rows: [
                  {
                    doc_id: "tone",
                    content: "saved",
                    metadata_json: '{"style":"pg_saved"}',
                    cosine_score: 0.95,
                  },
                ],
                rowCount: 1,
              };
            }
            return { rows: [], rowCount: 1 };
          },
          release() {
            // no-op
          },
        };
      },
      async end() {
        // no-op
      },
    };

    const pgStore = new PostgresVectorStore({ pool: fakePool, tenantId: "tenant_pg" });
    await pgStore.ensureSchema();
    await pgStore.put({
      verifiedTenantId: "tenant_pg",
      namespace: "prefs",
      key: "tone",
      value: { style: "pg_saved" },
      embedding: [0.5, 0.5],
    });
    const got = await pgStore.get({
      verifiedTenantId: "tenant_pg",
      namespace: "prefs",
      key: "tone",
    });
    expect(got).toEqual({ style: "pg_saved" });
    const pgHits = await pgStore.search({
      verifiedTenantId: "tenant_pg",
      namespace: "prefs",
      queryEmbedding: [0.5, 0.5],
      queryText: "saved",
    });
    expect(pgHits).toHaveLength(1);
    expect(pgHits[0]?.key).toBe("tone");
    expect(
      await pgStore.delete({
        verifiedTenantId: "tenant_pg",
        namespace: "prefs",
        key: "tone",
      }),
    ).toBe(true);
    expect(executed.some(([sql]) => sql.includes("set_config('app.current_tenant_id'"))).toBe(true);
    expect(executed.some(([sql]) => sql.includes("embedding <=> $4::vector"))).toBe(true);
  });

  it("enforces assignment_version, Edit & Approve verifier + plan_hash refresh, and replan loop in attachHitlApprovalFlow", async () => {
    const schema = new StateSchema([
      new LastValue("amount", 100),
      new LastValue("approval_decision", ""),
      new LastValue("assignment_version", 1),
      new LastValue("plan_hash", ""),
      new LastValue("execute_idempotency_key", ""),
      new LastValue("edited_arguments", null),
      new LastValue("replan_count", 0),
      new LastValue("final_result", ""),
    ]);
    const g = new StateGraph(schema);
    g.addNode("plan", (s) => ({ amount: s["amount"] }));
    g.addNode("replan", (s) => ({
      amount: Number(s["amount"]) - 20,
      replan_count: Number(s["replan_count"]) + 1,
    }));
    g.addNode("execute", (s) => ({
      final_result: `committed:${String(s["plan_hash"]).slice(0, 8)}:${String(s["execute_idempotency_key"])}`,
    }));
    g.addEdge(START, "plan");
    g.addEdge("execute", END);

    attachHitlApprovalFlow(g, {
      sourceNode: "plan",
      executeNode: "execute",
      replanNode: "replan",
      payloadBuilder: (s) => ({ amount: s["amount"] }),
      editVerifier: (_state, editedPayload) => {
        if (Number(editedPayload["amount"] ?? 0) > 150) {
          return [false, "amount exceeds max approved limit 150"] as const;
        }
        return [true, "ok"] as const;
      },
    });
    g.addEdge("replan", "approval_gate");
    const compiled = g.compile();

    // Step 1: Pauses at approval_gate with assignment_version=1
    const p1 = await compiled.ainvoke({ amount: 100 }, { threadId: "th_hitl_1" });
    expect(p1.status).toBe("interrupted");
    expect(p1.pending_interrupt).not.toBeNull();
    const tkt1 = String(p1.pending_interrupt!["ticket_id"]);
    expect(p1.pending_interrupt!["assignment_version"]).toBe(1);
    const origHash = String(p1.pending_interrupt!["plan_hash"]);

    // Stale assignment_version rejected!
    await expect(
      compiled.aresume(
        createResumeCommand({
          ticket_id: tkt1,
          decision: ApprovalDecisionType.APPROVE,
          assignment_version: 99,
        }),
        { threadId: "th_hitl_1" },
      ),
    ).rejects.toThrow(/STALE_APPROVAL_ASSIGNMENT_VERSION/);

    // Step 2: Reject -> increments assignment_version to 2 & routes to replan -> re-interrupts at v2!
    const p2 = await compiled.aresume(
      createResumeCommand({
        ticket_id: tkt1,
        decision: ApprovalDecisionType.REJECT,
        reason: "too high",
        assignment_version: 1,
      }),
      { threadId: "th_hitl_1" },
    );
    expect(p2.status).toBe("interrupted");
    expect(p2.pending_interrupt).not.toBeNull();
    const tkt2 = String(p2.pending_interrupt!["ticket_id"]);
    expect(p2.pending_interrupt!["assignment_version"]).toBe(2);
    expect(p2.state["replan_count"]).toBe(1);
    expect(p2.state["amount"]).toBe(80);

    // Stale v1 card cannot resume v2 gate!
    await expect(
      compiled.aresume(
        createResumeCommand({
          ticket_id: tkt2,
          decision: ApprovalDecisionType.APPROVE,
          assignment_version: 1,
        }),
        { threadId: "th_hitl_1" },
      ),
    ).rejects.toThrow(/STALE_APPROVAL_ASSIGNMENT_VERSION/);

    // Step 3: Invalid Edit & Approve rejected by editVerifier (Fail-Closed)!
    await expect(
      compiled.aresume(
        createResumeCommand({
          ticket_id: tkt2,
          decision: ApprovalDecisionType.EDIT,
          edited_arguments: { amount: 999 },
          assignment_version: 2,
        }),
        { threadId: "th_hitl_1" },
      ),
    ).rejects.toThrow(PolicyDeniedError);

    // Step 4: Valid Edit & Approve refreshes plan_hash and injects stable run_id:execute idempotency key!
    const done = await compiled.aresume(
      createResumeCommand({
        ticket_id: tkt2,
        decision: ApprovalDecisionType.EDIT,
        edited_arguments: { amount: 75 },
        assignment_version: 2,
      }),
      { threadId: "th_hitl_1" },
    );
    expect(done.status).toBe("completed");
    expect(done.state["plan_hash"]).not.toBe(origHash);
    expect(String(done.state["execute_idempotency_key"])).toMatch(/:execute$/);
    expect(done.events.some((e) => e.event_type === "approval_edit_verified")).toBe(true);
  });

  it("verifies service Edit & Approve, seals Checkpointer on SLA timeout, and replays WorkflowJournal.runCached", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowflow-stage5-svc-"));
    try {
      const clk = new FrozenClock();
      const env = new DeterministicEnv({ clock: clk });
      const slaCancelled: Array<readonly [string, string]> = [];

      const svc = new MeowFlowService({
        env,
        sqlitePath: path.join(tmpDir, "svc.sqlite3"),
        editVerifier: (_pending, merged) => {
          if (String(merged["query"] ?? "").includes("FORBIDDEN")) {
            return [false, "forbidden query text"] as const;
          }
          return [true, "ok"] as const;
        },
        onSlaCancel: (rid, tid) => {
          slaCancelled.push([rid, tid]);
        },
      });
      try {
        const requester = makePrincipal("t1", "alice", ["operator"]);
        const approver = makePrincipal("t1", "bob", ["approver"]);

        // 1. Service Edit & Approve verifies edits & refreshes plan_hash
        const run1 = await svc.astartRun({
          principal: requester,
          query: "requires_approval deploy v1",
        });
        expect(run1.status).toBe("interrupted");
        expect(run1.pending_interrupt).not.toBeNull();
        const tkt1 = String(run1.pending_interrupt!["ticket_id"]);
        await expect(
          svc.aresumeRun({
            principal: approver,
            runId: run1.run_id,
            ticketId: tkt1,
            decision: "edit_and_approve",
            editedArgs: { query: "FORBIDDEN payload" },
          }),
        ).rejects.toThrow(PolicyDeniedError);

        const okRes = await svc.aresumeRun({
          principal: approver,
          runId: run1.run_id,
          ticketId: tkt1,
          decision: "edit_and_approve",
          editedArgs: { query: "safe edited payload" },
          assignmentVersion: 1,
        });
        expect(okRes.status).toBe("completed");
        const evts = svc.getEventsAfter({
          principal: requester,
          runId: run1.run_id,
          lastEventId: 0,
        });
        expect(evts.some((e) => e.event_type === "approval_edit_verified")).toBe(true);

        // 2. T+24h SLA Fail-Closed cancel seals underlying Checkpointer & invokes onSlaCancel hook
        const run2 = await svc.astartRun({
          principal: requester,
          query: "requires_approval release v2",
        });
        expect(run2.status).toBe("interrupted");
        expect(run2.pending_interrupt).not.toBeNull();
        const tkt2 = String(run2.pending_interrupt!["ticket_id"]);
        clk.advance(25 * 3600);
        const expiredIds = await svc.aevaluateSlaTimers();
        expect(expiredIds).toEqual([run2.run_id]);
        expect(slaCancelled).toEqual([[run2.run_id, tkt2]]);

        // Even bypassing service directly against the compiled graph checkpointer is blocked!
        const internalGraph = (svc as unknown as { workflowGraph: CompiledGraph }).workflowGraph;
        await expect(
          internalGraph.aresume(
            createResumeCommand({
              ticket_id: tkt2,
              decision: ApprovalDecisionType.APPROVE,
            }),
            { threadId: run2.run_id },
          ),
        ).rejects.toThrow(WorkflowBlockedError);
      } finally {
        svc.close();
      }

      // 3. WorkflowJournal 4-tuple step cache key + runCached() 0-Token replay
      const j = new WorkflowJournal(path.join(tmpDir, "journals"), "run_batch_1");
      const key = journalStepCacheKey({
        kind: "llm",
        label: "extract_row_1",
        prompt: "Extract fields",
        schema: { type: "object", properties: { id: { type: "string" } } },
      });
      let calls = 0;
      const expensive = (): { id: string } => {
        calls += 1;
        return { id: "row_1" };
      };
      j.acquireExclusiveLock();
      try {
        const [v1, hit1] = j.runCached({ key, fn: expensive });
        const [v2, hit2] = j.runCached({ key, fn: expensive });
        expect(v1).toEqual({ id: "row_1" });
        expect(hit1).toBe(false);
        expect(v2).toEqual({ id: "row_1" });
        expect(hit2).toBe(true);
        expect(calls).toBe(1);
      } finally {
        j.releaseExclusiveLock();
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
