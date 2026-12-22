/**
 * Wave 4 P6 & P11 unit tests: DockerCliSandboxRunner, TemporalLiveRuntimeBridge, PostgresDbosStore.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { describe, expect, it } from "vitest";

import {
  DockerCliSandboxRunner,
  HardenedDockerSandboxBackend,
  LocalOSSandboxBackend,
  NoSandboxBackend,
  type PgClientLike,
  type PgPoolLike,
  PolicyDeniedError,
  PostgresDbosStore,
  TemporalLiveRuntimeBridge,
  buildSandboxFromEnv,
  createCheckpointRecord,
  createTemporalActivityPolicy,
  createTemporalWorkerConfig,
} from "../../src/index.js";

describe("Wave 4 Docker CLI runner & durable PG/Temporal bridges", () => {
  it("P6: DockerCliSandboxRunner fails closed when missing and executes real subprocess when present", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowflow-w4-"));
    try {
      const missingRunner = new DockerCliSandboxRunner({
        dockerBin: "docker-nonexistent",
        whichFn: () => null,
      });
      expect(missingRunner.isAvailable()).toBe(false);
      let missingErr: unknown;
      try {
        await missingRunner.run(["docker", "run", "img", "echo", "hi"], { PATH: "/usr/bin" }, 5.0);
      } catch (err) {
        missingErr = err;
      }
      expect(missingErr).toBeInstanceOf(PolicyDeniedError);
      expect((missingErr as PolicyDeniedError).error_code).toBe("DOCKER_CLI_NOT_FOUND");

      const nodeRunner = new DockerCliSandboxRunner({
        dockerBin: process.execPath,
        whichFn: () => process.execPath,
      });
      expect(nodeRunner.isAvailable()).toBe(true);
      const out = await nodeRunner.run(
        [
          process.execPath,
          "-e",
          "console.log('ok:' + process.argv.slice(1).length)",
          "a",
          "b",
        ],
        { PATH: "/usr/bin" },
        5.0,
      );
      expect(out["exit_code"]).toBe(0);
      expect(out["timed_out"]).toBe(false);
      expect(String(out["stdout"])).toContain("ok:2");

      const sigOut = await nodeRunner.run(
        [process.execPath, "-e", "process.kill(process.pid, 'SIGKILL')"],
        { PATH: "/usr/bin" },
        5.0,
      );
      expect(Number(sigOut["exit_code"])).toBeGreaterThan(0);
      expect(sigOut["timed_out"]).toBe(false);

      const sbx = buildSandboxFromEnv({
        workspaceRoot: tmpDir,
        sandboxId: "s1",
        mode: "docker",
      });
      expect(sbx).toBeInstanceOf(HardenedDockerSandboxBackend);
      const dockerSbx = sbx as HardenedDockerSandboxBackend;
      const argv = dockerSbx.buildDockerRunArgv(["node", "--version"]);
      expect(argv).toContain("--read-only");
      expect(argv).toContain("--network");
      expect(argv).toContain("none");
      expect(argv).toContain(`${dockerSbx.workspace_mount}:/workspace:rw`);

      expect(
        buildSandboxFromEnv({ workspaceRoot: tmpDir, mode: "local_os" }),
      ).toBeInstanceOf(LocalOSSandboxBackend);
      expect(buildSandboxFromEnv({ workspaceRoot: tmpDir, mode: "none" })).toBeInstanceOf(
        NoSandboxBackend,
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("P11: TemporalLiveRuntimeBridge config and PostgresDbosStore RLS + advisory lock + outbox", async () => {
    const bridge = new TemporalLiveRuntimeBridge(
      createTemporalWorkerConfig({
        target_host: "temporal.internal:7233",
        namespace: "prod",
        task_queue: "meow-q",
        activity_policy: createTemporalActivityPolicy({
          start_to_close_seconds: 45.0,
          max_attempts: 4,
        }),
      }),
    );
    const actOpts = bridge.buildActivityOptions();
    expect(actOpts.retry.maximumAttempts).toBe(4);
    expect(actOpts.startToCloseTimeout).toBe(45_000);
    expect(typeof bridge.buildWorker).toBe("function");
    await expect(
      bridge.buildWorker({ workflowsPath: "/tmp/workflows.js", activities: {} }),
    ).rejects.toThrow(/@temporalio\/worker/);
    await expect(bridge.connect()).rejects.toThrow(/@temporalio\/client/);

    const executedSql: Array<[string, unknown[] | undefined]> = [];
    let savedRow: Record<string, unknown> | null = null;

    const fakeClient: PgClientLike = {
      async query(sql: string, params?: unknown[]) {
        executedSql.push([sql.trim(), params]);
        if (sql.includes("INSERT INTO meowflow_checkpoints") && params) {
          savedRow = {
            thread_id: params[1],
            checkpoint_id: params[2],
            parent_checkpoint_id: params[3],
            step: params[4],
            state_json: JSON.parse(String(params[5])),
            next_nodes_json: JSON.parse(String(params[6])),
            topology_hash: params[7],
            pending_interrupt_json: null,
            generation: params[9],
            created_at_utc: params[10],
          };
          return { rows: [], rowCount: 1 };
        }
        if (sql.includes("SELECT thread_id, checkpoint_id")) {
          return { rows: savedRow ? [savedRow] : [], rowCount: savedRow ? 1 : 0 };
        }
        return { rows: [], rowCount: 1 };
      },
      release() {
        return undefined;
      },
    };
    const fakePool: PgPoolLike = {
      async connect() {
        return fakeClient;
      },
      async end() {
        return undefined;
      },
    };

    const store = new PostgresDbosStore("postgresql://fake", {
      tenantId: "t_alpha",
      pool: fakePool,
    });
    await store.ensureSchema();
    const rec = createCheckpointRecord({
      thread_id: "th_1",
      checkpoint_id: "cp_1",
      step: 2,
      state: { approved: true },
      next_nodes: ["finish"],
      topology_hash: "abc123",
      created_at_utc: new Date(),
    });
    await store.saveCheckpointRecord(rec);
    const loaded = await store.loadLatestRecord({ threadId: "th_1" });
    expect(loaded).not.toBeNull();
    expect(loaded!.checkpoint_id).toBe("cp_1");
    expect(loaded!.state).toEqual({ approved: true });
    expect(
      await store.recordOutboxOnce({
        idempotencyKey: "ik_1",
        actionDigest: "dig_1",
        result: { sent: true },
      }),
    ).toBe(true);
    expect(executedSql.some(([sql]) => sql.includes("pg_advisory_xact_lock"))).toBe(true);
    expect(executedSql.some(([sql]) => sql.includes("app.current_tenant_id"))).toBe(true);
    await store.close();
  });
});
