import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { issueSignedBearerToken, PendingStartJournal } from "@meowai/core";
import { describe, expect, it } from "vitest";

import {
  assertProductionSandboxIsolation,
  buildHardenedDockerRunArgs,
  buildRemoteExecutorCredentials,
  classifySandboxRequirement,
  CloudSandboxProviderKind,
  CODEX_REMOTE_REQUIRED_SCOPE,
  createLocalIsolatedSandbox,
  CrossTenantPodAccessError,
  HarnessKind,
  HubSettings,
  InMemoryExternalMirrorBackend,
  LocalFirstMirroredSessionStore,
  MeowHubRuntime,
  type MirrorErrorEvent,
  OpenEnvSandboxAdapter,
  SANDBOX_VENDOR_CATALOG,
  SandboxBackendKind,
  SandboxComputeBroker,
  validateTier2ServerlessContract,
} from "../src/index.js";
import { createControlApp } from "../src/server-entry.js";

function authHeader(settings: HubSettings, tenantId: string, userId: string): Record<string, string> {
  const token = issueSignedBearerToken({
    tenantId,
    userId,
    roles: ["engineer"],
    secret: settings.hmac_signing_secret,
    audience: "meowhub",
  });
  return { authorization: `Bearer ${token}` };
}

describe("Stage 2: Same-Image Hosting, K8s Pod-per-Session, Mirrored SessionStore & 11-Vendor Broker", () => {
  it("enforces sandbox necessity boundaries and fails closed on weak production sandboxes", () => {
    const exempt = classifySandboxRequirement({ workload_kind: "readonly_rag" });
    expect(exempt.sandbox_required).toBe(false);
    expect(exempt.recommended_isolation).toBe("none");

    const code = classifySandboxRequirement({
      risk_signals: ["arbitrary_code", "shell_exec"],
      multi_tenant_prod: true,
    });
    expect(code.sandbox_required).toBe(true);
    expect(code.recommended_isolation).toBe("microvm");

    const wasm = classifySandboxRequirement({
      risk_signals: ["arbitrary_code"],
      pure_compute_only: true,
    });
    expect(wasm.recommended_isolation).toBe("wasm");

    for (const weak of [
      "os.killpg",
      "git_worktree",
      "mktemp_env_i",
      "app_command_allowlist",
      SandboxBackendKind.LOCAL_ISOLATED,
    ]) {
      expect(() => assertProductionSandboxIsolation(weak, { is_non_dev: true })).toThrow(
        /WEAK_SANDBOX_FORBIDDEN_IN_PRODUCTION/,
      );
    }

    expect(() =>
      assertProductionSandboxIsolation(SandboxBackendKind.K8S_POD_POOL, { is_non_dev: true }),
    ).not.toThrow();

    const t2 = validateTier2ServerlessContract({
      public_endpoint: true,
      bearer_auth_enforced: false,
      estimated_duration_s: 300,
      async_split_enabled: false,
    });
    expect(t2.ok).toBe(false);
    expect(t2.violations).toContain("TIER2_PUBLIC_ENDPOINT_REQUIRES_BEARER_AUTH");
    expect(t2.violations).toContain("TIER2_LONG_TASK_REQUIRES_ASYNC_SPLIT");
  });

  it("generates hardened Docker args with read-only skills mount and optional gVisor runtime", () => {
    const spec = buildHardenedDockerRunArgs({
      session_id: "sess_docker_1",
      image: "meowai/meowhub-harness-base:0.1.0",
      runtime: "runsc",
    });
    const argv = spec["argv"] as string[];
    expect(argv).toContain("--read-only");
    expect(argv).toContain("--runtime");
    expect(argv).toContain("runsc");
    expect(argv).toContain("/data/skills:/skills:ro");
  });

  it("enforces Pod-per-Session cross-tenant 403 and one-shot Standby prewarm pool", async () => {
    const rt = new MeowHubRuntime(new HubSettings({ environment: "dev", standby_pool_size: 3 }));
    const app = createControlApp(rt);
    try {
      expect(rt.pod_gateway.statusSnapshot()["current_standby"]).toBe(3);
      const rec = await rt.createHostedSession({
        org_id: "org-default",
        harness_kind: HarnessKind.SCRIPTED,
        sandbox_backend: SandboxBackendKind.K8S_POD_POOL,
      });
      expect(rt.pod_gateway.statusSnapshot()["current_standby"]).toBe(2);

      const route = rt.pod_gateway.resolvePodForRequest({
        session_id: rec.session_id,
        caller_tenant_id: "org-default",
      });
      expect(route.pod_uid).toBe(rec.k8s_pod_uid);

      expect(() =>
        rt.pod_gateway.resolvePodForRequest({
          session_id: rec.session_id,
          caller_tenant_id: "org-other",
        }),
      ).toThrow(CrossTenantPodAccessError);

      const okRes = await app.inject({
        method: "GET",
        url: `/v1/hosting/pods/${rec.session_id}`,
        headers: authHeader(rt.settings, "org-default", "usr_lead_eng"),
      });
      expect(okRes.statusCode).toBe(200);

      const badRes = await app.inject({
        method: "GET",
        url: `/v1/hosting/pods/${rec.session_id}`,
        headers: authHeader(rt.settings, "org-other", "usr_intruder"),
      });
      expect(badRes.statusCode).toBe(403);
      expect(badRes.body).toContain("CROSS_TENANT_POD_ACCESS_FORBIDDEN");

      expect(rt.pod_gateway.replenishStandbyOnce()).toBe(1);
      rt.closeSession(rec.session_id);
      expect(rt.pod_gateway.route_store.getRoute(rec.session_id)).toBeNull();
    } finally {
      await app.close();
      rt.close();
    }
  });

  it("writes local-first and degrades non-fatally with mirror_error on remote failure", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "meowhub-s2-store-"));
    try {
      const alerts: MirrorErrorEvent[] = [];
      const backend = new InMemoryExternalMirrorBackend({ backend_name: "s3_primary", fail_writes: true });
      const store = new LocalFirstMirroredSessionStore({
        local_root: tmp,
        mirror_backend: backend,
        on_mirror_error: (evt) => alerts.push(evt),
      });

      const receipt = store.writeArtifact({
        tenant_id: "org-default",
        session_id: "sess_1",
        rel_path: "checkpoints/turn_1.json",
        data: Buffer.from('{"step":1}', "utf8"),
      });
      expect(fs.readFileSync(receipt.local_path, "utf8")).toBe('{"step":1}');
      await store.flushMirrors();
      expect(store.mirror_error_count).toBe(1);
      expect(alerts[0]?.event_type).toBe("mirror_error");

      backend.fail_writes = false;
      const r2 = store.writeArtifact({
        tenant_id: "org-default",
        session_id: "sess_1",
        rel_path: "checkpoints/turn_2.json",
        data: Buffer.from('{"step":2}', "utf8"),
      });
      await store.flushMirrors();
      fs.unlinkSync(r2.local_path);
      const restored = await store.readArtifact({
        tenant_id: "org-default",
        session_id: "sess_1",
        rel_path: "checkpoints/turn_2.json",
      });
      expect(restored?.toString("utf8")).toBe('{"step":2}');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("supports 11-vendor sandbox broker, dual cleanup, webhook HMAC & codex remote creds", async () => {
    expect(Object.keys(SANDBOX_VENDOR_CATALOG)).toHaveLength(11);

    const creds = buildRemoteExecutorCredentials({
      session_id: "mhs_remote_1",
      allowed_egress_ips: ["10.20.0.0/16"],
    });
    expect(creds.allowed_scopes).toEqual([CODEX_REMOTE_REQUIRED_SCOPE]);
    expect(creds.token_in_sandbox).toBe(false);
    expect(creds.env_vars["OPENAI_EXECUTOR_API_KEY"]).toBeTruthy();

    expect(() =>
      buildRemoteExecutorCredentials({
        session_id: "mhs_remote_2",
        extra_env: { OPENAI_API_KEY: "sk-forbidden" },
      }),
    ).toThrow(/PRIMARY_SECRET_FORBIDDEN_IN_SANDBOX/);

    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "meowhub-s2-broker-"));
    const rt = new MeowHubRuntime(new HubSettings({ environment: "dev" }));
    const app = createControlApp(rt);
    try {
      const journal = new PendingStartJournal(path.join(tmp, "pending.json"));
      const broker = new SandboxComputeBroker({
        webhook_signing_secret: "secret-32-chars-minimum-for-test!",
        journal,
      });
      await expect(
        broker.withManagedSandbox(
          { provider: CloudSandboxProviderKind.E2B, session_id: "s_tf", tenant_id: "org-default" },
          async (inst) => {
            expect(Object.keys(journal.snapshotEntries())).toContain(inst.instance_id);
            throw new Error("boom");
          },
        ),
      ).rejects.toThrow("boom");
      expect(broker.active_instances).toHaveLength(0);
      expect(Object.keys(journal.snapshotEntries())).toHaveLength(0);

      const orphan = broker.provisionInstance({
        provider: CloudSandboxProviderKind.MODAL,
        session_id: "s_orphan",
        tenant_id: "org-default",
      });
      expect(broker.markCloudApiSessionDeleted("s_orphan")).toBe(1);
      expect(broker.active_instances).toHaveLength(1);
      const reaped = await broker.reapStaleInstances();
      expect(reaped).toEqual([orphan.instance_id]);

      const body = JSON.stringify({
        event_type: "agent.session.action_required",
        session_id: "s_wh",
        tenant_id: "org-default",
        provider: "firecracker",
      });
      const sig = crypto
        .createHmac("sha256", rt.settings.webhook_signing_secret)
        .update(body)
        .digest("hex");
      const bad = await app.inject({
        method: "POST",
        url: "/v1/hosting/sandboxes/webhook",
        headers: { "content-type": "application/json", "x-meowhub-signature": "bad" },
        payload: body,
      });
      expect(bad.statusCode).toBe(401);

      const ok = await app.inject({
        method: "POST",
        url: "/v1/hosting/sandboxes/webhook",
        headers: { "content-type": "application/json", "x-meowhub-signature": sig },
        payload: body,
      });
      expect(ok.statusCode).toBe(200);
      expect(rt.sandbox_broker.active_instances).toHaveLength(1);
    } finally {
      await app.close();
      rt.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("supports OpenEnv 4 primitives and verifies K8s concurrency HPA + Port 53 NetworkPolicy manifests", async () => {
    const [sbx] = createLocalIsolatedSandbox({
      session_id: "s_openenv",
      egress_proxy_url: "http://127.0.0.1:8041",
      bridge_public_key_env: {},
      placeholders: {},
    });
    const adapter = new OpenEnvSandboxAdapter(sbx);
    try {
      const st = await adapter.reset();
      expect(st["reset_count"]).toBe(1);
      const [wObs, wRew] = await adapter.step({ kind: "write_file", path: "a.txt", content: "openenv" });
      expect(wObs["ok"]).toBe(true);
      expect(wRew).toBe(1.0);
      const [rObs] = await adapter.step({ kind: "read_file", path: "a.txt" });
      expect(rObs["content"]).toBe("openenv");
      const [eObs] = await adapter.step({
        kind: "exec",
        command: `"${process.execPath}" -e "console.log('ok-js')"`,
      });
      expect(eObs["ok"]).toBe(true);
      expect(String(eObs["stdout"])).toContain("ok-js");
    } finally {
      await adapter.close();
    }
    expect(sbx.destroyed).toBe(true);

    const deployDir = path.resolve(import.meta.dirname, "../deploy");
    expect(fs.existsSync(path.join(deployDir, "Dockerfile.harness-base"))).toBe(true);
    const hpa = fs.readFileSync(path.join(deployDir, "k8s/hpa-concurrency.yaml"), "utf8");
    expect(hpa).toContain("meowhub_inflight_sessions");
    expect(hpa).toContain("meowhub_queue_backlog_depth");
    const netpol = fs.readFileSync(path.join(deployDir, "k8s/network-policy.yaml"), "utf8");
    expect(netpol).toContain("port: 53");
    expect(netpol).toContain("port: 8041");
  });
});
