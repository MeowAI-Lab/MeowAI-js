#!/usr/bin/env node
/**
 * Live Multi-Service End-to-End Smoke Runner for MeowAI-js (Zero-Docker).
 *
 * Boots all 7 Node/TypeScript backends + MeowHub Egress Proxy (:8041) + MeowConsole (:3000)
 * + MeowConsole Outer Sandbox Proxy (:3001) via `scripts/dev_up.sh all`, verifies real
 * cross-process HTTP/SSE/MCP/Auth/CSRF/RBAC/Pod-IP-Probes/Kill-Switch/Console->Backend
 * HITL & CLI-symlink contracts, and cleanly tears down all processes in `finally`.
 */

import { execFileSync, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { issueSignedBearerToken } from "../MeowCore/dist/index.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, "..");

function assert(cond, msg) {
  if (!cond) {
    throw new Error(`SMOKE_ASSERTION_FAILED: ${msg}`);
  }
}

function b64url(input) {
  return Buffer.from(input, "utf8").toString("base64url");
}

function mintHs256Jwt(secret, audience, roles = ["public", "engineer", "admin"]) {
  const header = b64url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const nowSec = Math.floor(Date.now() / 1000);
  const payload = b64url(
    JSON.stringify({
      sub: "smoke_tester",
      tenant_id: "tenant_default",
      acl_roles: roles,
      aud: audience,
      iat: nowSec,
      exp: nowSec + 300,
    }),
  );
  const sig = crypto
    .createHmac("sha256", secret)
    .update(`${header}.${payload}`)
    .digest("base64url");
  return `${header}.${payload}.${sig}`;
}

function mintConsoleSessionCookie(overrides = {}) {
  const secret =
    process.env.MEOWCONSOLE_SESSION_SECRET ??
    "meowconsole-dev-session-secret-change-in-prod-32b";
  const now = Date.now();
  const csrfToken = crypto.randomBytes(16).toString("hex");
  const principal = {
    tenantId: overrides.tenantId ?? "tenant_default",
    userId: overrides.userId ?? "ops_admin",
    displayName: overrides.displayName ?? "Ops Admin",
    roles: overrides.roles ?? ["platform_admin", "admin", "approver", "engineer", "support", "sales"],
    csrfToken,
    issuedAt: now,
    expiresAt: now + 3600_000,
  };
  const encoded = Buffer.from(JSON.stringify(principal), "utf8").toString("base64url");
  const sig = crypto.createHmac("sha256", secret).update(encoded).digest("hex");
  return { cookie: `meowconsole_session=${encoded}.${sig}`, csrfToken };
}

async function fetchWithTimeout(url, init = {}, timeoutMs = 10000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function verifyCliSymlinks() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowai-js-cli-symlinks-"));
  const checks = [
    ["meowrag", "MeowRAG/dist/cli.js", ["version"], "meowrag"],
    ["meowwiki", "MeowWiki/dist/cli.js", ["version"], "meowwiki"],
    ["meowontology", "MeowOntology/dist/cli.js", ["info"], "MeowOntology"],
    ["meowgate", "MeowGate/dist/cli.js", ["version"], "meowgate"],
    ["meowflow", "MeowFlow/dist/cli.js", ["version"], "meowflow"],
    ["meowharness", "MeowHarness/dist/cli.js", ["info"], "MeowHarness"],
    ["meowvoice", "MeowVoice/dist/cli.js", ["info"], "meowvoice"],
    ["meowhub", "MeowHub/dist/cli.js", ["info"], "meowhub"],
  ];
  try {
    for (const [binName, relTarget, args, expectedSubstr] of checks) {
      const linkPath = path.join(tmpDir, binName);
      fs.symlinkSync(path.join(ROOT, relTarget), linkPath);
      const res = spawnSync(process.execPath, [linkPath, ...args], {
        encoding: "utf8",
        timeout: 10_000,
      });
      assert(
        res.status === 0 && res.stdout.includes(expectedSubstr),
        `CLI symlink ${binName} failed (status=${res.status}, stdout=${res.stdout}, stderr=${res.stderr})`,
      );
    }
    console.log("[OK] All 8 CLI symlink invocations passed");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

async function main() {
  await verifyCliSymlinks();

  const ragSecret =
    process.env.MEOWRAG_JWT_SECRET ?? "meowrag-dev-only-hmac-secret-change-in-production-32b";
  const wikiSecret =
    process.env.MEOWWIKI_JWT_SECRET ?? "meowwiki-dev-only-hmac-secret-change-in-production-32b";
  const ontologySecret =
    process.env.MEOWONTOLOGY_JWT_SECRET ??
    process.env.MEOW_HMAC_SECRET ??
    "meowontology-dev-only-hmac-secret-change-in-production-32b";
  const gateSecret =
    process.env.MEOWGATE_HMAC_SECRET ?? "meowgate-dev-hmac-secret-must-be-32bytes-min!";
  const flowSecret =
    process.env.MEOWFLOW_HMAC_SECRET ??
    process.env.MEOW_HMAC_SECRET ??
    "meowcore-dev-hmac-secret-must-be-32bytes-minimum!";
  const harnessSecret =
    process.env.MEOWHARNESS_HMAC_SECRET ??
    process.env.MEOW_HMAC_SECRET ??
    "meowcore-dev-hmac-secret-must-be-32bytes-minimum!";
  const voiceToken =
    process.env.MEOWVOICE_AUTH_BEARER_TOKEN ??
    process.env.MEOWVOICE_BEARER_TOKEN ??
    "meowvoice-dev-token";
  const hubAdminToken = process.env.MEOWHUB_ADMIN_BEARER_TOKEN ?? "meowhub-dev-admin-token";

  try {
    console.log("[smoke] Starting all 10 services via scripts/dev_up.sh all ...");
    execFileSync("bash", [path.join(ROOT, "scripts/dev_up.sh"), "all"], {
      cwd: ROOT,
      stdio: "inherit",
    });

    // 0. Sandbox proxy (:3001) + Console shallow/authenticated health checks
    const sandboxHealth = await fetchWithTimeout("http://127.0.0.1:3001/healthz");
    assert(sandboxHealth.status === 200, `Sandbox Proxy /healthz returned ${sandboxHealth.status}`);

    const shallowHealth = await fetchWithTimeout("http://127.0.0.1:3000/api/ops/health");
    assert(shallowHealth.status === 200, `Console bare /api/ops/health returned ${shallowHealth.status}`);

    const unauthProbe = await fetchWithTimeout("http://127.0.0.1:3000/api/ops/health?probe=1");
    assert(
      unauthProbe.status === 401,
      `Console unauthenticated ?probe=1 must fail closed 401, got ${unauthProbe.status}`,
    );

    // 1. MeowConsole -> all 8 backends authenticated health probe
    const { cookie, csrfToken } = mintConsoleSessionCookie();
    const healthRes = await fetchWithTimeout("http://127.0.0.1:3000/api/ops/health?probe=1", {
      headers: { cookie },
    });
    assert(healthRes.status === 200, `Console /api/ops/health?probe=1 returned ${healthRes.status}`);
    const healthJson = await healthRes.json();
    const backends = healthJson.backends ?? [];
    assert(backends.length === 8, `Expected 8 backends in /api/ops/health, got ${backends.length}`);
    for (const b of backends) {
      assert(b.online === true, `Backend ${b.kind} reported offline by Console`);
    }
    console.log("[OK] MeowConsole (:3000/:3001) confirmed 8/8 backends online + unauth ?probe=1 blocked");

    // 1b. Live negative security & K8s probe checks (auth 401, CSRF 403, Wiki write RBAC 403, Pod-IP /readyz 200)
    const unauthVoice = await fetchWithTimeout("http://127.0.0.1:8030/v1/sessions", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ prompt: "unauth probe" }),
    });
    assert(unauthVoice.status === 401, `MeowVoice unauth /v1/sessions expected 401, got ${unauthVoice.status}`);

    const unauthHub = await fetchWithTimeout("http://127.0.0.1:8040/v1/sessions", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ prompt: "unauth probe", harness_kind: "claude-code" }),
    });
    assert(unauthHub.status === 401, `MeowHub unauth /v1/sessions expected 401, got ${unauthHub.status}`);

    const unauthProxy = await fetchWithTimeout("http://127.0.0.1:8041/proxy/audit");
    assert(unauthProxy.status === 401, `MeowHub-Proxy unauth /proxy/audit expected 401, got ${unauthProxy.status}`);

    const proxyReadyz = await fetchWithTimeout("http://127.0.0.1:8041/readyz");
    assert(proxyReadyz.status === 200, `MeowHub-Proxy /readyz expected 200, got ${proxyReadyz.status}`);

    const missingCsrf = await fetchWithTimeout("http://127.0.0.1:3000/api/ops/control", {
      method: "POST",
      headers: {
        cookie,
        origin: "http://127.0.0.1:3000",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ action: "set_kill_switch", level: "normal", reason: "csrf check" }),
    });
    assert(
      missingCsrf.status === 403,
      `MeowConsole POST without x-csrf-token expected 403, got ${missingCsrf.status}`,
    );

    const wikiPublicJwt = mintHs256Jwt(wikiSecret, "https://meowwiki.local/api", ["public"]);
    const wikiReadonlyWrite = await fetchWithTimeout("http://127.0.0.1:8020/v1/wiki/sources", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${wikiPublicJwt}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ title: "blocked", content: "read-only user must not write" }),
    });
    assert(
      wikiReadonlyWrite.status === 403,
      `MeowWiki read-only public write expected 403, got ${wikiReadonlyWrite.status}`,
    );
    console.log("[OK] Live negative auth/CSRF/RBAC gates passed (Voice/Hub/Proxy 401, Console CSRF 403, Wiki RBAC 403)");

    // 2. Real cross-process authenticated calls to all 8 backends
    const ragJwt = mintHs256Jwt(ragSecret, "https://meowrag.local/api");
    const wikiJwt = mintHs256Jwt(wikiSecret, "https://meowwiki.local/api");
    const ontologyJwt = mintHs256Jwt(ontologySecret, "https://meowontology.local/api");
    const gateTok = issueSignedBearerToken({
      secret: gateSecret,
      tenantId: "tenant_default",
      userId: "smoke_tester",
      roles: ["admin", "engineer"],
      scopes: ["read", "write", "admin"],
      audience: "meowgate",
    });
    const flowTok = issueSignedBearerToken({
      secret: flowSecret,
      tenantId: "tenant_default",
      userId: "eng_lin",
      roles: ["engineer", "sales"],
      scopes: ["read", "write"],
      audience: "https://meowflow.local/mcp",
    });
    const harnessTok = issueSignedBearerToken({
      secret: harnessSecret,
      tenantId: "tenant_default",
      userId: "eng_lin",
      roles: ["engineer"],
      scopes: ["read", "write"],
      audience: "https://meowharness.local/mcp",
    });

    // 2a. MeowRAG real TCP SSE POST /v1/query/stream (verifies X-Meow-Run-Id header & frames)
    const ragRes = await fetchWithTimeout("http://127.0.0.1:8000/v1/query/stream", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${ragJwt}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ question: "查询ERR-SYS-402的原因", mode: "auto" }),
    });
    assert(ragRes.status === 200, `MeowRAG /v1/query/stream status=${ragRes.status}`);
    assert(
      Boolean(ragRes.headers.get("x-meow-run-id")),
      "MeowRAG /v1/query/stream missing X-Meow-Run-Id header",
    );
    const ragSse = await ragRes.text();
    assert(
      ragSse.includes("run_started") && ragSse.includes("plan_updated") && ragSse.includes("completed"),
      `MeowRAG real TCP SSE missing frames: ${ragSse.slice(0, 200)}`,
    );
    console.log("[OK] MeowRAG (:8000) real TCP SSE stream delivered X-Meow-Run-Id + full frames");

    // 2b. MeowWiki POST /v1/wiki/query
    const wikiRes = await fetchWithTimeout("http://127.0.0.1:8020/v1/wiki/query", {
      method: "POST",
      headers: { Authorization: `Bearer ${wikiJwt}`, "Content-Type": "application/json" },
      body: JSON.stringify({ question: "What pages exist?" }),
    });
    assert(wikiRes.status === 200, `MeowWiki /v1/wiki/query status=${wikiRes.status}`);
    console.log("[OK] MeowWiki (:8020) authenticated query passed");

    // 2b2. MeowOntology GET /v1/ontology/version
    const ontoRes = await fetchWithTimeout("http://127.0.0.1:8050/v1/ontology/version", {
      headers: { Authorization: `Bearer ${ontologyJwt}` },
    });
    assert(ontoRes.status === 200, `MeowOntology /v1/ontology/version status=${ontoRes.status}`);
    console.log("[OK] MeowOntology (:8050) authenticated version endpoint passed");

    // 2c. MeowGate POST /v1/route with signed v1.* Bearer
    const gateRes = await fetchWithTimeout("http://127.0.0.1:8095/v1/route", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${gateTok}`,
        "X-Audience": "meowgate",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ text: "route check status" }),
    });
    assert(gateRes.status === 200, `MeowGate /v1/route status=${gateRes.status}`);
    console.log("[OK] MeowGate (:8095) signed v1.* Bearer route passed");

    // 2d. MeowFlow POST /v1/runs + SSE stream using signed v1.* Bearer
    const flowStart = await fetchWithTimeout("http://127.0.0.1:8010/v1/runs", {
      method: "POST",
      headers: { Authorization: `Bearer ${flowTok}`, "Content-Type": "application/json" },
      body: JSON.stringify({ query: "live smoke workflow" }),
    });
    assert(flowStart.status === 200 || flowStart.status === 202, `MeowFlow start=${flowStart.status}`);
    const flowData = await flowStart.json();
    const flowStream = await fetchWithTimeout(
      `http://127.0.0.1:8010/v1/runs/${flowData.run_id}/stream`,
      { headers: { Authorization: `Bearer ${flowTok}` } },
    );
    assert(flowStream.status === 200, `MeowFlow stream=${flowStream.status}`);
    const flowSse = await flowStream.text();
    assert(flowSse.includes("data:"), `MeowFlow SSE empty: ${flowSse.slice(0, 120)}`);
    console.log("[OK] MeowFlow (:8010) signed v1.* 2-step run + non-empty SSE stream passed");

    // 2e. MeowHarness POST /v1/runs + SSE stream using signed v1.* Bearer
    const hStart = await fetchWithTimeout("http://127.0.0.1:8090/v1/runs", {
      method: "POST",
      headers: { Authorization: `Bearer ${harnessTok}`, "Content-Type": "application/json" },
      body: JSON.stringify({ prompt: "live smoke harness", mode: "plan" }),
    });
    assert(hStart.status === 200 || hStart.status === 202, `MeowHarness start=${hStart.status}`);
    const hData = await hStart.json();
    const hStream = await fetchWithTimeout(
      `http://127.0.0.1:8090/v1/runs/${hData.run_id}/stream`,
      { headers: { Authorization: `Bearer ${harnessTok}` } },
    );
    assert(hStream.status === 200, `MeowHarness stream=${hStream.status}`);
    const hSse = await hStream.text();
    assert(hSse.includes("data:"), `MeowHarness SSE empty: ${hSse.slice(0, 120)}`);
    console.log("[OK] MeowHarness (:8090) signed v1.* 2-step run + non-empty SSE stream passed");

    // 2f. MeowVoice POST /v1/sessions + GET stream?once=true (must finish without hanging)
    const vStart = await fetchWithTimeout("http://127.0.0.1:8030/v1/sessions", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${voiceToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ prompt: "hello voice", direction: "webrtc", tenant_id: "tenant_default" }),
    });
    assert(vStart.status === 200 || vStart.status === 201, `MeowVoice start=${vStart.status}`);
    const vData = await vStart.json();
    const vStream = await fetchWithTimeout(
      `http://127.0.0.1:8030/v1/sessions/${vData.run_id}/stream?once=true`,
      { headers: { Authorization: `Bearer ${voiceToken}` } },
    );
    assert(vStream.status === 200, `MeowVoice stream=${vStream.status}`);
    const vSse = await vStream.text();
    assert(vSse.includes("data:"), `MeowVoice SSE empty: ${vSse.slice(0, 120)}`);
    console.log("[OK] MeowVoice (:8030) session + ?once=true non-empty SSE stream closed cleanly");

    // 2g. MeowConsole default engineer (`eng_lin`, `tenant_default`) -> MeowHub (:8040) -> :8041 sync!
    const engSession = mintConsoleSessionCookie({
      tenantId: "tenant_default",
      userId: "eng_lin",
      displayName: "Engineer Lin",
      roles: ["engineer", "support", "sales"],
    });
    const consoleHubRun = await fetchWithTimeout("http://127.0.0.1:3000/api/stream/runs", {
      method: "POST",
      headers: {
        cookie: engSession.cookie,
        "x-csrf-token": engSession.csrfToken,
        origin: "http://127.0.0.1:3000",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        backend: "meowhub",
        input: "live smoke via console engineer",
      }),
    });
    assert(
      consoleHubRun.status === 200 || consoleHubRun.status === 201 || consoleHubRun.status === 202,
      `Console engineer -> MeowHub run failed with status=${consoleHubRun.status}`,
    );
    const consoleHubJson = await consoleHubRun.json();
    assert(Boolean(consoleHubJson.runId), "Console -> MeowHub missing runId");
    const consoleHubStream = await fetchWithTimeout(
      `http://127.0.0.1:3000/api/stream/runs/${consoleHubJson.runId}`,
      { headers: { cookie: engSession.cookie } },
    );
    assert(consoleHubStream.status === 200, `Console -> MeowHub SSE status=${consoleHubStream.status}`);
    const consoleHubSse = await consoleHubStream.text();
    assert(
      consoleHubSse.includes("run_completed") || consoleHubSse.includes("approval_required"),
      `Console -> MeowHub SSE unexpected body: ${consoleHubSse.slice(0, 240)}`,
    );

    const proxyAudit = await fetchWithTimeout("http://127.0.0.1:8041/proxy/audit", {
      headers: { Authorization: `Bearer ${hubAdminToken}` },
    });
    assert(proxyAudit.status === 200, `MeowHub-Proxy authenticated /proxy/audit status=${proxyAudit.status}`);
    console.log("[OK] MeowConsole engineer -> MeowHub (:8040/:8041) real cross-service run + JIT principal passed");

    // 3. Real POST /mcp with Accept: */* across ALL 8 backends (proves zero 406 errors!)
    const mcpTargets = [
      ["MeowRAG", "http://127.0.0.1:8000/mcp", `Bearer ${ragJwt}`],
      ["MeowWiki", "http://127.0.0.1:8020/mcp", `Bearer ${wikiJwt}`],
      ["MeowOntology", "http://127.0.0.1:8050/mcp", `Bearer ${ontologyJwt}`],
      ["MeowGate", "http://127.0.0.1:8095/mcp", `Bearer ${gateTok}`],
      ["MeowFlow", "http://127.0.0.1:8010/mcp", `Bearer ${flowTok}`],
      ["MeowHarness", "http://127.0.0.1:8090/mcp", `Bearer ${harnessTok}`],
      ["MeowVoice", "http://127.0.0.1:8030/mcp", `Bearer ${voiceToken}`],
      ["MeowHub", "http://127.0.0.1:8040/mcp", `Bearer ${hubAdminToken}`],
    ];
    for (const [name, url, auth] of mcpTargets) {
      const r = await fetchWithTimeout(url, {
        method: "POST",
        headers: {
          Authorization: auth,
          Accept: "*/*",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: {
            protocolVersion: "2025-03-26",
            capabilities: {},
            clientInfo: { name: "smoke", version: "1.0.0" },
          },
        }),
      });
      assert(r.status === 200, `${name} POST /mcp with Accept: */* returned ${r.status}`);
    }
    console.log("[OK] All 8 backends POST /mcp accepted Accept: */* with HTTP 200");

    // 4. Real MeowConsole Kill Switch broadcast -> all 8 backends ack 200, then restore normal!
    for (const level of ["tool_shedding", "normal"]) {
      const ksRes = await fetchWithTimeout("http://127.0.0.1:3000/api/ops/control", {
        method: "POST",
        headers: {
          cookie,
          "x-csrf-token": csrfToken,
          origin: "http://127.0.0.1:3000",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ action: "set_kill_switch", level, reason: "live smoke verify" }),
      });
      assert(ksRes.status === 200, `Console kill_switch(${level}) returned ${ksRes.status}`);
      const ksData = await ksRes.json();
      const results = ksData.backendBroadcast ?? [];
      assert(results.length === 8, `Expected 8 broadcast acks, got ${results.length}`);
      for (const ack of results) {
        assert(
          ack.ok === true,
          `Kill switch(${level}) broadcast to ${ack.kind} failed: status=${ack.status} err=${ack.error}`,
        );
      }
    }
    console.log("[OK] MeowConsole 8-backend Kill Switch broadcast & recovery passed 8/8");

    console.log("============================================================");
    console.log("ALL_LIVE_CROSS_SERVICE_SMOKE_CHECKS_PASSED");
    console.log("============================================================");
  } finally {
    try {
      execFileSync("bash", [path.join(ROOT, "scripts/dev_down.sh")], {
        cwd: ROOT,
        stdio: "inherit",
      });
    } catch {
      // ignore teardown errors
    }
  }
}

main().catch((err) => {
  console.error("[FAIL]", err instanceof Error ? err.stack ?? err.message : String(err));
  process.exit(1);
});
