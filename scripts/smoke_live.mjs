#!/usr/bin/env node
/**
 * Live Multi-Service End-to-End Smoke Runner for MeowAI-js (Zero-Docker).
 *
 * Boots all 7 Node/TypeScript backends + MeowHub Egress Proxy (:8041) + MeowConsole (:3000)
 * + MeowConsole Outer Sandbox Proxy (:3001), verifies real cross-process HTTP/SSE/MCP/Auth/
 * Kill-Switch/CLI-symlink contracts, and cleanly tears down all processes in `finally`.
 */

import { execFileSync, spawn, spawnSync } from "node:child_process";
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

function mintConsoleAdminSessionCookie() {
  const secret =
    process.env.MEOWCONSOLE_SESSION_SECRET ??
    "meowconsole-dev-session-secret-change-in-prod-32b";
  const now = Date.now();
  const csrfToken = crypto.randomBytes(16).toString("hex");
  const principal = {
    tenantId: "tenant_default",
    userId: "ops_admin",
    displayName: "Ops Admin",
    roles: ["admin", "approver", "engineer", "support", "sales"],
    csrfToken,
    issuedAt: now,
    expiresAt: now + 3600_000,
  };
  const encoded = Buffer.from(JSON.stringify(principal), "utf8").toString("base64url");
  const sig = crypto.createHmac("sha256", secret).update(encoded).digest("hex");
  return { cookie: `meowconsole_session=${encoded}.${sig}`, csrfToken };
}

async function fetchWithTimeout(url, init = {}, timeoutMs = 8000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function waitForHealth(url, label, maxAttempts = 40) {
  for (let i = 0; i < maxAttempts; i += 1) {
    try {
      const r = await fetchWithTimeout(url, {}, 1500);
      if (r.ok) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error(`Service ${label} did not become healthy at ${url}`);
}

async function verifyCliSymlinks() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowai-js-cli-symlinks-"));
  const checks = [
    ["meowrag", "MeowRAG/dist/cli.js", ["version"], "meowrag"],
    ["meowwiki", "MeowWiki/dist/cli.js", ["version"], "meowwiki"],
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
    console.log("[OK] All 7 CLI symlink invocations passed");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

async function main() {
  await verifyCliSymlinks();

  // Start sandbox-proxy (:3001) alongside dev_up.sh all
  let sandboxProc = null;
  try {
    console.log("[smoke] Starting all services via scripts/dev_up.sh all ...");
    execFileSync("bash", [path.join(ROOT, "scripts/dev_up.sh"), "all"], {
      cwd: ROOT,
      stdio: "inherit",
    });

    sandboxProc = spawn(process.execPath, ["sandbox-proxy/server.mjs"], {
      cwd: path.join(ROOT, "MeowConsole"),
      stdio: "ignore",
      detached: false,
    });
    await waitForHealth("http://127.0.0.1:3001/healthz", "MeowConsole-Sandbox");
    console.log("[OK] MeowConsole Sandbox Proxy (:3001) healthy");

    // 1. MeowConsole -> all 7 backends health probe
    const { cookie, csrfToken } = mintConsoleAdminSessionCookie();
    const healthRes = await fetchWithTimeout("http://127.0.0.1:3000/api/ops/health?probe=1", {
      headers: { cookie },
    });
    assert(healthRes.status === 200, `Console /api/ops/health returned ${healthRes.status}`);
    const healthJson = await healthRes.json();
    const backends = healthJson.backends ?? [];
    assert(backends.length === 7, `Expected 7 backends in /api/ops/health, got ${backends.length}`);
    for (const b of backends) {
      assert(b.online === true, `Backend ${b.kind} reported offline by Console`);
    }
    console.log("[OK] MeowConsole /api/ops/health confirmed 7/7 backends online");

    // 2. Real cross-process authenticated calls to all 7 backends
    const ragJwt = mintHs256Jwt(
      "meowrag-dev-only-hmac-secret-change-in-production-32b",
      "https://meowrag.local/api",
    );
    const wikiJwt = mintHs256Jwt(
      "meowwiki-dev-only-hmac-secret-change-in-production-32b",
      "https://meowwiki.local/api",
    );
    const gateTok = issueSignedBearerToken({
      secret: "meowgate-dev-hmac-secret-must-be-32bytes-min!",
      tenantId: "tenant_default",
      userId: "smoke_tester",
      roles: ["admin", "engineer"],
      scopes: ["read", "write", "admin"],
      audience: "meowgate",
    });

    // 2a. MeowRAG real TCP SSE POST /v1/query/stream
    const ragRes = await fetchWithTimeout("http://127.0.0.1:8000/v1/query/stream", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${ragJwt}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ question: "查询ERR-SYS-402的原因", mode: "auto" }),
    });
    assert(ragRes.status === 200, `MeowRAG /v1/query/stream status=${ragRes.status}`);
    const ragSse = await ragRes.text();
    assert(
      ragSse.includes("plan_updated") && ragSse.includes("completed"),
      `MeowRAG real TCP SSE missing frames: ${ragSse.slice(0, 200)}`,
    );
    console.log("[OK] MeowRAG (:8000) real TCP SSE stream delivered full frames");

    // 2b. MeowWiki POST /v1/wiki/query
    const wikiRes = await fetchWithTimeout("http://127.0.0.1:8020/v1/wiki/query", {
      method: "POST",
      headers: { Authorization: `Bearer ${wikiJwt}`, "Content-Type": "application/json" },
      body: JSON.stringify({ question: "What pages exist?" }),
    });
    assert(wikiRes.status === 200, `MeowWiki /v1/wiki/query status=${wikiRes.status}`);
    console.log("[OK] MeowWiki (:8020) authenticated query passed");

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

    // 2d. MeowFlow POST /v1/runs + SSE stream
    const flowStart = await fetchWithTimeout("http://127.0.0.1:8010/v1/runs", {
      method: "POST",
      headers: { Authorization: "Bearer dev-sales-token", "Content-Type": "application/json" },
      body: JSON.stringify({ query: "live smoke workflow" }),
    });
    assert(flowStart.status === 200 || flowStart.status === 202, `MeowFlow start=${flowStart.status}`);
    const flowData = await flowStart.json();
    const flowStream = await fetchWithTimeout(
      `http://127.0.0.1:8010/v1/runs/${flowData.run_id}/stream`,
      { headers: { Authorization: "Bearer dev-sales-token" } },
    );
    assert(flowStream.status === 200, `MeowFlow stream=${flowStream.status}`);
    await flowStream.text();
    console.log("[OK] MeowFlow (:8010) 2-step run + SSE stream passed");

    // 2e. MeowHarness POST /v1/runs + SSE stream
    const hStart = await fetchWithTimeout("http://127.0.0.1:8090/v1/runs", {
      method: "POST",
      headers: { Authorization: "Bearer dev-eng-token", "Content-Type": "application/json" },
      body: JSON.stringify({ prompt: "live smoke harness", mode: "plan" }),
    });
    assert(hStart.status === 200 || hStart.status === 202, `MeowHarness start=${hStart.status}`);
    const hData = await hStart.json();
    const hStream = await fetchWithTimeout(
      `http://127.0.0.1:8090/v1/runs/${hData.run_id}/stream`,
      { headers: { Authorization: "Bearer dev-eng-token" } },
    );
    assert(hStream.status === 200, `MeowHarness stream=${hStream.status}`);
    await hStream.text();
    console.log("[OK] MeowHarness (:8090) 2-step run + SSE stream passed");

    // 2f. MeowVoice POST /v1/sessions + GET stream?once=true (must finish without hanging)
    const vStart = await fetchWithTimeout("http://127.0.0.1:8030/v1/sessions", {
      method: "POST",
      headers: {
        Authorization: "Bearer meowvoice-dev-token",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ prompt: "hello voice", direction: "webrtc", tenant_id: "org-default" }),
    });
    assert(vStart.status === 200 || vStart.status === 201, `MeowVoice start=${vStart.status}`);
    const vData = await vStart.json();
    const vStream = await fetchWithTimeout(
      `http://127.0.0.1:8030/v1/sessions/${vData.run_id}/stream?once=true`,
      { headers: { Authorization: "Bearer meowvoice-dev-token" } },
    );
    assert(vStream.status === 200, `MeowVoice stream=${vStream.status}`);
    await vStream.text();
    console.log("[OK] MeowVoice (:8030) session + ?once=true SSE stream closed cleanly");

    // 2g. MeowHub POST /v1/sessions + GET stream
    const hubStart = await fetchWithTimeout("http://127.0.0.1:8040/v1/sessions", {
      method: "POST",
      headers: {
        Authorization: "Bearer meowhub-dev-admin-token",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ prompt: "hello hub", harness_kind: "claude-code", org_id: "org-default" }),
    });
    assert(hubStart.status === 200 || hubStart.status === 201, `MeowHub start=${hubStart.status}`);
    const hubData = await hubStart.json();
    const hubStream = await fetchWithTimeout(
      `http://127.0.0.1:8040/v1/sessions/${hubData.run_id}/stream`,
      { headers: { Authorization: "Bearer meowhub-dev-admin-token" } },
    );
    assert(hubStream.status === 200, `MeowHub stream=${hubStream.status}`);
    await hubStream.text();
    console.log("[OK] MeowHub (:8040) session + SSE replay passed");

    // 3. Real POST /mcp with Accept: */* across ALL 7 backends (proves zero 406 errors!)
    const mcpTargets = [
      ["MeowRAG", "http://127.0.0.1:8000/mcp", `Bearer ${ragJwt}`],
      ["MeowWiki", "http://127.0.0.1:8020/mcp", `Bearer ${wikiJwt}`],
      ["MeowGate", "http://127.0.0.1:8095/mcp", `Bearer ${gateTok}`],
      ["MeowFlow", "http://127.0.0.1:8010/mcp", "Bearer dev-sales-token"],
      ["MeowHarness", "http://127.0.0.1:8090/mcp", "Bearer dev-eng-token"],
      ["MeowVoice", "http://127.0.0.1:8030/mcp", "Bearer meowvoice-dev-token"],
      ["MeowHub", "http://127.0.0.1:8040/mcp", "Bearer meowhub-dev-admin-token"],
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
    console.log("[OK] All 7 backends POST /mcp accepted Accept: */* with HTTP 200");

    // 4. Real MeowConsole Kill Switch broadcast -> all 7 backends ack 200, then restore normal!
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
      assert(results.length === 7, `Expected 7 broadcast acks, got ${results.length}`);
      for (const ack of results) {
        assert(
          ack.ok === true,
          `Kill switch(${level}) broadcast to ${ack.kind} failed: status=${ack.status} err=${ack.error}`,
        );
      }
    }
    console.log("[OK] MeowConsole 7-backend Kill Switch broadcast & recovery passed 7/7");

    console.log("============================================================");
    console.log("ALL_LIVE_CROSS_SERVICE_SMOKE_CHECKS_PASSED");
    console.log("============================================================");
  } finally {
    if (sandboxProc && !sandboxProc.killed) {
      sandboxProc.kill("SIGTERM");
    }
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
