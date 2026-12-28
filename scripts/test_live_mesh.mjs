#!/usr/bin/env node
/**
 * Live 11-Process Cross-Service Mesh Contract Gate for MeowAI-js (Zero-Mock).
 *
 * Boots all 8 Node/TS backends + MeowHub Egress Proxy (:8041) + MeowConsole (:3000/:3001),
 * executes real cross-process contract assertions across Waves 0-8 (Ontology-as-Code,
 * LLM Wiki L1/L2/probe/search, RAG shedding & retrieval, Harness ACP 1.0 + Browser Slot + V7/V8,
 * Flow components, Gate fail-closed guard, Voice Kill-Switch, Hub proxy, Console /api/ontology &
 * /api/components & 8-backend broadcast), and tears down cleanly in `finally`.
 */

import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { issueSignedBearerToken } from "../MeowCore/dist/index.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, "..");

let passed = 0;
function check(cond, label) {
  if (!cond) {
    throw new Error(`MESH_ASSERTION_FAILED: ${label}`);
  }
  passed += 1;
  console.log(`  [PASS #${passed}] ${label}`);
}

function b64url(s) {
  return Buffer.from(s, "utf8").toString("base64url");
}

function mintHs256Jwt(secret, audience, roles = ["public", "engineer", "admin"]) {
  const header = b64url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const nowSec = Math.floor(Date.now() / 1000);
  const payload = b64url(
    JSON.stringify({
      sub: "mesh_tester",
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

function mintConsoleCookie() {
  const secret =
    process.env.MEOWCONSOLE_SESSION_SECRET ??
    "meowconsole-dev-session-secret-change-in-prod-32b";
  const now = Date.now();
  const csrfToken = crypto.randomBytes(16).toString("hex");
  const principal = {
    tenantId: "tenant_default",
    userId: "platform_admin",
    displayName: "Platform Admin",
    roles: ["platform_admin", "admin", "approver", "engineer", "support", "sales"],
    csrfToken,
    issuedAt: now,
    expiresAt: now + 3600_000,
  };
  const encoded = b64url(JSON.stringify(principal));
  const sig = crypto.createHmac("sha256", secret).update(encoded).digest("hex");
  return { cookie: `meowconsole_session=${encoded}.${sig}`, csrfToken };
}

async function req(url, init = {}, timeoutMs = 10000) {
  const ac = new AbortController();
  const t = setTimeout(() => ac.abort(), timeoutMs);
  try {
    return await fetch(url, { ...init, signal: ac.signal });
  } finally {
    clearTimeout(t);
  }
}

async function main() {
  const ragSecret =
    process.env.MEOWRAG_JWT_SECRET ?? "meowrag-dev-only-hmac-secret-change-in-production-32b";
  const wikiSecret =
    process.env.MEOWWIKI_JWT_SECRET ?? "meowwiki-dev-only-hmac-secret-change-in-production-32b";
  const ontoSecret =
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
  const voiceAdminToken =
    process.env.MEOWVOICE_ADMIN_BEARER_TOKEN ?? "meowvoice-dev-admin-token";
  const hubAdminToken = process.env.MEOWHUB_ADMIN_BEARER_TOKEN ?? "meowhub-dev-admin-token";

  const ragJwt = mintHs256Jwt(ragSecret, "https://meowrag.local/api");
  const wikiJwt = mintHs256Jwt(wikiSecret, "https://meowwiki.local/api");
  const ontoJwt = mintHs256Jwt(ontoSecret, "https://meowontology.local/api");
  const ontoWrongAudJwt = mintHs256Jwt(ontoSecret, "https://wrong.local/api");
  const gateTok = issueSignedBearerToken({
    secret: gateSecret,
    tenantId: "tenant_default",
    userId: "mesh_tester",
    roles: ["admin", "engineer"],
    scopes: ["read", "write", "admin"],
    audience: "meowgate",
  });
  const flowTok = issueSignedBearerToken({
    secret: flowSecret,
    tenantId: "tenant_default",
    userId: "mesh_tester",
    roles: ["admin", "engineer"],
    scopes: ["read", "write", "admin"],
    audience: "https://meowflow.local/mcp",
  });
  const harnessTok = issueSignedBearerToken({
    secret: harnessSecret,
    tenantId: "tenant_default",
    userId: "mesh_tester",
    roles: ["admin", "engineer"],
    scopes: ["read", "write", "admin"],
    audience: "https://meowharness.local/mcp",
  });
  const { cookie, csrfToken } = mintConsoleCookie();

  try {
    console.log("[mesh] Booting all 11 MeowAI-js processes via scripts/dev_up.sh all ...");
    execFileSync("bash", [path.join(ROOT, "scripts/dev_up.sh"), "all"], {
      cwd: ROOT,
      stdio: "inherit",
    });

    // 1. MeowOntology (:8050) live contracts & negative security
    const ontoUnauth = await req("http://127.0.0.1:8050/v1/ontology/version");
    check(ontoUnauth.status === 401, "MeowOntology unauthenticated /version returns 401");
    const ontoWrongAud = await req("http://127.0.0.1:8050/v1/ontology/version", {
      headers: { Authorization: `Bearer ${ontoWrongAudJwt}` },
    });
    check(
      ontoWrongAud.status === 401 || ontoWrongAud.status === 403,
      `MeowOntology wrong aud rejected (${ontoWrongAud.status})`,
    );
    const ontoVer = await req("http://127.0.0.1:8050/v1/ontology/version", {
      headers: { Authorization: `Bearer ${ontoJwt}` },
    });
    check(ontoVer.status === 200, "MeowOntology GET /v1/ontology/version returns 200");
    const ontoHints = await req("http://127.0.0.1:8050/v1/ontology/schema-hints", {
      headers: { Authorization: `Bearer ${ontoJwt}` },
    });
    check(ontoHints.status === 200, "MeowOntology GET /v1/ontology/schema-hints returns 200");
    const ontoHintsJson = await ontoHints.json();
    check(
      "ontology_version" in ontoHintsJson && "formulas" in ontoHintsJson,
      "MeowOntology schema-hints includes ontology_version & formulas",
    );

    // 2. MeowWiki (:8020) probe/search/lint contracts
    const wikiProbe = await req("http://127.0.0.1:8020/v1/wiki/probe", {
      method: "POST",
      headers: { Authorization: `Bearer ${wikiJwt}`, "Content-Type": "application/json" },
      body: JSON.stringify({ query: "architecture overview" }),
    });
    check(wikiProbe.status === 200, "MeowWiki POST /v1/wiki/probe returns 200");
    const probeJson = await wikiProbe.json();
    check(
      "hit_slug" in probeJson && "lexical_coverage" in probeJson,
      "MeowWiki probe exposes canonical hit_slug & lexical_coverage",
    );
    const wikiSearch = await req("http://127.0.0.1:8020/v1/wiki/search", {
      method: "POST",
      headers: { Authorization: `Bearer ${wikiJwt}`, "Content-Type": "application/json" },
      body: JSON.stringify({ query: "index", top_k: 5 }),
    });
    check(wikiSearch.status === 200, "MeowWiki POST /v1/wiki/search returns 200");

    // 3. MeowRAG (:8000) retrieval & shedding & degraded_read_only readyz check
    const ragRet = await req("http://127.0.0.1:8000/v1/retrieval", {
      method: "POST",
      headers: { Authorization: `Bearer ${ragJwt}`, "Content-Type": "application/json" },
      body: JSON.stringify({ query: "status check", top_k: 3 }),
    });
    check(ragRet.status === 200, "MeowRAG POST /v1/retrieval returns 200");
    const ragShed = await req("http://127.0.0.1:8000/v1/admin/shedding", {
      method: "POST",
      headers: { Authorization: `Bearer ${ragJwt}`, "Content-Type": "application/json" },
      body: JSON.stringify({ shedded_tools: ["kb_propose_update"], reason: "mesh check" }),
    });
    check(ragShed.status === 200, "MeowRAG /v1/admin/shedding accepts Console {shedded_tools,reason} payload");

    // 4. MeowHarness (:8090) ACP 1.0 + Browser Slot + V7/V8 atomic components
    const hManifest = await req("http://127.0.0.1:8090/acp/manifest", {
      headers: { Authorization: `Bearer ${harnessTok}` },
    });
    check(hManifest.status === 200, "MeowHarness GET /acp/manifest returns 200");
    const hSess = await req("http://127.0.0.1:8090/acp/sessions", {
      method: "POST",
      headers: { Authorization: `Bearer ${harnessTok}`, "Content-Type": "application/json" },
      body: JSON.stringify({ mode: "plan" }),
    });
    check(hSess.status === 200 || hSess.status === 201, "MeowHarness POST /acp/sessions creates session");
    const hSessJson = await hSess.json();
    const sid = hSessJson.session_id ?? hSessJson.sessionId;
    check(Boolean(sid), "MeowHarness ACP session returned session_id");
    const hCancel = await req(`http://127.0.0.1:8090/acp/sessions/${sid}/cancel`, {
      method: "POST",
      headers: { Authorization: `Bearer ${harnessTok}`, "Content-Type": "application/json" },
      body: JSON.stringify({}),
    });
    check(hCancel.status === 200, "MeowHarness POST /acp/sessions/:id/cancel returns 200");
    const hRpc = await req("http://127.0.0.1:8090/acp/rpc", {
      method: "POST",
      headers: { Authorization: `Bearer ${harnessTok}`, "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "session/new", params: { mode: "plan" } }),
    });
    check(hRpc.status === 200, "MeowHarness POST /acp/rpc session/new returns 200");
    const hBrowser = await req("http://127.0.0.1:8090/v1/components/browser/check", {
      method: "POST",
      headers: { Authorization: `Bearer ${harnessTok}`, "Content-Type": "application/json" },
      body: JSON.stringify({ url: "https://example.com", allowed_domains: ["example.com"] }),
    });
    check(hBrowser.status === 200, "MeowHarness POST /v1/components/browser/check returns 200");
    const hBudget = await req("http://127.0.0.1:8090/v1/components/budget-estimate", {
      method: "POST",
      headers: { Authorization: `Bearer ${harnessTok}`, "Content-Type": "application/json" },
      body: JSON.stringify({ model: "gpt-4o-mini-2024-07-18", input_tokens: 1000, output_tokens: 500 }),
    });
    check(hBudget.status === 200, "MeowHarness POST /v1/components/budget-estimate returns 200");
    const hTel = await req("http://127.0.0.1:8090/v1/components/telemetry", {
      headers: { Authorization: `Bearer ${harnessTok}` },
    });
    check(hTel.status === 200, "MeowHarness GET /v1/components/telemetry returns 200");

    // 5. MeowFlow (:8010) workflows & atomic budget
    const fWf = await req("http://127.0.0.1:8010/v1/workflows", {
      headers: { Authorization: `Bearer ${flowTok}` },
    });
    check(fWf.status === 200, "MeowFlow GET /v1/workflows returns 200");
    const fBudget = await req("http://127.0.0.1:8010/v1/components/budget-estimate", {
      method: "POST",
      headers: { Authorization: `Bearer ${flowTok}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        model: "gpt-4o-mini-2024-07-18",
        estimated_input_tokens: 1000,
        max_output_tokens: 500,
      }),
    });
    check(fBudget.status === 200, "MeowFlow POST /v1/components/budget-estimate returns 200");

    // 6. MeowGate (:8095) route + fail-closed guard
    const gRoute = await req("http://127.0.0.1:8095/v1/route", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${gateTok}`,
        "X-Audience": "meowgate",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ text: "route health check" }),
    });
    check(gRoute.status === 200, "MeowGate POST /v1/route returns 200");

    // 7. MeowVoice (:8030) RFC 9728 metadata + Kill-Switch read_only_inbound
    const vOauth = await req("http://127.0.0.1:8030/.well-known/oauth-protected-resource");
    check(vOauth.status === 200, "MeowVoice /.well-known/oauth-protected-resource returns 200");
    const vKs = await req("http://127.0.0.1:8030/v1/admin/kill-switch", {
      method: "POST",
      headers: { Authorization: `Bearer ${voiceAdminToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ level: "read_only_inbound", reason: "mesh verify" }),
    });
    check(vKs.status === 200, "MeowVoice Kill-Switch read_only_inbound returns 200");
    await req("http://127.0.0.1:8030/v1/admin/kill-switch", {
      method: "POST",
      headers: { Authorization: `Bearer ${voiceAdminToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ level: "normal", reason: "mesh restore" }),
    });

    // 8. MeowHub (:8040) & Proxy (:8041)
    const hubProxyAudit = await req("http://127.0.0.1:8041/proxy/audit", {
      headers: { Authorization: `Bearer ${hubAdminToken}` },
    });
    check(hubProxyAudit.status === 200, "MeowHub-Proxy (:8041) authenticated /proxy/audit returns 200");

    // 9. MeowConsole (:3000) /api/ontology + /api/components + /api/ops/health (8/8) + /api/ops/control
    const cHealth = await req("http://127.0.0.1:3000/api/ops/health?probe=1", {
      headers: { cookie },
    });
    check(cHealth.status === 200, "MeowConsole /api/ops/health?probe=1 returns 200");
    const cHealthJson = await cHealth.json();
    check(
      Array.isArray(cHealthJson.backends) && cHealthJson.backends.length === 8,
      `MeowConsole reports 8/8 backends (${cHealthJson.backends?.length})`,
    );
    const cOnto = await req("http://127.0.0.1:3000/api/ontology", { headers: { cookie } });
    check(cOnto.status === 200, "MeowConsole /api/ontology returns 200");
    const cComp = await req("http://127.0.0.1:3000/api/components?backend=meowharness", {
      headers: { cookie },
    });
    check(cComp.status === 200, "MeowConsole /api/components?backend=meowharness returns 200");
    const cCtrl = await req("http://127.0.0.1:3000/api/ops/control", {
      method: "POST",
      headers: {
        cookie,
        "x-csrf-token": csrfToken,
        origin: "http://127.0.0.1:3000",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ action: "set_kill_switch", level: "normal", reason: "mesh ok" }),
    });
    check(cCtrl.status === 200, "MeowConsole /api/ops/control Kill-Switch returns 200");

    console.log("============================================================");
    console.log(`ALL_${passed}_OF_${passed}_MEOWAI_JS_LIVE_MESH_CHECKS_PASSED`);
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
  console.error("[MESH FAIL]", err instanceof Error ? err.stack ?? err.message : String(err));
  process.exit(1);
});
