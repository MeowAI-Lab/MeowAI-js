import { createHmac, generateKeyPairSync, verify as cryptoVerify } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import vm from "node:vm";
import { NextRequest } from "next/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import { POST as resumeApprovalPost } from "@/app/api/approvals/[ticketId]/resume/route";
import { POST as opsControlPost } from "@/app/api/ops/control/route";
import { POST as webrtcHangupPost } from "@/app/api/voice/webrtc/hangup/route";
import { POST as webrtcOfferPost } from "@/app/api/voice/webrtc/offer/route";
import { POST as webhookApprovalsPost } from "@/app/api/webhooks/approvals/route";
import { GET as wikiGet } from "@/app/api/wiki/route";
import {
  getBackendRegistry,
  normalizeBackendSseFrame,
  queryRemoteApprovalReconciliationStatus,
} from "@/server/adapters/backend-adapters";
import {
  buildBackendAuthHeaders,
  createSignedSessionToken,
  firstNonEmptyEnv,
  SESSION_COOKIE_NAME,
  verifyOriginHeader,
} from "@/server/auth/session";
import { canonicalizeJcs, fromBase64UrlUnpadded, sha256CanonicalHex } from "@/server/crypto/jcs";
import {
  ApprovalControlPlane,
  computeFlowHarnessActionDigest,
  DEFAULT_MEOWHUB_HMAC_SIGNING_SECRET,
  DEFAULT_MEOWHUB_HITL_HMAC_SECRET,
  DEFAULT_MEOWVOICE_HITL_HMAC_SECRET,
  PinnedKeyRegistry,
  signDualAuthorityReceipt,
  toMeowFlowHarnessReceiptWire,
} from "@/server/crypto/receipts";
import { signApprovalWebhookPayload } from "@/server/crypto/webhook-hmac";
import { ConsoleRuntime, getConsoleRuntime } from "@/server/runtime";
import { checkMarkdownImageUrl, isSafeUrl } from "@/shared/security-guards";
import { scrubCredentialsForModel } from "@/shared/takeover-guard";

const SAVED_ENV = { ...process.env };

afterEach(() => {
  vi.restoreAllMocks();
  for (const key of Object.keys(process.env)) {
    if (!(key in SAVED_ENV)) {
      delete process.env[key];
    }
  }
  Object.assign(process.env, SAVED_ENV);
  const rt = getConsoleRuntime();
  rt.setKillSwitch("normal", "");
  rt.setQuotaHardExceeded(false, "tenant_default");
});

function makeJsonReq(
  url: string,
  opts: {
    readonly token?: string;
    readonly csrfToken?: string;
    readonly origin?: string;
    readonly headers?: Record<string, string>;
    readonly body?: unknown;
  },
): NextRequest {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(opts.headers ?? {}),
  };
  if (opts.origin) headers["origin"] = opts.origin;
  if (opts.token) headers["cookie"] = `${SESSION_COOKIE_NAME}=${opts.token}`;
  if (opts.csrfToken) headers["x-csrf-token"] = opts.csrfToken;
  return new NextRequest(url, {
    method: "POST",
    headers,
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
  });
}

describe("Wave 1+2+3 MeowConsole P0 & Cross-Repo Regression Suite", () => {
  it("W1-Ops: enforces negative auth/CSRF/Origin/RBAC, tenant-isolated Kill-Switch, and broadcasts toggle_tool_shedding", async () => {
    const rt = getConsoleRuntime();
    const { token: engTok, principal: engP } = createSignedSessionToken("engineer");
    const { token: tenantAdminTok, principal: tenantAdminP } = createSignedSessionToken("admin", {
      tenantId: "tenant_alpha",
      userId: "alpha_admin",
      roles: ["admin", "approver"], // NO platform_admin!
    });
    const { token: platAdminTok, principal: platAdminP } = createSignedSessionToken("admin");

    // 1. Missing CSRF -> 403
    const noCsrf = await opsControlPost(
      makeJsonReq("http://localhost:3000/api/ops/control", {
        token: platAdminTok,
        origin: "http://localhost:3000",
        body: { action: "set_kill_switch", level: "global_kill", reason: "test" },
      }),
    );
    expect(noCsrf.status).toBe(403);

    // 2. Untrusted Origin -> 403
    const badOrigin = await opsControlPost(
      makeJsonReq("http://localhost:3000/api/ops/control", {
        token: platAdminTok,
        csrfToken: platAdminP.csrfToken,
        origin: "https://evil.example",
        body: { action: "set_kill_switch", level: "global_kill", reason: "test" },
      }),
    );
    expect(badOrigin.status).toBe(403);

    // 3. Non-admin role -> 403 ADMIN_ROLE_REQUIRED
    const engRes = await opsControlPost(
      makeJsonReq("http://localhost:3000/api/ops/control", {
        token: engTok,
        csrfToken: engP.csrfToken,
        origin: "http://localhost:3000",
        body: { action: "set_kill_switch", level: "global_kill", reason: "test" },
      }),
    );
    expect(engRes.status).toBe(403);

    // 4. Tenant-only admin Kill-Switch is isolated to tenant_alpha and does NOT affect tenant_beta or broadcast globally
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify({ ok: true }), { status: 200 }),
    );
    const tenantKsRes = await opsControlPost(
      makeJsonReq("http://localhost:3000/api/ops/control", {
        token: tenantAdminTok,
        csrfToken: tenantAdminP.csrfToken,
        origin: "http://localhost:3000",
        body: { action: "set_kill_switch", level: "global_kill", reason: "alpha drill" },
      }),
    );
    expect(tenantKsRes.status).toBe(200);
    expect(fetchSpy).not.toHaveBeenCalled();
    expect(rt.getOpsSnapshot("tenant_alpha").killSwitchLevel).toBe("global_kill");
    expect(rt.getOpsSnapshot("tenant_beta").killSwitchLevel).toBe("normal");
    rt.setKillSwitch("normal", "", "tenant_alpha");

    // 5. Tenant-only admin cannot unlock hard quota (requires platform_admin)
    const unlockDenied = await opsControlPost(
      makeJsonReq("http://localhost:3000/api/ops/control", {
        token: tenantAdminTok,
        csrfToken: tenantAdminP.csrfToken,
        origin: "http://localhost:3000",
        body: { action: "set_quota_hard_exceeded", exceeded: false },
      }),
    );
    expect(unlockDenied.status).toBe(403);

    // 6. platform_admin toggle_tool_shedding broadcasts to all 8 backends (/v1/admin/shedding on RAG/Wiki, /v1/admin/kill-switch on others)
    const calledUrls: string[] = [];
    fetchSpy.mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      calledUrls.push(url);
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    });
    const shedRes = await opsControlPost(
      makeJsonReq("http://localhost:3000/api/ops/control", {
        token: platAdminTok,
        csrfToken: platAdminP.csrfToken,
        origin: "http://localhost:3000",
        body: { action: "toggle_tool_shedding", toolName: "shell_exec", shed: true },
      }),
    );
    expect(shedRes.status).toBe(200);
    const shedJson = (await shedRes.json()) as { backendBroadcast: Array<{ kind: string; url: string }> };
    expect(shedJson.backendBroadcast).toHaveLength(8);
    expect(calledUrls.some((u) => u.endsWith(":8000/v1/admin/shedding"))).toBe(true);
    expect(calledUrls.some((u) => u.endsWith(":8020/v1/admin/shedding"))).toBe(true);
    expect(calledUrls.some((u) => u.endsWith(":8010/v1/admin/kill-switch"))).toBe(true);
    expect(calledUrls.some((u) => u.endsWith(":8050/v1/admin/kill-switch"))).toBe(true);
    rt.toggleToolShedding("shell_exec", false);
  });

  it("W1-Auth: eliminates empty-string ?? short-circuit, aligns MEOW_HMAC_SECRET fallbacks, separates Voice Bearer secret, and fails closed on missing Host", () => {
    expect(firstNonEmptyEnv("", "   ", "real-secret")).toBe("real-secret");

    process.env.MEOWFLOW_HMAC_SECRET = "";
    process.env.MEOWGATE_HMAC_SECRET = "";
    process.env.MEOWHUB_HMAC_SIGNING_SECRET = "";
    process.env.MEOWRAG_JWT_SECRET = "";
    process.env.MEOWWIKI_JWT_SECRET = "";
    process.env.MEOWONTOLOGY_JWT_SECRET = "";
    process.env.MEOWVOICE_BEARER_HMAC_SECRET = "";
    process.env.MEOWVOICE_HMAC_SECRET = "";
    process.env.MEOWVOICE_HITL_HMAC_SECRET = "hitl-only-secret-must-never-sign-bearer-32bytes!";
    process.env.MEOW_HMAC_SECRET = "unified-test-hmac-secret-32-bytes-minimum-key!!";

    const { principal: adminP } = createSignedSessionToken("admin", { tenantId: "tenant_custom" });

    // Verify all v1.* backends sign with MEOW_HMAC_SECRET (ignoring "" overrides and never reusing HITL secret)
    for (const backend of ["meowflow", "meowgate", "meowhub", "meowvoice"] as const) {
      const hdrs = buildBackendAuthHeaders(backend, adminP);
      expect(hdrs.Authorization).toMatch(/^Bearer v1\./);
      const [, payloadB64, sigB64] = hdrs.Authorization!.slice(7).split(".") as [string, string, string];
      const expectedSig = createHmac("sha256", Buffer.from(process.env.MEOW_HMAC_SECRET!, "utf8"))
        .update(payloadB64, "ascii")
        .digest("base64url");
      expect(sigB64).toBe(expectedSig);
      const claims = JSON.parse(fromBase64UrlUnpadded(payloadB64).toString("utf8")) as { tenant_id: string };
      expect(claims.tenant_id).toBe("tenant_custom");
    }

    // Verify MeowOntology HS256 JWT minting with aud="https://meowontology.local/api"
    const ontHdrs = buildBackendAuthHeaders("meowontology", adminP);
    const [, ontPayloadB64] = ontHdrs.Authorization!.slice(7).split(".") as [string, string, string];
    const ontClaims = JSON.parse(fromBase64UrlUnpadded(ontPayloadB64).toString("utf8")) as { aud: string; tenant_id: string };
    expect(ontClaims.aud).toBe("https://meowontology.local/api");
    expect(ontClaims.tenant_id).toBe("tenant_custom");

    // Verify `verifyOriginHeader` fails closed when `Sec-Fetch-Site: same-origin` has NO `Host` header
    const noHostReq = new NextRequest("http://localhost:3000/api/ops/control", {
      method: "POST",
      headers: { "sec-fetch-site": "same-origin" },
    });
    noHostReq.headers.delete("host");
    const originRes = verifyOriginHeader(noHostReq);
    expect(originRes.ok).toBe(false);
    if (!originRes.ok) {
      expect(originRes.status).toBe(403);
    }
  });

  it("W1+W3-Receipts: aligns HITL defaults, signs @meowai/core Ed25519 wire, enforces prod Ed25519 keys, EMILIA HMAC/SoD/License, TOCTOU, chain tail & no resurrection", () => {
    expect(DEFAULT_MEOWVOICE_HITL_HMAC_SECRET).toBe("meowvoice-dev-hitl-hmac-secret-32bytes!!");
    expect(DEFAULT_MEOWHUB_HITL_HMAC_SECRET).toBe("meowhub-dev-hitl-hmac-secret-must-be-32bytes!");
    expect(DEFAULT_MEOWHUB_HMAC_SIGNING_SECRET).toBe("meowhub-dev-hmac-signing-secret-must-be-32bytes");

    // 1. toMeowFlowHarnessReceiptWire produces valid @meowai/core Ed25519 signature_b64url + receipt_hash
    const reg = PinnedKeyRegistry.createDefaultDevRegistry();
    const rcpt = signDualAuthorityReceipt(reg, {
      receiptType: "agent.action.v1",
      keyId: "agent-ed25519-k1",
      ticketId: "apr_wire_1",
      tenantId: "tenant_a",
      policyVersion: "policy-2026.12-v1",
      expectedVersion: 1,
      actionDigest: computeFlowHarnessActionDigest("run_sql", { limit: 10 }),
      idempotencyKey: "run1:run_sql:db:v1",
      parentApprovalRef: "rcpt_human_1",
      previousReceiptHash: "0".repeat(64),
    });
    const wire = toMeowFlowHarnessReceiptWire(rcpt, reg, "plan_hash_abc");
    expect(wire.ticket_id).toBe("apr_wire_1");
    expect(wire.org_id).toBe("tenant_a");
    expect(wire.plan_hash).toBe("plan_hash_abc");
    expect(wire.issued_at).toBe(rcpt.issuedAtUtc);
    expect(wire.expires_at).toBe(rcpt.expiresAtUtc);
    expect(typeof wire.signature_b64url).toBe("string");
    expect(String(wire.signature_b64url)).toMatch(/^[A-Za-z0-9_-]+$/);
    const { signature_b64url, receipt_hash, ...unsignedWire } = wire;
    const pubKey = reg.getVerifiedPublicKey("agent-ed25519-k1", "agent_executor")!;
    expect(
      cryptoVerify(
        null,
        Buffer.from(canonicalizeJcs(unsignedWire), "utf8"),
        pubKey,
        fromBase64UrlUnpadded(String(signature_b64url)),
      ),
    ).toBe(true);
    expect(receipt_hash).toBe(sha256CanonicalHex({ ...unsignedWire, signature_b64url }));

    // 2. Production forbids ephemeral Ed25519 keys; loads persistent PEM when provided
    (process.env as Record<string, string | undefined>).NODE_ENV = "production";
    delete process.env.MEOWCONSOLE_RUNTIME_MODE;
    delete process.env.MEOWCONSOLE_APPROVER_ED25519_PRIVATE_KEY_PEM;
    delete process.env.MEOWCONSOLE_AGENT_ED25519_PRIVATE_KEY_PEM;
    expect(() => PinnedKeyRegistry.fromEnvOrDev()).toThrow(/PRODUCTION_ED25519_KEY_REQUIRED/);

    const pairA = generateKeyPairSync("ed25519");
    const pairB = generateKeyPairSync("ed25519");
    process.env.MEOWCONSOLE_APPROVER_ED25519_PRIVATE_KEY_PEM = pairA.privateKey
      .export({ type: "pkcs8", format: "pem" })
      .toString();
    process.env.MEOWCONSOLE_AGENT_ED25519_PRIVATE_KEY_PEM = pairB.privateKey
      .export({ type: "pkcs8", format: "pem" })
      .toString();
    const prodReg = PinnedKeyRegistry.fromEnvOrDev();
    expect(prodReg.getVerifiedPublicKey("approver-ed25519-k1", "human_approver")).not.toBeNull();
    (process.env as Record<string, string | undefined>).NODE_ENV = "test";

    // 3. Cross-tenant ticket isolation & no same-tenant resurrection
    const plane = new ApprovalControlPlane(reg, "test-secret-must-be-32-bytes-long!!");
    const tA = plane.createTicket({
      ticketId: "shared_tkt_1",
      runId: "rA",
      sessionId: "sA",
      backend: "meowflow",
      tenantId: "tenant_a",
      requesterId: "user_a",
      actionType: "write",
      toolName: "deploy",
      targetResourceId: "svc:1",
      rawSummary: "A",
      blastRadiusSummary: "A",
      rawProposedArgs: { v: 1 },
      expectedVersion: 1,
      policyVersion: "v1",
      regulatedDomain: "finance",
      simulateIndeterminateCommit: true,
    });
    const tB = plane.createTicket({
      ticketId: "shared_tkt_1",
      runId: "rB",
      sessionId: "sB",
      backend: "meowflow",
      tenantId: "tenant_b",
      requesterId: "user_b",
      actionType: "write",
      toolName: "deploy",
      targetResourceId: "svc:2",
      rawSummary: "B",
      blastRadiusSummary: "B",
      rawProposedArgs: { v: 2 },
      expectedVersion: 1,
      policyVersion: "v1",
    });
    expect(plane.getTicket("shared_tkt_1", "tenant_a")?.runId).toBe("rA");
    expect(plane.getTicket("shared_tkt_1", "tenant_b")?.runId).toBe("rB");
    expect(() =>
      plane.createTicket({
        ticketId: "shared_tkt_1",
        runId: "rA2",
        sessionId: "sA",
        backend: "meowflow",
        tenantId: "tenant_a",
        requesterId: "user_a",
        actionType: "write",
        toolName: "deploy",
        targetResourceId: "svc:1",
        rawSummary: "Resurrect",
        blastRadiusSummary: "A",
        rawProposedArgs: {},
        expectedVersion: 1,
        policyVersion: "v1",
      }),
    ).toThrow(/DUPLICATE_APPROVAL_TICKET_ID/);

    // 4. EMILIA reconciliation blocks self-approval SoD, missing license, and invalid HMAC even with decision: "reject"
    const ops = { killSwitchLevel: "normal" as const, sheddedTools: new Set<string>(), activePolicyVersion: "v1" };
    const indet = plane.resumeApproval({
      request: { ticketId: tA.ticketId, decision: "approve", hmacChallenge: tA.hmacChallenge, reason: "" },
      approver: { tenantId: "tenant_a", userId: "dir_a", roles: ["approver"], licenses: ["licensed_finance"] },
      ops,
    });
    expect(indet.code).toBe("INDETERMINATE_RECONCILE_REQUIRED");

    const selfBypass = plane.resumeApproval({
      request: {
        ticketId: tA.ticketId,
        decision: "reject",
        hmacChallenge: tA.hmacChallenge,
        reconcileAction: "compensate_rollback",
        reason: "bypass",
      },
      approver: { tenantId: "tenant_a", userId: "user_a", roles: ["approver"], licenses: ["licensed_finance"] },
      ops,
    });
    expect(selfBypass.code).toBe("DENIED_SELF_APPROVAL");

    const unlicensedBypass = plane.resumeApproval({
      request: {
        ticketId: tA.ticketId,
        decision: "reject",
        hmacChallenge: tA.hmacChallenge,
        reconcileAction: "compensate_rollback",
        reason: "bypass",
      },
      approver: { tenantId: "tenant_a", userId: "dir_a", roles: ["approver"] },
      ops,
    });
    expect(unlicensedBypass.code).toBe("DENIED_REGULATED_LICENSE");

    const badHmacReconcile = plane.resumeApproval({
      request: {
        ticketId: tA.ticketId,
        decision: "approve",
        hmacChallenge: "fake.0000000000000000000000000000000000000000000000000000000000000000",
        reconcileAction: "verify_remote_status",
        reason: "bypass",
      },
      approver: { tenantId: "tenant_a", userId: "dir_a", roles: ["approver"], licenses: ["licensed_finance"] },
      ops,
    });
    expect(badHmacReconcile.code).toBe("HMAC_CHALLENGE_TAMPERED");

    // 5. TOCTOU: webhook rejection clears provisional in-flight lock so commitProvisionalResolution returns null
    const prov = plane.resumeApproval({
      request: { ticketId: tB.ticketId, decision: "approve", hmacChallenge: tB.hmacChallenge, reason: "" },
      approver: { tenantId: "tenant_b", userId: "dir_b", roles: ["approver"] },
      ops,
      commitMode: "provisional",
    });
    expect(prov.ok).toBe(true);
    plane.applyVerifiedWebhookStatus({
      ticketId: tB.ticketId,
      tenantId: "tenant_b",
      status: "rejected",
      detail: "webhook rejected while in-flight",
    });
    const staleCommit = plane.commitProvisionalResolution(tB.ticketId, {
      decision: "approve",
      humanReceipt: prov.humanReceipt,
      agentReceipt: prov.agentReceipt,
      tenantId: "tenant_b",
    });
    expect(staleCommit).toBeNull();
    expect(plane.getTicket(tB.ticketId, "tenant_b")?.status).toBe("REJECTED");

    // 6. Audit hash chain fork prevention when two tickets overlap in-flight
    const tC1 = plane.createTicket({
      ticketId: "chain_1",
      runId: "rc1",
      sessionId: "sc",
      backend: "meowflow",
      tenantId: "tenant_c",
      requesterId: "u1",
      actionType: "write",
      toolName: "op1",
      targetResourceId: "res:1",
      rawSummary: "c1",
      blastRadiusSummary: "c1",
      rawProposedArgs: {},
      expectedVersion: 1,
      policyVersion: "v1",
    });
    const tC2 = plane.createTicket({
      ticketId: "chain_2",
      runId: "rc2",
      sessionId: "sc",
      backend: "meowflow",
      tenantId: "tenant_c",
      requesterId: "u1",
      actionType: "write",
      toolName: "op2",
      targetResourceId: "res:2",
      rawSummary: "c2",
      blastRadiusSummary: "c2",
      rawProposedArgs: {},
      expectedVersion: 1,
      policyVersion: "v1",
    });
    const p1 = plane.resumeApproval({
      request: { ticketId: tC1.ticketId, decision: "approve", hmacChallenge: tC1.hmacChallenge, reason: "" },
      approver: { tenantId: "tenant_c", userId: "dir_c", roles: ["approver"] },
      ops,
      commitMode: "provisional",
    });
    const p2 = plane.resumeApproval({
      request: { ticketId: tC2.ticketId, decision: "approve", hmacChallenge: tC2.hmacChallenge, reason: "" },
      approver: { tenantId: "tenant_c", userId: "dir_c", roles: ["approver"] },
      ops,
      commitMode: "provisional",
    });
    // Commit p2 FIRST, then p1 SECOND -> p1 MUST re-link to p2's agentReceipt hash!
    plane.commitProvisionalResolution(tC2.ticketId, {
      decision: "approve",
      humanReceipt: p2.humanReceipt,
      agentReceipt: p2.agentReceipt,
      tenantId: "tenant_c",
    });
    plane.commitProvisionalResolution(tC1.ticketId, {
      decision: "approve",
      humanReceipt: p1.humanReceipt,
      agentReceipt: p1.agentReceipt,
      tenantId: "tenant_c",
    });
    const chain = plane.getAuditReceipts("tenant_c");
    expect(chain).toHaveLength(4);
    expect(chain[2]!.previousReceiptHash).toBe(sha256CanonicalHex(chain[1]!));
  });

  it("W1-Resume & Adapters: propagates revision, accepts edited_arguments, handles requires_action, normalizes failed + AG-UI 1.0, and prevents EMILIA Fail-Open", async () => {
    // 1. SSE normalization: "failed" -> run_error, uppercase AG-UI 1.0 + rawData.type fallback
    expect(
      normalizeBackendSseFrame({ backend: "meowflow", eventName: "failed", rawData: { error: "boom" } }).type,
    ).toBe("run_error");
    expect(
      normalizeBackendSseFrame({ backend: "meowhub", eventName: "message", rawData: { type: "RUN_STARTED" } }).type,
    ).toBe("run_started");
    expect(
      normalizeBackendSseFrame({ backend: "meowhub", eventName: "message", rawData: { type: "TOOL_CALL_ARGS", delta: "{}" } }).type,
    ).toBe("state_delta");
    expect(getBackendRegistry().meowontology.defaultPort).toBe(8050);

    // 2. EMILIA reconciliation fails closed on bare `completed` or `settled` with `decision: "rejected"`
    const { principal } = createSignedSessionToken("approver");
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        `event: completed\ndata: ${JSON.stringify({ event_type: "completed", payload: { answer: "done" } })}\n\n`,
        { status: 200, headers: { "Content-Type": "text/event-stream" } },
      ),
    );
    const bareCompleted = await queryRemoteApprovalReconciliationStatus({
      backend: "meowflow",
      remoteRunId: "r_fail_closed",
      ticketId: "tkt_fc_1",
      principal,
      traceparent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
    });
    expect(bareCompleted.confirmedStatus).toBe("unknown");

    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          frames: [
            {
              event_type: "approval_settled",
              payload: { ticket_id: "tkt_hub_rej", status: "settled", decision: "rejected" },
            },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    );
    const hubSettledRej = await queryRemoteApprovalReconciliationStatus({
      backend: "meowhub",
      remoteRunId: "sess_hub_rej",
      ticketId: "tkt_hub_rej",
      principal,
      traceparent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
    });
    expect(hubSettledRej.confirmedStatus).toBe("rejected");

    // 3. Resume route: passes revision >= 1, accepts edited_arguments, computes Flow/Harness digest, handles requires_action
    const rt = getConsoleRuntime();
    const { token: aprTok, principal: aprP } = createSignedSessionToken("approver");
    const runId = "run_harness_rev_1";
    const active = rt.registerActiveRun({
      runId,
      sessionId: "sess_h1",
      tenantId: aprP.tenantId,
      ownerId: "eng_lin",
      backend: "meowharness",
    });
    active.revision = 3;
    rt.setActiveRunRemoteId(runId, "mh_remote_1");
    const tkt = rt.approvals.createTicket({
      runId,
      sessionId: "sess_h1",
      backend: "meowharness",
      tenantId: aprP.tenantId,
      requesterId: "eng_lin",
      actionType: "write",
      toolName: "update_config",
      targetResourceId: "cfg:1",
      rawSummary: "Update config",
      blastRadiusSummary: "1 cfg",
      rawProposedArgs: { retries: 3 },
      editableFields: ["retries"],
      expectedVersion: 1,
      policyVersion: rt.getOpsSnapshot(aprP.tenantId).activePolicyVersion,
    });

    const forwardedBodies: Array<Record<string, unknown>> = [];
    vi.spyOn(globalThis, "fetch").mockImplementationOnce(async (_url, init) => {
      forwardedBodies.push(JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>);
      return new Response(
        JSON.stringify({
          status: "requires_action",
          ticket_id: "tkt_chained_2",
          tool_name: "restart_service",
          args: { graceful: true },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    });

    const res = await resumeApprovalPost(
      makeJsonReq(`http://localhost:3000/api/approvals/${tkt.ticketId}/resume`, {
        token: aprTok,
        csrfToken: aprP.csrfToken,
        origin: "http://localhost:3000",
        body: {
          decision: "edit_and_approve",
          hmacChallenge: tkt.hmacChallenge,
          edited_arguments: { retries: 5 },
          reason: "bumped retries",
        },
      }),
      { params: Promise.resolve({ ticketId: tkt.ticketId }) },
    );
    expect(res.status).toBe(200);
    expect(forwardedBodies[0]?.action_digest).toBe(
      computeFlowHarnessActionDigest("update_config", { retries: 5 }),
    );
    const evs = rt.eventLog.replayAfter(runId, 0);
    expect(evs.some((e) => e.type === "approval_resolved" && e.revision === 3)).toBe(true);
    expect(evs.some((e) => e.type === "approval_required" && e.revision === 3)).toBe(true);
    // Run must stay active for chained requires_action!
    expect(rt.getActiveRun(runId, aprP.tenantId)).not.toBeNull();
    rt.finishActiveRun(runId);
  });

  it("W1-Voice, Wiki & Webhooks: provisions remote Voice session, maps Wiki views, and verifies raw-byte service-prefixed webhooks", async () => {
    const rt = getConsoleRuntime();
    const { token: engTok, principal: engP } = createSignedSessionToken("engineer");
    const { token: otherTok, principal: otherP } = createSignedSessionToken("engineer", {
      userId: "eng_other",
    });

    // 1. Voice WebRTC offer provisions remote session via POST /v1/sessions, caches it, and hangup uses remoteSessionId
    const ownedSess = rt.getOrCreateSession(engP, "sess_voice_owned", "meowvoice", "Voice call");
    const forbiddenOffer = await webrtcOfferPost(
      makeJsonReq("http://localhost:3000/api/voice/webrtc/offer", {
        token: otherTok,
        csrfToken: otherP.csrfToken,
        origin: "http://localhost:3000",
        body: { sessionId: ownedSess.sessionId, sdp: "v=0\r\nm=audio 9" },
      }),
    );
    expect(forbiddenOffer.status).toBe(403);

    const voiceCalls: Array<{ url: string; body: Record<string, unknown> }> = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
      voiceCalls.push({ url, body });
      if (url.endsWith("/v1/sessions")) {
        return new Response(JSON.stringify({ session_id: "mv_remote_99" }), { status: 200 });
      }
      if (url.endsWith("/v1/voice/webrtc/offer")) {
        return new Response(JSON.stringify({ sdp: "v=0\r\nanswer", call_id: "call_99" }), { status: 200 });
      }
      if (url.endsWith("/v1/voice/webrtc/hangup")) {
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      return new Response("not found", { status: 404 });
    });

    const offerRes = await webrtcOfferPost(
      makeJsonReq("http://localhost:3000/api/voice/webrtc/offer", {
        token: engTok,
        csrfToken: engP.csrfToken,
        origin: "http://localhost:3000",
        body: { sessionId: ownedSess.sessionId, sdp: "v=0\r\nm=audio 9" },
      }),
    );
    expect(offerRes.status).toBe(200);
    expect(voiceCalls[0]?.url).toContain("/v1/sessions");
    expect(voiceCalls[1]?.body.session_id).toBe("mv_remote_99");

    const hangupRes = await webrtcHangupPost(
      makeJsonReq("http://localhost:3000/api/voice/webrtc/hangup", {
        token: engTok,
        csrfToken: engP.csrfToken,
        origin: "http://localhost:3000",
        body: { sessionId: ownedSess.sessionId, callId: "call_99" },
      }),
    );
    expect(hangupRes.status).toBe(200);
    expect(voiceCalls[2]?.body.session_id).toBe("mv_remote_99");

    // 2. Wiki multi-view reads `markdown` (stripping double fence) and `events` (`updated_at`)
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.endsWith("/v1/wiki/pages")) {
        return new Response(JSON.stringify({ pages: [{ slug: "a", title: "Alpha", markdown: "# A" }] }), { status: 200 });
      }
      if (url.endsWith("/v1/wiki/views/mindmap")) {
        return new Response(JSON.stringify({ markdown: "```mermaid\ngraph TD\n  A-->B\n```" }), { status: 200 });
      }
      if (url.endsWith("/v1/wiki/views/timeline")) {
        return new Response(
          JSON.stringify({ events: [{ slug: "a", title: "Alpha Updated", updated_at: "2026-12-28T00:00:00Z" }] }),
          { status: 200 },
        );
      }
      return new Response("not found", { status: 404 });
    });
    const wikiRes = await wikiGet(
      new NextRequest("http://localhost:3000/api/wiki", {
        headers: { cookie: `${SESSION_COOKIE_NAME}=${engTok}` },
      }),
    );
    const wikiJson = (await wikiRes.json()) as {
      views: { mindmap: string; timeline: Array<{ date: string; title: string }> };
    };
    expect(wikiJson.views.mindmap).toBe("graph TD\n  A-->B");
    expect(wikiJson.views.timeline[0]?.date).toBe("2026-12-28T00:00:00Z");

    // 3. Webhooks verify raw body bytes (with whitespace!) and service-prefixed headers (`x-meowflow-*`)
    const whTicket = rt.approvals.createTicket({
      runId: "run_wh_1",
      sessionId: "sess_wh_1",
      backend: "meowflow",
      tenantId: "tenant_default",
      requesterId: "eng_lin",
      actionType: "write",
      toolName: "op",
      targetResourceId: "res:1",
      rawSummary: "wh",
      blastRadiusSummary: "wh",
      rawProposedArgs: {},
      expectedVersion: 1,
      policyVersion: rt.getOpsSnapshot("tenant_default").activePolicyVersion,
    });
    const rawPrettyBody = `{\n  "ticket_id": "${whTicket.ticketId}",\n  "tenant_id": "tenant_default",\n  "status": "rejected"\n}`;
    const ts = Math.floor(Date.now() / 1000);
    const sig = signApprovalWebhookPayload(rawPrettyBody, ts);
    const whRes = await webhookApprovalsPost(
      new NextRequest("http://localhost:3000/api/webhooks/approvals", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-meowflow-timestamp": String(ts),
          "x-meowflow-signature": `sha256=${sig}`,
          "x-meowflow-turn-id": "turn_wh_9",
          "x-meowflow-call-id": "call_wh_9",
        },
        body: rawPrettyBody,
      }),
    );
    expect(whRes.status).toBe(200);
    expect(rt.approvals.getTicket(whTicket.ticketId, "tenant_default")?.status).toBe("REJECTED");
  });

  it("W2+W3: verifies Nginx/K8s/Compose hardening, injectInnerCsp HTML5 bypass blocks, URL/blob guards, and takeover credential scrubbing", () => {
    const root = process.cwd();
    const nginx = readFileSync(resolve(root, "deploy/nginx.conf"), "utf8");
    expect(nginx).toContain("client_max_body_size 10m;");
    expect(nginx).toContain("location /api/ops/events");
    expect((nginx.match(/X-Auth-Request-Roles ""/g) ?? []).length).toBeGreaterThanOrEqual(3);
    expect((nginx.match(/X-Auth-Request-Name ""/g) ?? []).length).toBeGreaterThanOrEqual(3);

    const k8s = readFileSync(resolve(root, "deploy/k8s.yaml"), "utf8");
    expect(k8s).toContain("type: Recreate");

    const compose = readFileSync(resolve(root, "docker-compose.yml"), "utf8");
    expect(compose).toContain('user: "1000:1000"');

    // sandbox-proxy injectInnerCsp HTML5 parser differential bypasses
    const proxyHtml = readFileSync(resolve(root, "sandbox-proxy/public/sandbox-proxy.html"), "utf8");
    const fnMatch = /function injectInnerCsp\(html\)\s*\{[\s\S]*?\n    \}/.exec(proxyHtml);
    expect(fnMatch).not.toBeNull();
    const injectInnerCsp = vm.runInNewContext(`(${fnMatch![0]})`) as (h: string) => string;

    const abruptComment = injectInnerCsp("<!--><body>--><head></head></body>");
    expect(abruptComment.indexOf("Content-Security-Policy")).toBeLessThan(abruptComment.indexOf("<body>"));

    const leadingText = injectInnerCsp("x<head><script>evil()</script></head>");
    expect(leadingText.startsWith('<meta http-equiv="Content-Security-Policy"')).toBe(true);

    const templateSmuggle = injectInnerCsp("<template><head></head></template><script>evil()</script>");
    expect(templateSmuggle.startsWith('<meta http-equiv="Content-Security-Policy"')).toBe(true);

    const scriptBeforeHead = injectInnerCsp("<script>evil()</script><head></head>");
    expect(scriptBeforeHead.startsWith('<meta http-equiv="Content-Security-Policy"')).toBe(true);

    // security-guards: blocks backslash/control-char URLs & untrusted blob:
    expect(isSafeUrl("/\\evil.example/path")).toBe(false);
    expect(isSafeUrl("/\t/evil.example/path")).toBe(false);
    expect(checkMarkdownImageUrl("/\\evil.example/img.png").allowed).toBe(false);
    expect(checkMarkdownImageUrl("/\t/evil.example/img.png").allowed).toBe(false);
    expect(checkMarkdownImageUrl("blob:https://evil.example/1234", undefined, "https://console.internal").allowed).toBe(false);
    expect(checkMarkdownImageUrl("blob:https://console.internal/1234", undefined, "https://console.internal").allowed).toBe(true);

    // takeover-guard: scrubs value-level secrets, hyphenated keys, form descriptors; preserves normal fields!
    const { safeContext, scrubbedKeys } = scrubCredentialsForModel({
      company: "Acme Corp",
      span: "100ms",
      panel: "left",
      shipping: "express",
      author: "Alice",
      passed: true,
      "x-api-key": "secret-val",
      "private-key": "pem-val",
      note: "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.abcdefghijklmno",
      currentUrl: "https://user:pass@auth.example/cb?code=oauth123&safe=1",
      formField: { label: "Password", value: "hunter2" },
    });
    expect(safeContext.company).toBe("Acme Corp");
    expect(safeContext.span).toBe("100ms");
    expect(safeContext.panel).toBe("left");
    expect(safeContext.shipping).toBe("express");
    expect(safeContext.author).toBe("Alice");
    expect(safeContext.passed).toBe(true);
    expect(safeContext["x-api-key"]).toBe("[SCRUBBED_HUMAN_CREDENTIAL]");
    expect(safeContext["private-key"]).toBe("[SCRUBBED_HUMAN_CREDENTIAL]");
    expect(String(safeContext.note)).not.toContain("eyJhbGciOiJIUzI1NiJ9");
    expect(String(safeContext.currentUrl)).not.toContain("user:pass");
    expect(String(safeContext.currentUrl)).not.toContain("oauth123");
    expect((safeContext.formField as { value: string }).value).toBe("[SCRUBBED_HUMAN_CREDENTIAL]");
    expect(scrubbedKeys.length).toBeGreaterThanOrEqual(5);

    // Runtime tenant-isolated quota reset never clears other tenants
    const rt = new ConsoleRuntime(":memory:");
    rt.setQuotaHardExceeded(true, "t1");
    rt.setQuotaHardExceeded(true, "t2");
    rt.setQuotaHardExceeded(false, "t1");
    expect(rt.getOpsSnapshot("t1").quotaHardExceeded).toBe(false);
    expect(rt.getOpsSnapshot("t2").quotaHardExceeded).toBe(true);
  });
});
