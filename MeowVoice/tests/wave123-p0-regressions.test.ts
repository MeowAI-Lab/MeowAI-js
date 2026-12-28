/**
 * Comprehensive Wave 1 + Wave 2 + Wave 3 P0 & Cross-Repo Contract Regression Tests for MeowVoice.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  b64urlEncode,
  canonicalizeJcs,
  issueHmacUiChallenge,
  issueSignedBearerToken,
  verifySignedBearerToken,
} from "@meowai/core";
import { afterEach, describe, expect, it } from "vitest";
import WebSocket from "ws";

import { createApp } from "../src/api/app.js";
import { EngineMode, RuntimeProfile, VoiceSettings } from "../src/config.js";
import {
  FastOutboundIntentClassifier,
  OutboundFsmState,
  OutboundHybridFunnel,
} from "../src/engines/outbound-funnel.js";
import {
  CryptoApprovalBridge,
  VoiceConsentVerifier,
} from "../src/governance/hitl-voice.js";
import { SixSiblingClientHub } from "../src/integrations/siblings.js";
import { ConsentVerdict, KillSwitchLevel, RiskTier } from "../src/models.js";
import { MeowVoiceRuntime } from "../src/runtime.js";
import {
  verifyPlivoV3Signature,
  verifyTwilioSignature,
} from "../src/transport/telephony.js";
import { WsConnectionGovernor } from "../src/transport/ws-gateway.js";

const REPO_ROOT = path.resolve(import.meta.dirname, "..");

describe("MeowVoice Wave 1 + Wave 2 + Wave 3 P0 Regressions", () => {
  const savedEnv: Record<string, string | undefined> = {};
  const envKeys = [
    "MEOWVOICE_BEARER_HMAC_SECRET",
    "MEOWVOICE_HMAC_SECRET",
    "MEOW_HMAC_SECRET",
    "MEOWVOICE_HITL_HMAC_SECRET",
    "MEOWFLOW_HMAC_SECRET",
    "MEOWRAG_JWT_SECRET",
    "MEOWWIKI_JWT_SECRET",
    "MEOWGATE_HMAC_SECRET",
  ];

  const snapshotEnv = () => {
    for (const k of envKeys) savedEnv[k] = process.env[k];
  };

  afterEach(() => {
    for (const k of envKeys) {
      if (savedEnv[k] === undefined) delete process.env[k];
      else process.env[k] = savedEnv[k];
    }
  });

  it("Wave 1: kill-switch read_only_inbound & human_fallback block outbound/L2 writes, enforce admin RBAC, and persist shed_tools/shed_lanes", async () => {
    const settings = new VoiceSettings();
    const app = createApp(new MeowVoiceRuntime(settings, { allow_live_siblings: false }));
    try {
      const nonAdminToken = issueSignedBearerToken({
        secret: settings.hmac_secret,
        tenantId: "tenant-alpha",
        userId: "eng-1",
        roles: ["engineer"],
        audience: "meowvoice",
      });
      const adminToken = issueSignedBearerToken({
        secret: settings.hmac_secret,
        tenantId: "tenant-alpha",
        userId: "ops-admin-1",
        roles: ["admin"],
        audience: "meowvoice",
      });

      const forbidden = await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        headers: { authorization: `Bearer ${nonAdminToken}` },
        payload: { level: "read_only_inbound", reason: "unauthorized_attempt" },
      });
      expect(forbidden.statusCode).toBe(403);

      const ksReadOnly = await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        headers: { authorization: `Bearer ${adminToken}` },
        payload: {
          level: "read_only_inbound",
          reason: "incident_1",
          shed_tools: ["submit_l2_action"],
          shed_lanes: ["outbound"],
        },
      });
      expect(ksReadOnly.statusCode).toBe(200);
      const roJson = ksReadOnly.json() as Record<string, unknown>;
      expect(roJson["level"]).toBe(KillSwitchLevel.READ_ONLY_INBOUND);
      expect(roJson["allow_outbound_or_l2_writes"]).toBe(false);
      expect(roJson["allow_inbound_ai_voice"]).toBe(true);
      expect(roJson["shed_tools"]).toEqual(["submit_l2_action"]);
      expect(roJson["shed_lanes"]).toEqual(["outbound"]);
      expect(roJson["updated_by"]).toBe("ops-admin-1");

      // human_fallback MUST also map to READ_ONLY_INBOUND and block outbound/L2 writes
      const ksFallback = await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        headers: { authorization: `Bearer ${adminToken}` },
        payload: { level: "human_fallback", reason: "escalate_level2" },
      });
      expect(ksFallback.statusCode).toBe(200);
      const fbJson = ksFallback.json() as Record<string, unknown>;
      expect(fbJson["level"]).toBe(KillSwitchLevel.READ_ONLY_INBOUND);
      expect(fbJson["allow_outbound_or_l2_writes"]).toBe(false);
    } finally {
      await app.close();
    }
  });

  it("Wave 1: RFC 9728 metadata, CORS (traceparent/X-Audience), default allowed_hosts, and Bearer vs HITL secret separation", async () => {
    snapshotEnv();
    const settings = new VoiceSettings({
      cors_allowed_origins: ["https://console.example.test"],
    });
    expect(settings.allowed_hosts).toContain("host.docker.internal");
    expect(settings.allowed_hosts).toContain("::1");

    // Production MUST reject identical Bearer HMAC secret and HITL HMAC secret
    const sameSecret = "K9$mP2vQ8xR4nT7wL3jF6bY1cZ5hN0qD";
    expect(
      () =>
        new VoiceSettings({
          profile: RuntimeProfile.PRODUCTION,
          hmac_secret: sameSecret,
          hitl_hmac_secret: sameSecret,
          auth_bearer_token: "A7#xL9mQ2vR4nT8wP3jF6bY1cZ",
          admin_bearer_token: "B8$yM1nR3wS5pU9xQ4kG7cZ2dA",
          twilio_auth_token: "T4@pW9mK2xR7vN3qL",
          plivo_auth_token: "P5#qX8nL3yS6wM4rK",
        }),
    ).toThrow(/must be distinct/);

    const app = createApp(new MeowVoiceRuntime(settings, { allow_live_siblings: false }));
    try {
      const meta = await app.inject({
        method: "GET",
        url: "/.well-known/oauth-protected-resource",
      });
      expect(meta.statusCode).toBe(200);
      const metaJson = meta.json() as Record<string, unknown>;
      expect(metaJson["resource"]).toBe("meowvoice");
      expect(metaJson["bearer_methods_supported"]).toEqual(["header"]);

      const preflight = await app.inject({
        method: "OPTIONS",
        url: "/v1/sessions",
        headers: { origin: "https://console.example.test" },
      });
      expect(preflight.statusCode).toBe(204);
      expect(preflight.headers["access-control-allow-origin"]).toBe("https://console.example.test");
      const allowHeaders = String(preflight.headers["access-control-allow-headers"] ?? "");
      expect(allowHeaders).toContain("traceparent");
      expect(allowHeaders).toContain("X-Audience");
    } finally {
      await app.close();
    }
  });

  it("Wave 1: /approve supports edit_and_approve + edited_args, enforces SoD, and never fakes success on MeowFlow semantic failure", async () => {
    const settings = new VoiceSettings();
    let lastFlowBody = "";
    let shouldFailSemantically = true;

    const rt = new MeowVoiceRuntime(settings, { allow_live_siblings: false });
    const liveHub = new SixSiblingClientHub(settings, {
      allow_live_http: true,
      fetch_impl: async (input, init) => {
        const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
        if (url.includes("/v1/runs")) {
          lastFlowBody = String(init?.body ?? "");
          if (shouldFailSemantically) {
            return new Response(
              JSON.stringify({ status: "failed", ok: false, error: "workflow_step_failed" }),
              { status: 200, headers: { "content-type": "application/json" } },
            );
          }
          return new Response(
            JSON.stringify({ status: "completed", summary: "Edited SOP completed." }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }
        return new Response(JSON.stringify({ ok: true, refused: false }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      },
    });
    (rt as unknown as { siblings: SixSiblingClientHub }).siblings = liveHub;
    const app = createApp(rt);

    try {
      const requesterToken = issueSignedBearerToken({
        secret: settings.hmac_secret,
        tenantId: "tenant-sod",
        userId: "user-alice",
        roles: ["approver"],
        audience: "meowvoice",
      });
      const supervisorToken = issueSignedBearerToken({
        secret: settings.hmac_secret,
        tenantId: "tenant-sod",
        userId: "user-bob",
        roles: ["approver"],
        audience: "meowvoice",
      });

      const created = await app.inject({
        method: "POST",
        url: "/v1/sessions",
        headers: { authorization: `Bearer ${requesterToken}` },
        payload: { direction: "webrtc", prompt: "请提交高危审批工单" },
      });
      expect(created.statusCode).toBe(200);
      const createdJson = created.json() as Record<string, unknown>;
      const sid = String(createdJson["run_id"]);
      const initTurn = createdJson["initial_turn"] as Record<string, unknown>;
      const pending = initTurn["pending_approval"] as Record<string, unknown>;
      const ticketId = String(pending["ticket_id"]);

      const challenge = issueHmacUiChallenge(
        {
          ticketId,
          tenantId: "tenant-sod",
          actionDigest: String(pending["action_digest"]),
          expectedVersion: Number(pending["expected_version"]),
          policyVersion: String(pending["policy_version"]),
          expiresAt: String(pending["expires_at"]),
          decision: "edit_and_approve",
        },
        settings.hitl_hmac_secret,
      );

      // SoD: Alice cannot self-approve her own L2 ticket
      const selfApprove = await app.inject({
        method: "POST",
        url: `/v1/sessions/${sid}/approve`,
        headers: { authorization: `Bearer ${requesterToken}` },
        payload: {
          ticket_id: ticketId,
          decision: "edit_and_approve",
          hmac_challenge: challenge,
          edited_args: { priority: "normal" },
        },
      });
      expect(selfApprove.statusCode).toBe(403);
      expect((selfApprove.json() as Record<string, unknown>)["code"]).toBe(
        "SOD_SELF_APPROVAL_FORBIDDEN",
      );

      // Bob approves, but MeowFlow returns HTTP 200 with semantic status="failed" -> MUST fail closed!
      const failedApprove = await app.inject({
        method: "POST",
        url: `/v1/sessions/${sid}/approve`,
        headers: { authorization: `Bearer ${supervisorToken}` },
        payload: {
          ticket_id: ticketId,
          decision: "edit_and_approve",
          hmac_challenge: challenge,
          edited_args: { priority: "normal" },
        },
      });
      expect(failedApprove.statusCode).toBe(502);
      const failJson = failedApprove.json() as Record<string, unknown>;
      expect(failJson["ok"]).toBe(false);
      expect(failJson["executed"]).toBe(false);
      expect(failJson["status"]).toBe("indeterminate");

      // Retry succeeds with edited_args applied and NO request_id in JSON body
      shouldFailSemantically = false;
      const okApprove = await app.inject({
        method: "POST",
        url: `/v1/sessions/${sid}/approve`,
        headers: { authorization: `Bearer ${supervisorToken}` },
        payload: {
          ticket_id: ticketId,
          decision: "edit_and_approve",
          hmac_challenge: challenge,
          edited_args: { priority: "normal" },
        },
      });
      expect(okApprove.statusCode).toBe(200);
      const okJson = okApprove.json() as Record<string, unknown>;
      expect(okJson["ok"]).toBe(true);
      expect(okJson["executed"]).toBe(true);
      const parsedBody = JSON.parse(lastFlowBody) as Record<string, unknown>;
      expect("request_id" in parsedBody).toBe(false);
      expect(String(parsedBody["query"])).toContain("normal");
    } finally {
      await app.close();
    }
  });

  it("Wave 1 + Wave 3: sibling tenant-isolated idempotency cache, RAG/Wiki refused gating, and no request_id in MeowFlow body", async () => {
    const settings = new VoiceSettings();
    let flowCalls = 0;
    const seenAuths: string[] = [];
    const seenBodies: Array<Record<string, unknown>> = [];

    const hub = new SixSiblingClientHub(settings, {
      allow_live_http: true,
      fetch_impl: async (input, init) => {
        const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
        const headers = (init?.headers ?? {}) as Record<string, string>;
        if (url.includes("/v1/runs")) {
          flowCalls += 1;
          seenAuths.push(headers["authorization"] ?? "");
          seenBodies.push(JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>);
          return new Response(
            JSON.stringify({ run_id: `run_${flowCalls}`, tenant: headers["x-tenant-id"] }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }
        if (url.includes("/v1/wiki/query") || url.includes("/v1/query")) {
          return new Response(
            JSON.stringify({ refused: true, summary: "No grounded evidence" }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }
        return new Response(JSON.stringify({ route_target: "meowrag" }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      },
    });

    // Cross-tenant idempotency isolation: same request_id for Tenant A and Tenant B MUST NOT collide
    const resA = await hub.executeMeowflowSop({
      session_id: "vs_shared",
      tenant_id: "tenant-a",
      action: "create_ticket",
      args: { x: 1 },
      approved: true,
      request_id: "idem-same-key",
    });
    const resB = await hub.executeMeowflowSop({
      session_id: "vs_shared",
      tenant_id: "tenant-b",
      action: "create_ticket",
      args: { x: 2 },
      approved: true,
      request_id: "idem-same-key",
    });
    expect(flowCalls).toBe(2);
    expect(resA.data["tenant"]).toBe("tenant-a");
    expect(resB.data["tenant"]).toBe("tenant-b");
    expect("request_id" in seenBodies[0]!).toBe(false);
    // Verify signed v1.* token with MeowFlow audience (no static fallback)
    const flowClaims = verifySignedBearerToken(seenAuths[0]!, {
      secret: "meowcore-dev-hmac-secret-must-be-32bytes-minimum!",
      expectedAudience: "https://meowflow.local/mcp",
    });
    expect(flowClaims.audience).toBe("https://meowflow.local/mcp");

    // MeowWiki & MeowRAG refused flag preserved and runtime refuses to speak ungrounded content
    const wikiRes = await hub.queryMeowwikiHotBrain("ungrounded question");
    expect(wikiRes.refused).toBe(true);
    const ragRes = await hub.queryMeowragDeep("ungrounded question");
    expect(ragRes.refused).toBe(true);

    const rt = new MeowVoiceRuntime(settings, { allow_live_siblings: false });
    (rt as unknown as { siblings: SixSiblingClientHub }).siblings = hub;
    try {
      const ctx = await rt.createSession({
        tenant_id: "tenant-a",
        engine_mode: EngineMode.DUAL_BRAIN_DELEGATION,
      });
      const turn = await rt.processUserTurn(ctx.session_id, {
        utterance: "请问未知型号的内部参数是多少",
        use_scripted: true,
        front_brain_delegated: true,
      });
      expect(turn["knowledge_refused"]).toBe(true);
      expect(String(turn["spoken_text"])).toContain("未检索到足够确凿的依据");
    } finally {
      await rt.close();
    }
  });

  it("Wave 2: deploy/k8s.yaml and deploy/nginx.conf exist with required security and streaming directives", () => {
    const k8sPath = path.join(REPO_ROOT, "deploy", "k8s.yaml");
    const nginxPath = path.join(REPO_ROOT, "deploy", "nginx.conf");
    expect(fs.existsSync(k8sPath)).toBe(true);
    expect(fs.existsSync(nginxPath)).toBe(true);

    const k8s = fs.readFileSync(k8sPath, "utf8");
    expect(k8s).toContain("kind: Deployment");
    expect(k8s).toContain("kind: Service");
    expect(k8s).toContain("kind: NetworkPolicy");
    expect(k8s).toContain("containerPort: 8030");
    expect(k8s).toContain("MEOWVOICE_ALLOWED_HOSTS");

    const nginx = fs.readFileSync(nginxPath, "utf8");
    expect(nginx).toContain("client_max_body_size 10m;");
    expect(nginx).toContain("proxy_buffering off;");
    expect(nginx).toContain("X-Accel-Buffering no");
    expect(nginx).toContain("Upgrade $http_upgrade");
  });

  it("Wave 3 P0: PCI sensitive digits are redacted/blocked end-to-end (siblings, SSE, diarizer, audit ledger)", async () => {
    const settings = new VoiceSettings();
    const siblingCalls: string[] = [];
    const rt = new MeowVoiceRuntime(settings, { allow_live_siblings: false });
    const spyHub = new SixSiblingClientHub(settings, {
      allow_live_http: true,
      fetch_impl: async (input, init) => {
        siblingCalls.push(`${String(input)}:${String(init?.body ?? "")}`);
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      },
    });
    (rt as unknown as { siblings: SixSiblingClientHub }).siblings = spyHub;

    try {
      const ctx = await rt.createSession({
        tenant_id: "tenant-pci",
        engine_mode: EngineMode.DUAL_BRAIN_DELEGATION,
      });
      const turn = await rt.processUserTurn(ctx.session_id, {
        utterance: "我的信用卡安全码 CVV 是 842，短信验证码是 951753",
        use_scripted: false,
        front_brain_delegated: true,
      });
      expect(turn["pci_recording_paused"]).toBe(true);
      expect(siblingCalls).toHaveLength(0);
      expect(String(turn["spoken_text"])).not.toContain("842");
      expect(String(turn["spoken_text"])).not.toContain("951753");

      const events = rt.control_bus.listEvents(ctx.session_id, 0);
      const serializedEvents = JSON.stringify(events);
      expect(serializedEvents).not.toContain("842");
      expect(serializedEvents).not.toContain("951753");

      const audit = await rt.getSessionAudit(ctx.session_id);
      const serializedAudit = JSON.stringify(audit);
      expect(serializedAudit).not.toContain("842");
      expect(serializedAudit).not.toContain("951753");
    } finally {
      await rt.close();
    }
  });

  it("Wave 3 P0: VoiceConsentVerifier negation priority & CryptoApprovalBridge mandatory Ed25519/revocation/expiry/decision binding", () => {
    const verifier = new VoiceConsentVerifier();
    for (const phrase of [
      "我不同意",
      "不确认",
      "不批准",
      "不行",
      "取消",
      "别提交吧",
      "no",
      "not approved",
      "do not go ahead",
      "don't confirm",
    ]) {
      const res = verifier.verify(phrase, { echo_brief_read_back: true });
      expect(res.verdict, `phrase=${phrase}`).toBe(ConsentVerdict.REJECTED_OR_COUNTEROFFER);
    }

    expect(() => new CryptoApprovalBridge("")).toThrow();

    const bridge = new CryptoApprovalBridge("strong-bridge-secret-32bytes-minimum!!");
    const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
    bridge.registerPinnedApproverPubkey("k-active", publicKey);
    bridge.registerPinnedApproverPubkey("k-expired", publicKey, {
      expires_at: new Date(Date.now() - 60_000),
    });

    const ticket = bridge.createApprovalTicket({
      session_id: "vs_ed",
      tenant_id: "tenant-1",
      tool_call_id: "tc_1",
      tool_name: "submit_l2_action",
      risk_tier: RiskTier.L2_CRYPTO_APPROVAL,
      args: { amount: 100 },
      voice_prompt: "approve",
    });

    // 1. Omitting Ed25519 when pinned keys exist MUST fail closed
    const [okOmit, codeOmit] = bridge.verifyAndResolve({
      ticket_id: ticket.ticket_id,
      decision: "approved",
      hmac_challenge: ticket.hmac_challenge,
    });
    expect(okOmit).toBe(false);
    expect(codeOmit).toBe("ED25519_INCOMPLETE_RECEIPT");

    // 2. Replaying HMAC challenge bound to "rejected" with decision "approved" MUST fail
    const rejectChallenge = bridge.issueDecisionChallenge(ticket, "rejected");
    const [okTamper, codeTamper] = bridge.verifyAndResolve({
      ticket_id: ticket.ticket_id,
      decision: "approved",
      hmac_challenge: rejectChallenge,
    });
    expect(okTamper).toBe(false);
    expect(codeTamper).toBe("HMAC_DECISION_MISMATCH");

    // 3. Expired key fails with APPROVER_KEY_EXPIRED
    const boundMsg = Buffer.from(
      canonicalizeJcs({
        ticket_id: ticket.ticket_id,
        tenant_id: ticket.tenant_id,
        plan_hash: ticket.plan_hash,
        action_digest: ticket.action_digest,
        expected_version: ticket.expected_version,
        policy_version: ticket.policy_version,
        expires_at: ticket.expires_at,
        decision: "approved",
      }),
      "utf8",
    );
    const sig = b64urlEncode(crypto.sign(null, boundMsg, privateKey));
    const [okExp, codeExp] = bridge.verifyAndResolve({
      ticket_id: ticket.ticket_id,
      decision: "approved",
      hmac_challenge: ticket.hmac_challenge,
      approver_key_id: "k-expired",
      ed25519_signature_b64url: sig,
    });
    expect(okExp).toBe(false);
    expect(codeExp).toBe("APPROVER_KEY_EXPIRED");

    // 4. Revoked key fails with APPROVER_KEY_REVOKED
    bridge.revokeApproverPubkey("k-active");
    const [okRev, codeRev] = bridge.verifyAndResolve({
      ticket_id: ticket.ticket_id,
      decision: "approved",
      hmac_challenge: ticket.hmac_challenge,
      approver_key_id: "k-active",
      ed25519_signature_b64url: sig,
    });
    expect(okRev).toBe(false);
    expect(codeRev).toBe("APPROVER_KEY_REVOKED");
  });

  it("Wave 3 P0: OutboundHybridFunnel prioritizes PCI over consent and locks CLOSED_DNC irreversibly", () => {
    const clf = new FastOutboundIntentClassifier();
    expect(clf.classify("我的银行卡号发给你").intent).toBe("pci_payment");
    expect(clf.classify("我不同意录音").intent).not.toBe("consent_yes");
    expect(clf.classify("不行").intent).not.toBe("consent_yes");

    const funnel = new OutboundHybridFunnel();
    funnel.openingPrompt();
    const pciStep = funnel.step("银行卡 6222021234567890123");
    expect(pciStep.state).toBe(OutboundFsmState.PCI_SENSITIVE_CAPTURE);
    expect(pciStep.pci_pause_recording).toBe(true);

    const dncStep = funnel.step("不需要，别打了");
    expect(dncStep.state).toBe(OutboundFsmState.CLOSED_DNC);

    // CLOSED_DNC MUST be irreversible
    const afterDnc1 = funnel.step("好的，可以录音");
    expect(afterDnc1.state).toBe(OutboundFsmState.CLOSED_DNC);
    const afterDnc2 = funnel.step("预约顾问回访");
    expect(afterDnc2.state).toBe(OutboundFsmState.CLOSED_DNC);
  });

  it("Wave 3 P0: Telephony rejects empty auth_token, blocks Twilio replay, and preserves Plivo query params", () => {
    // Empty auth_token MUST fail closed
    const emptyTwilioSig = crypto
      .createHmac("sha1", "")
      .update("https://voice.example.com/v1/telephony/twilio/webhook", "utf8")
      .digest("base64");
    expect(
      verifyTwilioSignature({
        auth_token: "",
        url: "https://voice.example.com/v1/telephony/twilio/webhook",
        params: {},
        signature_header: emptyTwilioSig,
      }),
    ).toBe(false);

    // Twilio anti-replay
    const twToken = "twilio-secret-replay-test";
    const twUrl = "https://voice.example.com/v1/telephony/twilio/webhook";
    const twParams = { CallSid: "CA_REPLAY_1", SequenceNumber: "1" };
    const twData = `${twUrl}CallSidCA_REPLAY_1SequenceNumber1`;
    const twSig = crypto.createHmac("sha1", twToken).update(twData, "utf8").digest("base64");
    const twCache = new Map<string, number>();
    expect(
      verifyTwilioSignature({
        auth_token: twToken,
        url: twUrl,
        params: twParams,
        signature_header: twSig,
        replay_cache: twCache,
      }),
    ).toBe(true);
    expect(
      verifyTwilioSignature({
        auth_token: twToken,
        url: twUrl,
        params: twParams,
        signature_header: twSig,
        replay_cache: twCache,
      }),
    ).toBe(false);

    // Plivo empty auth_token MUST fail closed
    expect(
      verifyPlivoV3Signature({
        auth_token: "   ",
        method: "POST",
        url: "https://voice.example.com/v1/telephony/plivo/webhook",
        nonce: "n1",
        signature_header: "anything",
      }),
    ).toBe(false);

    // Plivo preserves URL query params: tampering query param MUST fail verification
    const pToken = "plivo-query-secret";
    const pNonce = "n-query-1";
    const pBase = "https://voice.example.com/v1/telephony/plivo/webhook";
    const pPayload = `POST${pBase}CallUUIDu1tenantalpha.${pNonce}`;
    const pSig = crypto.createHmac("sha256", pToken).update(pPayload, "utf8").digest("base64");
    const pCache = new Map<string, number>();
    expect(
      verifyPlivoV3Signature({
        auth_token: pToken,
        method: "POST",
        url: `${pBase}?tenant=beta`,
        nonce: pNonce,
        signature_header: pSig,
        params: { CallUUID: "u1" },
        nonce_cache: pCache,
      }),
    ).toBe(false);
    expect(
      verifyPlivoV3Signature({
        auth_token: pToken,
        method: "POST",
        url: `${pBase}?tenant=alpha`,
        nonce: pNonce,
        signature_header: pSig,
        params: { CallUUID: "u1" },
        nonce_cache: pCache,
      }),
    ).toBe(true);
  });

  it("Wave 3 P0 + Wave 1: WS vst1 domain separation, sid/jti/tenant checks, whitespace revocation bypass prevention & live WS tenant isolation", async () => {
    const sharedSecret = "shared-secret-32bytes-minimum-for-test!!";
    const gov = new WsConnectionGovernor({
      expected_bearer_token: "static-svc-tok",
      signed_bearer_secret: sharedSecret,
      stream_token_secret: sharedSecret,
    });

    // Forged vst1 from v1.* token with same underlying secret MUST be rejected (domain separation!)
    const v1Token = issueSignedBearerToken({
      secret: sharedSecret,
      tenantId: "tenant-a",
      userId: "u1",
      roles: ["engineer"],
      audience: "meowgate",
    });
    const forgedVst1 = `vst1.${v1Token.slice(3)}`;
    expect(gov.checkTokenValid(forgedVst1, { session_id: "vs_1" })).toBe(false);

    // Valid vst1 token requires session_id (fail-closed if omitted) and honors tenant_id
    const vst1 = gov.issueEphemeralStreamToken({
      session_id: "vs_1",
      tenant_id: "tenant-a",
    });
    expect(gov.checkTokenValid(vst1)).toBe(false);
    expect(gov.checkTokenValid(vst1, { session_id: "vs_1", tenant_id: "tenant-b" })).toBe(false);
    expect(gov.checkTokenValid(vst1, { session_id: "vs_1", tenant_id: "tenant-a" })).toBe(true);

    // Revocation with whitespace normalization: trailing space MUST NOT bypass revokeToken()
    const validVoiceV1 = issueSignedBearerToken({
      secret: sharedSecret,
      tenantId: "tenant-a",
      userId: "u1",
      roles: ["engineer"],
      audience: "meowvoice",
    });
    expect(gov.checkTokenValid(validVoiceV1, { tenant_id: "tenant-a" })).toBe(true);
    gov.revokeToken(`  ${validVoiceV1}  `);
    expect(gov.checkTokenValid(validVoiceV1, { tenant_id: "tenant-a" })).toBe(false);
    expect(gov.checkTokenValid(`${validVoiceV1} `, { tenant_id: "tenant-a" })).toBe(false);

    // Live WebSocket multi-tenant v1.* isolation test
    const settings = new VoiceSettings();
    const app = createApp(new MeowVoiceRuntime(settings, { allow_live_siblings: false }));
    const address = await app.listen({ host: "127.0.0.1", port: 0 });
    try {
      const tokenA = issueSignedBearerToken({
        secret: settings.hmac_secret,
        tenantId: "tenant-ws-a",
        userId: "alice",
        roles: ["engineer"],
        audience: "meowvoice",
      });
      const tokenB = issueSignedBearerToken({
        secret: settings.hmac_secret,
        tenantId: "tenant-ws-b",
        userId: "bob",
        roles: ["engineer"],
        audience: "meowvoice",
      });
      const created = await app.inject({
        method: "POST",
        url: "/v1/sessions",
        headers: { authorization: `Bearer ${tokenA}` },
        payload: { direction: "webrtc" },
      });
      const sid = String((created.json() as Record<string, unknown>)["run_id"]);
      const wsBase = address.replace(/^http/, "ws");

      // Tenant B connecting to Tenant A's WS session MUST close with 4401
      const closeCodeB = await new Promise<number>((resolve, reject) => {
        const ws = new WebSocket(`${wsBase}/v1/voice/ws/${sid}`, {
          headers: { authorization: `Bearer ${tokenB}` },
        });
        ws.once("close", (code) => resolve(code));
        ws.once("error", reject);
      });
      expect(closeCodeB).toBe(4401);

      // Tenant A connecting with v1.* token succeeds and gets pong
      const pong = await new Promise<string>((resolve, reject) => {
        const ws = new WebSocket(`${wsBase}/v1/voice/ws/${sid}`, {
          headers: { authorization: `Bearer ${tokenA}` },
        });
        ws.once("open", () => ws.send(JSON.stringify({ type: "client.ping" })));
        ws.once("message", (data) => {
          ws.close();
          resolve(String(data));
        });
        ws.once("error", reject);
      });
      expect(JSON.parse(pong)).toMatchObject({ type: "server.pong", session_id: sid });
    } finally {
      await app.close();
    }
  });
});
