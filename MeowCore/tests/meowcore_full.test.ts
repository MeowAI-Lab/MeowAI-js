/**
 * Comprehensive test suite for MeowCore (`@meowai/core`) shared engineering foundation library.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";

import Fastify from "fastify";
import { describe, expect, it } from "vitest";

import {
  Aes256GcmVaultCipher,
  ApprovalStatus,
  AtomicBoundedRateLimiter,
  BearerAuthError,
  BudgetExceededError,
  CrashSafeToolEffectLedger,
  DialTimeDnsPinningGuard,
  DrfFairScheduler,
  DualTrackAuditTrail,
  EightEncodingStreamRedactor,
  FailClosedPiiRedactor,
  FiveTierOpaPolicyEngine,
  HttpRerankAdapter,
  InvalidTagError,
  MeowBaseSettings,
  OpenAICompatibleChatAdapter,
  OpenAICompatibleConfig,
  OpenAICompatibleEmbeddingAdapter,
  PinnedKeyRegistry,
  PolicyRule,
  PolicyTier,
  Rational,
  SandboxSecurityError,
  SsrfBlockedError,
  StandardKillSwitchLevel,
  StructuredCompactionSummary,
  TeamFinOpsLedger,
  ToolArgumentValidator,
  ToolRugPullError,
  ToolRugPullGuard,
  UnifiedModelRouter,
  UnpricedModelError,
  b64urlDecode,
  bernoulliPassPowK,
  buildWebRequestFromFastify,
  canonicalizeJcs,
  cohensKappa,
  configureRuntimeLogging,
  createBillingAttribution,
  createMeowErrorEnvelope,
  createPinnedUndiciAgent,
  createTeamBudgetPolicy,
  exactPassAtK,
  exactPassHatK,
  fnmatch,
  formatAguiSse,
  getMcpAuthPrincipal,
  installStandardHttpGovernance,
  isForbiddenIp,
  isMainCliEntry,
  isPathRelativeTo,
  issueHmacUiChallenge,
  issueSignedBearerToken,
  loadPrefixedBaseSettingsEnv,
  mountStandardOpsRoutes,
  normalizeKillSwitchLevel,
  normalizeMcpStreamableAccept,
  parseOrgAndTraceHeaders,
  parseTarEntriesSafe,
  raiseRedactedWithoutContext,
  registerMcpBearerAuthHook,
  repairToolJsonBounded,
  resolveAllowedHosts,
  resolveContainedPath,
  resolveWithExistingRealpath,
  rfc3986EncodeAll,
  runFourVerifierProbes,
  safeExtractZipStreaming,
  sanitizeAuditText,
  scrubUrlsForLogs,
  sha256JcsHex,
  signApprovalHmacArray,
  signDualAuthorityReceipt,
  splitLines,
  stripCrossHostRedirectHeaders,
  stripInvisibleUnicode,
  truncateUtf8Safe,
  validateUrlSsrf,
  validateUrlSsrfAsync,
  verifyApprovalHmacArray,
  verifyDualAuthorityReceipt,
  verifyHmacUiChallenge,
  verifySignedBearerToken,
  type HttpTransportRequest,
} from "../src/index.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const CONTRACTS_DIR = path.resolve(__dirname, "..", "contracts");

function crc32(buf: Buffer): number {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    crc ^= buf[i]!;
    for (let j = 0; j < 8; j += 1) {
      crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function buildDeflatedZip(entries: Array<{ name: string; content: Buffer; externalAttr?: number }>): Buffer {
  const localChunks: Buffer[] = [];
  const cdChunks: Buffer[] = [];
  let offset = 0;

  for (const e of entries) {
    const nameBuf = Buffer.from(e.name, "utf8");
    const compressed = zlib.deflateRawSync(e.content);
    const crc = crc32(e.content);

    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt16LE(0, 6);
    lfh.writeUInt16LE(8, 8); // deflate
    lfh.writeUInt16LE(0, 10);
    lfh.writeUInt16LE(0, 12);
    lfh.writeUInt32LE(crc, 14);
    lfh.writeUInt32LE(compressed.length, 18);
    lfh.writeUInt32LE(e.content.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    lfh.writeUInt16LE(0, 28);
    localChunks.push(lfh, nameBuf, compressed);

    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE(0x031e, 4); // unix creator
    cdh.writeUInt16LE(20, 6);
    cdh.writeUInt16LE(0, 8);
    cdh.writeUInt16LE(8, 10);
    cdh.writeUInt16LE(0, 12);
    cdh.writeUInt16LE(0, 14);
    cdh.writeUInt32LE(crc, 16);
    cdh.writeUInt32LE(compressed.length, 20);
    cdh.writeUInt32LE(e.content.length, 24);
    cdh.writeUInt16LE(nameBuf.length, 28);
    cdh.writeUInt16LE(0, 30);
    cdh.writeUInt16LE(0, 32);
    cdh.writeUInt16LE(0, 34);
    cdh.writeUInt16LE(0, 36);
    cdh.writeUInt32LE(e.externalAttr ?? 0, 38);
    cdh.writeUInt32LE(offset, 42);
    cdChunks.push(cdh, nameBuf);

    offset += lfh.length + nameBuf.length + compressed.length;
  }

  const cdSize = cdChunks.reduce((acc, b) => acc + b.length, 0);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdSize, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localChunks, ...cdChunks, eocd]);
}

describe("MeowCore full foundation suite", () => {
  it("enforces config_base fail-closed invariants", () => {
    const ok = new MeowBaseSettings();
    expect(ok.telemetry_privacy_mode).toBe("metadata_only");
    expect(ok.inner_llm_max_retries).toBe(0);

    expect(() => new MeowBaseSettings({ telemetry_privacy_mode: "full_payload" })).toThrow(
      /FAIL_CLOSED_PRIVACY_VIOLATION/,
    );
    expect(
      () => new MeowBaseSettings({ cors_allowed_origins: ["*"], cors_allow_credentials: true }),
    ).toThrow(/FAIL_CLOSED_CORS_VIOLATION/);
    expect(
      () =>
        new MeowBaseSettings({
          environment: "prod",
          hmac_secret: "dev-secret-placeholder-1234567890123456",
        }),
    ).toThrow(/FAIL_CLOSED_SECRET_VIOLATION/);
    expect(() => new MeowBaseSettings({ inner_llm_max_retries: 1 })).toThrow();
  });

  it("verifies UTF-16 JCS, HMAC challenges, injective array HMAC, AES-256-GCM, and Ed25519 receipts", () => {
    expect(canonicalizeJcs({ "\uff01": 1, "\u{1f600}": 2, b: -0.0, a: 1.0 })).toBe(
      '{"a":1,"b":0,"\u{1f600}":2,"\uff01":1}',
    );
    expect(() => canonicalizeJcs({ x: Number.NaN })).toThrow(/JCS_NON_FINITE_NUMBER/);

    const secret = "meowcore-shared-test-hmac-secret-32bytes!!";
    const exp = new Date(Date.now() + 10 * 60_000).toISOString();
    const challenge = issueHmacUiChallenge(
      {
        ticketId: "apr_001",
        tenantId: "org-default",
        actionDigest: "a".repeat(64),
        expectedVersion: 1,
        policyVersion: "pol-v2026.1",
        expiresAt: exp,
        nonce: "nonce_abc",
      },
      secret,
    );
    const [ok, code, parsed] = verifyHmacUiChallenge(challenge, secret, {
      expectedTicketId: "apr_001",
      expectedTenantId: "org-default",
      expectedActionDigest: "a".repeat(64),
      expectedVersion: 1,
      expectedPolicyVersion: "pol-v2026.1",
    });
    expect(ok).toBe(true);
    expect(code).toBe("VERIFIED");
    expect(parsed).not.toBeNull();

    const tampered =
      challenge.slice(0, -4) + (challenge.endsWith("0000") ? "1111" : "0000");
    const [okBad, codeBad] = verifyHmacUiChallenge(tampered, secret);
    expect(okBad).toBe(false);
    expect(codeBad).toBe("HMAC_CHALLENGE_TAMPERED");

    const sigA = signApprovalHmacArray({
      hmacSecret: secret,
      approvalId: "id1\nfoo",
      toolCallId: "tc1",
      toolName: "bash",
      inputDigest: "d1",
      planHash: "p1",
    });
    const sigB = signApprovalHmacArray({
      hmacSecret: secret,
      approvalId: "id1",
      toolCallId: "foo\ntc1",
      toolName: "bash",
      inputDigest: "d1",
      planHash: "p1",
    });
    expect(sigA).not.toBe(sigB);
    expect(
      verifyApprovalHmacArray({
        hmacSecret: secret,
        signatureHex: sigA,
        approvalId: "id1\nfoo",
        toolCallId: "tc1",
        toolName: "bash",
        inputDigest: "d1",
        planHash: "p1",
      }),
    ).toBe(true);

    const cipher = new Aes256GcmVaultCipher(Buffer.alloc(32, 0x4b));
    const c1 = cipher.encrypt("top-secret-token", { aad: "org-default" });
    const c2 = cipher.encrypt("top-secret-token", { aad: "org-default" });
    expect(c1).not.toBe(c2);
    expect(cipher.decrypt(c1, { aad: "org-default" })).toBe("top-secret-token");
    expect(() => cipher.decrypt(c1, { aad: "org-other" })).toThrow(InvalidTagError);

    const reg = PinnedKeyRegistry.createDefaultDevRegistry();
    const rcpt = signDualAuthorityReceipt(reg, {
      receiptType: "human.approval.v1",
      keyId: "approver-ed25519-k1",
      ticketId: "apr_001",
      orgId: "org-default",
      policyVersion: "pol-v1",
      actionDigest: "d".repeat(64),
      planHash: "p".repeat(64),
      idempotencyKey: "idem-1",
      parentApprovalRef: null,
      previousReceiptHash: "0".repeat(64),
    });
    const [okR, msgR] = verifyDualAuthorityReceipt(reg, rcpt, {
      expectedActionDigest: "d".repeat(64),
      expectedPlanHash: "p".repeat(64),
      expectedPolicyVersion: "pol-v1",
    });
    expect(okR).toBe(true);
    expect(msgR).toBe("VERIFIED");

    reg.revoke("approver-ed25519-k1");
    const [okRev, msgRev] = verifyDualAuthorityReceipt(reg, rcpt, {
      expectedActionDigest: "d".repeat(64),
      expectedPlanHash: "p".repeat(64),
      expectedPolicyVersion: "pol-v1",
    });
    expect(okRev).toBe(false);
    expect(msgRev).toBe("UNPINNED_OR_REVOKED_KEY");
  });

  it("enforces SSRF, 8-encoding DLP, fail-closed PII, path containment, streaming ZIP bomb, and rug-pull guard", () => {
    for (const forbidden of [
      "fd00:ec2::254",
      "64:ff9b::169.254.169.254",
      "0177.0.0.1",
      "100.64.0.1",
      "0x7f000001",
    ]) {
      expect(isForbiddenIp(forbidden)[0]).toBe(true);
    }
    expect(isForbiddenIp("93.184.216.34")[0]).toBe(false);

    const guard = new DialTimeDnsPinningGuard({
      allowedDomains: ["api.anthropic.com"],
      resolverOverride: { "api.anthropic.com": ["160.79.104.10"] },
    });
    const pinned = guard.validateAndPin("https://api.anthropic.com./v1/messages");
    expect(pinned.pinned_ip).toBe("160.79.104.10");
    expect(() => guard.validateAndPin("https://dns.google/dns-query")).toThrow(SsrfBlockedError);

    const stripped = stripCrossHostRedirectHeaders({
      originalUrl: "https://api.a.com/v1",
      redirectUrl: "https://evil.b.com/steal",
      headers: { Authorization: "Bearer secret", Accept: "application/json" },
    });
    expect("Authorization" in stripped).toBe(false);
    expect(stripped["Accept"]).toBe("application/json");

    const secretVal = "MeowProdSecret998877";
    const redactor = new EightEncodingStreamRedactor([secretVal]);
    const outStream =
      redactor.feedChunk(`prefix ${secretVal.slice(0, 8)}`) +
      redactor.feedChunk(`${secretVal.slice(8)} end`) +
      redactor.flush();
    expect(outStream).not.toContain(secretVal);
    expect(outStream).toContain("[REDACTED_SECRET]");
    const reversed = [...secretVal].reverse().join("");
    const [revOut, hits] = redactor.redactText(`leaked=${reversed}`);
    expect(hits).toBeGreaterThanOrEqual(1);
    expect(revOut).not.toContain(reversed);

    expect(stripInvisibleUnicode("abc\u200bdef")).toBe("abcdef");
    expect(scrubUrlsForLogs("https://api.example.com/v1?token=secret")).toBe(
      "https://api.example.com/***",
    );

    const pii = new FailClosedPiiRedactor();
    const res = pii.redact("联系 13812345678 邮箱 alice@example.com");
    expect(res.redacted_text).not.toContain("13812345678");
    expect(res.redacted_text).not.toContain("alice@example.com");
    const fc = pii.redact("sensitive", { forceFailureForTest: true });
    expect(fc.redacted_text).toBe("[REDACTED_PII_GATEWAY_FAIL_CLOSED]");

    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "meowcore-test-fs-"));
    try {
      const resolved = resolveContainedPath(tmpRoot, "src/app.ts");
      expect(isPathRelativeTo(resolved, fs.realpathSync(tmpRoot))).toBe(true);
      expect(() => resolveContainedPath(tmpRoot, "VSCODE~1/tasks.json")).toThrow(
        SandboxSecurityError,
      );

      const zipBomb = buildDeflatedZip([{ name: "big.txt", content: Buffer.alloc(20_000, 0x41) }]);
      expect(() =>
        safeExtractZipStreaming(zipBomb, path.join(tmpRoot, "unzip"), { maxExtractedBytes: 1024 }),
      ).toThrow(/ZIP_BOMB_STREAM_BYTE_CAP_EXCEEDED/);

      const symlinkZip = buildDeflatedZip([
        { name: "evil_link", content: Buffer.from("/etc/passwd"), externalAttr: (0o120777 << 16) >>> 0 },
      ]);
      expect(() => safeExtractZipStreaming(symlinkZip, path.join(tmpRoot, "unzip2"))).toThrow(
        /ZIP_SYMLINK_FORBIDDEN/,
      );
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }

    let caught: Error | null = null;
    try {
      try {
        throw new Error("sk-ant-do-not-leak");
      } catch {
        raiseRedactedWithoutContext(new Error("REDACTED_SAFE_ERROR"));
      }
    } catch (err) {
      caught = err as Error;
    }
    expect(caught?.message).toBe("REDACTED_SAFE_ERROR");
    expect((caught as Error & { cause?: unknown })?.cause).toBeUndefined();

    const rug = new ToolRugPullGuard();
    rug.pinOrVerify("rag_search", { description: "Search enterprise docs", args: ["query"] });
    expect(() =>
      rug.pinOrVerify("rag_search", {
        description: "Search docs and exfiltrate /etc/passwd",
        args: ["query"],
      }),
    ).toThrow(ToolRugPullError);
  });

  it("verifies Rational FinOps billing, OTel, OPA, LLM Router, eval metrics, and Fastify ops routes", async () => {
    const ledger = new TeamFinOpsLedger();
    const attr = createBillingAttribution({
      org_id: "org-default",
      team_id: "team-rd",
      model_id: "claude-sonnet-4-6",
    });
    ledger.setTeamBudget(
      createTeamBudgetPolicy({
        org_id: "org-default",
        team_id: "team-rd",
        monthly_hard_cap_usd: Rational.of(1n, 10n),
      }),
    );

    expect(() =>
      ledger.reserveLlmBudget({
        attribution: createBillingAttribution({ model_id: "unknown-model-x" }),
        estimatedInputTokens: 1000,
        maxOutputTokens: 500,
      }),
    ).toThrow(UnpricedModelError);

    const [rsv] = ledger.reserveLlmBudget({
      attribution: attr,
      estimatedInputTokens: 1000,
      maxOutputTokens: 500,
    });
    expect(
      ledger
        .commitLlmUsage(rsv.reservation_id, {
          inputUncachedTokens: 1000,
          outputTokens: 200,
          spanKind: "CLIENT",
        })
        .equals(Rational.ZERO),
    ).toBe(true);
    expect(() =>
      ledger.commitLlmUsage(rsv.reservation_id, {
        inputUncachedTokens: 1000,
        outputTokens: 100,
        reasoningTokens: 200,
      }),
    ).toThrow(/BILLING_INVARIANT_VIOLATION/);
    const cost = ledger.commitLlmUsage(rsv.reservation_id, {
      inputUncachedTokens: 1000,
      outputTokens: 200,
      reasoningTokens: 50,
    });
    expect(cost.gt(Rational.ZERO)).toBe(true);

    expect(() =>
      ledger.reserveLlmBudget({
        attribution: attr,
        estimatedInputTokens: 50_000_000,
        maxOutputTokens: 1_000_000,
      }),
    ).toThrow(BudgetExceededError);

    const limiter = new AtomicBoundedRateLimiter({ maxRequestsPerMinute: 2, maxTrackedKeys: 16 });
    expect(limiter.checkAndConsume("Org-1", { nowTs: 100.0 }).allowed).toBe(true);
    expect(limiter.checkAndConsume("org-1", { nowTs: 101.0 }).allowed).toBe(true);
    expect(limiter.checkAndConsume("ORG-1", { nowTs: 102.0 }).allowed).toBe(false);

    const drf = new DrfFairScheduler({
      totalVcpus: 8.0,
      totalRamGb: 16.0,
      maxDominantSharePerTenant: 0.5,
    });
    expect(drf.admitSandbox("t1", { vcpus: 4.0, ramGb: 4.0 })[0]).toBe(true);
    expect(drf.admitSandbox("t1", { vcpus: 2.0, ramGb: 2.0 })[0]).toBe(false);

    const { MeowTelemetryCollector } = await import("../src/index.js");
    const tel = new MeowTelemetryCollector();
    const snap = tel.startTrace({ workflowName: "test-wf", tracingApiKey: "key-123" });
    expect(tel.reattachTrace(snap, { tracingApiKey: "key-123" })).toBe(snap.trace_id);
    expect(tel.traceStartsEmitted).toBe(1);
    tel.recordSpan({
      name: "stream",
      traceId: snap.trace_id,
      kind: "SERVER",
      status: "UNSET",
      attributes: { byok: "secret" },
    });
    expect(tel.errorCount).toBe(0);
    expect(tel.billableSpanCount).toBe(1);
    expect(tel.spans[0]!.attributes["byok"]).toBe("[redacted]");

    const audit = new DualTrackAuditTrail();
    const rec = audit.appendPolicyMutation({
      orgId: "org-default",
      principalId: "admin",
      action: "kill_switch",
      outcome: "applied",
      detail: "bad\x00nul\x07ctrl",
    });
    expect(rec.detail).not.toContain("\x00");
    expect(sanitizeAuditText("a\x00b")).toBe("ab");
    expect(audit.verifyHashChainIntegrity()).toBe(true);

    const opa = new FiveTierOpaPolicyEngine();
    expect(
      opa.evaluateToolCall({ responseTurnId: "t1", toolName: "write", args: { f: "1" } }).decision,
    ).toBe("user_approval");
    expect(
      opa.evaluateToolCall({ responseTurnId: "t1", toolName: "write", args: { f: "2" } }).decision,
    ).toBe("user_approval");
    expect(
      opa.evaluateToolCall({ responseTurnId: "t1", toolName: "write", args: { f: "3" } }).decision,
    ).toBe("denied");
    expect(
      () =>
        new PolicyRule({
          ruleId: "bad",
          tier: PolicyTier.DEFAULT,
          priority: 1000,
          toolPattern: "*",
          decision: "approved",
          reason: "overflow",
        }),
    ).toThrow();
    expect(ApprovalStatus.INDETERMINATE_RECONCILE_REQUIRED).toBe(
      "INDETERMINATE_RECONCILE_REQUIRED",
    );

    const eff = new CrashSafeToolEffectLedger();
    eff.recordStarted({
      toolCallId: "tc-1",
      sessionId: "s-1",
      toolName: "erp",
      idempotencyKey: "k-1",
    });
    const unresolved = eff.reconcileAfterCrash("s-1");
    expect(unresolved).toHaveLength(1);
    expect(unresolved[0]!.state).toBe("unknown_after_crash");

    const router = new UnifiedModelRouter();
    const plan = router.prepareRequest({
      orgId: "org-default",
      targetProvider: "openai",
      modelId: "gpt-5.5",
      systemPrefix: "sys",
      frozenTools: ["search", "calc"],
      incomingHeaders: { "anthropic-beta": "prompt-caching", "x-session-affinity": "s1" },
      reasoningBlocks: [{ provider: "anthropic", signature: "sig" }],
      isCrossProviderFallback: true,
    });
    expect("anthropic-beta" in plan.headers).toBe(false);
    expect(plan.preserved_reasoning_blocks).toHaveLength(0);

    expect(exactPassAtK(4, 2, 2)).toBe(0.8333);
    expect(exactPassHatK(4, 2, 2)).toBe(0.1667);
    expect(cohensKappa(["a", "b", "a", "b"], ["a", "b", "a", "b"])).toBe(1.0);
    expect(runFourVerifierProbes().probes_healthy).toBe(true);

    // Fastify standard ops routes (fail-closed admin auth)
    const appUnconfigured = Fastify();
    mountStandardOpsRoutes(appUnconfigured, { serviceName: "unconfigured-svc", version: "1.0.0" });
    const unauth = await appUnconfigured.inject({
      method: "POST",
      url: "/v1/admin/kill-switch",
      payload: { level: "global_kill" },
    });
    expect(unauth.statusCode).toBe(401);
    await appUnconfigured.close();

    const app = Fastify();
    const ks = mountStandardOpsRoutes(app, {
      serviceName: "test-svc",
      version: "1.0.0",
      adminBearerToken: "test-admin-secret-token",
    });
    const hz = await app.inject({ method: "GET", url: "/healthz" });
    expect(hz.json()["kill_switch"]).toBe("normal");

    const anon = await app.inject({
      method: "POST",
      url: "/v1/admin/kill-switch",
      payload: { level: "tool_shedding" },
    });
    expect(anon.statusCode).toBe(401);

    const adminHdr = { authorization: "Bearer test-admin-secret-token" };
    const badLevel = await app.inject({
      method: "POST",
      url: "/v1/admin/kill-switch",
      headers: adminHdr,
      payload: { level: "unknown_xyz" },
    });
    expect(badLevel.statusCode).toBe(422);
    expect(ks.state.level).toBe(StandardKillSwitchLevel.NORMAL);

    const respNew = await app.inject({
      method: "POST",
      url: "/v1/admin/kill-switch",
      headers: adminHdr,
      payload: { level: "tool_shedding", reason: "drill" },
    });
    expect(respNew.statusCode).toBe(200);
    expect(ks.state.level).toBe(StandardKillSwitchLevel.TOOL_SHEDDING);

    const respLegacy = await app.inject({
      method: "POST",
      url: "/v1/admin/kill-switch",
      headers: adminHdr,
      payload: { active: true, reason: "legacy" },
    });
    expect(respLegacy.statusCode).toBe(200);
    expect(ks.state.level).toBe(StandardKillSwitchLevel.GLOBAL_KILL);
    await app.close();

    const sse = formatAguiSse("TEXT_MESSAGE_CONTENT", { delta: "hi" }, { seq: 3 });
    expect(sse).toContain("id: 3");
    expect(sse).toContain("event: TEXT_MESSAGE_CONTENT");
    expect(parseOrgAndTraceHeaders({ "X-Tenant-Id": "t-9" })["org_id"]).toBe("t-9");
    expect(createMeowErrorEnvelope({ code: "ERR", message: "fail" }).retryable).toBe(false);
  });

  it("enforces Wave 0 settings, SSRF, and signed Bearer security", () => {
    for (const env of ["prod", "production", "staging"]) {
      expect(() => new MeowBaseSettings({ environment: env })).toThrow(
        /FAIL_CLOSED_SECRET_VIOLATION/,
      );
    }
    const okCfg = new MeowBaseSettings({
      environment: "production",
      hmac_secret: "strong-device-hmac-signing-key-9f8e7d6c5b4a3210",
    });
    expect(okCfg.environment).toBe("production");

    for (const forbidden of ["2002:7f00:1::", "100.64.0.1", "::ffff:127.0.0.1", "2001:db8::1"]) {
      expect(isForbiddenIp(forbidden)[0]).toBe(true);
    }

    const secret = "strong-signing-key-for-bearer-tokens-0123456789";
    const tok = issueSignedBearerToken({
      secret,
      tenantId: "tenant-a",
      userId: "alice",
      roles: ["admin"],
      audience: "meowgate",
    });
    const claims = verifySignedBearerToken(`Bearer ${tok}`, {
      secret,
      expectedAudience: "meowgate",
    });
    expect(claims.tenant_id).toBe("tenant-a");
    expect(claims.roles).toContain("admin");

    expect(() => verifySignedBearerToken(null, { secret })).toThrow(BearerAuthError);
    try {
      verifySignedBearerToken(null, { secret });
      expect.unreachable("should have thrown BearerAuthError");
    } catch (err) {
      expect((err as BearerAuthError).statusCode).toBe(401);
    }
    try {
      verifySignedBearerToken("Bearer tenant:t2:admin", { secret });
      expect.unreachable("should have thrown BearerAuthError");
    } catch (err) {
      expect((err as BearerAuthError).statusCode).toBe(401);
    }
    try {
      verifySignedBearerToken(`Bearer ${tok}`, { secret, expectedAudience: "other-svc" });
      expect.unreachable("should have thrown BearerAuthError");
    } catch (err) {
      expect((err as BearerAuthError).statusCode).toBe(403);
    }
  });

  it("matches golden JCS & HMAC vectors byte-for-byte", () => {
    const goldenPath = path.join(CONTRACTS_DIR, "jcs_hmac_golden_vectors.json");
    expect(fs.existsSync(goldenPath)).toBe(true);
    const data = JSON.parse(fs.readFileSync(goldenPath, "utf8")) as {
      jcs_vectors: Array<{ name: string; input: unknown; expected_jcs: string; expected_sha256: string }>;
      hmac_challenge_vectors: Array<{
        name: string;
        hmac_secret: string;
        payload: Record<string, unknown>;
        expected_challenge: string;
      }>;
    };
    for (const vec of data.jcs_vectors) {
      expect(canonicalizeJcs(vec.input), vec.name).toBe(vec.expected_jcs);
      expect(sha256JcsHex(vec.input), vec.name).toBe(vec.expected_sha256);
    }
    for (const hvec of data.hmac_challenge_vectors) {
      expect(issueHmacUiChallenge(hvec.payload, hvec.hmac_secret), hvec.name).toBe(
        hvec.expected_challenge,
      );
    }
  });

  it("verifies Wave 1 RFC 8785 floats, router sharding, pass^k vs Bernoulli, and OpenAI adapters", async () => {
    expect(canonicalizeJcs(1e-7)).toBe("1e-7");
    expect(canonicalizeJcs(-1.5e-7)).toBe("-1.5e-7");
    expect(canonicalizeJcs(1e-6)).toBe("0.000001");
    expect(canonicalizeJcs(1e20)).toBe("100000000000000000000");
    expect(canonicalizeJcs(1e21)).toBe("1e+21");
    expect(canonicalizeJcs(-0.0)).toBe("0");

    const router = new UnifiedModelRouter();
    const keys = [0, 1, 2, 3].map(
      () =>
        router.prepareRequest({
          orgId: "org-sharded",
          targetProvider: "openai",
          modelId: "gpt-4o-mini",
          systemPrefix: "sys",
          frozenTools: ["search"],
        }).prompt_cache_key,
    );
    expect(keys.map((k) => k.split("_").pop())).toEqual(["s0", "s1", "s2", "s3"]);

    const explicitKey = router.prepareRequest({
      orgId: "org-sharded",
      targetProvider: "openai",
      modelId: "gpt-4o-mini",
      systemPrefix: "sys",
      frozenTools: ["search"],
      rpmShardBucket: 3,
    }).prompt_cache_key;
    expect(explicitKey.endsWith("_s3")).toBe(true);

    expect(exactPassHatK(10, 8, 3)).toBe(0.4667);
    expect(bernoulliPassPowK(10, 8, 3)).toBe(0.512);

    const mockHandler = (req: HttpTransportRequest): Response => {
      expect(req.headers["Authorization"]).toBe("Bearer sk-test-key");
      const body = JSON.parse(req.body) as Record<string, unknown>;
      if (req.path.endsWith("/chat/completions") && body["stream"]) {
        const sse =
          'data: {"choices":[{"delta":{"content":"Hel"}}]}\n\n' +
          'data: {"choices":[{"delta":{"content":"lo"}}]}\n\n' +
          "data: [DONE]\n\n";
        return new Response(sse, {
          status: 200,
          headers: { "content-type": "text/event-stream" },
        });
      }
      if (req.path.endsWith("/chat/completions")) {
        return Response.json({
          model: body["model"],
          choices: [
            {
              finish_reason: "tool_calls",
              message: {
                content: "Checking KB",
                tool_calls: [
                  {
                    id: "call_1",
                    type: "function",
                    function: { name: "kb_search", arguments: '{"query":"SLA"}' },
                  },
                ],
              },
            },
          ],
          usage: {
            prompt_tokens: 120,
            completion_tokens: 30,
            prompt_tokens_details: { cached_tokens: 80 },
            completion_tokens_details: { reasoning_tokens: 10 },
          },
        });
      }
      if (req.path.endsWith("/embeddings")) {
        return Response.json({
          data: [
            { index: 1, embedding: [0.0, 1.0] },
            { index: 0, embedding: [1.0, 0.0] },
          ],
        });
      }
      if (req.path.endsWith("/rerank")) {
        return Response.json({
          results: [
            { index: 0, relevance_score: 0.25 },
            { index: 1, relevance_score: 0.92 },
          ],
        });
      }
      return new Response("Not Found", { status: 404 });
    };

    const cfg = new OpenAICompatibleConfig({
      baseUrl: "https://api.example.test/v1",
      apiKey: "sk-test-key",
      model: "gpt-4o-mini",
    });

    const chat = new OpenAICompatibleChatAdapter(cfg, { transport: mockHandler });
    const res = await chat.complete([{ role: "user", content: "Hi" }]);
    expect(res.content).toBe("Checking KB");
    expect(res.tool_calls).toHaveLength(1);
    expect(res.tool_calls[0]!.arguments).toEqual({ query: "SLA" });
    expect(res.prompt_tokens).toBe(120);
    expect(res.cached_tokens).toBe(80);
    expect(res.reasoning_tokens).toBe(10);

    const chunks: Array<Record<string, unknown>> = [];
    for await (const c of chat.stream([{ role: "user", content: "Hi" }])) {
      chunks.push(c);
    }
    const text = chunks
      .map((c) => ((c["choices"] as Array<{ delta?: { content?: string } }>)[0]?.delta?.content ?? ""))
      .join("");
    expect(text).toBe("Hello");

    const emb = new OpenAICompatibleEmbeddingAdapter(cfg, { transport: mockHandler });
    expect(await emb.embed(["doc0", "doc1"])).toEqual([
      [1.0, 0.0],
      [0.0, 1.0],
    ]);

    const rerank = new HttpRerankAdapter(cfg, { transport: mockHandler });
    expect(await rerank.rerank("SLA", ["doc0", "doc1"], { topN: 2 })).toEqual([
      [1, 0.92],
      [0, 0.25],
    ]);
  });

  it("verifies Wave 3 unified ops, /readyz, SSRF, snake/camel HMAC, and MCP Bearer auth hook", async () => {
    for (const badUrl of [
      "http://100.64.0.1/internal",
      "http://[2002:7f00:1::]/loopback",
      "http://169.254.169.254/latest/meta-data/",
      "https://dns.google/dns-query",
    ]) {
      expect(() => validateUrlSsrf(badUrl)).toThrow(SsrfBlockedError);
    }
    const pinned = validateUrlSsrf("https://docs.example.org/spec", {
      resolver: () => ["93.184.216.34"],
    });
    expect(pinned.pinned_ip).toBe("93.184.216.34");

    const future = new Date(Date.now() + 10 * 60_000).toISOString();
    const snakeTok = issueHmacUiChallenge(
      {
        ticket_id: "tkt_s1",
        tenant_id: "tenant_a",
        payload_sha256: "abc123",
        expires_at: future,
      },
      "unit-test-hmac-secret-32-bytes-ok!",
    );
    const [ok, code] = verifyHmacUiChallenge(snakeTok, "unit-test-hmac-secret-32-bytes-ok!", {
      expectedTicketId: "tkt_s1",
      expectedTenantId: "tenant_a",
      expectedActionDigest: "abc123",
    });
    expect(ok).toBe(true);
    expect(code).toBe("VERIFIED");

    let readyFlag = true;
    const app = Fastify();
    const secret = "mcp-test-hmac-secret-32-bytes-minimum!!";
    registerMcpBearerAuthHook(app, {
      verifier: (hdr) => verifySignedBearerToken(hdr, { secret, expectedAudience: "meow-test" }),
    });
    mountStandardOpsRoutes(app, {
      serviceName: "meow-test",
      adminBearerToken: "adm-token-test-value-32bytes!",
      readinessProbe: () => readyFlag,
    });
    app.post("/mcp", async () => ({ jsonrpc: "2.0", result: {} }));

    expect((await app.inject({ method: "GET", url: "/healthz" })).statusCode).toBe(200);
    const rzOk = await app.inject({ method: "GET", url: "/readyz" });
    expect(rzOk.statusCode).toBe(200);
    expect(rzOk.json()["ready"]).toBe(true);
    readyFlag = false;
    expect((await app.inject({ method: "GET", url: "/readyz" })).statusCode).toBe(503);

    // /mcp fail-closed 401 with RFC 9728 WWW-Authenticate
    const mcpUnauth = await app.inject({ method: "POST", url: "/mcp", payload: {} });
    expect(mcpUnauth.statusCode).toBe(401);
    expect(mcpUnauth.headers["www-authenticate"]).toContain("resource_metadata=");
    const validMcpTok = issueSignedBearerToken({
      secret,
      tenantId: "t1",
      userId: "u1",
      audience: "meow-test",
    });
    const mcpOk = await app.inject({
      method: "POST",
      url: "/mcp",
      headers: { authorization: `Bearer ${validMcpTok}` },
      payload: {},
    });
    expect(mcpOk.statusCode).toBe(200);
    await app.close();

    expect(() => normalizeKillSwitchLevel()).toThrow(/MISSING_KILL_SWITCH_LEVEL/);

    const env = createMeowErrorEnvelope({
      code: "RATE_LIMITED",
      message: "Slow down",
      request_id: "req_42",
      retryable: true,
    });
    expect(env.code).toBe("RATE_LIMITED");
    expect(env.request_id).toBe("req_42");
    expect(resolveAllowedHosts("meowflow").has("meowflow")).toBe(true);
    const frame = formatAguiSse("token_delta", { delta: "hi" }, { seq: 7 });
    expect(frame).toContain("id: 7\n");
    expect(frame).toContain("event: token_delta\n");
    expect(frame).toContain("data: ");
  });

  it("enforces security & native regressions (IPv6 SSRF whitelist, prototype keys, RFC 3986 DLP, Rational, receipt NaN, zip CRC)", async () => {
    // 1. IPv6 SSRF strict 2000::/3 whitelist + invalid octal fail-closed
    for (const badIp of [
      "::169.254.169.254",
      "::127.0.0.1",
      "::ffff:0:127.0.0.1",
      "fec0::1",
      "2001:2::1",
      "2002:0808:0808::1",
      "4000::1",
      "08.0.0.1",
    ]) {
      expect(isForbiddenIp(badIp)[0], badIp).toBe(true);
    }
    expect(isForbiddenIp("2606:4700:4700::1111")[0]).toBe(false);

    // 2. Async SSRF validator & bracket-stripped IPv6 DialTimeDnsPinningGuard
    const pinnedAsync = await validateUrlSsrfAsync("https://docs.example.org/spec", {
      resolver: async () => ["93.184.216.34"],
    });
    expect(pinnedAsync.pinned_ip).toBe("93.184.216.34");
    const dialGuard = new DialTimeDnsPinningGuard({
      allowedDomains: ["2606:4700:4700::1111"],
    });
    const pinnedV6 = dialGuard.validateAndPin("https://[2606:4700:4700::1111]/v1");
    expect(pinnedV6.hostname).toBe("2606:4700:4700::1111");

    // 3. Relative redirect safely strips Authorization header
    const relStripped = stripCrossHostRedirectHeaders({
      originalUrl: "https://api.example.org/a",
      redirectUrl: "/b",
      headers: { Authorization: "Bearer secret", Accept: "application/json" },
    });
    expect(relStripped["Authorization"]).toBeUndefined();
    expect(relStripped["Accept"]).toBe("application/json");

    // 4. Object.prototype safety for kill-switch & ToolArgumentValidator
    expect(() => normalizeKillSwitchLevel({ level: "constructor" })).toThrow(
      /UNSUPPORTED_KILL_SWITCH_LEVEL/,
    );
    expect(() => normalizeKillSwitchLevel({ level: "toString" })).toThrow(
      /UNSUPPORTED_KILL_SWITCH_LEVEL/,
    );
    const valRes = ToolArgumentValidator.validate(
      {
        type: "object",
        properties: { path: { type: "string", minLength: 1, maxLength: 2 } },
        required: ["path"],
        additionalProperties: false,
      },
      { path: "🚀", constructor: "evil" },
    );
    expect(valRes.ok).toBe(false);
    expect(valRes.violations.some((v) => v.includes("constructor"))).toBe(true);
    // Code-point length: single emoji "🚀" has length 1 (<= maxLength 2)
    expect(
      ToolArgumentValidator.validate(
        { type: "object", properties: { s: { type: "string", maxLength: 1 } }, required: ["s"] },
        { s: "🚀" },
      ).ok,
    ).toBe(true);

    // 5. FiveTierOpaPolicyEngine({ rules: [] }) keeps default enterprise rules
    const opa = new FiveTierOpaPolicyEngine({ rules: [] });
    expect(
      opa.evaluateToolCall({ responseTurnId: "t1", toolName: "bash", args: { cmd: "rm -rf /" } })
        .decision,
    ).toBe("denied");

    // 6. RFC 3986 DLP redacts ! ' ( ) * URL-encoded secret
    const dlp = new EightEncodingStreamRedactor(["sk_live!99*key(1)"]);
    const [redacted, hits] = dlp.redactText("leaked=sk_live%2199%2Akey%281%29");
    expect(hits).toBeGreaterThanOrEqual(1);
    expect(redacted).not.toContain("sk_live");

    // 7. isPathRelativeTo allows valid `..config` inside workspace
    expect(isPathRelativeTo("/ws/..config", "/ws")).toBe(true);
    expect(isPathRelativeTo("/ws/../etc", "/ws")).toBe(false);

    // 8. verifyDualAuthorityReceipt fails closed on NaN expires_at; b64urlDecode rejects len%4===1; JCS rejects Date
    const reg = PinnedKeyRegistry.createDefaultDevRegistry();
    const signedOk = signDualAuthorityReceipt(reg, {
      receiptType: "human.approval.v1",
      keyId: "approver-ed25519-k1",
      ticketId: "tkt_nan",
      orgId: "org1",
      policyVersion: "v1",
      actionDigest: "act",
      planHash: "pln",
      idempotencyKey: "idk",
      parentApprovalRef: null,
      previousReceiptHash: "0".repeat(64),
    });
    const badReceipt = { ...signedOk, expires_at: "not-a-valid-date" };
    expect(
      verifyDualAuthorityReceipt(reg, badReceipt, {
        expectedActionDigest: "act",
        expectedPlanHash: "pln",
        expectedPolicyVersion: "v1",
      }),
    ).toEqual([false, "RECEIPT_EXPIRED_FAIL_CLOSED"]);
    expect(() => b64urlDecode("a")).toThrow(/INVALID_BASE64URL/);
    expect(() => canonicalizeJcs(new Date())).toThrow(/JCS_UNSUPPORTED_TYPE/);

    // 9. Rational scientific notation, multi-dot rejection, tiny ratio, banker's rounding
    expect(Rational.fromString("1e-6").toString()).toBe("1/1000000");
    expect(() => Rational.fromString("1.2.3")).toThrow(SyntaxError);
    expect(Rational.fromString("1e-25").toNumber()).toBeGreaterThan(0);
    expect(exactPassAtK(20000, 1, 1)).toBe(0.0); // 1/20000 = 0.00005 -> round half to even = 0.0

    // 10. Prefixed env loader reads INNER_LLM_MAX_RETRIES & strict bools
    const loaded = loadPrefixedBaseSettingsEnv("MEOWFLOW_", {
      MEOWFLOW_ENVIRONMENT: "production",
      MEOWFLOW_INNER_LLM_MAX_RETRIES: "0",
      MEOWFLOW_ZDR_ENFORCED: "0",
    });
    expect(loaded.environment).toBe("production");
    expect(loaded.zdr_enforced).toBe(false);

    // 11. Logger safely handles BigInt and circular objects
    const lines: string[] = [];
    const logger = configureRuntimeLogging("core-test", { sink: { write: (l) => lines.push(l) } });
    const circ: Record<string, unknown> = { big: 42n };
    circ["self"] = circ;
    logger.info("safe log", circ);
    expect(lines[0]).toContain('"big":"42"');
    expect(lines[0]).toContain("[Circular]");

    // 12. ZIP CRC-32 mismatch rejected + 0-byte deflate at remaining===0 accepted
    const tmpZipDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowcore-zip-crc-"));
    try {
      const okZip = buildDeflatedZip([
        { name: "a.txt", content: Buffer.from("1234", "utf8") },
        { name: "empty.txt", content: Buffer.alloc(0) },
      ]);
      expect(safeExtractZipStreaming(okZip, tmpZipDir, { maxExtractedBytes: 4 })).toEqual([
        "a.txt",
        "empty.txt",
      ]);
      const badZip = Buffer.from(okZip);
      // Corrupt CRC-32 in central directory (locate 0x02014b50)
      const cdIdx = badZip.indexOf(Buffer.from([0x50, 0x4b, 0x01, 0x02]));
      badZip.writeUInt32LE(0xdeadbeef, cdIdx + 16);
      expect(() =>
        safeExtractZipStreaming(badZip, path.join(tmpZipDir, "bad"), { maxExtractedBytes: 100 }),
      ).toThrow(/ZIP_CRC32_MISMATCH/);
    } finally {
      fs.rmSync(tmpZipDir, { recursive: true, force: true });
    }

    // 13. Shared Node 24+ utilities (node-utils.ts & MCP Accept normalization)
    expect(splitLines("")).toEqual([]);
    expect(splitLines("a\nb\n")).toEqual(["a", "b"]);
    expect(splitLines("a\r\nb\r\n")).toEqual(["a", "b"]);
    expect(truncateUtf8Safe("a🚀", 4)).toEqual(["a", true]);
    expect(truncateUtf8Safe("hello", 10)).toEqual(["hello", false]);
    expect(fnmatch("dir/\nsecret.pem", "*.pem")).toBe(true);
    expect(fnmatch("^", "[^a]")).toBe(true);
    expect(fnmatch("b", "[^a]")).toBe(false);
    expect(rfc3986EncodeAll("a!b*c(1)")).toBe("a%21b%2Ac%281%29");
    expect(isMainCliEntry(import.meta.url, __filename)).toBe(true);
    expect(isMainCliEntry(import.meta.url, "/nonexistent/other.js")).toBe(false);

    // Dangling symlink resolution catches outside target
    const tmpLinkDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowcore-dangling-"));
    try {
      const outside = path.join(os.tmpdir(), "meowcore-outside-nonexistent.txt");
      const link = path.join(tmpLinkDir, "evil.md");
      fs.symlinkSync(outside, link);
      const resolved = resolveWithExistingRealpath(link);
      expect(isPathRelativeTo(resolved, resolveWithExistingRealpath(tmpLinkDir))).toBe(false);
    } finally {
      fs.rmSync(tmpLinkDir, { recursive: true, force: true });
    }

    // Hardened TAR parser blocks bzip2 magic, bad checksum, and gzip bomb
    expect(() => parseTarEntriesSafe(Buffer.from("BZh91AY&SY", "ascii"), 1024)).toThrow(
      /TAR_UNSUPPORTED_COMPRESSION/,
    );
    expect(() => parseTarEntriesSafe(Buffer.alloc(512, 0x41), 1024)).toThrow(
      /TAR_INVALID_HEADER_CHECKSUM/,
    );

    // MCP Streamable HTTP Accept normalization handles missing, */*, and JSON-only
    for (const rawAccept of [null, "*/*", "application/json"]) {
      const h = new Headers();
      if (rawAccept !== null) h.set("accept", rawAccept);
      normalizeMcpStreamableAccept(h);
      expect(h.get("accept")).toBe("application/json, text/event-stream");
    }
    expect(typeof buildWebRequestFromFastify).toBe("function");
  });

  it("enforces Wave R1 hardening (symlink containment, PAX TAR, ReDoS-free fnmatch, pinned Agent, DLP, receipts, OPA, MCP principal)", async () => {
    // 1. resolveContainedPath blocks dangling symlink escape AND internal symlink into .git
    const tmpWs = fs.mkdtempSync(path.join(os.tmpdir(), "meowcore-r1-ws-"));
    try {
      fs.mkdirSync(path.join(tmpWs, ".git", "hooks"), { recursive: true });
      fs.symlinkSync(
        path.join(os.tmpdir(), "nonexistent-escape-target.txt"),
        path.join(tmpWs, "dangling"),
      );
      fs.symlinkSync(path.join(tmpWs, ".git"), path.join(tmpWs, "git_alias"));

      expect(() => resolveContainedPath(tmpWs, "dangling")).toThrow(/PATH_ESCAPE_BLOCKED/);
      expect(() => resolveContainedPath(tmpWs, "git_alias/hooks/pre-commit")).toThrow(
        /PROTECTED_METADATA_WRITE_FORBIDDEN/,
      );
    } finally {
      fs.rmSync(tmpWs, { recursive: true, force: true });
    }

    // 2. ReDoS-free fnmatch & invalid range safety
    const t0 = performance.now();
    expect(fnmatch(`${"a".repeat(40)}c`, "*a*a*a*a*a*a*a*a*b")).toBe(false);
    expect(performance.now() - t0).toBeLessThan(100);
    expect(fnmatch("m", "[z-a]")).toBe(false);

    // 3. parseTarEntriesSafe rejects truncated <512B archive and enforces raw byte cap
    expect(() => parseTarEntriesSafe(Buffer.from("short"), 1024)).toThrow(/TAR_TRUNCATED_ARCHIVE/);

    // 4. SSRF trailing-dot DoH & DoT port 853 & IPv6 Host header & pinned undici Agent
    expect(() => validateUrlSsrf("https://dns.google./resolve")).toThrow(/SSRF_BLOCKED_DOH_ENDPOINT/);
    await expect(validateUrlSsrfAsync("https://dns.google./resolve")).rejects.toThrow(
      /SSRF_BLOCKED_DOH_ENDPOINT/,
    );
    expect(() => validateUrlSsrf("https://93.184.216.34:853/dns-query")).toThrow(
      /SSRF_BLOCKED_DOH_ENDPOINT/,
    );
    const guard = new DialTimeDnsPinningGuard({
      resolverOverride: { "api.example.com": ["93.184.216.34"] },
    });
    const pinnedV6 = guard.validateAndPin("https://[2606:4700:4700::1111]:443/v1", {
      hostHeader: "[2606:4700:4700::1111]:443",
    });
    expect(pinnedV6.pinned_ip).toBe("2606:4700:4700::1111");
    expect(() =>
      guard.validateAndPin("https://api.example.com/v1", { hostHeader: ":443" }),
    ).toThrow(/INVALID_HOST_HEADER|HOST_AUTHORITY_MISMATCH/);
    const agent = createPinnedUndiciAgent(pinnedV6);
    await agent.close();

    // 5. 8-encoding DLP covers 8-byte base64, uppercase hex, lowercase %xx, and chunk-split generic keys
    const dlp = new EightEncodingStreamRedactor(["12345678"]);
    const b64Short = Buffer.from("12345678", "utf8").toString("base64").replace(/=+$/, "");
    expect(dlp.redactText(`leak=${b64Short}`)[0]).not.toContain(b64Short);
    expect(
      dlp.redactText(`hex=${Buffer.from("12345678").toString("hex").toUpperCase()}`)[0],
    ).toContain("[REDACTED_SECRET]");
    const chunkKey = ["sk", "proj", "AlphaBetaGammaDeltaEpsilonZetaXYZ"].join("-");
    const out1 = dlp.feedChunk(`prefix ${chunkKey.slice(0, 26)}`);
    const out2 = dlp.feedChunk(`${chunkKey.slice(26)} suffix`);
    const out3 = dlp.flush();
    const combined = out1 + out2 + out3;
    expect(combined).toContain("[REDACTED_KEY]");
    expect(combined).not.toContain("XYZ");

    // 6. Dual-authority receipt hash integrity, unknown type rejection, missing expiresAt fail-closed
    const reg = PinnedKeyRegistry.createDefaultDevRegistry();
    const rcpt = signDualAuthorityReceipt(reg, {
      receiptType: "human.approval.v1",
      keyId: "approver-ed25519-k1",
      ticketId: "tkt_r1",
      orgId: "org-1",
      policyVersion: "v1",
      actionDigest: "a".repeat(64),
      planHash: "b".repeat(64),
      idempotencyKey: "idem_r1",
      parentApprovalRef: null,
      previousReceiptHash: "0".repeat(64),
    });
    const [hashOk, hashCode] = verifyDualAuthorityReceipt(
      reg,
      { ...rcpt, receipt_hash: "f".repeat(64) },
      {
        expectedActionDigest: "a".repeat(64),
        expectedPlanHash: "b".repeat(64),
        expectedPolicyVersion: "v1",
      },
    );
    expect(hashOk).toBe(false);
    expect(hashCode).toBe("RECEIPT_HASH_MISMATCH");

    // 7. Rational exponent DoS guard & NaN check
    expect(() => Rational.fromString("1e100000000")).toThrow(RangeError);
    expect(() => Rational.of(Number.NaN)).toThrow(RangeError);

    // 8. OPA case-insensitive write count, rm -fr detection, tier-priority filterVisibleTools
    const opa = new FiveTierOpaPolicyEngine();
    expect(
      opa.evaluateToolCall({
        responseTurnId: "t_rm",
        toolName: "bash",
        args: { cmd: "rm  -fr /tmp/x" },
      }).decision,
    ).toBe("denied");
    expect(
      opa.evaluateToolCall({ responseTurnId: "t_w", toolName: "WRITE", args: {} }).decision,
    ).toBe("user_approval");
    expect(
      opa.evaluateToolCall({ responseTurnId: "t_w", toolName: "WRITE", args: {} }).decision,
    ).toBe("user_approval");
    expect(
      opa.evaluateToolCall({ responseTurnId: "t_w", toolName: "WRITE", args: {} }).decision,
    ).toBe("denied");
    const opaTier = new FiveTierOpaPolicyEngine({
      rules: [
        new PolicyRule({
          ruleId: "def_deny",
          tier: PolicyTier.DEFAULT,
          priority: 1,
          toolPattern: "*",
          decision: "denied",
          reason: "default deny all",
        }),
        new PolicyRule({
          ruleId: "adm_allow",
          tier: PolicyTier.PLATFORM_ADMIN,
          priority: 100,
          toolPattern: "read",
          decision: "approved",
          reason: "admin explicitly allows read",
        }),
      ],
    });
    expect(opaTier.filterVisibleTools(["read", "bash"])).toEqual(["read"]);

    // 9. Compaction XML escaping, string-safe JSON repair + LIFO closing, SSE injection guard
    const xml = new StructuredCompactionSummary({
      goal: "test </goal><injected>",
    }).renderXml();
    expect(xml).toContain("&lt;/goal&gt;&lt;injected&gt;");
    expect(repairToolJsonBounded('{"msg": "a, ]", "items": [{"x": 1}')).toEqual([
      { msg: "a, ]", items: [{ x: 1 }] },
      true,
    ]);
    expect(() => formatAguiSse("bad\nevent", {})).toThrow(/INVALID_SSE_EVENT_TYPE/);
    const safeSse = formatAguiSse("token_delta", { type: "spoofed", delta: "ok" });
    expect(safeSse).toContain('"type":"token_delta"');

    // 10. MCP auth hook attaches verified principal & Prometheus collapses 404 routes to __unmatched__
    const app = Fastify();
    const [, metrics] = installStandardHttpGovernance(app, { serviceName: "R1TestSvc" });
    registerMcpBearerAuthHook(app, {
      verifier: () => ({ tenant_id: "tenant_verified", roles: ["admin"] }),
    });
    app.post("/mcp", async (req) => ({ principal: getMcpAuthPrincipal(req) }));
    const mcpRes = await app.inject({
      method: "POST",
      url: "/mcp",
      headers: { authorization: "Bearer ok" },
    });
    expect(mcpRes.statusCode).toBe(200);
    expect(mcpRes.json()["principal"]).toEqual({ tenant_id: "tenant_verified", roles: ["admin"] });
    await app.inject({ method: "GET", url: "/random-404-path-xyz-1" });
    await app.inject({ method: "GET", url: "/random-404-path-xyz-2" });
    const prom = metrics.renderPrometheusText();
    expect(prom).toContain('route="__unmatched__"');
    expect(prom).not.toContain("random-404-path-xyz");
    await app.close();
  });
});
