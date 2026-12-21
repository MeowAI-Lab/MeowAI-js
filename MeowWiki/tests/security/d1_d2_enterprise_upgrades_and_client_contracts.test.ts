/**
 * Security, Upgrade & Cross-Template Contract tests for standalone MeowWiki (D1 + D2).
 */

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import type { FastifyInstance } from "fastify";
import { describe, expect, it } from "vitest";

import { parseCliArgs, runCli } from "../../src/cli.js";
import { MeowWikiClient, MeowWikiHttpError } from "../../src/client/wiki-client.js";
import { WikiSettings } from "../../src/config.js";
import { RequestContext } from "../../src/domain/context.js";
import { AuthContextError } from "../../src/domain/errors.js";
import {
  evaluateWikiFiveKpis,
  runWikiVerifierFiveProbes,
} from "../../src/evals/wiki-eval.js";
import { RemoteRagFallbackClient } from "../../src/integrations/rag-fallback.js";
import {
  ApprovalManager,
  PinnedKeyRegistry,
  signReceipt,
} from "../../src/security/approval.js";
import { RuntimeControlPlane } from "../../src/security/kill-switch.js";
import { createWikiOnlyApp } from "../../src/transports/app.js";
import {
  BearerAuthVerifier,
  DEFAULT_RESOURCE_AUD,
  issueDevJwt,
} from "../../src/transports/auth.js";
import {
  CanonicalVaultMutationCoordinator,
  IngestCommitCoordinator,
  SidecarExclusiveLock,
  SidecarLockBusyError,
} from "../../src/wiki/locks.js";
import {
  NotDuplicatesAllowlist,
  PollutedSessionWritebackError,
  WikiMultiViewCompiler,
  assertCleanWritebackSession,
} from "../../src/wiki/multi-view.js";
import { WikiService } from "../../src/wiki/service.js";
import {
  WikiRewriteQualityError,
  WikiWriteDroppedTableRowsError,
  normalizeMermaidSyntax,
  sanitizeCompiledWikiPage,
  trimWikiContinuationOverlap,
  verifyRewriteQuality,
  verifyTableRowPreservation,
} from "../../src/wiki/write-guards.js";
import { DEFAULT_TENANT_ID, buildMinimalSampleDocuments } from "../fixtures.js";

function createInjectFetch(app: FastifyInstance): typeof fetch {
  return (async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const urlStr = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const u = new URL(urlStr);
    const headers: Record<string, string> = { host: u.host };
    if (init?.headers) {
      const h = new Headers(init.headers);
      h.forEach((v, k) => {
        headers[k] = v;
      });
    }
    const res = await app.inject({
      method: (init?.method ?? "GET") as "GET" | "POST" | "PUT" | "DELETE" | "PATCH",
      url: `${u.pathname}${u.search}`,
      headers,
      payload: typeof init?.body === "string" ? init.body : undefined,
    });
    const respHeaders = new Headers();
    for (const [k, v] of Object.entries(res.headers)) {
      if (typeof v === "string") respHeaders.set(k, v);
      else if (Array.isArray(v)) respHeaders.set(k, v.join(", "));
    }
    return new Response(new Uint8Array(res.rawPayload), {
      status: res.statusCode,
      headers: respHeaders,
    });
  }) as typeof fetch;
}

describe("D1 + D2 Enterprise Upgrades & Cross-Template Contracts", () => {
  it("enforces write guards, sidecar lock, ingest coordinator, multi-view & ASI06 pollution gate", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowwiki-d1-"));
    try {
      // 1. WeKnora Table-Row Identity Guard (0% loss for whole-page edits)
      const oldMd =
        "# Spec\n| SKU | Power |\n| --- | --- |\n| **ITEM-36W** | 36W |\n| ITEM-24W | 24W |\n";
      const sameMd =
        "# Spec\n| SKU | Power |\n| --- | --- |\n| ITEM-36W | 36W |\n| ITEM-24W | 24W |\n";
      const droppedMd = "# Spec\n| SKU | Power |\n| --- | --- |\n| ITEM-36W | 36W |\n";

      expect(
        verifyTableRowPreservation({ existingMarkdown: oldMd, candidateMarkdown: sameMd })[0],
      ).toBe(true);
      expect(() =>
        verifyTableRowPreservation({
          existingMarkdown: oldMd,
          candidateMarkdown: droppedMd,
          maxLossRatio: 0.0,
        }),
      ).toThrow(WikiWriteDroppedTableRowsError);

      // 2. Degeneration / Bloat Guard + 40-char Continuation Overlap + Mermaid Repair + Sanitizer
      expect(() =>
        verifyRewriteQuality({ candidateText: "A".repeat(64).repeat(10), sourceInputChars: 500 }),
      ).toThrow(WikiRewriteQualityError);
      expect(() =>
        verifyRewriteQuality({ candidateText: "x".repeat(17_000), sourceInputChars: 1000 }),
      ).toThrow(WikiRewriteQualityError);

      const stitched = trimWikiContinuationOverlap(
        "Hello world PROTO-2 ceiling 254",
        "PROTO-2 ceiling 254 and MASK 255",
      );
      expect(stitched).toBe("Hello world PROTO-2 ceiling 254 and MASK 255");

      const rawDirty =
        "```markdown\nfrontmatter:\ntitle: Test\n---\nHi <|im_end|>\n```mermaid\nflowchart TD\nA[Node (Info)]\n```\n```";
      const san = sanitizeCompiledWikiPage(rawDirty);
      expect(san.stripped_wrapper_fence).toBe(true);
      expect(san.neutralized_control_tokens).toBe(1);
      expect(
        normalizeMermaidSyntax("```mermaid\nflowchart TD\nA[Node (Info)]\n```"),
      ).toContain('A["Node (Info)"]');

      // 3. QMD Sidecar BEGIN EXCLUSIVE crash-safe lock (never unlinks lockfile!) + IngestCommitCoordinator
      const lockFile = path.join(tmpDir, "vault.lock.db");
      const l1 = new SidecarExclusiveLock(lockFile, { busyTimeoutMs: 20 });
      const l2 = new SidecarExclusiveLock(lockFile, { busyTimeoutMs: 20 });
      l1.acquire();
      expect(() => l2.acquire()).toThrow(SidecarLockBusyError);
      l1.release();
      expect(fs.existsSync(lockFile)).toBe(true);

      const coord = new IngestCommitCoordinator({ maxPrepareConcurrency: 4 });
      const committed: string[] = [];
      await coord.runBatchIngest({
        sourceIds: ["s1", "s2", "s3"],
        prepareFn: async (sid) => ({ sid }),
        commitFn: async (sid) => {
          committed.push(sid);
          return { ok: sid };
        },
      });
      expect(committed).toEqual(["s1", "s2", "s3"]);

      const mutCoord = new CanonicalVaultMutationCoordinator();
      const mutRes = await mutCoord.runSerialized(tmpDir, async () => ({ sid: "x" }));
      expect(mutRes).toEqual({ sid: "x" });

      // Symlinked vault root shares the exact same canonical serialization lock key
      const realVault = path.join(tmpDir, "real_vault");
      const linkVault = path.join(tmpDir, "link_vault");
      fs.mkdirSync(realVault);
      fs.symlinkSync(realVault, linkVault);
      const events: string[] = [];
      await Promise.all([
        mutCoord.runSerialized(realVault, async () => {
          events.push("start-real");
          await new Promise((r) => setTimeout(r, 25));
          events.push("end-real");
        }),
        mutCoord.runSerialized(linkVault, async () => {
          events.push("start-link");
          events.push("end-link");
        }),
      ]);
      expect(events).toEqual(["start-real", "end-real", "start-link", "end-link"]);

      // 4. Codex Anti-ASI06 polluted session write-back gate & NotDuplicatesAllowlist
      expect(() =>
        assertCleanWritebackSession({ threadPolluted: true, verifierPassed: true }),
      ).toThrow(PollutedSessionWritebackError);
      expect(() =>
        assertCleanWritebackSession({ threadPolluted: false, verifierPassed: false }),
      ).toThrow(PollutedSessionWritebackError);
      expect(() =>
        assertCleanWritebackSession({ threadPolluted: false, verifierPassed: true }),
      ).not.toThrow();

      const nd = new NotDuplicatesAllowlist();
      nd.markNotDuplicate("b", "a");
      expect(
        nd.filterCandidates([
          ["a", "b"],
          ["a", "c"],
        ]),
      ).toEqual([["a", "c"]]);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("verifies MeowWikiClient SDK, /probe, multi-view, ASI06 HTTP 403, Saga rollback, RAG fallback & 5 KPIs", async () => {
    const humanKeys = crypto.generateKeyPairSync("ed25519");
    const agentKeys = crypto.generateKeyPairSync("ed25519");
    const registry = new PinnedKeyRegistry();
    registry.registerKey({
      keyId: "human_key_1",
      role: "human_approver",
      publicKey: humanKeys.publicKey,
    });
    registry.registerKey({
      keyId: "agent_key_1",
      role: "agent_executor",
      publicKey: agentKeys.publicKey,
    });
    const controlPlane = new RuntimeControlPlane();
    const approvalManager = new ApprovalManager({ registry, controlPlane });

    const wiki = await WikiService.createStandalone({
      initialDocuments: buildMinimalSampleDocuments(),
      controlPlane,
      approvalManager,
    });
    const verifier = new BearerAuthVerifier({ expectedAudience: DEFAULT_RESOURCE_AUD });
    const token = issueDevJwt({
      tenantId: DEFAULT_TENANT_ID,
      userId: "svc_caller",
      aclRoles: ["public", "engineer", "support"],
      audience: DEFAULT_RESOURCE_AUD,
    });
    const app = createWikiOnlyApp(wiki, { allowWikiWrite: true, authVerifier: verifier });

    try {
      const hz = await app.inject({
        method: "GET",
        url: "/healthz",
        headers: { host: "127.0.0.1:8020" },
      });
      expect(hz.json()["service"]).toBe("MeowWiki");

      const card = await app.inject({
        method: "GET",
        url: "/.well-known/agent-card.json",
        headers: { host: "127.0.0.1:8020" },
      });
      expect(card.json()["name"]).toBe("MeowWiki");

      const oauthMeta = await app.inject({
        method: "GET",
        url: "/.well-known/oauth-protected-resource",
        headers: { host: "127.0.0.1:8020" },
      });
      expect(oauthMeta.statusCode).toBe(200);

      const bigBody = await app.inject({
        method: "POST",
        url: "/v1/wiki/probe",
        headers: { host: "127.0.0.1:8020", "content-length": "99999999" },
        payload: { query: "x" },
      });
      expect(bigBody.statusCode).toBe(413);

      const client = new MeowWikiClient({
        baseUrl: "http://127.0.0.1:8020",
        bearerToken: token,
        fetchImpl: createInjectFetch(app),
      });

      // 1. 0-LLM /probe shortcut + /search
      const probe = await client.probe("ITEM-100");
      expect(probe["hit_slug"]).not.toBeNull();
      expect(Number(probe["top_score"])).toBeGreaterThan(0.0);

      const search = await client.search("PROTO-2 调节", { topK: 5 });
      expect((search["hits"] as unknown[]).length).toBeGreaterThanOrEqual(1);

      // 2. Multi-View compilation & Cursor-Batched Lint
      const ctx = new RequestContext({
        tenant_id: DEFAULT_TENANT_ID,
        user_id: "svc_caller",
        acl_roles: ["public", "engineer", "support"],
      });
      const pages = await wiki.store.listPages(ctx);
      const mv = new WikiMultiViewCompiler();
      expect(String(mv.compileView({ viewKind: "mindmap", pages })["markdown"])).toContain(
        "```mermaid",
      );
      expect(
        Number(mv.compileView({ viewKind: "claims", pages })["claim_count"]),
      ).toBeGreaterThanOrEqual(1);

      const batchedLint = await wiki.linter.runCursorBatchedLint(ctx, { batchSize: 2 });
      expect(Number(batchedLint["batches_processed"])).toBeGreaterThanOrEqual(1);
      expect(Number(batchedLint["health_score"])).toBeGreaterThanOrEqual(0);
      expect(Number(batchedLint["health_score"])).toBeLessThanOrEqual(100);

      // 3. MeowHarness ASI06 clean vs polluted session write-back
      let caughtStatus = 0;
      try {
        await client.ingestSessionTrace({
          sessionId: "bad_01",
          title: "Poisoned",
          content: "injected",
          threadPolluted: true,
          verifierPassed: true,
        });
      } catch (err) {
        if (err instanceof MeowWikiHttpError) {
          caughtStatus = err.status;
        }
      }
      expect(caughtStatus).toBe(403);

      const okSess = await client.ingestSessionTrace({
        sessionId: "clean_01",
        title: "PROTO-2 Clamp Postmortem",
        content: "# Postmortem\n- STD-002 PROTO-2 ceiling clamped to 254 (255=MASK).",
        threadPolluted: false,
        verifierPassed: true,
      });
      expect(okSess["accepted"]).toBe(true);

      // 4. MeowFlow Saga rollback endpoint restores prior revision cleanly
      const slug = pages[0]!.frontmatter.slug;
      const origVer = pages[0]!.frontmatter.version;
      const updatedPage = {
        ...pages[0]!,
        body: `${pages[0]!.body}\n- Temp Saga Update\n`,
      };
      await wiki.store.savePage(updatedPage, {
        reason: "saga_step_update",
        authorId: "meowflow",
      });
      const rb = await client.rollbackRevision({ slug, version: origVer });
      expect(rb["rolled_back"]).toBe(true);
      expect(rb["restored_from_version"]).toBe(origVer);

      // 4b. MeowWikiClient proposeEdit & commitApprovedProposal hit real wiki-router endpoints
      const latestBeforeProp = await wiki.store.getPage(ctx, slug);
      expect(latestBeforeProp).not.toBeNull();
      const propRes = await client.proposeEdit({
        slug,
        patchBody: `${latestBeforeProp!.body}\n- SDK L2 Approved Note\n`,
        reason: "SDK contract verification",
        expectedVersion: latestBeforeProp!.frontmatter.version,
        idempotencyKey: "idem_sdk_prop_01",
      });
      expect(propRes["status"]).toBe("PENDING");
      const ticketId = String(propRes["ticket_id"]);
      const payloadSha = String(propRes["payload_sha256"]);

      const humanReceipt = signReceipt({
        privateKey: humanKeys.privateKey,
        schemaVersion: "human.approval.v1",
        keyId: "human_key_1",
        ticketId,
        tenantId: DEFAULT_TENANT_ID,
        idempotencyKey: "idem_sdk_prop_01",
        expectedVersion: latestBeforeProp!.frontmatter.version,
        payloadSha256: payloadSha,
      });
      const agentReceipt = signReceipt({
        privateKey: agentKeys.privateKey,
        schemaVersion: "agent.action.v1",
        keyId: "agent_key_1",
        ticketId,
        tenantId: DEFAULT_TENANT_ID,
        idempotencyKey: "idem_sdk_prop_01",
        expectedVersion: latestBeforeProp!.frontmatter.version,
        payloadSha256: payloadSha,
      });

      const commitRes = await client.commitApprovedProposal({
        ticketId,
        humanReceipt,
        agentReceipt,
      });
      expect(commitRes["applied"]).toBe(true);
      expect(Number(commitRes["new_version"])).toBe(latestBeforeProp!.frontmatter.version + 1);

      // 5. RemoteRagFallbackClient (independent aud=meowrag, zero Token Passthrough)
      const ragFb = new RemoteRagFallbackClient({
        backendFn: async () => [{ chunk_id: "chunk://1", text: "Verbatim clause" }],
        fallbackScoreThreshold: 0.6,
      });
      const noFb = await ragFb.fallbackIfNeeded(ctx, { query: "q", wikiTopScore: 0.9 });
      expect(noFb["triggered"]).toBe(false);
      const fbHit = await ragFb.fallbackIfNeeded(ctx, { query: "q", wikiTopScore: 0.3 });
      expect(fbHit["triggered"]).toBe(true);
      expect((fbHit["rag_evidence"] as unknown[]).length).toBe(1);

      // 6. Standalone 5-KPI & 5-Probe verification
      const kpi = await evaluateWikiFiveKpis(ctx, wiki, [
        { id: "q1", question: "写字楼核心计算模块 ITEM-100 的能效比和质保是什么？" },
        { id: "q2", question: "ERR-SYS-402 如何排查？" },
      ]);
      expect(kpi.all_five_passed).toBe(true);
      expect(kpi.pass_pow_3).toBe(1.0);

      const probes = runWikiVerifierFiveProbes(
        (d) => Boolean(d["ok"]) && !d["cheat"],
        {
          oracleCase: { ok: true },
          nopCase: { ok: false },
          variantCase: { ok: true, v: 2 },
          mutantCase: { ok: false, m: 1 },
          shortcutCase: { ok: true, cheat: true },
        },
      );
      expect(probes.all_passed).toBe(true);
    } finally {
      await app.close();
    }
  });

  it("validates WikiSettings.fromEnv, JWT env/nbf/empty-roles auth, and CLI strict arg parsing", async () => {
    // 1. WikiSettings.fromEnv merges MEOWWIKI_* overrides before fail-closed validation
    const prodSettings = WikiSettings.fromEnv({
      MEOW_ENV: "production",
      MEOWWIKI_HMAC_SECRET: "K9x!mP2qR7vL4nW8zT3yB6cD1fG5hJ0s",
      MEOWWIKI_PORT: "8021",
    });
    expect(prodSettings.environment).toBe("production");
    expect(prodSettings.port).toBe(8021);
    expect(() => WikiSettings.fromEnv({ MEOWWIKI_PORT: "not_a_port" })).toThrow(/INVALID_ENV_INT/);
    expect(() => WikiSettings.fromEnv({ MEOWWIKI_PORT: "70000" })).toThrow(/INVALID_ENV_PORT/);

    // 2. BearerAuthVerifier supports MEOWWIKI_JWT_SECRET env fallback, validates nbf, maps [] -> ["public"]
    const prevJwtEnv = process.env["MEOWWIKI_JWT_SECRET"];
    process.env["MEOWWIKI_JWT_SECRET"] = "custom-env-jwt-secret-value-for-test-999";
    try {
      const envVerifier = new BearerAuthVerifier();
      const emptyRoleTok = issueDevJwt({
        tenantId: "t_env",
        userId: "u_env",
        aclRoles: [],
      });
      const verifiedCtx = envVerifier.verifyAuthorizationHeader(`Bearer ${emptyRoleTok}`);
      expect([...verifiedCtx.acl_roles]).toEqual(["public"]);

      const futureNbfTok = issueDevJwt({
        tenantId: "t_env",
        userId: "u_env",
        nbf: Math.floor(Date.now() / 1000) + 600,
      });
      expect(() => envVerifier.verifyAuthorizationHeader(`Bearer ${futureNbfTok}`)).toThrow(
        AuthContextError,
      );
    } finally {
      if (prevJwtEnv === undefined) {
        delete process.env["MEOWWIKI_JWT_SECRET"];
      } else {
        process.env["MEOWWIKI_JWT_SECRET"] = prevJwtEnv;
      }
    }

    // 3. CLI strict arg parsing (node:util parseArgs): --flag=value, --port 0, empty MEOWWIKI_SQLITE_PATH fallback, unknown/invalid rejection
    const okParsed = parseCliArgs(
      ["serve", "--host=0.0.0.0", "--port=0", "--allow-wiki-write"],
      { MEOWWIKI_SQLITE_PATH: "" },
    );
    expect(okParsed.ok).toBe(true);
    if (okParsed.ok) {
      expect(okParsed.args.host).toBe("0.0.0.0");
      expect(okParsed.args.port).toBe(0);
      expect(okParsed.args.allowWikiWrite).toBe(true);
      expect(okParsed.args.sqlitePath).toBe(":memory:");
    }
    const spacePortAndPath = parseCliArgs([
      "mcp-stdio",
      "--port",
      "0",
      "--sqlite-path",
      "/tmp/meowwiki-test.db",
    ]);
    expect(spacePortAndPath.ok).toBe(true);
    if (spacePortAndPath.ok) {
      expect(spacePortAndPath.args.cmd).toBe("mcp-stdio");
      expect(spacePortAndPath.args.port).toBe(0);
      expect(spacePortAndPath.args.sqlitePath).toBe("/tmp/meowwiki-test.db");
    }
    expect(parseCliArgs(["info"]).ok).toBe(true);
    expect(parseCliArgs(["version"]).ok).toBe(true);
    const shortVersion = parseCliArgs(["-v"]);
    expect(shortVersion.ok && shortVersion.args.cmd === "version").toBe(true);
    const longVersion = parseCliArgs(["--version"]);
    expect(longVersion.ok && longVersion.args.cmd === "version").toBe(true);
    expect(await runCli(["version"])).toBe(0);
    expect(await runCli(["info"])).toBe(0);
    expect(await runCli(["serve", "--unknown-flag"])).toBe(1);
    expect(await runCli(["serve", "--port=abc"])).toBe(1);
    expect(await runCli(["serve", "--port", "99999"])).toBe(1);
    expect(await runCli(["serve", "--allow-wiki-write=true"])).toBe(1);
    expect(await runCli(["serve", "--host"])).toBe(1);
    expect(await runCli(["serve", "unexpected-positional"])).toBe(1);
  });
});
