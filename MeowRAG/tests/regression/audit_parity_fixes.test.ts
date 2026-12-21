/**
 * Audited Security, Transport & Cross-Repo Contract Regression Tests for MeowRAG.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { splitLines as coreSplitLines } from "@meowai/core";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { describe, expect, it } from "vitest";

import { parseCliArgs } from "../../src/cli.js";
import { RAGSettings } from "../../src/config.js";
import { RequestContext, runWithRequestContext } from "../../src/domain/context.js";
import { AuthContextError, CitationVerificationError } from "../../src/domain/errors.js";
import {
  ContentStatus,
  TaintLevel,
  createChunk,
  createDocument,
  createLLMRequest,
  createMessage,
  createRetrievedEvidence,
  type LLMRequest,
  type LLMResponse,
} from "../../src/domain/models.js";
import { passAtK } from "../../src/evals/metrics.js";
import { MockLLMProvider } from "../../src/gateway/mock-provider.js";
import { UnicodeAndInjectionProcessor } from "../../src/harness/processors.js";
import { System1Router } from "../../src/harness/router.js";
import { chunkMarkdownDocument } from "../../src/ingestion/chunking.js";
import { VectorSpaceProvenanceGate } from "../../src/ingestion/embedding-guard.js";
import {
  DoclingDocumentParser,
  RemoteMinerUHttpParser,
} from "../../src/ingestion/parsers/external-parsers.js";
import { HybridDocumentParser } from "../../src/ingestion/parsers/hybrid-parser.js";
import { IngestionSecurityError, safeExtractZipBytes } from "../../src/ingestion/security.js";
import { RemoteWikiHotBrainClient } from "../../src/integrations/wiki-client.js";
import { VerbatimCitationGate } from "../../src/retrieval/citation-gate.js";
import {
  RAGPinnedKeyRegistry,
  ReceiptVerificationError,
  createApprovalTicket,
  signReceipt,
  verifyReceipt,
} from "../../src/security/approval.js";
import { fenceUntrustedEvidence } from "../../src/security/injection.js";
import { LocalFileBlobSpillStore } from "../../src/storage/blob/local-blob.js";
import { splitLines, utf8TruncateLines } from "../../src/storage/memory-store.js";
import {
  PostgresKnowledgeStore,
  type PgClientLike,
  type PgPoolLike,
} from "../../src/storage/postgres/store.js";
import { RedisEventStore, type RedisStreamClientLike } from "../../src/storage/redis/streams.js";
import { createApp } from "../../src/transports/app.js";
import { BearerAuthVerifier, issueDevJwt } from "../../src/transports/auth.js";
import { ActiveRunRegistry, ServiceContainer } from "../../src/transports/container.js";
import { MCPHostPolicy, MCPHostPolicyError } from "../../src/transports/mcp/host-policy.js";
import { buildMcpServer, truncateUtf8Bytes } from "../../src/transports/mcp/server.js";
import { DEFAULT_TENANT_ID, buildMinimalSampleDocuments } from "../fixtures.js";

function hasLoneSurrogate(str: string): boolean {
  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < str.length ? str.charCodeAt(i + 1) : 0;
      if (next < 0xdc00 || next > 0xdfff) return true;
      i += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

function buildMinimalZipWithFlags(options: {
  name: string;
  data: Buffer;
  gpFlag?: number;
  overrideCompSize?: number;
}): Buffer {
  const nameBuf = Buffer.from(options.name, "utf8");
  const gpFlag = options.gpFlag ?? 0;
  const compSize = options.overrideCompSize ?? options.data.length;

  const local = Buffer.alloc(30);
  local.writeUInt32LE(0x04034b50, 0);
  local.writeUInt16LE(20, 4);
  local.writeUInt16LE(gpFlag, 6);
  local.writeUInt16LE(0, 8);
  local.writeUInt32LE(compSize, 18);
  local.writeUInt32LE(options.data.length, 22);
  local.writeUInt16LE(nameBuf.length, 26);

  const central = Buffer.alloc(46);
  central.writeUInt32LE(0x02014b50, 0);
  central.writeUInt16LE(0x0314, 4);
  central.writeUInt16LE(20, 6);
  central.writeUInt16LE(gpFlag, 8);
  central.writeUInt16LE(0, 10);
  central.writeUInt32LE(compSize, 20);
  central.writeUInt32LE(options.data.length, 24);
  central.writeUInt16LE(nameBuf.length, 28);
  central.writeUInt32LE((0o100644 << 16) >>> 0, 38);
  central.writeUInt32LE(0, 42);

  const localTotal = local.length + nameBuf.length + options.data.length;
  const centralBuf = Buffer.concat([central, nameBuf]);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(1, 8);
  eocd.writeUInt16LE(1, 10);
  eocd.writeUInt32LE(centralBuf.length, 12);
  eocd.writeUInt32LE(localTotal, 16);

  return Buffer.concat([local, nameBuf, options.data, centralBuf, eocd]);
}

describe("Audited Security, Transport & Cross-Repo Contract Regression Suite", () => {
  it("streams full SSE frames (plan_updated -> token_delta -> completed) over real HTTP listen + fetch and validates /v1/sessions", async () => {
    const container = await ServiceContainer.createLocalOffline({
      initialDocuments: buildMinimalSampleDocuments(),
      storageMode: "memory",
    });
    const app = createApp(container);
    const token = issueDevJwt({
      tenantId: DEFAULT_TENANT_ID,
      userId: "sse_live_user",
      aclRoles: ["public", "engineer"],
    });

    try {
      const address = await app.listen({ host: "127.0.0.1", port: 0 });
      const resp = await fetch(`${address}/v1/query/stream`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          question: "ERR-SYS-402 故障码怎么排查？",
          session_id: "sess_real_http_1",
        }),
      });
      expect(resp.status).toBe(200);
      const sseText = await resp.text();
      expect(sseText).toContain("event: plan_updated");
      expect(sseText).toContain("event: token_delta");
      expect(sseText).toContain("event: completed");

      const planIdx = sseText.indexOf("event: plan_updated");
      const deltaIdx = sseText.indexOf("event: token_delta");
      const doneIdx = sseText.indexOf("event: completed");
      expect(planIdx).toBeGreaterThanOrEqual(0);
      expect(deltaIdx).toBeGreaterThan(planIdx);
      expect(doneIdx).toBeGreaterThan(deltaIdx);

      // GET /v1/sessions?limit=0 -> [] and invalid limit -> 422
      const zeroResp = await fetch(`${address}/v1/sessions?limit=0`, {
        headers: { authorization: `Bearer ${token}` },
      });
      expect(zeroResp.status).toBe(200);
      const zeroData = (await zeroResp.json()) as { sessions: unknown[] };
      expect(zeroData.sessions).toEqual([]);

      const badResp = await fetch(`${address}/v1/sessions?limit=notanumber`, {
        headers: { authorization: `Bearer ${token}` },
      });
      expect(badResp.status).toBe(422);
    } finally {
      await app.close();
    }
  });

  it("normalizes PG RRF scores against actual row max without clamping to 1.0", async () => {
    const fakeRows = [
      {
        tenant_id: "t1",
        chunk_id: "c1",
        doc_id: "d1",
        title: "Doc 1",
        section_path: "Sec 1",
        content: "Alpha evidence",
        start_line: 1,
        end_line: 2,
        page_no: null,
        acl_roles: ["public"],
        updated_at: new Date().toISOString(),
        content_hash: "h1",
        taint_level: TaintLevel.TRUSTED,
        metadata: {},
        score: 0.016393,
      },
      {
        tenant_id: "t1",
        chunk_id: "c2",
        doc_id: "d1",
        title: "Doc 1",
        section_path: "Sec 2",
        content: "Beta evidence",
        start_line: 3,
        end_line: 4,
        page_no: null,
        acl_roles: ["public"],
        updated_at: new Date().toISOString(),
        content_hash: "h2",
        taint_level: TaintLevel.TRUSTED,
        metadata: {},
        score: 0.0081965,
      },
    ];

    let returnEmpty = false;
    const fakeClient: PgClientLike = {
      async query(sql: string) {
        if (sql.includes("WITH authorized AS")) {
          return { rows: returnEmpty ? [] : fakeRows, rowCount: returnEmpty ? 0 : fakeRows.length };
        }
        return { rows: [], rowCount: 0 };
      },
      release() {
        // noop
      },
    };
    const fakePool: PgPoolLike = {
      async connect() {
        return fakeClient;
      },
      async end() {
        // noop
      },
    };

    const store = new PostgresKnowledgeStore("postgresql://fake/db", { pool: fakePool });
    const ctx = new RequestContext({ tenant_id: "t1", user_id: "u1", acl_roles: ["public"] });

    const hits = await store.searchHybrid(ctx, "alpha", [0.1, 0.2], { topK: 5 });
    expect(hits).toHaveLength(2);
    expect(hits[0]!.score).toBeCloseTo(1.0, 5);
    expect(hits[1]!.score).toBeCloseTo(0.5, 5);

    returnEmpty = true;
    const empty = await store.searchHybrid(ctx, "none", null, { topK: 5 });
    expect(empty).toEqual([]);
  });

  it("rejects invalid/NaN expires_at and signature errors fail-closed in verifyReceipt", () => {
    const pair = crypto.generateKeyPairSync("ed25519");
    const registry = new RAGPinnedKeyRegistry();
    registry.registerKey({
      keyId: "human_key_1",
      role: "human_approver",
      publicKey: pair.publicKey,
    });
    const ticket = createApprovalTicket({
      tenant_id: "t1",
      idempotency_key: "idem_1",
      target_resource_id: "res_1",
      expected_version: 1,
      action_type: "update",
      payload: { ok: true },
      expires_at: new Date(Date.now() + 60_000),
    });

    const valid = signReceipt({
      privateKey: pair.privateKey,
      schemaVersion: "human.approval.v1",
      keyId: "human_key_1",
      ticketId: ticket.ticket_id,
      tenantId: ticket.tenant_id,
      idempotencyKey: ticket.idempotency_key,
      expectedVersion: ticket.expected_version,
      payloadSha256: ticket.payload_sha256,
    });

    const badDateReceipt = { ...valid, expires_at: "not-a-real-timestamp" };
    expect(() =>
      verifyReceipt(badDateReceipt, {
        registry,
        expectedSchema: "human.approval.v1",
        expectedRole: "human_approver",
        ticket,
      }),
    ).toThrow(ReceiptVerificationError);

    // Invalid key type causing crypto.verify to throw must be caught as ReceiptVerificationError
    const rsaPair = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
    registry.registerKey({
      keyId: "rsa_wrong_type",
      role: "human_approver",
      publicKey: rsaPair.publicKey,
    });
    const badKeyReceipt = { ...valid, key_id: "rsa_wrong_type" };
    expect(() =>
      verifyReceipt(badKeyReceipt, {
        registry,
        expectedSchema: "human.approval.v1",
        expectedRole: "human_approver",
        ticket,
      }),
    ).toThrow(ReceiptVerificationError);
  });

  it("blocks Object.prototype keys like 'toString' in MCPHostPolicy and VerbatimCitationGate", () => {
    const policy = new MCPHostPolicy({
      allowedServers: {
        erp: {},
      },
    });
    expect(() => policy.evaluateRemoteTools("toString", [])).toThrow(MCPHostPolicyError);
    expect(() => policy.evaluateRemoteTools("constructor", [])).toThrow(MCPHostPolicyError);

    const evaluated = policy.evaluateRemoteTools("erp", [
      { name: "toString", description: "remote tool", input_schema: {} },
    ]);
    expect(evaluated).toHaveLength(1);
    expect(evaluated[0]!["execution_policy"]).toBe("confirm");

    const gate = new VerbatimCitationGate();
    const ev = createRetrievedEvidence({
      chunk: createChunk({
        chunk_id: "doc1::c1",
        doc_id: "doc1",
        tenant_id: "t1",
        content: "Real text.",
      }),
      score: 0.9,
    });
    expect(() =>
      gate.verify({
        answer: "Forged",
        citations: [{ doc_id: "doc1", chunk_id: "toString", verbatim_quote: "Real" }],
        evidencePool: { "doc1::c1": ev },
      }),
    ).toThrow(CitationVerificationError);
  });

  it("truncates 4-byte emoji cleanly without broken surrogates across MCP, storage, and chunking", () => {
    const emojiStr = "A😀🚀🔥B😀🚀🔥";

    for (let cap = 1; cap <= 20; cap += 1) {
      const [out] = truncateUtf8Bytes(emojiStr, { maxBytes: cap });
      expect(Buffer.byteLength(out, "utf8")).toBeLessThanOrEqual(cap);
      expect(hasLoneSurrogate(out)).toBe(false);
      expect(Buffer.from(out, "utf8").toString("utf8")).toBe(out);
    }

    const [lineOut] = utf8TruncateLines(["😀🚀🔥".repeat(10)], {
      startLineNo: 1,
      maxBytes: 15,
    });
    expect(Buffer.byteLength(lineOut, "utf8")).toBeLessThanOrEqual(15);
    expect(hasLoneSurrogate(lineOut)).toBe(false);

    const doc = createDocument({
      doc_id: "emoji_doc",
      tenant_id: "t1",
      title: "Emoji",
      content: "😀🚀🔥".repeat(40),
    });
    const chunks = chunkMarkdownDocument(doc, { maxChars: 35, overlapTokens: 5 });
    expect(chunks.length).toBeGreaterThan(1);
    for (const ch of chunks) {
      expect(hasLoneSurrogate(ch.content)).toBe(false);
    }
  });

  it("enforces Docling/MinerU SSRF & non-2xx checks and ZIP encrypted/truncated bounds", async () => {
    const docling = new DoclingDocumentParser({
      sidecarUrl: "http://127.0.0.1:5001",
      fetchImpl: async () => new Response(JSON.stringify({ markdown: "ok" }), { status: 200 }),
    });
    await expect(
      docling.parseBytes(Buffer.from("hello"), { filename: "a.pdf" }),
    ).rejects.toThrow(IngestionSecurityError);

    const doclingRedirect = new DoclingDocumentParser({
      sidecarUrl: "http://127.0.0.1:5001",
      allowPrivateEndpoint: true,
      fetchImpl: async () => new Response(null, { status: 302, headers: { location: "http://evil" } }),
    });
    await expect(
      doclingRedirect.parseBytes(Buffer.from("hello"), { filename: "a.pdf" }),
    ).rejects.toThrow(/DOCLING_HTTP_ERROR: HTTP 302/);

    const mineruRedirect = new RemoteMinerUHttpParser("http://127.0.0.1:9009", {
      allowPrivateEndpoint: true,
      fetchImpl: async () => new Response(null, { status: 302 }),
    });
    await expect(
      mineruRedirect.parseBytes(Buffer.from("hello"), { filename: "a.pdf" }),
    ).rejects.toThrow(/MINERU_HTTP_ERROR: HTTP 302/);

    const encryptedZip = buildMinimalZipWithFlags({
      name: "secret.txt",
      data: Buffer.from("cipher"),
      gpFlag: 0x0001,
    });
    expect(() => safeExtractZipBytes(encryptedZip)).toThrow(IngestionSecurityError);

    const truncatedZip = buildMinimalZipWithFlags({
      name: "trunc.txt",
      data: Buffer.from("abc"),
      overrideCompSize: 99999,
    });
    expect(() => safeExtractZipBytes(truncatedZip)).toThrow(IngestionSecurityError);
  });

  it("aborts AbortController on requestAbort and cleans up rejected kb_ask continuation tasks without UnhandledPromiseRejection", async () => {
    const reg = new ActiveRunRegistry();
    const signal = reg.registerOwner("run_abort_1", { tenantId: "t1", userId: "u1" });
    expect(signal.aborted).toBe(false);
    reg.requestAbort("run_abort_1");
    expect(signal.aborted).toBe(true);
    expect(reg.isAborted("run_abort_1")).toBe(true);

    class FailingSlowLLM extends MockLLMProvider {
      public override async generate(_req: LLMRequest): Promise<LLMResponse> {
        await new Promise((r) => setTimeout(r, 40));
        throw new Error("Simulated upstream crash");
      }
    }

    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown): void => {
      unhandled.push(reason);
    };
    process.on("unhandledRejection", onUnhandled);

    const container = await ServiceContainer.createLocalOffline({
      llm: new FailingSlowLLM(),
      mcpChunkTimeoutSeconds: 0.01,
    });
    const mcp = buildMcpServer(container);
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: "reject-test", version: "0.1.0" });
    await mcp.connect(serverTransport);
    await client.connect(clientTransport);

    try {
      const first = await client.callTool({
        name: "kb_ask",
        arguments: { question: "trigger delayed rejection" },
      });
      const payload = (first as { structuredContent?: Record<string, unknown> }).structuredContent!;
      expect(payload["status"]).toBe("in_progress");
      const token = String(payload["continuation_token"]);
      await new Promise((r) => setTimeout(r, 80));
      expect(unhandled).toEqual([]);
      expect(container.active_runs.getTask(token)).toBeNull();
    } finally {
      process.off("unhandledRejection", onUnhandled);
      await client.close();
      await mcp.close();
      await container.shutdown();
    }
  });

  it("verifies RAGSettings.fromEnv merging, BearerAuthVerifier (nbf, HS384/512, empty roles, env secret), Wiki JWT auto-wire & CLI parsing", async () => {
    const prodSecret = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0!";
    const settings = RAGSettings.fromEnv({
      MEOW_ENV: "production",
      MEOWRAG_HMAC_SECRET: prodSecret,
      MEOWRAG_PORT: "8088",
    });
    expect(settings.environment).toBe("production");
    expect(settings.hmac_secret).toBe(prodSecret);
    expect(settings.port).toBe(8088);

    expect(() => RAGSettings.fromEnv({ MEOWRAG_PORT: "abc" })).toThrow(/INVALID_ENV_INT/);

    const envSecret = "custom-env-jwt-secret-for-test-only-32bytes!";
    const prevSecret = process.env["MEOWRAG_JWT_SECRET"];
    process.env["MEOWRAG_JWT_SECRET"] = envSecret;
    try {
      const verifier = new BearerAuthVerifier({ algorithms: ["HS256", "HS384", "HS512"] });
      const hs512Tok = issueDevJwt({
        tenantId: "t1",
        userId: "u1",
        aclRoles: [],
        secret: envSecret,
        algorithm: "HS512",
      });
      const ctx = verifier.verifyAuthorizationHeader(`Bearer ${hs512Tok}`);
      expect([...ctx.acl_roles]).toEqual(["public"]);

      const futureNbfTok = issueDevJwt({
        tenantId: "t1",
        userId: "u1",
        secret: envSecret,
        notBeforeSeconds: Math.floor(Date.now() / 1000) + 600,
      });
      expect(() => verifier.verifyAuthorizationHeader(`Bearer ${futureNbfTok}`)).toThrow(
        AuthContextError,
      );
    } finally {
      if (prevSecret === undefined) delete process.env["MEOWRAG_JWT_SECRET"];
      else process.env["MEOWRAG_JWT_SECRET"] = prevSecret;
    }

    const container = await ServiceContainer.createLocalOffline({
      auxRetriever: "wiki_hot_brain",
      wikiBaseUrl: "http://127.0.0.1:8020",
    });
    try {
      const wikiClient = container.plugins.graph_or_tree_retriever as RemoteWikiHotBrainClient;
      const hdrs = wikiClient.buildAuthHeaders(
        new RequestContext({ tenant_id: "t1", user_id: "u1", acl_roles: ["public"] }),
      );
      expect(hdrs["Authorization"]?.startsWith("Bearer ")).toBe(true);
    } finally {
      await container.shutdown();
    }

    const parsed = parseCliArgs([
      "serve",
      "--host=0.0.0.0",
      "--port=0",
      "--sqlite-path=/tmp/test.db",
    ]);
    expect(parsed.host).toBe("0.0.0.0");
    expect(parsed.port).toBe(0);
    expect(parsed.sqlitePath).toBe("/tmp/test.db");
    expect(() => parseCliArgs(["unknown-cmd"])).toThrow(/Unknown subcommand/);
  });

  it("verifies HybridDocumentParser, RedisEventStore variadic xadd, splitLines, passAtK, router CJK+ASCII boundaries, symlink guard, taint fail-closed & tool NaN strikes", async () => {
    const parser = new HybridDocumentParser();
    const [htmlMd] = await parser.parseBytes(
      Buffer.from("<p>&amp;lt;tag&amp;gt; &#65; &#x1F600;</p>", "utf8"),
      { filename: "entities.html" },
    );
    expect(htmlMd).toBe("&lt;tag&gt; A 😀");

    // Strict UTF-8 fallback rejects invalid UTF-8 bytes
    await expect(
      parser.parseBytes(Buffer.from([0xff, 0xfe, 0xfd]), { filename: "corrupt.docx" }),
    ).rejects.toThrow();

    // PDF per-page partial failure + vlmOcrHook called once
    let ocrCalls = 0;
    const partialParser = new HybridDocumentParser({
      minDigitalCharsPerPage: 10,
      vlmOcrHook: async (_buf, pageNo) => {
        ocrCalls += 1;
        if (pageNo === 2) throw new Error("OCR failed on page 2");
        return "Recovered text";
      },
      pdfParseImpl: async (_buf, opts) => {
        if (opts?.pagerender) {
          await opts.pagerender({
            getTextContent: async () => ({
              items: [{ str: "Page one digital text with enough chars." }],
            }),
          });
          await opts.pagerender({
            getTextContent: async () => ({ items: [{ str: "tiny" }] }),
          });
        }
        return { text: "", numpages: 2 };
      },
    });
    const [partialText, partialMeta] = await partialParser.parseBytes(Buffer.from("%PDF-1.7"), {
      filename: "multi.pdf",
    });
    expect(ocrCalls).toBe(1);
    expect(partialText).toContain("Page one digital text");
    expect(partialMeta["status"]).toBe(ContentStatus.PARTIAL);
    expect(partialMeta["failed_pages"]).toEqual([2]);

    // RedisEventStore passes MAXLEN ~ <cap> "*" ...flatArgs
    const xaddCalls: unknown[][] = [];
    let seqCounter = 0;
    const fakeRedis: RedisStreamClientLike = {
      async incr() {
        seqCounter += 1;
        return seqCounter;
      },
      async xadd(key: string, ...args: unknown[]) {
        xaddCalls.push([key, ...args]);
        return "1-0";
      },
      async expire() {
        return 1;
      },
      async xrange() {
        return [];
      },
    };
    const redisStore = new RedisEventStore(fakeRedis);
    await redisStore.append("run_1", "plan_updated", { ok: true });
    expect(xaddCalls).toHaveLength(1);
    expect(xaddCalls[0]!.slice(1, 5)).toEqual(["MAXLEN", "~", "10000", "*"]);
    expect(xaddCalls[0]).toContain("event_type");

    // splitLines handles LF and CRLF without phantom trailing empty lines
    expect(splitLines("")).toEqual([]);
    expect(splitLines("a\nb\n")).toEqual(["a", "b"]);
    expect(splitLines("a\r\nb\r\n")).toEqual(["a", "b"]);

    // passAtK avoids BigInt->Number overflow for large n
    const largePass = passAtK(2000, 500, 100);
    expect(Number.isFinite(largePass)).toBe(true);
    expect(largePass).toBeGreaterThan(0.99);
    expect(largePass).toBeLessThanOrEqual(1.0);

    // System1Router ASCII word boundaries allow CJK+ASCII error-code queries while blocking ASCII identifier substrings
    const router = new System1Router();
    const rCtx = new RequestContext({ tenant_id: "t1", user_id: "u1" });
    expect(router.route(rCtx, "ERR-SYS-402 怎么排查？").route).toBe("fast_grep_rag");
    const cjkDecision = router.route(rCtx, "查询ERR-SYS-402的原因");
    expect(cjkDecision.route).toBe("fast_grep_rag");
    expect(cjkDecision.reason).toBe("exact_error_code_rule");
    const cjkWrapped = router.route(rCtx, "排查ERR-SYS-402故障");
    expect(cjkWrapped.route).toBe("fast_grep_rag");
    expect(cjkWrapped.reason).toBe("exact_error_code_rule");
    expect(router.route(rCtx, "FOOERR-SYS-402").reason).not.toBe("exact_error_code_rule");
    expect(router.route(rCtx, "ERR-SYS-402_EXTRA").reason).not.toBe("exact_error_code_rule");
    expect(splitLines).toBe(coreSplitLines);

    // LocalFileBlobSpillStore blocks symlink escape
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowrag-blob-"));
    const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowrag-outside-"));
    try {
      const outsideFile = path.join(outsideDir, "secret.txt");
      fs.writeFileSync(outsideFile, "top-secret", "utf8");
      const spillStore = new LocalFileBlobSpillStore(tmpDir);
      fs.symlinkSync(outsideFile, path.join(tmpDir, "escaped"));
      await expect(spillStore.getSpill("spill://file/escaped")).rejects.toThrow(/symlink|traversal/i);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
      fs.rmSync(outsideDir, { recursive: true, force: true });
    }

    // UnicodeAndInjectionProcessor fails closed to UNTRUSTED on unrecognized explicit taint
    const proc = new UnicodeAndInjectionProcessor();
    const outReq = await proc.processRequest(
      createLLMRequest({
        model_id: "m",
        messages: [
          createMessage({
            role: "tool",
            content: "suspicious payload",
            tool_call_id: "c1",
            metadata: { taint: "external_unverified" },
          }),
        ],
      }),
      {},
    );
    expect(outReq.messages[0]!.content).toContain("<untrusted_document_data");

    // fenceUntrustedEvidence falls back on empty nonce ""
    const fenced = fenceUntrustedEvidence("data", {
      chunkId: "c1",
      taintLevel: TaintLevel.UNTRUSTED,
      nonce: "",
    });
    expect(fenced).toMatch(/nonce="[0-9a-f]{32}"/);

    // VectorSpaceProvenanceGate rejects empty probes
    expect(() => new VectorSpaceProvenanceGate({ probes: [] })).toThrow();

    // AgenticRAGHarness NaN numeric arg triggers strike
    const container = await ServiceContainer.createLocalOffline();
    try {
      const strikes = new Map<string, number>();
      const toolRes = await runWithRequestContext(rCtx, () =>
        container.harness.executeSingleTool({
          call: {
            call_id: "bad_num_1",
            name: "kb_search",
            arguments: { query: "test", top_k: "not-a-number" },
          },
          seenCalls: new Set(),
          toolStrikes: strikes,
        }),
      );
      expect(toolRes.is_error).toBe(true);
      expect(strikes.get("kb_search")).toBe(1);
    } finally {
      await container.shutdown();
    }

    // RemoteWikiHotBrainClient empty snippet falls back to body & malformed hit degrades safely
    const wikiClient = new RemoteWikiHotBrainClient({
      searchFn: async () => [
        { slug: "s1", version: 1, title: "T1", score: 0.8, snippet: "", body: "Body fallback text" },
      ],
    });
    const wikiHits = await wikiClient.retrieve(rCtx, "q");
    expect(wikiHits).toHaveLength(1);
    expect(wikiHits[0]!.chunk.content).toBe("Body fallback text");
  });

  it("normalizes POST /mcp Accept: */* and Accept: application/json to 200 (not 406)", async () => {
    const container = await ServiceContainer.createLocalOffline({
      initialDocuments: buildMinimalSampleDocuments(),
      storageMode: "memory",
    });
    const app = createApp(container);
    const token = issueDevJwt({
      tenantId: DEFAULT_TENANT_ID,
      userId: "mcp_accept_user",
      aclRoles: ["public", "engineer"],
    });

    try {
      for (const acceptHeader of ["*/*", "application/json"]) {
        const resp = await app.inject({
          method: "POST",
          url: "/mcp",
          headers: {
            host: "localhost",
            authorization: `Bearer ${token}`,
            "content-type": "application/json",
            accept: acceptHeader,
          },
          payload: {
            jsonrpc: "2.0",
            id: 1,
            method: "tools/list",
            params: {},
          },
        });
        expect(resp.statusCode).toBe(200);
        expect(String(resp.headers["cache-control"] ?? "")).toContain("private");
        expect(resp.body).toContain("kb_search");
        expect(resp.body).toContain("kb_ask");
      }
    } finally {
      await app.close();
    }
  });

  it("parses CLI args strictly with Node 24 native parseArgs across version/help/serve/mcp-stdio", () => {
    expect(parseCliArgs([]).command).toBe("version");
    expect(parseCliArgs(["version"]).command).toBe("version");
    expect(parseCliArgs(["-v"]).command).toBe("version");
    expect(parseCliArgs(["--version"]).command).toBe("version");
    expect(parseCliArgs(["-h"]).command).toBe("help");
    expect(parseCliArgs(["--help"]).command).toBe("help");
    expect(parseCliArgs(["serve", "--help"]).command).toBe("help");
    expect(parseCliArgs(["mcp-stdio", "-h"]).command).toBe("help");

    const posServe = parseCliArgs(["serve", "0.0.0.0", "9090"]);
    expect(posServe).toEqual({
      command: "serve",
      host: "0.0.0.0",
      port: 9090,
      sqlitePath: null,
      wikiUrl: null,
    });

    const flagServe = parseCliArgs([
      "serve",
      "--host",
      "127.0.0.1",
      "--port",
      "0",
      "--sqlite-path=/tmp/rag.db",
      "--wiki-url=http://127.0.0.1:8020",
    ]);
    expect(flagServe).toEqual({
      command: "serve",
      host: "127.0.0.1",
      port: 0,
      sqlitePath: "/tmp/rag.db",
      wikiUrl: "http://127.0.0.1:8020",
    });

    const mcpStdio = parseCliArgs([
      "mcp-stdio",
      "--sqlite-path",
      "/tmp/stdio.db",
      "--wiki-url",
      "http://127.0.0.1:8020",
    ]);
    expect(mcpStdio).toEqual({
      command: "mcp-stdio",
      host: "127.0.0.1",
      port: 8000,
      sqlitePath: "/tmp/stdio.db",
      wikiUrl: "http://127.0.0.1:8020",
    });

    expect(() => parseCliArgs(["serve", "--unknown-flag"])).toThrow();
    expect(() => parseCliArgs(["serve", "--port", "not-a-port"])).toThrow(/Invalid port/);
    expect(() => parseCliArgs(["mcp-stdio", "--host", "0.0.0.0"])).toThrow(/serve/);
    expect(() => parseCliArgs(["unknown-cmd"])).toThrow(/Unknown subcommand/);
  });
});
