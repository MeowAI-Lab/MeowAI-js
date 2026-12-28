/**
 * Wave 4 (P1, P2, P3, P7): Tests for External Parsers, PG/Settings Factory,
 * Wiki HTTP Bridge, GraphRAG & PageIndex.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { RAGSettings } from "../../src/config.js";
import { RequestContext } from "../../src/domain/context.js";
import { createChunk, createDocument } from "../../src/domain/models.js";
import {
  DoclingDocumentParser,
  RemoteMinerUHttpParser,
  buildDocumentParserFromEnv,
  type ParserFetchLike,
} from "../../src/ingestion/parsers/external-parsers.js";
import { HybridDocumentParser } from "../../src/ingestion/parsers/hybrid-parser.js";
import { RemoteWikiHotBrainClient, type FetchLike } from "../../src/integrations/wiki-client.js";
import { LightweightGraphRAGRetriever } from "../../src/storage/adapters/graph-rag.js";
import { PageIndexTreeRetriever } from "../../src/storage/adapters/page-index.js";
import { ServiceContainer } from "../../src/transports/container.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

describe("Wave 4 KB Plugins (Parsers, PG Schema, Wiki HTTP Bridge, GraphRAG & PageIndex)", () => {
  it("P1: RemoteMinerUHttpParser parses over HTTP and missing DOCX/Docling fails closed", async () => {
    const seen: string[] = [];
    const fakeFetch: ParserFetchLike = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      seen.push(url);
      const headers = new Headers(init?.headers);
      expect(headers.get("authorization")).toBe("Bearer mineru-key");
      return new Response(
        JSON.stringify({
          markdown: "# Parsed Catalog\n\n| Metric | Value |\n| --- | --- |\n| SLA | 99.9% |",
          page_count: 3,
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    };

    const parser = new RemoteMinerUHttpParser("https://mineru.internal:9009", {
      apiKey: "mineru-key",
      allowPrivateEndpoint: true,
      fetchImpl: fakeFetch,
    });
    const [md, meta] = await parser.parseBytes(Buffer.from("%PDF-1.7 mock pdf content"), {
      filename: "spec.pdf",
    });
    expect(seen).toEqual(["https://mineru.internal:9009/file_parse"]);
    expect(md).toContain("| SLA | 99.9% |");
    expect(meta["route"]).toBe("mineru_remote_http");
    expect(meta["page_count"]).toBe(3);

    const hybrid = new HybridDocumentParser();
    let hasMammoth = false;
    try {
      const mammothPkg = "mammoth";
      await import(mammothPkg);
      hasMammoth = true;
    } catch {
      hasMammoth = false;
    }
    if (!hasMammoth) {
      await expect(
        hybrid.parseBytes(Buffer.from("PK\x03\x04fake-docx", "latin1"), {
          filename: "policy.docx",
          stripMetadata: false,
        }),
      ).rejects.toThrow(/DOCX_PARSER_UNAVAILABLE/);
    } else {
      await expect(
        hybrid.parseBytes(Buffer.from("PK\x03\x04fake-docx", "latin1"), {
          filename: "policy.docx",
          stripMetadata: false,
        }),
      ).rejects.toThrow();
    }

    await expect(
      new DoclingDocumentParser({ sidecarUrl: null }).parseBytes(Buffer.from("%PDF-1.4"), {
        filename: "report.pdf",
      }),
    ).rejects.toThrow(/DOCLING_PARSER_UNAVAILABLE/);

    const built = buildDocumentParserFromEnv({
      MEOWRAG_PARSER_MODE: "mineru",
      MEOWRAG_MINERU_URL: "http://127.0.0.1:9009",
    });
    expect(built).toBeInstanceOf(RemoteMinerUHttpParser);
  });

  it("P2: ServiceContainer.createFromSettings wires SQLite + Wiki and PG schema has index_text + RLS", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowrag-p2-"));
    try {
      const dbFile = path.join(tmpDir, "rag_settings.db");
      const cfg = new RAGSettings({
        sqlite_path: dbFile,
        meowwiki_url: "http://meowwiki:8020",
      });
      const container = await ServiceContainer.createFromSettings(cfg);
      try {
        expect(container.plugins.graph_or_tree_retriever).toBeInstanceOf(RemoteWikiHotBrainClient);
      } finally {
        await container.shutdown();
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }

    const schemaSql = fs.readFileSync(
      path.resolve(__dirname, "../../src/storage/postgres/schema.sql"),
      "utf8",
    );
    expect(schemaSql).toContain("index_text");
    expect(schemaSql).toContain("ROW LEVEL SECURITY");
  });

  it("P3: RemoteWikiHotBrainClient mints audience-bound JWT, retrieves hits & promotes file-back over HTTP", async () => {
    const captured: Array<[string, string, Record<string, unknown>]> = [];
    const fakeFetch: FetchLike = async (input, init) => {
      const urlStr = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const pathname = new URL(urlStr).pathname;
      const headers = new Headers(init?.headers);
      const auth = headers.get("authorization") ?? "";
      const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
      captured.push([pathname, auth, body]);

      if (pathname === "/v1/wiki/search") {
        return new Response(
          JSON.stringify({
            hits: [
              {
                slug: "entities/sla-guide",
                version: 2,
                title: "SLA Guide",
                type: "entity",
                score: 0.85,
                snippet: "Target uptime is 99.95%.",
                line_count: 12,
              },
            ],
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (pathname === "/v1/wiki/raw/sessions") {
        return new Response(JSON.stringify({ promoted: true, source_id: "raw_sess_1" }), {
          status: 201,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response("{}", { status: 404 });
    };

    const client = new RemoteWikiHotBrainClient({
      wikiBaseUrl: "http://meowwiki:8020",
      wikiJwtSecret: "meowwiki-dev-only-hmac-secret-change-in-production-32b",
      fetchImpl: fakeFetch,
    });
    const ctx = new RequestContext({
      tenant_id: "tenant_a",
      user_id: "eng_1",
      acl_roles: ["public", "ops"],
    });

    const hits = await client.retrieve(ctx, "SLA uptime", { topK: 4 });
    expect(hits).toHaveLength(1);
    expect(hits[0]!.chunk.metadata["pre_boost_score"]).toBe(0.85);
    expect(captured[0]![0]).toBe("/v1/wiki/search");
    expect(captured[0]![1].startsWith("Bearer ")).toBe(true);

    const res = await client.promoteRagEvidenceToWiki(ctx, {
      title: "Verified SLA Synthesis",
      bodyMarkdown: "Uptime target is 99.95%.",
      sourceRefs: [{ doc_id: "d1" }],
      idempotencyKey: "idem_1",
    });
    expect(res["promoted"]).toBe(true);
    expect(captured[1]![0]).toBe("/v1/wiki/raw/sessions");
  });

  it("P7: GraphRAG builds ACL-isolated community summaries and PageIndex navigates multi-level nested tree", async () => {
    const ctx = new RequestContext({ tenant_id: "t1", user_id: "u1", acl_roles: ["public", "ops"] });
    const secretCtx = new RequestContext({ tenant_id: "t1", user_id: "u2", acl_roles: ["public"] });

    const graph = new LightweightGraphRAGRetriever();
    const doc1 = createDocument({
      doc_id: "d1",
      tenant_id: "t1",
      title: "Gateway Spec",
      content: "# Gateway Spec\nERR-API-503 happens when OAuth2 token refresh times out.",
      acl_roles: ["ops"],
    });
    const ch1 = createChunk({
      chunk_id: "c1",
      doc_id: "d1",
      tenant_id: "t1",
      title: "Gateway Spec",
      section_path: "Gateway Spec › Auth › OAuth2 Timeout",
      content: "ERR-API-503 happens when OAuth2 token refresh times out.",
      acl_roles: ["ops"],
    });
    const ch2 = createChunk({
      chunk_id: "c2",
      doc_id: "d1",
      tenant_id: "t1",
      title: "Gateway Spec",
      section_path: "Gateway Spec › Recovery › Backoff",
      content: "When ERR-API-503 occurs, retry with bounded jitter and check TLS handshake.",
      acl_roles: ["ops"],
    });
    await graph.indexDocument(ctx, doc1, [ch1, ch2]);

    const comms = await graph.globalSearch(ctx, "ERR-API-503 TLS", { topK: 3 });
    expect(comms.length).toBeGreaterThanOrEqual(1);
    expect(comms[0]!.entities).toContain("ERR-API-503");
    expect(await graph.globalSearch(secretCtx, "ERR-API-503 TLS", { topK: 3 })).toEqual([]);

    const selectorCalled: string[] = [];
    const tree = new PageIndexTreeRetriever({
      beamWidth: 2,
      llmBranchSelector: async (query, branches) => {
        selectorCalled.push(query);
        return branches.filter((b) => b["title"]?.includes("Auth")).map((b) => b["node_id"]!);
      },
    });
    await tree.indexDocument(ctx, doc1, [ch1, ch2]);
    const outline = tree.dumpTreeOutline(ctx, "d1");
    expect(outline).not.toBeNull();
    const children = outline!["children"] as Array<{ children: Array<{ title: string }> }>;
    expect(children).toHaveLength(2);
    expect(["OAuth2 Timeout", "Backoff"]).toContain(children[0]!.children[0]!.title);

    const hits = await tree.retrieve(ctx, "OAuth2 token refresh timeout", { topK: 2 });
    expect(selectorCalled).toEqual(["OAuth2 token refresh timeout"]);
    expect(hits.length).toBeGreaterThanOrEqual(1);
    expect(hits[0]!.chunk.chunk_id).toBe("c1");
  });
});
