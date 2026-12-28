/**
 * Comprehensive unit & regression tests for:
 * - Wave 4: P1 hardening (RAGSettings.fromEnv, domain models, ingestion security,
 *   embedding timeout/redirect, evals metrics/diagnostics, container shutdown/asyncDispose, app MCP)
 * - Wave 5: Ontology formula/alias/version federation sync (`SchemaFormulaRegistry`, `RemoteOntologyClient`)
 * - Wave 6: CLI (`query -p`, `info`, `search`, `grep`) & ESM subpath lazy-load SDK (zero eager fastify/MCP)
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { OpenAICompatibleConfig } from "@meowai/core";
import { describe, expect, it, vi } from "vitest";

import { parseCliArgs, runCli } from "../../src/cli.js";
import { RAGSettings } from "../../src/config.js";
import { RequestContext } from "../../src/domain/context.js";
import {
  TaintLevel,
  TokenUsage,
  createChunk,
  createDocument,
  createRetrievedEvidence,
  createToolResult,
} from "../../src/domain/models.js";
import { classifyFailureP01P12, diagnoseLowRecallFunnel } from "../../src/evals/diagnostics.js";
import {
  classifyFailureRootCause,
  evaluateKeepRevertRatchet,
  faithfulnessScore,
} from "../../src/evals/metrics.js";
import { OpenAICompatibleRAGEmbedding } from "../../src/gateway/openai-compat.js";
import { loadMcpServer, loadServer } from "../../src/index.js";
import { IngestionSecurityError, stripDocumentMetadata } from "../../src/ingestion/security.js";
import { RemoteOntologyClient } from "../../src/integrations/ontology-client.js";
import { SchemaFormulaRegistry } from "../../src/retrieval/text2sql-rag.js";
import { createApp } from "../../src/server-entry.js";
import { ServiceContainer } from "../../src/transports/container.js";

describe("Wave 4: P1 Hardening", () => {
  it("RAGSettings.fromEnv parses full env surface and rejects NaN & fail-open booleans", () => {
    const cfg = RAGSettings.fromEnv({
      MEOWRAG_PORT: "8123",
      MEOWRAG_EMBEDDING_DIMENSION: "1024",
      MEOWRAG_EMBEDDING_QUERY_INSTRUCTION: "query: ",
      MEOWRAG_EMBEDDING_DOCUMENT_INSTRUCTION: "passage: ",
      MEOWRAG_EMBEDDING_TASK_TYPE_MODE: "gemini_task_type",
      MEOWRAG_STRICT_XML_FENCE_ALL_TOOLS: "true",
      MEOWRAG_ALLOWED_EGRESS_DOMAINS: "docs.example.org,api.example.org",
      MEOWRAG_ENABLE_PRE_LLM_REFUSAL_GATE: "true",
      MEOWRAG_ENABLE_NLI_FAITHFULNESS_GATE: "false",
      MEOWRAG_SYNTHESIS_MODE: "compact",
      MEOWRAG_FAQ_CACHE_THRESHOLD: "0.95",
      MEOWRAG_FAQ_CACHE_TTL_SECONDS: "1200",
      MEOWRAG_CHUNK_STRATEGY: "parent_child",
      MEOWRAG_POST_RETRIEVAL_REFINEMENT: "rse",
      MEOWRAG_ENABLE_ATOMIC_APIS: "false",
      MEOWRAG_ENABLE_TC_RAG_STACK: "true",
      MEOWRAG_SPILL_DIR: "/tmp/rag-spill",
    });

    expect(cfg.port).toBe(8123);
    expect(cfg.embedding_dimension).toBe(1024);
    expect(cfg.embedding_query_instruction).toBe("query: ");
    expect(cfg.embedding_document_instruction).toBe("passage: ");
    expect(cfg.embedding_task_type_mode).toBe("gemini_task_type");
    expect(cfg.strict_xml_fence_all_tools).toBe(true);
    expect(cfg.allowed_egress_domains).toBe("docs.example.org,api.example.org");
    expect(cfg.enable_pre_llm_refusal_gate).toBe(true);
    expect(cfg.enable_nli_faithfulness_gate).toBe(false);
    expect(cfg.synthesis_mode).toBe("compact");
    expect(cfg.faq_cache_threshold).toBe(0.95);
    expect(cfg.faq_cache_ttl_seconds).toBe(1200);
    expect(cfg.chunk_strategy).toBe("parent_child");
    expect(cfg.post_retrieval_refinement).toBe("rse");
    expect(cfg.enable_atomic_apis).toBe(false);
    expect(cfg.enable_tc_rag_stack).toBe(true);
    expect(cfg.spill_dir).toBe("/tmp/rag-spill");

    // Rejects misspelled fail-open booleans
    expect(() =>
      RAGSettings.fromEnv({ MEOWRAG_ENABLE_ATOMIC_APIS: "flase" }),
    ).toThrow();
    // Rejects NaN / non-finite numeric inputs in constructor
    expect(() => new RAGSettings({ chunk_max_tokens: Number.NaN })).toThrow(RangeError);
    expect(() => new RAGSettings({ faq_cache_threshold: Number.POSITIVE_INFINITY })).toThrow(RangeError);
    expect(() => new RAGSettings({ port: 70000 })).toThrow(RangeError);
  });

  it("domain models validate Number.isFinite and default to TaintLevel.UNTRUSTED", () => {
    const doc = createDocument({
      doc_id: "d1",
      tenant_id: "t1",
      title: "Guide",
      content: "Body",
    });
    expect(doc.taint_level).toBe(TaintLevel.UNTRUSTED);

    const chunk = createChunk({
      chunk_id: "c1",
      doc_id: "d1",
      tenant_id: "t1",
      content: "Body",
      start_line: 5,
    });
    expect(chunk.taint_level).toBe(TaintLevel.UNTRUSTED);
    expect(chunk.end_line).toBe(5);

    const toolRes = createToolResult({
      call_id: "tc1",
      name: "kb_search",
      content: "[]",
    });
    expect(toolRes.taint_level).toBe(TaintLevel.UNTRUSTED);

    expect(() => new TokenUsage({ input_tokens: Number.NaN })).toThrow(RangeError);
    expect(() => new TokenUsage({ output_tokens: Number.POSITIVE_INFINITY })).toThrow(RangeError);
    expect(() => createRetrievedEvidence({ chunk, score: Number.NaN })).toThrow(RangeError);
    expect(() =>
      createChunk({
        chunk_id: "c2",
        doc_id: "d1",
        tenant_id: "t1",
        content: "Body",
        start_line: 10,
        end_line: 5,
      }),
    ).toThrow(RangeError);
    expect(() =>
      createDocument({
        doc_id: "d2",
        tenant_id: "t1",
        title: "Bad Version",
        content: "Body",
        version: Number.NaN,
      }),
    ).toThrow(RangeError);
  });

  it("stripDocumentMetadata fails closed on extension-spoofed files without early return", () => {
    expect(() =>
      stripDocumentMetadata(Buffer.from("NOT-A-REAL-PNG"), { filename: "spoofed.png" }),
    ).toThrow(IngestionSecurityError);
    expect(() =>
      stripDocumentMetadata(Buffer.from("NOT-A-REAL-JPG"), { filename: "spoofed.jpg" }),
    ).toThrow(IngestionSecurityError);
    expect(() =>
      stripDocumentMetadata(Buffer.from("PK\x03\x04corrupted"), { filename: "spoofed.docx" }),
    ).toThrow(IngestionSecurityError);
  });

  it("OpenAICompatibleRAGEmbedding extra-field branch uses redirect: manual and timeout signal", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(null, { status: 302, headers: { location: "https://evil.example/steal" } }),
    );
    try {
      const cfg = new OpenAICompatibleConfig({
        baseUrl: "https://api.example.invalid/v1",
        apiKey: "test-key",
        embeddingModel: "text-embedding-test",
        timeoutSeconds: 2,
      });
      const emb = new OpenAICompatibleRAGEmbedding(cfg, {
        dimension: 4,
        taskTypeMode: "gemini_task_type",
      });
      await expect(emb.embed(["hello"], { role: "query" })).rejects.toThrow(/redirect blocked/i);
      expect(fetchSpy).toHaveBeenCalledTimes(1);
      const callInit = fetchSpy.mock.calls[0]?.[1];
      expect(callInit?.redirect).toBe("manual");
      expect(callInit?.signal).toBeInstanceOf(AbortSignal);
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it("evals metrics & diagnostics handle [[doc#chunk|quote]], Number(null), and NaN ratchet", () => {
    const faith = faithfulnessScore(
      "系统超时时间为 30 秒 [[doc_99#chunk_42|系统超时时间为 30 秒]]。",
      ["系统超时时间为 30 秒，超过后触发重试。"],
    );
    expect(faith.score).toBe(1.0);
    expect(faith.unsupported_claims).toEqual([]);

    // Number(null) must not trigger < 0.5 or < 0.7 false positives
    expect(classifyFailureRootCause({ retrieval_recall: null })).toBe("golden_regression_set");

    // Low-recall refusal with faithfulness: 0.0 should fall through to low-recall funnel (P04), not P01
    const diagRefusal = classifyFailureP01P12({
      refused: true,
      faithfulness: 0.0,
      retrieval_ledger: { candidates: [], reranked: [], dropped_summary: { dropped_by_filter: 0 } },
    });
    expect(diagRefusal.code).toBe("P04");

    // NaN dropped_by_filter must not produce contradictory fault code/summary
    const funnelNan = diagnoseLowRecallFunnel({
      retrieval_ledger: {
        candidates: [],
        reranked: [],
        dropped_summary: { dropped_by_filter: Number.NaN },
      },
    });
    expect(funnelNan.fault_code).toBe("P04");

    // Keep/Revert ratchet rejects NaN and zero-baseline cost regressions
    expect(
      evaluateKeepRevertRatchet({
        baselinePassPowK: Number.NaN,
        candidatePassPowK: 0.9,
        baselineCostPerTask: 0.01,
        candidateCostPerTask: 0.005,
      }),
    ).toBe("REVERT");
    expect(
      evaluateKeepRevertRatchet({
        baselinePassPowK: 0.8,
        candidatePassPowK: 0.9,
        baselineCostPerTask: 0,
        candidateCostPerTask: 0.05,
      }),
    ).toBe("REVERT");
  });

  it("ServiceContainer.shutdown isolates per-resource errors, is idempotent, and supports asyncDispose", async () => {
    const container = await ServiceContainer.createLocalOffline({ storageMode: "memory" });
    const signal = container.active_runs.registerOwner("run-shutdown-test", {
      tenantId: "t1",
      userId: "u1",
    });

    // Simulate a failing close on session store while verifying remaining resources still close
    const closeSpy = vi.spyOn(container.sessions, "close").mockImplementation(() => {
      throw new Error("simulated session close failure");
    });
    const memoryCloseSpy = vi.spyOn(container.memory_store, "close");

    await container.shutdown();
    await container.shutdown(); // idempotent second call
    await container[Symbol.asyncDispose]();

    expect(signal.aborted).toBe(true);
    expect(closeSpy).toHaveBeenCalledTimes(1);
    expect(memoryCloseSpy).toHaveBeenCalledTimes(1);
  });

  it("createApp triggers container.startup onReady and serves stateless /mcp without truncating response", async () => {
    const container = await ServiceContainer.createLocalOffline({ storageMode: "memory" });
    const startupSpy = vi.spyOn(container, "startup");
    const app = createApp(container, { requireMcpAuth: false });
    try {
      await app.ready();
      expect(startupSpy).toHaveBeenCalledTimes(1);

      const res = await app.inject({
        method: "POST",
        url: "/mcp",
        headers: {
          host: "127.0.0.1:8000",
          "content-type": "application/json",
          accept: "application/json, text/event-stream",
        },
        payload: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: {
            protocolVersion: "2025-03-26",
            capabilities: {},
            clientInfo: { name: "wave4-test", version: "1.0.0" },
          },
        }),
      });
      expect(res.statusCode).toBe(200);
      expect(res.body.length).toBeGreaterThan(0);
      expect(res.body).toContain("protocolVersion");
    } finally {
      await app.close();
    }
  });
});

describe("Wave 5: Ontology Formula & Version Federation Sync", () => {
  it("SchemaFormulaRegistry.importOntologySchemaHints absorbs formulas, glossary_aliases, and ontology_version", () => {
    const registry = new SchemaFormulaRegistry();
    const summary = registry.importOntologySchemaHints({
      ontology_version: "2026.04.1",
      tables: [
        {
          table_name: "service_metrics",
          description: "Hourly service telemetry metrics",
          columns: { service_id: "TEXT", error_count: "INTEGER", total_requests: "INTEGER" },
        },
      ],
      er_links: [
        {
          source_type: "service",
          target_type: "service_metrics",
          cardinality: "1:N",
          description: "Service owns metrics",
        },
      ],
      formulas: [
        {
          metric_name: "error_rate",
          sql_expression: "SUM(error_count) * 1.0 / NULLIF(SUM(total_requests), 0)",
          description: "Request failure ratio across all endpoints",
          tables_required: ["service_metrics"],
          unit: "ratio",
        },
      ],
      glossary_aliases: {
        err_pct: "error_rate",
        failure_ratio: "error_rate",
      },
    });

    expect(summary.tables_imported).toBe(1);
    expect(summary.relations_imported).toBe(1);
    expect(summary.formulas_imported).toBe(1);
    expect(summary.aliases_imported).toBe(2);
    expect(summary.ontology_version).toBe("2026.04.1");
    expect(registry.getOntologyVersion()).toBe("2026.04.1");
    expect(registry.resolveGlossaryAlias("err_pct")).toBe("error_rate");

    // Query using alias still retrieves canonical formula and required table
    const ctx = registry.retrieveContext("calculate err_pct for last hour");
    expect(ctx.formulas.map((f) => f.metric_name)).toContain("error_rate");
    expect(ctx.tables.map((t) => t.table_name)).toContain("service_metrics");
    const block = registry.renderPromptBlock("calculate err_pct");
    expect(block).toContain("SUM(error_count)");
    expect(block).toContain("[unit=ratio]");
  });

  it("RemoteOntologyClient sends for_llm: true and exposes fetchOntologyVersion()", async () => {
    const ctx = new RequestContext({
      tenant_id: "tenant_default",
      user_id: "u1",
      acl_roles: ["public"],
    });
    const seenCalls: Array<{ endpoint: string; payload: Record<string, unknown> }> = [];
    const client = new RemoteOntologyClient({
      callFn: async (_c, endpoint, payload) => {
        seenCalls.push({ endpoint, payload });
        if (endpoint === "/v1/ontology/search") {
          return { hits: [] };
        }
        if (endpoint === "/v1/ontology/schema-hints") {
          return { ontology_version: "v3.2.0", tables: [], er_links: [], formulas: [] };
        }
        if (endpoint === "/v1/ontology/version") {
          return { ontology_version: "v3.2.1" };
        }
        return {};
      },
    });

    await client.retrieve(ctx, "latency spike", { topK: 3 });
    await client.searchObjects(ctx, "latency spike", { topK: 4 });
    const hints = await client.getSqlSchemaHints(ctx);
    const version = await client.fetchOntologyVersion(ctx);

    expect(seenCalls[0]?.payload["for_llm"]).toBe(true);
    expect(seenCalls[1]?.payload["for_llm"]).toBe(true);
    expect(seenCalls[2]?.payload["for_llm"]).toBe(true);
    expect(hints["ontology_version"]).toBe("v3.2.0");
    expect(version).toBe("v3.2.1");
  });
});

describe("Wave 6: CLI Unified Subcommands & ESM Subpath Lazy-Load SDK", () => {
  it("parses query -p/--prompt, info, search, and grep CLI arguments", () => {
    const qShort = parseCliArgs(["query", "-p", "What is the SLA?"]);
    expect(qShort.command).toBe("query");
    expect(qShort.question).toBe("What is the SLA?");

    const qLong = parseCliArgs(["query", "--prompt", "How to rotate keys?", "--top-k", "3"]);
    expect(qLong.command).toBe("query");
    expect(qLong.question).toBe("How to rotate keys?");
    expect(qLong.topK).toBe(3);

    const infoParsed = parseCliArgs(["info"]);
    expect(infoParsed.command).toBe("info");

    const searchParsed = parseCliArgs(["search", "-p", "retry policy", "--top-k", "4"]);
    expect(searchParsed.command).toBe("search");
    expect(searchParsed.question).toBe("retry policy");
    expect(searchParsed.searchOnly).toBe(true);

    const grepParsed = parseCliArgs(["grep", "ERR-504", "--doc-id", "doc_a,doc_b", "--limit", "10"]);
    expect(grepParsed.command).toBe("grep");
    expect(grepParsed.pattern).toBe("ERR-504");
    expect(grepParsed.docIds).toEqual(["doc_a", "doc_b"]);
    expect(grepParsed.limit).toBe(10);
  });

  it("executes info, search, and grep CLI commands against local SQLite KB", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowrag-wave6-cli-"));
    const dbPath = path.join(tmpDir, "kb.db");
    const docPath = path.join(tmpDir, "runbook.md");
    fs.writeFileSync(
      docPath,
      "# Gateway Runbook\n\nError code ERR-GW-504 indicates upstream timeout after 30s.\n",
      "utf8",
    );

    const chunks: string[] = [];
    const writeSpy = vi.spyOn(process.stdout, "write").mockImplementation(((chunk: string | Uint8Array) => {
      chunks.push(typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8"));
      return true;
    }) as typeof process.stdout.write);

    try {
      // 1. info
      chunks.length = 0;
      const infoCode = await runCli(["info", "--sqlite-path", dbPath]);
      expect(infoCode).toBe(0);
      const infoJson = JSON.parse(chunks.join("")) as Record<string, unknown>;
      expect(infoJson["service"]).toBe("meowrag");
      expect(infoJson["commands"]).toContain("search");
      expect(infoJson["commands"]).toContain("grep");
      expect(infoJson["commands"]).toContain("info");

      // 2. ingest sample doc
      chunks.length = 0;
      const ingestCode = await runCli(["ingest", "--path", docPath, "--sqlite-path", dbPath]);
      expect(ingestCode).toBe(0);

      // 3. search
      chunks.length = 0;
      const searchCode = await runCli(["search", "-p", "ERR-GW-504 timeout", "--sqlite-path", dbPath]);
      expect(searchCode).toBe(0);
      const searchJson = JSON.parse(chunks.join("")) as { count: number; mode: string };
      expect(searchJson.mode).toBe("search_only");
      expect(searchJson.count).toBeGreaterThan(0);

      // 4. grep
      chunks.length = 0;
      const grepCode = await runCli(["grep", "ERR-GW-504", "--sqlite-path", dbPath]);
      expect(grepCode).toBe(0);
      const grepJson = JSON.parse(chunks.join("")) as {
        count: number;
        matches: Array<{ line_text: string }>;
      };
      expect(grepJson.count).toBeGreaterThan(0);
      expect(grepJson.matches[0]?.line_text).toContain("ERR-GW-504");
    } finally {
      writeSpy.mockRestore();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("package.json exports subpaths and index/sdk have zero eager imports of fastify or MCP SDK", async () => {
    const repoRoot = path.resolve(import.meta.dirname, "../..");
    const pkg = JSON.parse(
      fs.readFileSync(path.join(repoRoot, "package.json"), "utf8"),
    ) as { exports: Record<string, unknown> };
    expect(Object.keys(pkg.exports)).toEqual(
      expect.arrayContaining([".", "./sdk", "./server", "./mcp"]),
    );

    // Verify lazy loaders resolve cleanly
    const serverMod = await loadServer();
    expect(typeof serverMod.createApp).toBe("function");
    const mcpMod = await loadMcpServer();
    expect(typeof mcpMod.buildMcpServer).toBe("function");

    // Static source check: src/index.ts and src/sdk.ts must not eagerly import fastify, MCP SDK, or cli
    const indexSrc = fs.readFileSync(path.join(repoRoot, "src/index.ts"), "utf8");
    const sdkSrc = fs.readFileSync(path.join(repoRoot, "src/sdk.ts"), "utf8");
    for (const src of [indexSrc, sdkSrc]) {
      expect(src).not.toMatch(/from\s+["']fastify["']/);
      expect(src).not.toMatch(/from\s+["']@modelcontextprotocol\/sdk/);
      expect(src).not.toMatch(/from\s+["']\.\/cli\.js["']/);
      expect(src).not.toMatch(/from\s+["']\.\/transports\/app\.js["']/);
      expect(src).not.toMatch(/from\s+["']\.\/transports\/mcp\/server\.js["']/);
    }

    // If dist/ exists, verify the compiled ESM dependency graph of dist/index.js & dist/sdk.js
    // does not load fastify or @modelcontextprotocol/sdk at runtime.
    const distIndex = path.join(repoRoot, "dist/index.js");
    const distSdk = path.join(repoRoot, "dist/sdk.js");
    if (fs.existsSync(distIndex) && fs.existsSync(distSdk)) {
      const probe = `
        import { pathToFileURL } from "node:url";
        import fs from "node:fs";
        import path from "node:path";

        const forbidden = ["fastify", "@modelcontextprotocol/sdk"];
        const visited = new Set();
        function walk(filePath) {
          const abs = path.resolve(filePath);
          if (visited.has(abs) || !fs.existsSync(abs)) return;
          visited.add(abs);
          const code = fs.readFileSync(abs, "utf8");
          const staticImportRe = /(?:^|\\n)\\s*(?:import|export)\\s+(?:[\\s\\S]*?\\s+from\\s+)?["']([^"']+)["']/g;
          for (const m of code.matchAll(staticImportRe)) {
            const spec = m[1];
            for (const bad of forbidden) {
              if (spec === bad || spec.startsWith(bad + "/")) {
                throw new Error("FORBIDDEN_STATIC_IMPORT:" + spec + " in " + abs);
              }
            }
            if (spec.startsWith(".")) {
              walk(path.resolve(path.dirname(abs), spec));
            }
          }
        }
        walk(${JSON.stringify(distIndex)});
        walk(${JSON.stringify(distSdk)});
        await import(pathToFileURL(${JSON.stringify(distIndex)}).href);
        await import(pathToFileURL(${JSON.stringify(distSdk)}).href);
        console.log("ZERO_EAGER_OK:" + visited.size);
      `;
      const out = execFileSync(process.execPath, ["--input-type=module", "-e", probe], {
        encoding: "utf8",
      });
      expect(out).toContain("ZERO_EAGER_OK:");
    }
  });
});
