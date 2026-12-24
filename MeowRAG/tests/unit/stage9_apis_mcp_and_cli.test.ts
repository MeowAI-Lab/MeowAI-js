/**
 * Stage 9 (Phase 9A-9C) offline unit & HTTP security tests:
 * - Phase 9A: Pure retrieval (/v1/retrieval, /retrieval), document exploration (/v1/documents/:id,
 *   /outline, /content, /grep), and tabular/FAQ ingestion (/v1/tabular/ingest) with tenant/ACL isolation.
 * - Phase 9B: Atomic RAG capability APIs (/v1/parse, /v1/chunk, /v1/rerank, /v1/verify, /v1/sql/query,
 *   /v1/graph/global-search), enableAtomicApis toggle, and conditional MCP tools (kb_sql_query, kb_graph_global).
 * - Phase 9C: CLI subcommands (ingest, query --search-only, doctor, eval, export-training) and flags.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { describe, expect, it } from "vitest";

import { parseCliArgs, runCli } from "../../src/cli.js";
import { createDocument } from "../../src/domain/models.js";
import { FeedbackStore } from "../../src/observability/flywheel.js";
import { createApp } from "../../src/transports/app.js";
import { BearerAuthVerifier, issueDevJwt } from "../../src/transports/auth.js";
import { ServiceContainer } from "../../src/transports/container.js";

const TEST_SECRET = "stage9-test-jwt-secret-minimum-32-bytes!!";

function authHeader(opts: { tenantId?: string; userId?: string; roles?: string[] } = {}): Record<string, string> {
  const tok = issueDevJwt({
    tenantId: opts.tenantId ?? "tenant_a",
    userId: opts.userId ?? "u1",
    aclRoles: opts.roles ?? ["public"],
    secret: TEST_SECRET,
  });
  return { authorization: `Bearer ${tok}` };
}

function buildMultipart(
  fields: Array<{ name: string; value: string | Buffer; filename?: string; contentType?: string }>,
): { contentType: string; body: Buffer } {
  const boundary = "----MeowStage9Boundary7MA4YWxkTrZu0gW";
  const parts: Buffer[] = [];
  for (const f of fields) {
    parts.push(Buffer.from(`--${boundary}\r\n`, "utf8"));
    if (f.filename) {
      parts.push(
        Buffer.from(
          `Content-Disposition: form-data; name="${f.name}"; filename="${f.filename}"\r\n` +
            `Content-Type: ${f.contentType ?? "application/octet-stream"}\r\n\r\n`,
          "utf8",
        ),
      );
      parts.push(Buffer.isBuffer(f.value) ? f.value : Buffer.from(f.value, "utf8"));
    } else {
      parts.push(Buffer.from(`Content-Disposition: form-data; name="${f.name}"\r\n\r\n`, "utf8"));
      parts.push(Buffer.isBuffer(f.value) ? f.value : Buffer.from(f.value, "utf8"));
    }
    parts.push(Buffer.from("\r\n", "utf8"));
  }
  parts.push(Buffer.from(`--${boundary}--\r\n`, "utf8"));
  return {
    contentType: `multipart/form-data; boundary=${boundary}`,
    body: Buffer.concat(parts),
  };
}

describe("Stage 9 (Phase 9A-9C): Cross-Process REST APIs, Conditional MCP & CLI", () => {
  it("Phase 9A: Pure retrieval, External Knowledge /retrieval, doc exploration & tabular ingest with tenant/ACL isolation", async () => {
    const docs = [
      createDocument({
        doc_id: "doc_ops",
        tenant_id: "tenant_a",
        title: "Operations Handbook",
        category: "ops",
        content:
          "# Operations Handbook\n\n" +
          "## Fault Codes\n" +
          "ERR-SYS-402 表示总线欠压告警，请立即检查 24V 供电模块并联系值班电话 13812345678。\n\n" +
          "## Maintenance\n" +
          "每季度执行一次控制器固件巡检。\n",
        acl_roles: ["public"],
      }),
      createDocument({
        doc_id: "doc_secret",
        tenant_id: "tenant_a",
        title: "Restricted Spec",
        category: "ops",
        content: "# Restricted\n内部机密口令 SECRET-999。\n",
        acl_roles: ["admin"],
      }),
      createDocument({
        doc_id: "doc_other_tenant",
        tenant_id: "tenant_b",
        title: "Other Tenant",
        category: "ops",
        content: "# Other\nERR-SYS-402 另一租户专属内容。\n",
        acl_roles: ["public"],
      }),
    ];
    const container = await ServiceContainer.createLocalOffline({ initialDocuments: docs });
    const app = createApp(container, { authVerifier: new BearerAuthVerifier({ secret: TEST_SECRET }) });

    const pubH = authHeader({ tenantId: "tenant_a", userId: "guest", roles: ["public"] });
    const writerH = authHeader({ tenantId: "tenant_a", userId: "ed1", roles: ["writer", "public"] });
    const adminH = authHeader({ tenantId: "tenant_a", userId: "adm1", roles: ["admin", "public"] });

    // Unauthenticated rejected fail-closed
    const rUnauth = await app.inject({
      method: "POST",
      url: "/v1/retrieval",
      payload: { query: "ERR-SYS-402" },
    });
    expect(rUnauth.statusCode).toBe(401);

    // 1. Pure retrieval (/v1/retrieval)
    const rRet = await app.inject({
      method: "POST",
      url: "/v1/retrieval",
      headers: pubH,
      payload: { query: "ERR-SYS-402 欠压", top_k: 5, include_ledger: true },
    });
    expect(rRet.statusCode).toBe(200);
    const body = rRet.json() as {
      count: number;
      items: Array<{ doc_id: string; content: string }>;
      retrieval_ledger?: Record<string, unknown>;
    };
    expect(body.count).toBeGreaterThanOrEqual(1);
    expect(body.items[0]?.doc_id).toBe("doc_ops");
    expect(body.items[0]?.content).not.toContain("13812345678");
    expect(body.items.every((i) => i.doc_id !== "doc_secret" && i.doc_id !== "doc_other_tenant")).toBe(true);
    expect(body.retrieval_ledger).toBeDefined();

    // 2. Standard External Knowledge API (/retrieval)
    const rExt = await app.inject({
      method: "POST",
      url: "/retrieval",
      headers: pubH,
      payload: {
        knowledge_id: "ops",
        query: "ERR-SYS-402",
        retrieval_setting: { top_k: 3, score_threshold: 0.0 },
      },
    });
    expect(rExt.statusCode).toBe(200);
    const recs = (rExt.json() as { records: Array<{ metadata: { doc_id: string } }> }).records;
    expect(recs.length).toBeGreaterThanOrEqual(1);
    expect(recs[0]?.metadata.doc_id).toBe("doc_ops");

    // 3. Document exploration endpoints
    expect((await app.inject({ method: "GET", url: "/v1/documents/doc_secret", headers: pubH })).statusCode).toBe(404);
    expect((await app.inject({ method: "GET", url: "/v1/documents/doc_other_tenant", headers: pubH })).statusCode).toBe(404);

    const rDoc = await app.inject({ method: "GET", url: "/v1/documents/doc_ops", headers: pubH });
    expect(rDoc.statusCode).toBe(200);
    expect((rDoc.json() as { preview: string }).preview).not.toContain("13812345678");

    const rOut = await app.inject({ method: "GET", url: "/v1/documents/doc_ops/outline", headers: pubH });
    expect(rOut.statusCode).toBe(200);
    const headings = (rOut.json() as { headings: Array<{ heading: string }> }).headings.map((h) => h.heading);
    expect(headings).toContain("Fault Codes");
    expect(headings).toContain("Maintenance");

    const rCnt = await app.inject({
      method: "GET",
      url: "/v1/documents/doc_ops/content?start_line=1&end_line=6",
      headers: pubH,
    });
    expect(rCnt.statusCode).toBe(200);
    const cntText = (rCnt.json() as { content: string }).content;
    expect(cntText).toContain("ERR-SYS-402");
    expect(cntText).not.toContain("13812345678");

    const rGrep = await app.inject({
      method: "POST",
      url: "/v1/documents/grep",
      headers: pubH,
      payload: { pattern: "ERR-SYS-402", limit: 10 },
    });
    expect(rGrep.statusCode).toBe(200);
    expect((rGrep.json() as { count: number }).count).toBe(1);

    // 4. Tabular / FAQ ingest (/v1/tabular/ingest)
    const rFaq = await app.inject({
      method: "POST",
      url: "/v1/tabular/ingest",
      headers: writerH,
      payload: {
        doc_id: "faq_ctrl",
        title: "Controller FAQ",
        mode: "faq",
        csv_text: "question,answer,region\n如何重置控制器？,长按面板 RESET 键 5 秒完成重启。,华东\n",
        acl_roles: ["public"],
      },
    });
    expect(rFaq.statusCode).toBe(202);
    expect((rFaq.json() as { faq_cached_count: number }).faq_cached_count).toBe(1);

    // Non-admin blocked from registering SQL catalog table (403)
    const rSqlDenied = await app.inject({
      method: "POST",
      url: "/v1/tabular/ingest",
      headers: writerH,
      payload: {
        doc_id: "cat_parts",
        title: "Parts Catalog",
        mode: "catalog",
        rows: [{ sku: "SKU-900", price: 120.5 }],
        sql_table_name: "parts_catalog",
      },
    });
    expect(rSqlDenied.statusCode).toBe(403);

    // Admin registers SQL catalog table & tenant isolation enforced
    const rCat = await app.inject({
      method: "POST",
      url: "/v1/tabular/ingest",
      headers: adminH,
      payload: {
        doc_id: "cat_parts",
        title: "Parts Catalog",
        mode: "catalog",
        rows: [{ sku: "SKU-900", price: 120.5 }],
        sql_table_name: "parts_catalog",
      },
    });
    expect(rCat.statusCode).toBe(202);
    expect((rCat.json() as { sql_table_registered: boolean }).sql_table_registered).toBe(true);

    const rSqlA = await app.inject({
      method: "POST",
      url: "/v1/sql/query",
      headers: pubH,
      payload: { sql: "SELECT sku, price FROM parts_catalog LIMIT 10" },
    });
    expect(rSqlA.statusCode).toBe(200);
    expect((rSqlA.json() as { rows: unknown[] }).rows).toEqual([{ sku: "SKU-900", price: 120.5 }]);

    const rSqlB = await app.inject({
      method: "POST",
      url: "/v1/sql/query",
      headers: authHeader({ tenantId: "tenant_b", userId: "ub", roles: ["public"] }),
      payload: { sql: "SELECT sku, price FROM parts_catalog LIMIT 10" },
    });
    expect(rSqlB.statusCode).toBe(200);
    expect((rSqlB.json() as { rows: unknown[] }).rows).toEqual([]);

    await app.close();
  });

  it("Phase 9B: Atomic APIs (/v1/parse, /chunk, /rerank, /verify, /sql/query, /graph/global-search), toggle & conditional MCP tools", async () => {
    const docs = [
      createDocument({
        doc_id: "doc_topo",
        tenant_id: "tenant_a",
        title: "Topology",
        category: "ops",
        content: "核心控制器 CTL-02 通过 PROTO-CAN 连接传感器 ERR-SYS-402 与 MOD-A1。",
        acl_roles: ["public"],
      }),
    ];
    const container = await ServiceContainer.createLocalOffline({
      initialDocuments: docs,
      initialSkuRows: [
        {
          tenant_id: "tenant_a",
          sku: "SKU-100",
          name: "Controller Module",
          category: "hardware",
          list_price_cny: 880.0,
          stock_qty: 12,
          warranty_years: 3,
        },
      ],
      auxRetriever: "graph_rag",
    });
    const app = createApp(container, {
      authVerifier: new BearerAuthVerifier({ secret: TEST_SECRET }),
      maxUploadBytes: 1024,
    });
    const h = authHeader({ tenantId: "tenant_a", userId: "u1", roles: ["public"] });

    // 1. /v1/parse (+ 413 oversized guard)
    const mp = buildMultipart([
      {
        name: "file",
        filename: "spec.html",
        contentType: "text/html",
        value: Buffer.from("<html><body><h1>Spec</h1><p>Voltage is 24V.\u200b</p></body></html>", "utf8"),
      },
      { name: "clean", value: "true" },
    ]);
    const rParse = await app.inject({
      method: "POST",
      url: "/v1/parse",
      headers: { ...h, "content-type": mp.contentType },
      payload: mp.body,
    });
    expect(rParse.statusCode).toBe(200);
    const md = (rParse.json() as { markdown: string }).markdown;
    expect(md).toContain("# Spec");
    expect(md).not.toContain("\u200b");

    const mpBig = buildMultipart([
      { name: "file", filename: "big.txt", contentType: "text/plain", value: Buffer.alloc(2048, "A") },
    ]);
    const rBig = await app.inject({
      method: "POST",
      url: "/v1/parse",
      headers: { ...h, "content-type": mpBig.contentType },
      payload: mpBig.body,
    });
    expect(rBig.statusCode).toBe(413);

    // 2. /v1/chunk
    const rChunk = await app.inject({
      method: "POST",
      url: "/v1/chunk",
      headers: h,
      payload: {
        doc_id: "d_chunk",
        title: "Guide",
        content: "# Section A\n第一段说明系统配置。\n\n## Section B\n第二段说明验收标准。",
        strategy: "parent_child",
        max_tokens: 256,
      },
    });
    expect(rChunk.statusCode).toBe(200);
    expect((rChunk.json() as { count: number }).count).toBeGreaterThanOrEqual(1);

    // 3. /v1/rerank
    const rRr = await app.inject({
      method: "POST",
      url: "/v1/rerank",
      headers: h,
      payload: {
        query: "CTL-02 电压异常",
        documents: [
          { id: "c1", content: "行政食堂菜单更新通知。", score: 0.6 },
          { id: "c2", content: "核心控制器 CTL-02 电压异常排查步骤。", score: 0.7 },
        ],
        top_k: 2,
      },
    });
    expect(rRr.statusCode).toBe(200);
    expect((rRr.json() as { count: number }).count).toBe(2);

    // 4. /v1/verify (pass + NLI numeric contradiction fail)
    const rOk = await app.inject({
      method: "POST",
      url: "/v1/verify",
      headers: h,
      payload: {
        question: "CTL-02 欠压阈值是多少？",
        answer: "核心控制器 CTL-02 欠压阈值为 21V。",
        citations: [
          { doc_id: "d1", chunk_id: "d1::c1", verbatim_quote: "核心控制器 CTL-02 欠压阈值为 21V" },
        ],
        evidence: [
          { doc_id: "d1", chunk_id: "d1::c1", content: "核心控制器 CTL-02 欠压阈值为 21V，低于该值触发保护。" },
        ],
        run_nli: true,
        run_self_rag: true,
      },
    });
    expect(rOk.statusCode).toBe(200);
    expect((rOk.json() as { verified: boolean; self_rag: { overall_pass: boolean } }).verified).toBe(true);
    expect((rOk.json() as { self_rag: { overall_pass: boolean } }).self_rag.overall_pass).toBe(true);

    const rBad = await app.inject({
      method: "POST",
      url: "/v1/verify",
      headers: h,
      payload: {
        question: "保修几年？",
        answer: "保修 10 年。",
        citations: [{ doc_id: "d1", chunk_id: "d1::c1", verbatim_quote: "标准质保 3 年" }],
        evidence: [{ doc_id: "d1", chunk_id: "d1::c1", content: "标准质保 3 年。" }],
        run_nli: true,
      },
    });
    expect(rBad.statusCode).toBe(200);
    expect((rBad.json() as { verified: boolean }).verified).toBe(false);

    // 5. /v1/sql/query rejects wildcard (400)
    const rSqlBad = await app.inject({
      method: "POST",
      url: "/v1/sql/query",
      headers: h,
      payload: { sql: "SELECT * FROM sku_catalog LIMIT 5" },
    });
    expect(rSqlBad.statusCode).toBe(400);

    // 6. /v1/graph/global-search
    const rGraph = await app.inject({
      method: "POST",
      url: "/v1/graph/global-search",
      headers: h,
      payload: { query: "CTL-02", top_k: 3 },
    });
    expect(rGraph.statusCode).toBe(200);
    expect((rGraph.json() as { count: number }).count).toBeGreaterThanOrEqual(1);

    // 7. Conditional MCP tools via /mcp tools/list
    const mcpList = await app.inject({
      method: "POST",
      url: "/mcp",
      headers: { ...h, accept: "application/json, text/event-stream" },
      payload: { jsonrpc: "2.0", id: 1, method: "tools/list", params: {} },
    });
    expect(mcpList.statusCode).toBe(200);
    const listedTools = (mcpList.json() as { result: { tools: Array<{ name: string }> } }).result.tools.map(
      (t) => t.name,
    );
    expect(listedTools).toContain("kb_sql_query");
    expect(listedTools).toContain("kb_graph_global");

    // 8. enableAtomicApis=false hides /v1/chunk (404)
    const container2 = await ServiceContainer.createLocalOffline();
    const appOff = createApp(container2, {
      authVerifier: new BearerAuthVerifier({ secret: TEST_SECRET }),
      enableAtomicApis: false,
    });
    const rOff = await appOff.inject({
      method: "POST",
      url: "/v1/chunk",
      headers: h,
      payload: { content: "hello" },
    });
    expect(rOff.statusCode).toBe(404);

    await appOff.close();
    await app.close();
  });

  it("Phase 9C: CLI ingest, query --search-only, doctor, eval, export-training & new flags", async () => {
    const parsedServe = parseCliArgs([
      "serve",
      "--ontology-url",
      "http://127.0.0.1:8050",
      "--aux-retriever",
      "graph_rag",
    ]);
    expect(parsedServe.ontologyUrl).toBe("http://127.0.0.1:8050");
    expect(parsedServe.auxRetriever).toBe("graph_rag");

    const parsedMcp = parseCliArgs([
      "mcp-stdio",
      "--ontology-url",
      "http://127.0.0.1:8050",
      "--aux-retriever",
      "page_index",
    ]);
    expect(parsedMcp.ontologyUrl).toBe("http://127.0.0.1:8050");
    expect(parsedMcp.auxRetriever).toBe("page_index");

    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "meowrag-cli-s9-"));
    try {
      const dbPath = path.join(dir, "cli_kb.db");
      const corpusDir = path.join(dir, "corpus");
      fs.mkdirSync(corpusDir, { recursive: true });
      fs.writeFileSync(
        path.join(corpusDir, "policy.md"),
        "# Warranty Policy\n标准模块提供 3 年质保，故障码 ERR-CLI-77 请先断电重启。\n",
        "utf8",
      );

      const captureRun = async (args: string[]): Promise<{ code: number; stdout: string }> => {
        let out = "";
        const origWrite = process.stdout.write.bind(process.stdout);
        process.stdout.write = ((chunk: string | Uint8Array) => {
          out += typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8");
          return true;
        }) as typeof process.stdout.write;
        try {
          const code = await runCli(args);
          return { code, stdout: out };
        } finally {
          process.stdout.write = origWrite;
        }
      };

      // 1. ingest
      const ing = await captureRun([
        "ingest",
        "--path",
        corpusDir,
        "--sqlite-path",
        dbPath,
        "--category",
        "policy",
      ]);
      expect(ing.code).toBe(0);
      expect((JSON.parse(ing.stdout) as { indexed: number }).indexed).toBe(1);

      // 2. query --search-only
      const qry = await captureRun([
        "query",
        "ERR-CLI-77 质保",
        "--sqlite-path",
        dbPath,
        "--search-only",
        "--top-k",
        "3",
      ]);
      expect(qry.code).toBe(0);
      const qJson = JSON.parse(qry.stdout) as { mode: string; count: number; items: Array<{ content: string }> };
      expect(qJson.mode).toBe("search_only");
      expect(qJson.count).toBeGreaterThanOrEqual(1);
      expect(qJson.items[0]?.content).toContain("ERR-CLI-77");

      // 3. doctor
      const docRes = await captureRun(["doctor", "--sqlite-path", dbPath]);
      expect(docRes.code).toBe(0);
      expect((JSON.parse(docRes.stdout) as { healthy: boolean }).healthy).toBe(true);

      // 4. eval (newly wired in JS CLI!)
      const goldenPath = path.join(dir, "golden.jsonl");
      fs.writeFileSync(
        goldenPath,
        `${JSON.stringify({
          id: "g1",
          question: "故障码 ERR-CLI-77 如何处理？",
          expected_doc_ids: ["policy"],
          expected_keywords: ["ERR-CLI-77"],
        })}\n`,
        "utf8",
      );
      const evalRes = await captureRun(["eval", "--dataset", goldenPath, "--sqlite-path", dbPath]);
      expect(evalRes.code).toBe(0);
      expect((JSON.parse(evalRes.stdout) as { total_cases: number }).total_cases).toBe(1);

      // 5. export-training (search_r1 + raft)
      const fb = new FeedbackStore({ sqlitePath: dbPath });
      fb.recordRunTrace({
        run_id: "run_cli_1",
        tenant_id: "tenant_default",
        user_id: "u1",
        question: "ERR-CLI-77 处理步骤",
        route: "agentic_rag",
        refused: false,
        refusal_reason: null,
        turns_used: 1,
        cost_usd_exact: "0.001",
        ttlt_ms: 50,
        citation_count: 1,
        citation_verified: true,
        cited_tenant_ids: ["tenant_default"],
        retrieval_ledger: {
          plan: { sub_queries: ["ERR-CLI-77"] },
          reranked: [{ doc_id: "policy", chunk_id: "c1", score: 0.9 }],
        },
        created_at: new Date().toISOString(),
      });
      fb.close();

      const sr1Out = path.join(dir, "search_r1.jsonl");
      const exp1 = await captureRun([
        "export-training",
        "--mode",
        "search_r1",
        "--sqlite-path",
        dbPath,
        "--output",
        sr1Out,
      ]);
      expect(exp1.code).toBe(0);
      expect(fs.readFileSync(sr1Out, "utf8")).toContain("<search>ERR-CLI-77</search>");

      const raftIn = path.join(dir, "raft_in.jsonl");
      fs.writeFileSync(
        raftIn,
        `${JSON.stringify({
          sample_id: "r1",
          question: "标准模块质保几年？",
          oracle_doc_id: "policy",
          oracle_passage: "标准模块提供 3 年质保。",
          distractor_passages: ["常规机柜额定输入电压为 220V。"],
          gold_answer: "3 年",
          verbatim_quote: "标准模块提供 3 年质保",
        })}\n`,
        "utf8",
      );
      const raftOut = path.join(dir, "raft_out.jsonl");
      const exp2 = await captureRun([
        "export-training",
        "--mode",
        "raft",
        "--input-jsonl",
        raftIn,
        "--output",
        raftOut,
        "--oracle-prob",
        "1.0",
      ]);
      expect(exp2.code).toBe(0);
      expect(fs.readFileSync(raftOut, "utf8")).toContain("<quote>标准模块提供 3 年质保</quote>");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
