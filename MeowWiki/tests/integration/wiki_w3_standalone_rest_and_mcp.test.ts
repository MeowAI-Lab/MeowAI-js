/**
 * W3 integration tests: Standalone Zero-RAG Wiki over REST API (/v1/wiki/*) & Standard MCP Server.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { describe, expect, it } from "vitest";

import { createWikiOnlyApp } from "../../src/transports/app.js";
import { issueDevJwt } from "../../src/transports/auth.js";
import { buildStandaloneWikiMcpServer } from "../../src/transports/mcp/wiki-server.js";
import { WikiService } from "../../src/wiki/service.js";
import { parseZipEntries } from "../../src/wiki/skill-exporter.js";
import { DEFAULT_TENANT_ID, buildMinimalSampleDocuments } from "../fixtures.js";

function extractToolJson(res: Record<string, unknown>): Record<string, unknown> {
  if (res["structuredContent"] && typeof res["structuredContent"] === "object") {
    return res["structuredContent"] as Record<string, unknown>;
  }
  const content = res["content"] as Array<{ text?: string }> | undefined;
  return JSON.parse(content?.[0]?.text ?? "{}") as Record<string, unknown>;
}

describe("W3 Standalone REST API, Skill ZIP Export & Standard MCP Server", () => {
  it("runs complete Zero-RAG standalone REST lifecycle, ZIP export, Vault export & Kill Switch", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowwiki-w3rest-"));
    const wiki = await WikiService.createStandalone({
      dbPath: path.join(tmpDir, "w3_rest.db"),
      initialDocuments: buildMinimalSampleDocuments(),
    });
    const app = createWikiOnlyApp(wiki, {
      allowWikiWrite: false,
      vaultExportRoot: tmpDir,
    });

    const engToken = issueDevJwt({
      tenantId: DEFAULT_TENANT_ID,
      userId: "eng_wiki_rest",
      aclRoles: ["public", "engineer", "support"],
    });
    const adminToken = issueDevJwt({
      tenantId: DEFAULT_TENANT_ID,
      userId: "admin_wiki_rest",
      aclRoles: ["public", "engineer", "admin"],
    });
    const headers = { host: "localhost", authorization: `Bearer ${engToken}` };
    const adminHeaders = { host: "localhost", authorization: `Bearer ${adminToken}` };

    try {
      // 1. Health reports pure wiki-only mode & RAG `/v1/query` is NOT mounted
      const hz = await app.inject({ method: "GET", url: "/healthz", headers: { host: "localhost" } });
      expect(hz.statusCode).toBe(200);
      expect(hz.json()["mode"]).toBe("wiki-only");

      const rag404 = await app.inject({
        method: "POST",
        url: "/v1/query",
        headers,
        payload: { question: "x" },
      });
      expect(rag404.statusCode).toBe(404);

      // 2. Upload brand-new raw source directly & auto-compile
      const up = await app.inject({
        method: "POST",
        url: "/v1/wiki/sources",
        headers,
        payload: {
          source_id: "src_emergency_backup_2026",
          title: "商业综合体应急疏散系统规范",
          category: "compliance",
          acl_roles: ["public", "engineer"],
          content:
            "# 应急疏散系统\nEMG-10W 应急备电模块持续供电 >= 90 分钟，切换时间 <= 0.25 秒。\n",
          auto_compile: true,
        },
      });
      expect(up.statusCode).toBe(201);
      expect(up.json()["compile"]["affected_slugs"]).toContain("entities/emg-10w");

      // 3. Browse index, sub-index, PageRank DocMap, single page, backlinks & typo fuzzy hint
      const idx = await app.inject({ method: "GET", url: "/v1/wiki/index", headers });
      expect(idx.statusCode).toBe(200);
      expect(idx.json()["index_markdown"]).toContain("entities/emg-10w");
      expect(idx.json()["index_markdown"]).not.toContain("doc_internal_pricing_confidential");

      const sub = await app.inject({ method: "GET", url: "/v1/wiki/sub-index/entities", headers });
      expect(sub.statusCode).toBe(200);
      expect(sub.json()["markdown"]).toContain("entities/emg-10w");

      const dmap = await app.inject({ method: "GET", url: "/v1/wiki/docmap", headers });
      expect(dmap.statusCode).toBe(200);
      expect(dmap.json()["total_pages"]).toBeGreaterThanOrEqual(8);

      const pageResp = await app.inject({
        method: "GET",
        url: "/v1/wiki/pages/entities/emg-10w",
        headers,
      });
      expect(pageResp.statusCode).toBe(200);
      expect(pageResp.json()["content"]).toContain("90 分钟");
      expect(pageResp.json()["backlinks"]).toContain("sources/src_emergency_backup_2026");

      const typoResp = await app.inject({
        method: "GET",
        url: "/v1/wiki/pages/entities/emg-10",
        headers,
      });
      expect(typoResp.statusCode).toBe(404);
      expect(typoResp.json()["detail"]["similar_slugs"]).toContain("entities/emg-10w");

      // 4. Zero-Vector search + 3-tier standalone Wiki query + file-back
      const srch = await app.inject({
        method: "POST",
        url: "/v1/wiki/search",
        headers,
        payload: { query: "EMG-10W 持续供电" },
      });
      expect(srch.statusCode).toBe(200);
      const topSlugs = (srch.json()["hits"] as Array<{ slug: string }>)
        .slice(0, 3)
        .map((h) => h.slug);
      expect(topSlugs).toContain("entities/emg-10w");

      const qry = await app.inject({
        method: "POST",
        url: "/v1/wiki/query",
        headers,
        payload: { question: "EMG-10W 应急备电模块持续供电多久？" },
      });
      expect(qry.statusCode).toBe(200);
      const qData = qry.json();
      expect(qData["refused"]).toBe(false);
      expect((qData["citations"] as unknown[]).length).toBeGreaterThanOrEqual(1);

      const fb = await app.inject({
        method: "POST",
        url: "/v1/wiki/file-back",
        headers,
        payload: {
          title: "园区应急运维规范要点",
          question: "EMG-10W 持续供电多久？",
          answer: qData["answer"],
          source_slugs: qData["consulted_slugs"],
          auto_publish: false,
        },
      });
      expect(fb.statusCode).toBe(200);
      expect(fb.json()["status"]).toBe("draft");

      // 5. Propose L2 edit (does NOT mutate page directly!) + check revisions
      const prop = await app.inject({
        method: "POST",
        url: "/v1/wiki/propose-edit",
        headers,
        payload: {
          slug: "entities/emg-10w",
          expected_version: 1,
          patch_body:
            "# EMG-10W\n- [src: raw/sources/src_emergency_backup_2026.md#L2] 持续供电 >= 90 分钟。\n- [inferred] 建议每季度月检放电一次。\n",
          reason: "补充季度月检建议",
          idempotency_key: "idem_edit_emg_01",
        },
      });
      expect(prop.statusCode).toBe(200);
      expect(prop.json()["status"]).toBe("PENDING");
      expect(prop.json()["blast_radius_backlinks"]).toContain("sources/src_emergency_backup_2026");

      const revs = await app.inject({
        method: "GET",
        url: "/v1/wiki/revisions/entities/emg-10w",
        headers,
      });
      expect(revs.statusCode).toBe(200);
      expect(revs.json()["revisions"]).toHaveLength(1);

      // 6. Lint + Dreaming dry_run
      const lintResp = await app.inject({ method: "POST", url: "/v1/wiki/lint", headers });
      expect(lintResp.statusCode).toBe(200);
      expect(lintResp.json()["prompt_messages"]).toBeDefined();

      const dreamResp = await app.inject({
        method: "POST",
        url: "/v1/wiki/dream",
        headers,
        payload: {
          session_notes: ["季度系统巡检需核验 90 分钟高可用切换预案"],
          biz_date: "2026-12-17",
          dry_run: true,
        },
      });
      expect(dreamResp.statusCode).toBe(200);
      expect(dreamResp.json()["action"]).toBe("dry_run_preview");

      // 7. Reverse Export portable `SKILL.md` + `references/` ZIP (ACL-filtered, ZERO finance leak!)
      const zipResp = await app.inject({
        method: "POST",
        url: "/v1/wiki/export/skill-pack",
        headers,
        payload: { skill_name: "tenant-knowledge-wiki" },
      });
      expect(zipResp.statusCode).toBe(200);
      expect(zipResp.headers["content-type"]).toContain("application/zip");
      const zipEntries = parseZipEntries(zipResp.rawPayload);
      const names = [...zipEntries.keys()];
      expect(names).toContain("SKILL.md");
      expect(names).toContain("references/SCHEMA.md");
      expect(names).toContain("references/wiki/index.md");
      expect(names).toContain("references/wiki/entities/emg-10w.md");
      expect(names.every((n) => !n.includes("finance") && !n.includes("confidential"))).toBe(true);
      const skillText = zipEntries.get("SKILL.md")!.toString("utf8");
      expect(skillText).toContain("USE FOR:");
      expect(skillText).toContain("DO NOT USE FOR:");

      // 8. Export Obsidian Vault via REST (admin-only & confined to vault_export_root)
      expect(
        (
          await app.inject({
            method: "POST",
            url: "/v1/wiki/export/obsidian-vault",
            headers,
            payload: { vault_dir: "rest_obsidian_vault" },
          })
        ).statusCode,
      ).toBe(403);
      expect(
        (
          await app.inject({
            method: "POST",
            url: "/v1/wiki/export/obsidian-vault",
            headers: adminHeaders,
            payload: { vault_dir: "/tmp/arbitrary_escape" },
          })
        ).statusCode,
      ).toBe(400);
      expect(
        (
          await app.inject({
            method: "POST",
            url: "/v1/wiki/export/obsidian-vault",
            headers: adminHeaders,
            payload: { vault_dir: "../outside_root" },
          })
        ).statusCode,
      ).toBe(403);

      const vResp = await app.inject({
        method: "POST",
        url: "/v1/wiki/export/obsidian-vault",
        headers: adminHeaders,
        payload: { vault_dir: "rest_obsidian_vault" },
      });
      expect(vResp.statusCode).toBe(200);
      expect(
        fs.existsSync(
          path.join(tmpDir, DEFAULT_TENANT_ID, "rest_obsidian_vault", "wiki", "index.md"),
        ),
      ).toBe(true);

      // 9. Kill Switch (admin auth + truly wired to wiki.control_plane!)
      expect(
        (
          await app.inject({
            method: "POST",
            url: "/v1/admin/kill-switch",
            headers: { host: "localhost" },
            payload: { level: "global_kill" },
          })
        ).statusCode,
      ).toBe(401);
      expect(
        (
          await app.inject({
            method: "POST",
            url: "/v1/admin/kill-switch",
            headers,
            payload: { level: "global_kill" },
          })
        ).statusCode,
      ).toBe(403);
      expect(
        (
          await app.inject({
            method: "POST",
            url: "/v1/admin/kill-switch",
            headers: adminHeaders,
            payload: { level: "unknown_xyz" },
          })
        ).statusCode,
      ).toBe(422);

      const ksOn = await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        headers: adminHeaders,
        payload: { level: "global_kill", reason: "wave0_drill" },
      });
      expect(ksOn.statusCode).toBe(200);
      expect(wiki.control_plane.kill_switch_active).toBe(true);
      expect(
        (await app.inject({ method: "GET", url: "/healthz", headers: { host: "localhost" } })).json()[
          "kill_switch"
        ],
      ).toBe("global_kill");

      const blockedSrc = await app.inject({
        method: "POST",
        url: "/v1/wiki/sources",
        headers,
        payload: {
          source_id: "src_blocked_by_ks",
          title: "Blocked",
          category: "ops",
          acl_roles: ["public"],
          content: "# Blocked\nbody",
        },
      });
      expect(blockedSrc.statusCode).toBe(503);

      const ksOff = await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        headers: adminHeaders,
        payload: { level: "normal", reason: "restored" },
      });
      expect(ksOff.statusCode).toBe(200);
      expect(wiki.control_plane.kill_switch_active).toBe(false);
    } finally {
      await app.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("exposes 6 read-only tools by default on MCP, resources, prompts, and 3 gated write tools when enabled", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowwiki-w3mcp-"));
    const wiki = await WikiService.createStandalone({
      dbPath: path.join(tmpDir, "w3_mcp.db"),
      initialDocuments: buildMinimalSampleDocuments(),
    });

    try {
      // 1. Default MCP Server (allowWikiWrite=false)
      const roMcp = buildStandaloneWikiMcpServer(wiki, { allowWikiWrite: false });
      const [clientTx, serverTx] = InMemoryTransport.createLinkedPair();
      const client = new Client({ name: "test-wiki-ro", version: "1.0.0" });
      await roMcp.connect(serverTx);
      await client.connect(clientTx);

      const listed = await client.listTools();
      const names = new Set(listed.tools.map((t) => t.name));
      expect(names).toEqual(
        new Set([
          "wiki_map",
          "wiki_search",
          "wiki_read_page",
          "wiki_read_raw",
          "wiki_query",
          "wiki_lint",
        ]),
      );
      for (const t of listed.tools) {
        expect(t.annotations?.readOnlyHint).toBe(true);
        expect(t.annotations?.destructiveHint).toBe(false);
      }

      const m = extractToolJson(
        (await client.callTool({ name: "wiki_map", arguments: { include_pagerank: true } })) as Record<
          string,
          unknown
        >,
      );
      expect(String(m["index_markdown"])).toContain("entities/err-sys-402");

      const s = extractToolJson(
        (await client.callTool({
          name: "wiki_search",
          arguments: { query: "ERR-SYS-402 总线电压", response_format: "concise" },
        })) as Record<string, unknown>,
      );
      expect(Number(s["count"])).toBeGreaterThanOrEqual(1);

      const p = extractToolJson(
        (await client.callTool({
          name: "wiki_read_page",
          arguments: { slug: "entities/err-sys-402" },
        })) as Record<string, unknown>,
      );
      expect(p["found"]).toBe(true);
      expect(String(p["content"])).toContain("14V-18V");

      const typo = extractToolJson(
        (await client.callTool({
          name: "wiki_read_page",
          arguments: { slug: "entities/err-sys-40" },
        })) as Record<string, unknown>,
      );
      expect(typo["found"]).toBe(false);
      expect(typo["similar_slugs"]).toContain("entities/err-sys-402");

      const raw = extractToolJson(
        (await client.callTool({
          name: "wiki_read_raw",
          arguments: { source_id: "doc_troubleshooting_codes", start_line: 1, end_line: 12 },
        })) as Record<string, unknown>,
      );
      expect(raw["found"]).toBe(true);
      expect(String(raw["content"])).toContain("ERR-SYS-402");

      const deniedRaw = extractToolJson(
        (await client.callTool({
          name: "wiki_read_raw",
          arguments: { source_id: "doc_internal_pricing_confidential" },
        })) as Record<string, unknown>,
      );
      expect(deniedRaw["found"]).toBe(false);

      const q = extractToolJson(
        (await client.callTool({
          name: "wiki_query",
          arguments: { question: "ERR-SYS-402 故障码怎么排查？" },
        })) as Record<string, unknown>,
      );
      expect(q["status"]).toBe("completed");
      expect(q["refused"]).toBe(false);
      expect((q["citations"] as unknown[]).length).toBeGreaterThanOrEqual(1);

      const lint = extractToolJson(
        (await client.callTool({ name: "wiki_lint", arguments: {} })) as Record<string, unknown>,
      );
      expect(Number(lint["total_pages"])).toBeGreaterThanOrEqual(8);

      // Resources & Templates (`wiki://index`, `wiki://page/{+slug}`, `wiki://raw/{source_id}`)
      const idxRes = await client.readResource({ uri: "wiki://index" });
      expect(JSON.stringify(idxRes)).toContain("entities/err-sys-402");

      const pageRes = await client.readResource({ uri: "wiki://page/entities/err-sys-402" });
      expect(JSON.stringify(pageRes)).toContain("ERR-SYS-402");

      const rawRes = await client.readResource({ uri: "wiki://raw/doc_hardware_modules_spec" });
      expect(JSON.stringify(rawRes)).toContain("ITEM-100");

      const pr = await client.getPrompt({ name: "wiki_audit", arguments: {} });
      expect(JSON.stringify(pr)).toContain("wiki_lint");

      await client.close();
      await roMcp.close();

      // 2. With allowWikiWrite=true, the 3 gated write tools are exposed cleanly!
      const rwMcp = buildStandaloneWikiMcpServer(wiki, { allowWikiWrite: true });
      const [rwClientTx, rwServerTx] = InMemoryTransport.createLinkedPair();
      const rwClient = new Client({ name: "test-wiki-rw", version: "1.0.0" });
      await rwMcp.connect(rwServerTx);
      await rwClient.connect(rwClientTx);

      const rwListed = await rwClient.listTools();
      const rwNames = new Set(rwListed.tools.map((t) => t.name));
      expect(rwNames.has("wiki_ingest_source")).toBe(true);
      expect(rwNames.has("wiki_propose_edit")).toBe(true);
      expect(rwNames.has("wiki_file_back")).toBe(true);

      const ing = extractToolJson(
        (await rwClient.callTool({
          name: "wiki_ingest_source",
          arguments: {
            source_id: "src_mcp_sensor_note",
            title: "走廊雷达传感器补充规范",
            content: "# 走廊雷达\nDET-COR09 适用于写字楼走廊，感应距离 12 米。\n",
            category: "hardware_manual",
            idempotency_key: "idem_mcp_01",
            acl_roles: ["public"],
          },
        })) as Record<string, unknown>,
      );
      expect(ing["affected_slugs"]).toContain("entities/det-cor09");

      const prop = extractToolJson(
        (await rwClient.callTool({
          name: "wiki_propose_edit",
          arguments: {
            slug: "entities/det-cor09",
            expected_version: 1,
            patch_body:
              "# DET-COR09\n- [src: raw/sources/src_mcp_sensor_note.md#L2] 感应距离 12 米。\n",
            reason: "MCP L2 提案测试",
            idempotency_key: "idem_mcp_edit_01",
          },
        })) as Record<string, unknown>,
      );
      expect(prop["status"]).toBe("PENDING");

      await rwClient.close();
      await rwMcp.close();

      // 3. Stateless Streamable HTTP `/mcp` with authenticated Bearer JWT
      const app = createWikiOnlyApp(wiki, { allowWikiWrite: false });
      const jwt = issueDevJwt({
        tenantId: DEFAULT_TENANT_ID,
        userId: "mcp_http_user",
        aclRoles: ["public", "engineer"],
      });
      const mcpHttp = await app.inject({
        method: "POST",
        url: "/mcp",
        headers: {
          host: "localhost",
          authorization: `Bearer ${jwt}`,
          accept: "application/json, text/event-stream",
          "content-type": "application/json",
        },
        payload: {
          jsonrpc: "2.0",
          id: 1,
          method: "tools/list",
        },
      });
      expect(mcpHttp.statusCode).toBe(200);
      expect(mcpHttp.body).toContain("wiki_map");
      expect(mcpHttp.headers["cache-control"]).toBe("private, no-store");

      // Wave N1: `Accept: */*` and `Accept: application/json` must return 200 (not 406)
      for (const acceptHeader of ["*/*", "application/json"]) {
        const mcpCompat = await app.inject({
          method: "POST",
          url: "/mcp",
          headers: {
            host: "localhost",
            authorization: `Bearer ${jwt}`,
            accept: acceptHeader,
            "content-type": "application/json",
          },
          payload: {
            jsonrpc: "2.0",
            id: 2,
            method: "tools/list",
          },
        });
        expect(mcpCompat.statusCode).toBe(200);
        expect(mcpCompat.body).toContain("wiki_map");
        expect(mcpCompat.headers["cache-control"]).toBe("private, no-store");
      }
      await app.close();
    } finally {
      await wiki.shutdown();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
