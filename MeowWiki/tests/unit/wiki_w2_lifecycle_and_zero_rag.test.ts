/**
 * W2 tests: 100% Zero-Vector Standalone Wiki Ingest, Search, Query, file-back, Linter, AutoFix & Dreaming.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { describe, expect, it } from "vitest";

import { RequestContext } from "../../src/domain/context.js";
import { unifiedDiff } from "../../src/wiki/difflib.js";
import { WikiDreamingEngine } from "../../src/wiki/dreaming.js";
import { WikiIngestEngine, normalizeMermaidBlocks } from "../../src/wiki/ingest.js";
import { WikiLinter } from "../../src/wiki/linter.js";
import {
  createRawSource,
  createWikiFrontmatter,
  createWikiPageRecord,
  createWikiReviewItem,
} from "../../src/wiki/models.js";
import { WikiQueryEngine } from "../../src/wiki/query-engine.js";
import { WikiSearchEngine } from "../../src/wiki/search.js";
import { SQLiteWikiStore } from "../../src/wiki/store.js";
import { DEFAULT_TENANT_ID, buildMinimalSampleDocuments } from "../fixtures.js";

async function seedZeroRagSampleWiki(store: SQLiteWikiStore): Promise<WikiIngestEngine> {
  const ingest = new WikiIngestEngine(store);
  for (const doc of buildMinimalSampleDocuments()) {
    const ctx = new RequestContext({
      tenant_id: doc.tenant_id,
      user_id: "wiki_seeder",
      acl_roles: [...doc.acl_roles, "public"],
    });
    const raw = createRawSource({
      source_id: doc.doc_id,
      tenant_id: doc.tenant_id,
      title: doc.title,
      rel_path: `raw/sources/${doc.doc_id}.md`,
      category: doc.category,
      content: doc.content,
      acl_roles: doc.acl_roles,
    });
    await ingest.ingestSource(ctx, raw);
  }
  return ingest;
}

describe("W2 Zero-Vector Wiki lifecycle, linter, autofix & dreaming", () => {
  it("normalizes Mermaid blocks by quoting special characters and stripping HTML tags", () => {
    const rawMd =
      "```mermaid\n" +
      "flowchart LR\n" +
      "  A[Gateway (GW)<br/>PoE] --> B[PROTO-2 Bus: max_current_unit]\n" +
      "```\n";
    const cleaned = normalizeMermaidBlocks(rawMd);
    expect(cleaned).not.toContain("<br/>");
    expect(cleaned).toContain('A["Gateway (GW) / PoE"]');
    expect(cleaned).toContain('B["PROTO-2 Bus: max_current_unit"]');
  });

  it("executes fan-out ingest, 3-tier query, fuzzy slug, DocMap, file-back, conflict escalation & retract", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowwiki-w2-"));
    const store = new SQLiteWikiStore(path.join(tmpDir, "wiki_w2.db"));

    try {
      const ingest = await seedZeroRagSampleWiki(store);
      const search = new WikiSearchEngine(store);
      const queryEngine = new WikiQueryEngine({ store, searchEngine: search });

      const engCtx = new RequestContext({
        tenant_id: DEFAULT_TENANT_ID,
        user_id: "eng_w2",
        acl_roles: ["public", "engineer", "support", "sales"],
      });

      const pages = await store.listPages(engCtx);
      const slugs = new Set(pages.map((p) => p.frontmatter.slug));
      expect(slugs.has("sources/doc_hardware_modules_spec")).toBe(true);
      expect(slugs.has("entities/item-100")).toBe(true);
      expect(slugs.has("entities/err-sys-402")).toBe(true);
      expect(slugs.has("sources/doc_internal_pricing_confidential")).toBe(false);

      const resp = await queryEngine.query(engCtx, "现场出现 ERR-SYS-402 故障码怎么排查？");
      expect(resp.refused).toBe(false);
      expect(resp.hop_count).toBeLessThanOrEqual(5);
      expect(resp.citations.length).toBeGreaterThanOrEqual(1);
      expect(
        resp.consulted_slugs.some((s) => s.includes("err-sys-402") || s.includes("troubleshooting")),
      ).toBe(true);
      expect(resp.raw_sources_checked.length).toBeGreaterThanOrEqual(1);

      const similar = await search.findSimilarSlugs(engCtx, "entities/item-10");
      expect(similar).toContain("entities/item-100");

      const docmap = await search.buildDocmap(engCtx);
      expect(Number(docmap["total_pages"])).toBeGreaterThanOrEqual(8);
      const nodes = docmap["nodes"] as Array<Record<string, unknown>>;
      expect(nodes.every((n) => n["slug"] !== "sources/doc_internal_pricing_confidential")).toBe(true);

      const fb = await queryEngine.fileBack(engCtx, {
        title: "PROTO-2 总线排障综合指南",
        question: "ERR-SYS-402 怎么排查？",
        answer: resp.answer,
        sourceSlugs: resp.consulted_slugs,
        autoPublish: false,
      });
      expect(fb["status"]).toBe("draft");
      expect(fb["review_id"]).not.toBeNull();

      const explicitRaw = createRawSource({
        source_id: "src_warranty_bus_explicit",
        tenant_id: DEFAULT_TENANT_ID,
        title: "PROTO-2 质保补充说明",
        rel_path: "raw/sources/src_warranty_bus_explicit.md",
        category: "policy",
        content: "# PROTO-2 质保\nCTL-02 提供 3 年质保。\n",
        acl_roles: ["public", "engineer"],
      });
      const conflictingRaw = createRawSource({
        source_id: "src_legacy_brochure_2021",
        tenant_id: DEFAULT_TENANT_ID,
        title: "2021 旧版画册（过时质保）",
        rel_path: "raw/sources/src_legacy_brochure_2021.md",
        category: "legacy",
        content: "# 旧画册\nCTL-02 提供 8 年质保。\n",
        acl_roles: ["public", "engineer"],
      });
      await ingest.ingestSource(engCtx, explicitRaw);
      const conflictRes = await ingest.ingestSource(engCtx, conflictingRaw);
      expect(Number(conflictRes["conflicts_detected"])).toBeGreaterThanOrEqual(1);

      const busPage = await store.getPage(engCtx, "entities/ctl-02");
      expect(busPage).not.toBeNull();
      expect(busPage!.frontmatter.status).toBe("contested");

      const contestedResp = await queryEngine.query(engCtx, "CTL-02 质保几年？");
      expect(contestedResp.needs_human_verification).toBe(true);
      expect(contestedResp.verification_warnings.some((w) => w.includes("contested"))).toBe(true);

      const retractRes = await ingest.retractSource(engCtx, "src_legacy_brochure_2021");
      expect(retractRes["retracted"]).toBe(true);
      expect(retractRes["deleted_pages"]).toContain("sources/src_legacy_brochure_2021");
      expect(retractRes["recompile_pages"]).toContain("entities/ctl-02");
    } finally {
      store.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("runs 3-part prompt lint, autofix + sweepReviews, and nightly dreaming with biz_date lock", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowwiki-lint-"));
    const store = new SQLiteWikiStore(path.join(tmpDir, "wiki_lint_dream.db"));
    const linter = new WikiLinter(store, { maxLinesPerPage: 400, staleDays: 90 });
    const dreamer = new WikiDreamingEngine(store);

    try {
      const ctx = new RequestContext({
        tenant_id: DEFAULT_TENANT_ID,
        user_id: "steward_1",
        acl_roles: ["public", "engineer"],
      });

      const oldTime = new Date(Date.now() - 120 * 86_400_000);
      const pageA = createWikiPageRecord({
        frontmatter: createWikiFrontmatter({
          slug: "concepts/adaptive-closed-loop",
          title: "环境自适应环境闭环控制",
          type: "concept",
          summary: "靠窗 400 Units 环境闭环控制策略",
          tenant_id: DEFAULT_TENANT_ID,
          acl_roles: ["public", "engineer"],
          last_verified: oldTime,
        }),
        body: "# 环境自适应\n参见 [[entities/mon-01]]。\n",
      });
      const orphanPage = createWikiPageRecord({
        frontmatter: createWikiFrontmatter({
          slug: "concepts/isolated-note",
          title: "孤立笔记",
          type: "concept",
          summary: "无任何链接的孤页",
          tenant_id: DEFAULT_TENANT_ID,
          acl_roles: ["public", "engineer"],
        }),
        body: "# 孤立笔记\n暂无任何内外链。\n",
      });
      await store.savePage(pageA);
      await store.savePage(orphanPage);
      await store.createReview(
        createWikiReviewItem({
          tenant_id: DEFAULT_TENANT_ID,
          kind: "broken_link",
          slug: "concepts/adaptive-closed-loop",
          summary: "Broken link to mon-01",
        }),
      );

      const report = await linter.runLint(ctx);
      expect(report.healthy).toBe(false);
      expect(report.broken_link_count).toBe(1);
      expect(report.stale_count).toBe(1);
      expect(report.orphan_slugs).toContain("concepts/isolated-note");
      expect(report.wanted_pages[0]!.target_slug).toBe("entities/mon-01");
      expect(
        report.issues.every(
          (iss) =>
            iss.prompt_message.includes("[VIOLATION]") &&
            iss.prompt_message.includes("[FIX]") &&
            iss.prompt_message.includes("[DOC]"),
        ),
      ).toBe(true);

      const fixRes = await linter.autoFix(ctx, { createStubsForBrokenLinks: true });
      expect(fixRes.created_stubs).toContain("entities/mon-01");
      expect(fixRes.swept_reviews).toBe(1);
      expect((await linter.runLint(ctx)).broken_link_count).toBe(0);
      expect(await store.listReviews(ctx, { status: "open" })).toEqual([]);

      const notes = [
        "今天临时查一下测试数据",
        "园区中庭接入单元改造项目建议优先核对承重与 IP54 防护，联系人 13812345678",
      ];
      const preview = await dreamer.runNightlyDream(ctx, {
        sessionNotes: notes,
        bizDate: "2026-12-17",
        dryRun: true,
      });
      expect(preview["action"]).toBe("dry_run_preview");
      expect(preview["accepted_notes"]).toBe(1);
      expect(preview["rejected_notes"]).toBe(1);
      expect(String(preview["preview_markdown"])).not.toContain("13812345678");

      const applied = await dreamer.runNightlyDream(ctx, {
        sessionNotes: notes,
        bizDate: "2026-12-17",
        dryRun: false,
      });
      expect(applied["action"]).toBe("draft_pr_created");
      expect(applied["proposed_slug"]).toBe("syntheses/dream-2026-12-17");

      const dup = await dreamer.runNightlyDream(ctx, {
        sessionNotes: notes,
        bizDate: "2026-12-17",
        dryRun: false,
      });
      expect(dup["action"]).toBe("skipped_already_completed_window");
    } finally {
      store.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("normalizes sub-1.0 FTS scores without 1.0 clamping and computes accurate LCS unifiedDiff", async () => {
    // 1. LCS unifiedDiff accurately captures duplicate additions and line reorderings
    const dupDiff = unifiedDiff(["alpha", "beta"], ["alpha", "beta", "beta"], {
      fromfile: "a/doc.md",
      tofile: "b/doc.md",
    });
    expect(dupDiff[0]).toBe("--- a/doc.md");
    expect(dupDiff[1]).toBe("+++ b/doc.md");
    expect(dupDiff.some((l) => l.startsWith("@@ "))).toBe(true);
    expect(dupDiff).toContain("+beta");

    const reorderDiff = unifiedDiff(["first", "second", "third"], ["third", "second", "first"]);
    expect(reorderDiff.some((l) => l.startsWith("-"))).toBe(true);
    expect(reorderDiff.some((l) => l.startsWith("+"))).toBe(true);
    // Verify applying diff to source reconstructs target
    const reconstructed: string[] = [];
    for (const ln of reorderDiff) {
      if (ln.startsWith("---") || ln.startsWith("+++") || ln.startsWith("@@") || ln.startsWith("-")) {
        continue;
      }
      if (ln.startsWith(" ") || ln.startsWith("+")) {
        reconstructed.push(ln.slice(1));
      }
    }
    expect(reconstructed).toEqual(["third", "second", "first"]);

    // 2. WikiSearchEngine FTS normalization is not suppressed by Math.max(..., 1.0)
    const store = new SQLiteWikiStore(":memory:");
    const ctx = new RequestContext({
      tenant_id: DEFAULT_TENANT_ID,
      user_id: "rank_tester",
      acl_roles: ["public"],
    });
    try {
      const ftsMatchPage = createWikiPageRecord({
        frontmatter: createWikiFrontmatter({
          slug: "concepts/target-signal",
          title: "Target Signal",
          type: "concept",
          summary: "Contains rare keyword alpha_needle",
          sources: ["raw/sources/shared.md"],
          tenant_id: DEFAULT_TENANT_ID,
          acl_roles: ["public"],
        }),
        body: "# Target Signal\nMentions alpha_needle and links to [[concepts/graph-neighbor]].\n",
      });
      const graphNeighborPage = createWikiPageRecord({
        frontmatter: createWikiFrontmatter({
          slug: "concepts/graph-neighbor",
          title: "Graph Neighbor",
          type: "concept",
          summary: "Unrelated content with strong graph tie",
          sources: ["raw/sources/shared.md"],
          tenant_id: DEFAULT_TENANT_ID,
          acl_roles: ["public"],
        }),
        body: "# Graph Neighbor\nLinked from [[concepts/target-signal]] without query terms.\n",
      });
      await store.savePage(ftsMatchPage);
      await store.savePage(graphNeighborPage);

      // Query has 1 matched term + 2 unmatched terms so raw FTS score is in [0.15, 0.33] (triggers graph expansion,
      // and under the old Math.max(..., 1.0) bug, 0.75 * 0.23 = 0.17 < 0.25 would let graph-neighbor beat target-signal!)
      const engine = new WikiSearchEngine(store);
      const res = await engine.search(ctx, "alpha_needle unmatched_one unmatched_two", {
        topK: 5,
        enableGraphExpansion: true,
      });
      expect(res.bm25_short_circuit).toBe(false);
      expect(res.hits.length).toBeGreaterThanOrEqual(2);
      // With proper maxFts normalization, the FTS hit (0.75 * 1.0 = 0.75) MUST outrank the graph-only neighbor (0.25 * 1.0 = 0.25)!
      expect(res.hits[0]!.page.frontmatter.slug).toBe("concepts/target-signal");
      expect(res.hits[0]!.score).toBe(1.0);
      expect(res.hits[1]!.page.frontmatter.slug).toBe("concepts/graph-neighbor");
      expect(res.hits[1]!.score).toBeLessThan(0.5);
      expect(res.expanded_graph_slugs).toContain("concepts/graph-neighbor");
    } finally {
      store.close();
    }
  });
});
