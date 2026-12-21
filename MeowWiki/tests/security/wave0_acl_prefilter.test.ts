/**
 * Wave 0 Security Test for MeowWiki: SQL Pre-Filtering ACL (never crowded out by unauthorized high-score pages).
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { describe, expect, it } from "vitest";

import { RequestContext } from "../../src/domain/context.js";
import { createWikiFrontmatter, createWikiPageRecord } from "../../src/wiki/models.js";
import { SQLiteWikiStore } from "../../src/wiki/store.js";

describe("Wave 0 SQL ACL Pre-Filtering", () => {
  it("prefilters ACL in SQL before LIMIT so unauthorized high-density pages cannot crowd out public pages", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowwiki-acl-"));
    const store = new SQLiteWikiStore(path.join(tmpDir, "acl_prefilter.db"));
    const tenant = "tenant_acl_test";

    try {
      for (let i = 0; i < 45; i += 1) {
        const idx = String(i).padStart(2, "0");
        await store.savePage(
          createWikiPageRecord({
            frontmatter: createWikiFrontmatter({
              slug: `entities/finance-secret-${idx}`,
              tenant_id: tenant,
              title: `alpha_beacon 财务机密 ${idx}`,
              type: "entity",
              summary: "alpha_beacon alpha_beacon alpha_beacon",
              acl_roles: ["finance"],
            }),
            body: `# alpha_beacon ${i}\nalpha_beacon alpha_beacon 内部财务保密条目 ${i}。`,
          }),
          { reason: "seed_secret", authorId: "seeder" },
        );
      }

      await store.savePage(
        createWikiPageRecord({
          frontmatter: createWikiFrontmatter({
            slug: "entities/public-guide",
            tenant_id: tenant,
            title: "公开指南",
            type: "entity",
            summary: "标准说明",
            acl_roles: ["public"],
          }),
          body: "# 公开指南\n本文包含 alpha_beacon 公开参数参考。",
        }),
        { reason: "seed_public", authorId: "seeder" },
      );

      const engCtx = new RequestContext({
        tenant_id: tenant,
        user_id: "eng_1",
        acl_roles: ["public", "engineer"],
      });
      const results = await store.ftsSearch(engCtx, "alpha_beacon", { topK: 5 });
      const slugs = results.map(([p]) => p.frontmatter.slug);
      expect(slugs).toEqual(["entities/public-guide"]);
    } finally {
      store.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
