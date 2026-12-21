/**
 * Wave 1 Tests for MeowWiki: Chinese non-colliding slugs & retractSource entity page rebuild.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { describe, expect, it } from "vitest";

import { RequestContext } from "../../src/domain/context.js";
import { WikiIngestEngine, slugifySegment } from "../../src/wiki/ingest.js";
import { createRawSource } from "../../src/wiki/models.js";
import { SQLiteWikiStore } from "../../src/wiki/store.js";

describe("Wave 1 Chinese slug collision safety & retract rebuild", () => {
  it("produces distinct non-colliding CJK slugs and rebuilds entity page upon source retraction", async () => {
    const s1 = slugifySegment("产品画册");
    const s2 = slugifySegment("接线图纸");
    expect(s1).not.toBe(s2);
    expect(s1).not.toBe("item");
    expect(s2).not.toBe("item");
    expect(slugifySegment("DEV-EMG-10W")).toBe("dev-emg-10w");

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowwiki-w1-"));
    const store = new SQLiteWikiStore(path.join(tmpDir, "w1_wiki.db"));
    const engine = new WikiIngestEngine(store);
    const ctx = new RequestContext({
      tenant_id: "tenant_w1",
      user_id: "u1",
      acl_roles: ["public", "engineer"],
    });

    try {
      const r1 = await engine.ingestSource(
        ctx,
        createRawSource({
          source_id: "产品画册",
          tenant_id: "tenant_w1",
          title: "产品画册",
          rel_path: "raw/sources/brochure.md",
          category: "spec",
          content: "# 产品画册\nDEV-900 支持标准接口。\n",
          acl_roles: ["public"],
        }),
      );
      const r2 = await engine.ingestSource(
        ctx,
        createRawSource({
          source_id: "接线图纸",
          tenant_id: "tenant_w1",
          title: "接线图纸",
          rel_path: "raw/sources/wiring.md",
          category: "spec",
          content: "# 接线图纸\nDEV-900 临时错误参数 9999V 需要撤回。\n",
          acl_roles: ["public"],
        }),
      );

      const srcSlugs1 = (r1["affected_slugs"] as string[]).filter((s) => s.startsWith("sources/"));
      const srcSlugs2 = (r2["affected_slugs"] as string[]).filter((s) => s.startsWith("sources/"));
      expect(srcSlugs1).not.toEqual(srcSlugs2);

      const entBefore = await store.getPage(ctx, "entities/dev-900");
      expect(entBefore).not.toBeNull();
      expect(entBefore!.body).toContain("支持标准接口");
      expect(entBefore!.body).toContain("9999V");

      const retractRes = await engine.retractSource(ctx, "接线图纸");
      expect(retractRes["retracted"]).toBe(true);
      expect(retractRes["rebuilt_pages"]).toContain("entities/dev-900");

      const entAfter = await store.getPage(ctx, "entities/dev-900");
      expect(entAfter).not.toBeNull();
      expect(entAfter!.body).toContain("支持标准接口");
      expect(entAfter!.body).not.toContain("9999V");
    } finally {
      store.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
