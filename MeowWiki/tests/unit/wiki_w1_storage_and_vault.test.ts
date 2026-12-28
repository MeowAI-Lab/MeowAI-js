/**
 * W1 tests: Zero-vector SQLite WAL FTS5 WikiStore, safe YAML/raw guards, ACL Pre-Filtering, Obsidian Vault.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { describe, expect, it } from "vitest";

import { RequestContext } from "../../src/domain/context.js";
import { OptimisticLockConflictError } from "../../src/domain/errors.js";
import { utf8TruncateLines } from "../../src/storage/memory-store.js";
import { truncateUtf8Bytes } from "../../src/transports/mcp/server.js";
import { WikiLinter } from "../../src/wiki/linter.js";
import {
  HumanLockedBlockViolationError,
  WikiSchemaError,
  createRawSource,
  createWikiContribution,
  createWikiFrontmatter,
  createWikiPageRecord,
  parseWikiMarkdown,
  renderWikiMarkdown,
  safeLoadFrontmatterYaml,
  splitLines,
} from "../../src/wiki/models.js";
import {
  RawPathSecurityError,
  assertRawImmutableForAgent,
  isSensitiveOrExcludedPath,
  resolveWithinRoot,
  safeUtf8Filename,
} from "../../src/wiki/raw-store.js";
import { SQLiteWikiStore } from "../../src/wiki/store.js";
import { ObsidianVaultSync } from "../../src/wiki/vault.js";
import { DEFAULT_TENANT_ID } from "../fixtures.js";

describe("W1 Wiki storage, YAML/path guards & Obsidian Vault", () => {
  it("blocks YAML Alias-Bomb, prototype pollution, fnmatch secret globs, path traversal & raw/ agent writes", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowwiki-w1g-"));
    try {
      expect(() =>
        safeLoadFrontmatterYaml("a: &a ['lol', 'lol']\nb: [*a, *a]"),
      ).toThrow(WikiSchemaError);
      expect(() =>
        safeLoadFrontmatterYaml("a: &a ['lol', 'lol']\nb: [*a, *a]"),
      ).toThrow(/Alias-Bomb/);
      expect(() => safeLoadFrontmatterYaml("__proto__: evil")).toThrow(WikiSchemaError);
      expect(() => safeLoadFrontmatterYaml("__proto__: evil")).toThrow(/Forbidden/);

      for (const bad of [
        ".env",
        ".env.local",
        "secrets/prod.env",
        "certs/server.pem",
        "secrets/line1\nline2.pem",
        ".git/config",
        "id_rsa.pub",
      ]) {
        expect(isSensitiveOrExcludedPath(bad)).toBe(true);
      }
      expect(isSensitiveOrExcludedPath("raw/sources/item_pnl_spec.md")).toBe(false);

      const vaultRoot = path.join(tmpDir, "vault");
      fs.mkdirSync(vaultRoot);
      const siblingSecret = path.join(tmpDir, "vault-private");
      fs.mkdirSync(siblingSecret);

      expect(() => resolveWithinRoot(vaultRoot, "../vault-private/secret.md")).toThrow(
        RawPathSecurityError,
      );
      expect(() => resolveWithinRoot(vaultRoot, "/etc/passwd")).toThrow(RawPathSecurityError);

      // Symlink escape on non-existent target (existing outside dir & dangling symlink)
      fs.symlinkSync(siblingSecret, path.join(vaultRoot, "link_outside"));
      expect(() => resolveWithinRoot(vaultRoot, "link_outside/nonexistent/new.md")).toThrow(
        RawPathSecurityError,
      );
      const danglingTarget = path.join(tmpDir, "missing-outside", "secret.md");
      fs.symlinkSync(danglingTarget, path.join(vaultRoot, "dangling_escape"));
      expect(() => resolveWithinRoot(vaultRoot, "dangling_escape")).toThrow(RawPathSecurityError);
      expect(() => resolveWithinRoot(vaultRoot, "dangling_escape/sub/file.md")).toThrow(
        RawPathSecurityError,
      );
      fs.symlinkSync("loop_b", path.join(vaultRoot, "loop_a"));
      fs.symlinkSync("loop_a", path.join(vaultRoot, "loop_b"));
      expect(() => resolveWithinRoot(vaultRoot, "loop_a")).toThrow(RawPathSecurityError);

      // Valid filename starting with ".." (e.g. `..notes.md`) is allowed inside root
      const validDotDotName = resolveWithinRoot(vaultRoot, "..notes.md");
      expect(path.basename(validDotDotName)).toBe("..notes.md");

      const longCjk = "企业级系统超长规格书文件名".repeat(10);
      const safeName = safeUtf8Filename(longCjk);
      expect(Buffer.byteLength(safeName, "utf8")).toBeLessThanOrEqual(200);
      expect(safeName.endsWith(".md")).toBe(true);

      // Empty suffix must preserve stem (no slice(0, -0) bug) & surrogate pairs never split
      expect(safeUtf8Filename("valid_name", { suffix: "" })).toBe("valid_name");
      const emojiName = safeUtf8Filename(`prefix_${"🚀".repeat(30)}`, {
        suffix: ".md",
        maxBytes: 40,
      });
      expect(Buffer.byteLength(emojiName, "utf8")).toBeLessThanOrEqual(40);
      expect(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])/.test(emojiName)).toBe(false);

      const [truncText, wasTrunc] = truncateUtf8Bytes("a🚀b", { maxBytes: 4 });
      expect(wasTrunc).toBe(true);
      expect(truncText).toBe("a");
      expect(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])/.test(truncText)).toBe(false);

      const [truncLines] = utf8TruncateLines(["🚀tail"], { startLineNo: 1, maxBytes: 6 });
      expect(truncLines).toBe("1: ");
      expect(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])/.test(truncLines)).toBe(false);

      expect(() => assertRawImmutableForAgent("raw/sources/doc_item.md")).toThrow(
        RawPathSecurityError,
      );
      expect(() => assertRawImmutableForAgent("SCHEMA.md")).toThrow(RawPathSecurityError);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("supports FTS5 CJK search, ACL pre-filtering, human-locked blocks, optimistic locks & rollback", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowwiki-w1s-"));
    const store = new SQLiteWikiStore(path.join(tmpDir, "wiki_w1.db"));

    try {
      const pubCtx = new RequestContext({
        tenant_id: DEFAULT_TENANT_ID,
        user_id: "eng_1",
        acl_roles: ["public", "engineer"],
      });
      const finCtx = new RequestContext({
        tenant_id: DEFAULT_TENANT_ID,
        user_id: "fin_1",
        acl_roles: ["finance"],
      });
      const otherCtx = new RequestContext({
        tenant_id: "tenant_other",
        user_id: "u_b",
        acl_roles: ["public"],
      });

      const raw1 = createRawSource({
        source_id: "src_item_spec",
        tenant_id: DEFAULT_TENANT_ID,
        title: "标准模块规格书",
        rel_path: "raw/sources/src_item_spec.md",
        category: "product_spec",
        content: "# 模块规格书\nITEM-100 综合能效比 145 ops/W，NGR < 16。\n",
        acl_roles: ["public", "engineer"],
      });
      const [, changed1] = await store.putRawSource(raw1);
      const [, changed2] = await store.putRawSource(raw1);
      expect(changed1).toBe(true);
      expect(changed2).toBe(false);

      const entityPage = createWikiPageRecord({
        frontmatter: createWikiFrontmatter({
          slug: "entities/item-100",
          title: "办公低噪声核心计算模块 ITEM-100",
          type: "entity",
          summary: "写字楼 36W 核心计算模块，145 ops/W，NGR<16，PROTO-2 DT8",
          aliases: ["ITEM-100", "6060核心计算模块"],
          tags: ["hardware_module", "office"],
          sources: ["raw/sources/src_item_spec.md#L1-L2"],
          tenant_id: DEFAULT_TENANT_ID,
          acl_roles: ["public", "engineer"],
        }),
        body:
          "# 办公低噪声核心计算模块 ITEM-100\n\n" +
          "- [src: raw/sources/src_item_spec.md#L2] 综合能效比 145 ops/W，噪声指数 NGR < 16。\n\n" +
          "<!-- human-locked: start -->\n" +
          "质保条款红线：任何延保超过 5 年必须走区域总监与法务 L2 审批。\n" +
          "<!-- human-locked: end -->\n",
      });
      const savedV1 = await store.savePage(entityPage, {
        contributions: [
          createWikiContribution({
            tenant_id: DEFAULT_TENANT_ID,
            source_id: "src_item_spec",
            page_slug: "entities/item-100",
            source_sha256: raw1.content_hash,
          }),
        ],
      });
      expect(savedV1.frontmatter.version).toBe(1);

      const financePage = createWikiPageRecord({
        frontmatter: createWikiFrontmatter({
          slug: "decisions/finance-margin",
          title: "渠道底价红线（财务绝密）",
          type: "decision",
          summary: "ITEM-100 出厂成本 118 元",
          tenant_id: DEFAULT_TENANT_ID,
          acl_roles: ["finance"],
        }),
        body: "关联产品：[[entities/item-100]] 出厂成本价 118 元。",
      });
      await store.savePage(financePage);

      const hitsSku = await store.ftsSearch(pubCtx, "ITEM-100 能效比");
      expect(hitsSku).toHaveLength(1);
      expect(hitsSku[0]![0].frontmatter.slug).toBe("entities/item-100");

      const hitsCjk = await store.ftsSearch(pubCtx, "写字楼低噪声核心计算模块");
      expect(hitsCjk).toHaveLength(1);
      expect(hitsCjk[0]![0].frontmatter.slug).toBe("entities/item-100");

      // Strict ACL pre-filtering on FTS, index.md, and backlinks
      expect(await store.ftsSearch(pubCtx, "出厂成本价 118")).toEqual([]);
      expect(await store.renderIndexMd(pubCtx)).not.toContain("decisions/finance-margin");
      expect(await store.getBacklinks(pubCtx, "entities/item-100")).toEqual([]);
      expect(await store.getBacklinks(finCtx, "entities/item-100")).toEqual([
        "decisions/finance-margin",
      ]);
      expect(await store.listPages(otherCtx)).toEqual([]);

      // Agent tampering with human-locked block fails closed
      const tampered = createWikiPageRecord({
        frontmatter: savedV1.frontmatter,
        body: "# 办公低噪声核心计算模块\n<!-- human-locked: start -->\n直接免费延保 10 年。\n<!-- human-locked: end -->\n",
      });
      await expect(
        store.savePage(tampered, { expectedVersion: 1, allowHumanOverride: false }),
      ).rejects.toThrow(HumanLockedBlockViolationError);

      // Optimistic lock mismatch blocked; valid v2 + 1-click rollback to v1 works
      const validV2 = createWikiPageRecord({
        frontmatter: savedV1.frontmatter,
        body: `${savedV1.body}\n- [inferred] 推荐搭配 [[entities/ctl-02]] 调节。\n`,
      });
      await expect(store.savePage(validV2, { expectedVersion: 99 })).rejects.toThrow(
        OptimisticLockConflictError,
      );

      const savedV2 = await store.savePage(validV2, { expectedVersion: 1 });
      expect(savedV2.frontmatter.version).toBe(2);
      expect(savedV2.wikilinks).toContain("entities/ctl-02");

      const rolled = await store.rollbackPage(pubCtx, "entities/item-100", { targetVersion: 1 });
      expect(rolled.frontmatter.version).toBe(3);
      expect(rolled.body).not.toContain("entities/ctl-02");
      expect(await store.listRevisions(pubCtx, "entities/item-100")).toHaveLength(3);

      const fate = await store.decidePageFate(pubCtx, "src_item_spec");
      expect(fate.delete_candidates).toEqual(["entities/item-100"]);
      expect(fate.recompile_candidates).toEqual([]);
    } finally {
      store.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("exports Obsidian Vault atomically and imports human edits to locked blocks", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowwiki-vault-"));
    const store = new SQLiteWikiStore(path.join(tmpDir, "vault_sync.db"));
    const vaultDir = path.join(tmpDir, "obsidian_vault");

    try {
      const ctx = new RequestContext({
        tenant_id: DEFAULT_TENANT_ID,
        user_id: "steward_01",
        acl_roles: ["public", "engineer", "admin"],
      });

      await store.putRawSource(
        createRawSource({
          source_id: "src_bus",
          tenant_id: DEFAULT_TENANT_ID,
          title: "PROTO-2 控制模块手册",
          rel_path: "raw/sources/src_bus.md",
          content: "# PROTO-2\n单总线最长 300 米，最大 max_current_unit。\n",
          acl_roles: ["public", "engineer"],
        }),
      );
      const page = createWikiPageRecord({
        frontmatter: createWikiFrontmatter({
          slug: "entities/ctl-02",
          title: "PROTO-2 控制模块 CTL-02",
          type: "entity",
          summary: "双路 PROTO-2 总线，单路 64 节点，300 米",
          tenant_id: DEFAULT_TENANT_ID,
          acl_roles: ["public", "engineer"],
        }),
        body:
          "# PROTO-2 控制模块\n\n" +
          "<!-- human-locked: start -->\n" +
          "人工审核备注 v1\n" +
          "<!-- human-locked: end -->\n",
      });
      await store.savePage(page);

      const sync = new ObsidianVaultSync(store);
      const exported = await sync.exportVault(ctx, vaultDir);
      expect(exported["raw_sources_exported"]).toBe(1);
      expect(exported["wiki_pages_exported"]).toBe(1);
      expect(fs.existsSync(path.join(vaultDir, "SCHEMA.md"))).toBe(true);
      expect(fs.existsSync(path.join(vaultDir, "wiki", "index.md"))).toBe(true);
      expect(fs.existsSync(path.join(vaultDir, "wiki", "sub-index", "entities.md"))).toBe(true);

      const mdPath = path.join(vaultDir, "wiki", "entities", "ctl-02.md");
      const editedMd = fs
        .readFileSync(mdPath, "utf8")
        .replace("人工审核备注 v1", "人工审核备注 v2（已现场复测）");
      fs.writeFileSync(path.join(vaultDir, "wiki", ".env.local"), "SECRET=123", "utf8");
      fs.writeFileSync(mdPath, editedMd, "utf8");

      const [parsedFm] = parseWikiMarkdown(editedMd);
      expect(parsedFm.slug).toBe("entities/ctl-02");

      const imported = await sync.importHumanEdits(ctx, vaultDir);
      expect(imported.imported_count).toBe(1);
      expect(imported.imported_slugs).toEqual(["entities/ctl-02"]);

      const latest = await store.getPage(ctx, "entities/ctl-02");
      expect(latest).not.toBeNull();
      expect(latest!.frontmatter.version).toBe(2);
      expect(latest!.body).toContain("已现场复测");
    } finally {
      store.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("counts exact lines via splitLines so a 400-line rendered page does not trigger OVERSIZED_PAGE", async () => {
    expect(splitLines("")).toEqual([]);
    expect(splitLines("a\nb\n")).toEqual(["a", "b"]);
    expect(splitLines("a\r\nb\r\n")).toEqual(["a", "b"]);

    const store = new SQLiteWikiStore(":memory:");
    const linter = new WikiLinter(store, { maxLinesPerPage: 400 });
    const ctx = new RequestContext({
      tenant_id: DEFAULT_TENANT_ID,
      user_id: "line_checker",
      acl_roles: ["public"],
    });
    try {
      const fm = createWikiFrontmatter({
        slug: "concepts/exact-400-lines",
        title: "Exact 400 Lines",
        type: "concept",
        summary: "Boundary line count test",
        tenant_id: DEFAULT_TENANT_ID,
        acl_roles: ["public"],
      });
      const baseLines = splitLines(renderWikiMarkdown(fm, "seed")).length;
      const bodyLineCount = 400 - (baseLines - 1);
      const body = Array.from({ length: bodyLineCount }, (_, idx) => `Line ${idx + 1}`).join("\n");
      const rec = createWikiPageRecord({ frontmatter: fm, body });
      expect(rec.line_count).toBe(400);

      const saved = await store.savePage(rec);
      expect(saved.line_count).toBe(400);

      const report = await linter.runLint(ctx);
      expect(report.oversized_count).toBe(0);
      expect(report.issues.some((i) => i.code === "OVERSIZED_PAGE")).toBe(false);

      // readPageLines and readRawLines do not emit a ghost trailing blank line
      const [tailText] = await store.readPageLines(ctx, "concepts/exact-400-lines", {
        startLine: 400,
      });
      expect(tailText).toBe(`400: Line ${bodyLineCount}`);
      const [beyondText] = await store.readPageLines(ctx, "concepts/exact-400-lines", {
        startLine: 401,
      });
      expect(beyondText).toBe("");

      await store.putRawSource(
        createRawSource({
          source_id: "src_two_lines",
          tenant_id: DEFAULT_TENANT_ID,
          title: "Two Lines",
          rel_path: "raw/sources/two_lines.md",
          content: "first\nsecond\n",
          acl_roles: ["public"],
        }),
      );
      const [rawRead] = await store.readRawLines(ctx, "src_two_lines", { startLine: 1 });
      expect(rawRead).toBe("1: first\n2: second");
    } finally {
      store.close();
    }
  });
});
