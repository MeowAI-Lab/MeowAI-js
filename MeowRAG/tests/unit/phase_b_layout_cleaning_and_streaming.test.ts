/**
 * Phase B unit & integration tests:
 * - Standalone cleaner.ts: HTML->Markdown (code, lists, MD table, merged HTML table),
 *   cross-page header/footer/page-number/watermark/ToC/copyright removal, LaTeX parsing
 * - HybridDocumentParser: dual-metric PDF probe (imageAreaRatio), two-column reorder,
 *   font-size heading clustering, .tex direct parsing, .pptx hook & Fail-Closed
 * - table-extractors.ts: formatMergedCellsHtml, AutoLatticeStreamTableExtractor
 * - Streaming iterParsePages, SQLite restart-surviving chunk embedding reuse,
 *   and ServiceContainer.startup() VectorSpaceProvenanceError gate
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { describe, expect, it } from "vitest";

import { RequestContext } from "../../src/domain/context.js";
import { EmbeddingDimensionMismatchError, VectorSpaceProvenanceError } from "../../src/domain/errors.js";
import type { EmbeddingProvider } from "../../src/domain/protocols.js";
import { MockEmbeddingProvider } from "../../src/gateway/mock-provider.js";
import {
  cleanHtmlToMarkdown,
  cleanPaginatedPages,
  parseLatexSource,
} from "../../src/ingestion/cleaner.js";
import {
  HybridDocumentParser,
  inferHeadingFromFontSize,
  reorderMulticolumnBlocks,
} from "../../src/ingestion/parsers/hybrid-parser.js";
import {
  AutoLatticeStreamTableExtractor,
  formatMergedCellsHtml,
} from "../../src/ingestion/parsers/table-extractors.js";
import {
  IngestionWorker,
  TenantIsolatedTaskQueue,
  createIngestionJob,
} from "../../src/ingestion/worker.js";
import { SQLiteKnowledgeStore } from "../../src/storage/sqlite-store.js";
import { ServiceContainer } from "../../src/transports/container.js";
import { DEFAULT_TENANT_ID } from "../fixtures.js";

describe("Phase B: Layout Cleaning, Table Extractors, Streaming & Provenance", () => {
  it("converts HTML with code, lists, standard tables, and merged-cell tables cleanly", () => {
    const html = [
      "<h1>Spec</h1>",
      "<ul><li>Item A</li><li>Item B</li></ul>",
      "<pre><code>const x = 1;</code></pre>",
      "<table><tr><th>K</th><th>V</th></tr><tr><td>A</td><td>1</td></tr></table>",
      '<table><tr><th colspan="2">Merged Header</th></tr><tr><td>L</td><td>R</td></tr></table>',
    ].join("");

    const md = cleanHtmlToMarkdown(html);
    expect(md).toContain("# Spec");
    expect(md).toContain("- Item A");
    expect(md).toContain("```\nconst x = 1;\n```");
    expect(md).toContain("| K | V |");
    expect(md).toContain('colspan="2"');
  });

  it("removes cross-page headers/footers, page numbers, watermarks, and ToC/copyright pages", () => {
    const pages: Array<[number, string]> = [
      [1, "目录\n第一章 简介 .............. 1\n第二章 架构 .............. 5\n第三章 部署 .............. 12"],
      [2, "ACME 企业白皮书\nCONFIDENTIAL\n第一章 核心内容：系统采用多租户架构。\n第 1 页 共 5 页\nACME Corp Footer"],
      [3, "ACME 企业白皮书\n第二章 检索策略：BM25 与向量混合召回。\n- 2 -\nACME Corp Footer"],
      [4, "ACME 企业白皮书\n第三章 安全门禁：严格 ACL 预过滤。\nPage 3 of 5\nACME Corp Footer"],
      [5, "版权所有 © 2026 ACME Inc. All rights reserved. ISBN 978-0-000-00000-0"],
    ];

    const [cleaned] = cleanPaginatedPages(pages, { dropTocAndCopyright: true });
    expect(cleaned.length).toBe(3);
    const joined = cleaned.map(([, t]) => t).join("\n");
    expect(joined).not.toContain("ACME 企业白皮书");
    expect(joined).not.toContain("ACME Corp Footer");
    expect(joined).not.toContain("CONFIDENTIAL");
    expect(joined).not.toContain("第 1 页 共 5 页");
    expect(joined).not.toContain("Page 3 of 5");
    expect(joined).not.toContain("ISBN");
    expect(joined).toContain("系统采用多租户架构");
  });

  it("parses LaTeX source preserving sections and equations while stripping preamble/comments", () => {
    const tex = [
      "\\documentclass{article}",
      "% internal author note",
      "\\begin{document}",
      "\\section{Introduction}",
      "Energy formula: $E = mc^2$.",
      "\\subsection{Method}",
      "We use hybrid retrieval.",
      "\\end{document}",
    ].join("\n");

    const md = parseLatexSource(tex);
    expect(md).toContain("# Introduction");
    expect(md).toContain("## Method");
    expect(md).toContain("$E = mc^2$");
    expect(md).not.toContain("\\documentclass");
    expect(md).not.toContain("internal author note");
  });

  it("reorders two-column blocks, clusters font-size headings, routes high-image pages to VLM, and handles .pptx", async () => {
    const blocks = [
      { x0: 20, y0: 50, x1: 240, y1: 70, text: "Left-1", fontSize: 11 },
      { x0: 320, y0: 50, x1: 560, y1: 70, text: "Right-1", fontSize: 11 },
      { x0: 20, y0: 100, x1: 240, y1: 120, text: "Left-2", fontSize: 11 },
      { x0: 320, y0: 100, x1: 560, y1: 120, text: "Right-2", fontSize: 11 },
    ];
    const ordered = reorderMulticolumnBlocks(blocks, 600);
    expect(ordered.map((b) => b.text)).toEqual(["Left-1", "Left-2", "Right-1", "Right-2"]);

    expect(inferHeadingFromFontSize("Main Title", 22, 11)).toBe("# Main Title");
    expect(inferHeadingFromFontSize("Section", 15, 11)).toBe("## Section");
    expect(inferHeadingFromFontSize("Body line", 11, 11)).toBe("Body line");

    // Dual-metric probe: page has > 20 header chars, but image area ratio is 0.81 -> must route to VLM!
    let ocrCalled = false;
    const parser = new HybridDocumentParser({
      minDigitalCharsPerPage: 20,
      maxImageAreaRatio: 0.65,
      pdfParseImpl: async (_buf, opts) => {
        const p1 = {
          rect: { width: 1000, height: 1000 },
          getImageInfo: () => [{ bbox: [0, 0, 900, 900] }], // ratio = 0.81
          getTextContent: async () => ({
            items: [{ str: "Header line with more than twenty characters here" }],
          }),
        };
        const t1 = opts?.pagerender ? await opts.pagerender(p1) : "";
        return { text: t1, numpages: 1 };
      },
      vlmOcrHook: async () => {
        ocrCalled = true;
        return "OCR extracted scanned chart numbers: 99.5%";
      },
      pptxToPdfHook: async () => Buffer.from("%PDF-1.4\n%%EOF"),
    });

    const [pdfText] = await parser.parseBytes(Buffer.from("%PDF-1.4\n%%EOF"), {
      filename: "scanned_with_header.pdf",
      stripMetadata: false,
    });
    expect(ocrCalled).toBe(true);
    expect(pdfText).toContain("99.5%");

    // .pptx routes through pptxToPdfHook
    const [pptxText] = await parser.parseBytes(Buffer.from("fake-pptx"), {
      filename: "deck.pptx",
      stripMetadata: false,
    });
    expect(pptxText).toContain("99.5%");

    // Binary .pptx (PK\x03\x04 ZIP header) without hook fails closed
    const strictParser = new HybridDocumentParser();
    await expect(
      strictParser.parseBytes(Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00]), {
        filename: "deck.pptx",
      }),
    ).rejects.toThrow(/pptx/i);
  });

  it("formats merged-cell HTML tables and switches lattice/stream modes", () => {
    const html = formatMergedCellsHtml([
      [
        { text: "Region", is_header: true, rowspan: 2 },
        { text: "Sales", is_header: true, colspan: 2 },
      ],
      [
        { text: "Q1", is_header: true },
        { text: "Q2", is_header: true },
      ],
      [{ text: "APAC" }, { text: "100" }, { text: "120" }],
    ]);
    expect(html).toContain('rowspan="2"');
    expect(html).toContain('colspan="2"');

    const extractor = new AutoLatticeStreamTableExtractor({
      countLinesAndRects: (pageIndex) => (pageIndex === 0 ? 10 : 0),
      findTables: (_pageIndex, strategy) => [
        {
          bbox: [0, 0, 100, 50],
          rows: strategy === "lattice" ? [["A", "B"], ["1", "2"]] : [["C", "D"], ["3", "4"]],
        },
      ],
    });
    const latticeRes = extractor.extractPageTables(null, { pageIndex: 0 });
    const streamRes = extractor.extractPageTables(null, { pageIndex: 1 });
    expect(latticeRes[0]?.strategy).toBe("auto_lattice");
    expect(streamRes[0]?.strategy).toBe("auto_stream");
  });

  it("streams pages via iterParsePages, reuses persisted SQLite chunk embeddings across restart, and enforces startup provenance", async () => {
    const parser = new HybridDocumentParser({
      pdfParseImpl: async () => ({
        text: "p1\fp2",
        numpages: 2,
        pages: [
          { pageNumber: 1, text: "Digital page one content with enough characters to pass." },
          { pageNumber: 2, text: "Digital page two content with enough characters to pass." },
        ],
      }),
    });

    const pages = [];
    for await (const page of parser.iterParsePages(Buffer.from("%PDF-1.4"), {
      filename: "stream.pdf",
      stripMetadata: false,
    })) {
      pages.push(page);
    }
    expect(pages.length).toBe(2);
    expect(pages[0]!.page_no).toBe(1);
    expect(pages[1]!.page_no).toBe(2);

    // SQLite restart-surviving chunk embedding reuse
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowrag-phaseb-"));
    const dbPath = path.join(tmpDir, "kb.sqlite");
    const ctx = new RequestContext({
      tenant_id: DEFAULT_TENANT_ID,
      user_id: "u_b",
      acl_roles: ["public"],
    });

    try {
      let embedCalls = 0;
      const baseEmbedder = new MockEmbeddingProvider();
      const countingEmbedder: EmbeddingProvider = {
        model_id: baseEmbedder.model_id,
        dimension: baseEmbedder.dimension,
        embed: async (texts, opts) => {
          embedCalls += texts.length;
          return baseEmbedder.embed(texts, opts);
        },
      };

      const store1 = new SQLiteKnowledgeStore(dbPath);
      const q1 = new TenantIsolatedTaskQueue();
      const worker1 = new IngestionWorker({
        queue: q1,
        parser: new HybridDocumentParser(),
        embedding: countingEmbedder,
        docStore: store1,
        vectorIndex: store1,
      });
      const job1 = createIngestionJob({
        tenant_id: ctx.tenant_id,
        doc_id: "doc_persist",
        title: "Persist",
        filename: "p.md",
        raw_bytes: Buffer.from("# Sec 1\n\nParagraph alpha.\n\n# Sec 2\n\nParagraph beta.", "utf8"),
        caller_ctx: ctx,
      });
      q1.enqueue(job1);
      await worker1.processJob(job1.job_id);
      const firstRunCalls = embedCalls;
      expect(firstRunCalls).toBeGreaterThan(0);
      store1.close();

      // Reopen SQLite (simulating process restart) and update only Sec 2
      embedCalls = 0;
      const store2 = new SQLiteKnowledgeStore(dbPath);
      const q2 = new TenantIsolatedTaskQueue();
      const worker2 = new IngestionWorker({
        queue: q2,
        parser: new HybridDocumentParser(),
        embedding: countingEmbedder,
        docStore: store2,
        vectorIndex: store2,
      });
      const job2 = createIngestionJob({
        tenant_id: ctx.tenant_id,
        doc_id: "doc_persist",
        title: "Persist",
        filename: "p.md",
        raw_bytes: Buffer.from(
          "# Sec 1\n\nParagraph alpha.\n\n# Sec 2\n\nParagraph beta UPDATED.",
          "utf8",
        ),
        caller_ctx: ctx,
      });
      q2.enqueue(job2);
      await worker2.processJob(job2.job_id);
      expect(embedCalls).toBeLessThan(firstRunCalls);
      store2.close();

      // ServiceContainer.startup() provenance gate
      const container1 = await ServiceContainer.createLocalOffline({
        storageMode: "sqlite",
        sqlitePath: dbPath,
      });
      await container1.startup();

      // Open same SQLite with mismatched embedding dimension -> throws EmbeddingDimensionMismatchError
      const mismatchedDimEmbedder: EmbeddingProvider = {
        model_id: "different-model-v2",
        dimension: 512,
        embed: async (texts) => texts.map(() => new Array<number>(512).fill(0.1)),
      };
      const container2 = await ServiceContainer.createLocalOffline({
        storageMode: "sqlite",
        sqlitePath: dbPath,
        embedding: mismatchedDimEmbedder,
      });
      await expect(container2.startup()).rejects.toThrow(EmbeddingDimensionMismatchError);

      // Same dimension but rotated/inverted vector space -> throws VectorSpaceProvenanceError
      const mismatchedModelEmbedder: EmbeddingProvider = {
        model_id: "different-model-same-dim",
        dimension: baseEmbedder.dimension,
        embed: async (texts, opts) => {
          const vecs = await baseEmbedder.embed(texts, opts);
          return vecs.map((v) => v.map((x) => -x));
        },
      };
      const container3 = await ServiceContainer.createLocalOffline({
        storageMode: "sqlite",
        sqlitePath: dbPath,
        embedding: mismatchedModelEmbedder,
      });
      await expect(container3.startup()).rejects.toThrow(VectorSpaceProvenanceError);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
