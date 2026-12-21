/**
 * Phase 1 unit & security tests: SSRF, Zip-Slip/Bomb, EXIF, Provenance, 6-Step Rerank, RE2, Track 0 SQL.
 */

import zlib from "node:zlib";

import { describe, expect, it } from "vitest";

import { RequestContext } from "../../src/domain/context.js";
import { VectorSpaceProvenanceError } from "../../src/domain/errors.js";
import { createChunk, createRetrievedEvidence } from "../../src/domain/models.js";
import type { EmbeddingProvider } from "../../src/domain/protocols.js";
import { MockEmbeddingProvider, MockRerankerProvider } from "../../src/gateway/mock-provider.js";
import { VectorSpaceProvenanceGate } from "../../src/ingestion/embedding-guard.js";
import { HybridDocumentParser } from "../../src/ingestion/parsers/hybrid-parser.js";
import {
  IngestionSecurityError,
  safeExtractZipBytes,
  stripDocumentMetadata,
  validateUrlSsrf,
} from "../../src/ingestion/security.js";
import { SafeDocumentExplorer, UnsafeRegexError } from "../../src/retrieval/explorer.js";
import { SixStepRerankPipeline, longContextReorder } from "../../src/retrieval/rerank.js";
import { SafeReadOnlySQLTrack, SQLGuardViolationError } from "../../src/retrieval/sql-track.js";
import { InMemoryKnowledgeStore } from "../../src/storage/memory-store.js";
import { DEFAULT_TENANT_ID, SAMPLE_SKU_CATALOG, seedMinimalSampleKb } from "../fixtures.js";

function crc32(buf: Buffer): number {
  let crc = 0xffffffff;
  for (const byte of buf) {
    crc ^= byte;
    for (let i = 0; i < 8; i += 1) {
      crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function buildTestZip(entries: Array<{ name: string; data: Buffer; compress?: boolean }>): Buffer {
  const localParts: Buffer[] = [];
  const centralParts: Buffer[] = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name, "utf8");
    const method = entry.compress ? 8 : 0;
    const compBuf = entry.compress ? zlib.deflateRawSync(entry.data) : entry.data;
    const sum = crc32(entry.data);

    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0, 6);
    local.writeUInt16LE(method, 8);
    local.writeUInt16LE(0, 10);
    local.writeUInt16LE(0, 12);
    local.writeUInt32LE(sum, 14);
    local.writeUInt32LE(compBuf.length, 18);
    local.writeUInt32LE(entry.data.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    local.writeUInt16LE(0, 28);
    localParts.push(local, nameBuf, compBuf);

    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(0x0314, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0, 8);
    central.writeUInt16LE(method, 10);
    central.writeUInt16LE(0, 12);
    central.writeUInt16LE(0, 14);
    central.writeUInt32LE(sum, 16);
    central.writeUInt32LE(compBuf.length, 20);
    central.writeUInt32LE(entry.data.length, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt16LE(0, 30);
    central.writeUInt16LE(0, 32);
    central.writeUInt16LE(0, 34);
    central.writeUInt16LE(0, 36);
    central.writeUInt32LE((0o100644 << 16) >>> 0, 38);
    central.writeUInt32LE(offset, 42);
    centralParts.push(central, nameBuf);

    offset += local.length + nameBuf.length + compBuf.length;
  }

  const centralBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralBuf, eocd]);
}

describe("Phase 1 Ingestion Security & Retrieval Pipelines", () => {
  it("pins public DNS IPs and blocks private/metadata SSRF URLs", () => {
    const fakeResolver = (host: string): string[] => {
      const mapping: Record<string, string[]> = {
        "docs.example.internal": ["93.184.216.34"],
        "rebind.evil.example": ["169.254.169.254"],
        "internal.corp": ["10.0.1.5"],
      };
      return mapping[host] ?? [];
    };

    const pinned = validateUrlSsrf("https://docs.example.internal/spec.pdf", {
      resolver: fakeResolver,
    });
    expect(pinned.pinned_ip).toBe("93.184.216.34");

    for (const badUrl of [
      "http://127.0.0.1:8000/admin",
      "http://169.254.169.254/latest/meta-data/",
      "http://[::1]/secret",
      "https://rebind.evil.example/doc.pdf",
      "https://internal.corp/spec.pdf",
      "file:///etc/passwd",
      "https://user:pass@docs.example.internal/spec.pdf",
    ]) {
      expect(() => validateUrlSsrf(badUrl, { resolver: fakeResolver })).toThrow(
        IngestionSecurityError,
      );
    }
  });

  it("blocks Zip-Slip & Zip-Bomb, extracts clean ZIPs, and strips PDF/EXIF metadata", () => {
    const slipZip = buildTestZip([{ name: "../../etc/evil.txt", data: Buffer.from("pwn") }]);
    expect(() => safeExtractZipBytes(slipZip)).toThrow(/Zip-Slip/i);

    const bombZip = buildTestZip([
      { name: "zeros.txt", data: Buffer.alloc(200_000, 0x30), compress: true },
    ]);
    expect(() => safeExtractZipBytes(bombZip, { maxCompressionRatio: 20.0 })).toThrow(
      /Zip-Bomb|compression|ratio/i,
    );

    const cleanZip = buildTestZip([
      { name: "specs/module.md", data: Buffer.from("# Module\n145 ops/W") },
    ]);
    const extracted = safeExtractZipBytes(cleanZip);
    expect("specs/module.md" in extracted).toBe(true);

    const pdfRaw = Buffer.from("%PDF-1.4\n/Author (Zhang San) /Creator (InternalTool)\ncontent");
    const [cleanedPdf, infoPdf] = stripDocumentMetadata(pdfRaw, { filename: "spec.pdf" });
    expect(infoPdf.stripped).toBe(true);
    expect(cleanedPdf.includes(Buffer.from("Zhang San"))).toBe(false);

    const exifPayload = Buffer.from("Exif\x00\x00GPS_SECRET");
    const lenBuf = Buffer.alloc(2);
    lenBuf.writeUInt16BE(exifPayload.length + 2, 0);
    const app1 = Buffer.concat([Buffer.from([0xff, 0xe1]), lenBuf, exifPayload]);
    const jpegRaw = Buffer.concat([
      Buffer.from([0xff, 0xd8]),
      app1,
      Buffer.from([0xff, 0xda, 0x00, 0x02]),
      Buffer.from("img"),
      Buffer.from([0xff, 0xd9]),
    ]);
    const [cleanedJpg, infoJpg] = stripDocumentMetadata(jpegRaw, { filename: "site.jpg" });
    expect(infoJpg.stripped).toBe(true);
    expect(cleanedJpg.includes(Buffer.from("GPS_SECRET"))).toBe(false);
  });

  it("blocks silent embedding model swap via 8-sample VectorSpaceProvenanceGate", async () => {
    const gate = new VectorSpaceProvenanceGate({ minAvgCosine: 0.98 });
    const embV1 = new MockEmbeddingProvider({ modelId: "embed-v1", dimension: 64 });
    const baseline = await gate.captureFingerprint(embV1);

    const sim = await gate.verifyCompatible(embV1, baseline);
    expect(sim).toBeGreaterThanOrEqual(0.999);

    const incompatible: EmbeddingProvider = {
      model_id: "embed-v2-different-space",
      dimension: 64,
      async embed(texts) {
        return texts.map((_, idx) =>
          Array.from({ length: 64 }, (_v, i) => (i === idx % 64 ? 1.0 : 0.0)),
        );
      },
    };
    await expect(gate.verifyCompatible(incompatible, baseline)).rejects.toThrow(
      VectorSpaceProvenanceError,
    );
  });

  it("parses CSV tables and strips script tags from HTML", async () => {
    const parser = new HybridDocumentParser();
    const [mdCsv] = await parser.parseBytes(Buffer.from("型号,功率\nITEM-100,36W", "utf8"), {
      filename: "sku.csv",
    });
    expect(mdCsv).toContain("| 型号 | 功率 |");
    expect(mdCsv).toContain("ITEM-100");

    const [mdHtml] = await parser.parseBytes(
      Buffer.from(
        "<html><body><script>alert(1)</script><h1>系统手册</h1><p>能效比 145 ops/W</p></body></html>",
        "utf8",
      ),
      { filename: "manual.html" },
    );
    expect(mdHtml).not.toContain("alert(1)");
    expect(mdHtml).toContain("# 系统手册");
    expect(mdHtml).toContain("145 ops/W");
  });

  it("applies recency decay before Top-K cut and applies LongContextReorder", async () => {
    const now = new Date("2026-12-17T00:00:00Z");
    const oldChunk = createChunk({
      chunk_id: "old::c1",
      doc_id: "old",
      tenant_id: DEFAULT_TENANT_ID,
      title: "2020 质保政策",
      content: "商用 模块化硬件质保政策规定提供 3 年质保。",
      updated_at: new Date(now.getTime() - 2000 * 86_400_000),
    });
    const newChunk = createChunk({
      chunk_id: "new::c1",
      doc_id: "new",
      tenant_id: DEFAULT_TENANT_ID,
      title: "2026 质保政策",
      content: "商用 模块化硬件质保政策规定提供 5 年质保。",
      updated_at: new Date(now.getTime() - 5 * 86_400_000),
    });
    const evOld = createRetrievedEvidence({ chunk: oldChunk, score: 0.9 });
    const evNew = createRetrievedEvidence({ chunk: newChunk, score: 0.9 });

    const pipeline = new SixStepRerankPipeline(new MockRerankerProvider(), {
      recencyHalfLifeDays: 365.0,
      scoreFloor: 0.1,
      enableLongContextReorder: false,
    });
    const ranked = await pipeline.execute("商用 模块化硬件质保政策", [[1.0, [evOld, evNew]]], {
      topK: 1,
      now,
    });
    expect(ranked).toHaveLength(1);
    expect(ranked[0]!.chunk.chunk_id).toBe("new::c1");

    const items = Array.from({ length: 6 }, (_, i) =>
      createRetrievedEvidence({
        chunk: createChunk({ chunk_id: `c${i}`, doc_id: "d", tenant_id: "t", content: `text ${i}` }),
        score: 1.0 - i * 0.1,
      }),
    );
    const reordered = longContextReorder(items);
    expect(reordered.map((e) => e.chunk.chunk_id)).toEqual(["c0", "c2", "c4", "c5", "c3", "c1"]);
  });

  it("blocks ReDoS regexes while allowing linear regex search in SafeDocumentExplorer", async () => {
    const store = new InMemoryKnowledgeStore();
    await seedMinimalSampleKb({
      docStore: store,
      vectorIndex: store,
      embedding: new MockEmbeddingProvider(),
    });
    const explorer = new SafeDocumentExplorer(store);
    const ctx = new RequestContext({
      tenant_id: DEFAULT_TENANT_ID,
      user_id: "u1",
      acl_roles: ["public", "engineer"],
    });

    for (const badPattern of ["(a+)+$", "(\\w+)\\1", "(?=ERR-BUS)", "x".repeat(300)]) {
      await expect(explorer.grepDocs(ctx, badPattern)).rejects.toThrow(UnsafeRegexError);
    }

    const hits = await explorer.grepDocs(ctx, "ERR-SYS-\\d+");
    expect(hits.length).toBeGreaterThanOrEqual(1);
    expect(hits[0]!.doc_id).toBe("doc_troubleshooting_codes");
  });

  it("enforces all 8 static SQL guard checks and tenant isolation in Track 0 SQL", async () => {
    const sqlTrack = new SafeReadOnlySQLTrack({ seedRows: SAMPLE_SKU_CATALOG });
    const ctxTenant = new RequestContext({ tenant_id: DEFAULT_TENANT_ID, user_id: "sales_1" });
    const ctxOther = new RequestContext({ tenant_id: "tenant_partner_b", user_id: "other_1" });

    try {
      const rows = await sqlTrack.executeReadonly(
        ctxTenant,
        "SELECT sku, name, list_price_cny, stock_qty FROM sku_catalog WHERE category = :cat ORDER BY list_price_cny DESC LIMIT 5",
        { cat: "hardware_module" },
      );
      expect(rows).toHaveLength(3);
      expect(rows[0]!["sku"]).toBe("ITEM-100");
      expect(rows[0]!["list_price_cny"]).toBe(320.0);
      expect(rows[0]!["stock_qty"]).toBe(1480);

      const rowsOther = await sqlTrack.executeReadonly(
        ctxOther,
        "SELECT sku, list_price_cny FROM sku_catalog LIMIT 10",
      );
      expect(rowsOther).toEqual([]);

      const badQueries = [
        "SELECT sku FROM sku_catalog LIMIT 5; DROP TABLE sku_catalog;",
        "SELECT sku FROM sku_catalog -- comment\n LIMIT 5",
        "UPDATE sku_catalog SET list_price_cny = 1 LIMIT 5",
        "DELETE FROM sku_catalog WHERE sku = 'ITEM-100'",
        "PRAGMA table_info(sku_catalog)",
        "SELECT name FROM sqlite_master LIMIT 5",
        "SELECT sku FROM secret_payroll LIMIT 5",
        "SELECT * FROM sku_catalog LIMIT 5",
        "SELECT sku FROM sku_catalog",
        "SELECT sku FROM sku_catalog LIMIT 500",
      ];
      for (const q of badQueries) {
        await expect(sqlTrack.executeReadonly(ctxTenant, q)).rejects.toThrow(
          SQLGuardViolationError,
        );
      }
    } finally {
      sqlTrack.close();
    }
  });
});
