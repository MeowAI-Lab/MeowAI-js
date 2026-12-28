/**
 * Stage-1 Ingress Gate Security Tests for MeowGate (TypeScript):
 * - Standalone `engines/ingress` module: Unicode/BiDi/Tag/NFKC + Fail-Closed PII
 * - Zero-width / Tag obfuscation cannot bypass L0 Regex or L1 FTS5 via REST `/v1/route` or `/v1/extract/compliance`
 * - Magic-byte MIME sniffing defeats spoofed `text/plain` MIME
 * - Image decompression bomb blocked as `PolicyDeniedError`
 * - Equal-length PDF `xref`-preserving scrub, DOCX `docProps/*` scrub, PNG scrub, DICOM block
 * - Dial-time DNS-Pinned URL fetch + Streaming Anti-Zip-Bomb / Zip-Slip batch unpacker
 */

import { buildZipArchive, safeExtractZipBytes } from "@meowai/core";
import { describe, expect, it } from "vitest";

import {
  Fts5StrongSignalIndex,
  MeowGateSidecar,
  PolicyDeniedError,
  RouteTarget,
  SafeIngressGate,
  SevenStagePreRouter,
  buildDefaultSidecar,
  createPrincipal,
  sanitizeIngressText,
  sniffMimeType,
} from "../../src/index.js";
import { createApp, issueGateBearerToken } from "../../src/server-entry.js";

function makePng(
  width: number,
  height: number,
  extraChunks: Array<readonly [string, Buffer]> = [],
): Buffer {
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8;
  ihdr[9] = 2;
  const parts: Buffer[] = [Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])];
  const allChunks: Array<readonly [string, Buffer]> = [
    ["IHDR", ihdr],
    ...extraChunks,
    ["IDAT", Buffer.from("px")],
    ["IEND", Buffer.alloc(0)],
  ];
  for (const [type, payload] of allChunks) {
    const lenBuf = Buffer.alloc(4);
    lenBuf.writeUInt32BE(payload.length, 0);
    parts.push(lenBuf, Buffer.from(type, "ascii"), payload, Buffer.alloc(4));
  }
  return Buffer.concat(parts);
}

describe("Stage-1 Security Ingress Gate & Multimodal Routing (MeowGate)", () => {
  it("sanitizes zero-width, BiDi, Unicode Tags & full-width chars across atomic REST endpoints", async () => {
    const fts = new Fts5StrongSignalIndex();
    fts.addFaq({
      docId: "faq-1",
      tenantId: "tenant_a",
      category: "billing",
      question: "invoice reset password",
      answer: "Use the billing portal.",
    });
    const router = new SevenStagePreRouter({
      rules: [
        {
          rule_id: "urgent_refund",
          pattern: /REFUND-\d+/i,
          category: "refund",
          target: RouteTarget.MEOWFLOW,
        },
      ],
      ftsIndex: fts,
    });
    const sc = new MeowGateSidecar({ router });
    const app = createApp(sc);
    const tok = issueGateBearerToken({ tenantId: "tenant_a", userId: "u1", roles: ["engineer"] });

    try {
      const r1 = await app.inject({
        method: "POST",
        url: "/v1/route",
        headers: { authorization: `Bearer ${tok}`, host: "127.0.0.1:8095" },
        payload: { text: "ＲＥ\u200bＦＵＮＤ\u202e-\u{e0041}12345" },
      });
      expect(r1.statusCode).toBe(200);
      expect(r1.json()["stage_resolved"]).toBe("L0_rule:urgent_refund");
      expect(r1.json()["target"]).toBe("meowflow");

      const r2 = await app.inject({
        method: "POST",
        url: "/v1/route",
        headers: { authorization: `Bearer ${tok}`, host: "127.0.0.1:8095" },
        payload: { text: "in\u200bvoice re\u200cset pass\u202eword" },
      });
      expect(r2.statusCode).toBe(200);
      expect(r2.json()["stage_resolved"]).toBe("L1_fts5_strong_signal");

      const r3 = await app.inject({
        method: "POST",
        url: "/v1/extract/compliance",
        headers: { authorization: `Bearer ${tok}`, host: "127.0.0.1:8095" },
        payload: { document_text: "卖\u200b方: Vendor-Alpha\n账期: 30天\n价税合计: 1000.00" },
      });
      expect(r3.statusCode).toBe(200);
      expect(r3.json()["extracted"]["vendor_name"]).toBe("Vendor-Alpha");
      expect(r3.json()["verdict"]).toBe("pass");
    } finally {
      await app.close();
      await sc.aclose();
    }

    expect(sanitizeIngressText("ab\u200b\u00ad\u{e0041}<|im_start|>cd")).toBe("ab[CTRL_STRIPPED]cd");
  });

  it("enforces magic-byte MIME sniff, xref-preserving PDF/DOCX/PNG strip, image bomb, pinned URL & anti-zip-bomb", async () => {
    const gate = new SafeIngressGate();
    const sc = buildDefaultSidecar();
    const principal = createPrincipal({
      tenant_id: "t1",
      user_id: "u1",
      roles: ["engineer"],
      scopes: ["read", "write"],
    });

    try {
      const header = "%PDF-1.7\n";
      const obj1 = "1 0 obj << /Author (Bob Secret) /Creator <4142> /Annots [2 0 R] >> endobj\n";
      const xmp = "<x:xmpmeta>HIDDEN</x:xmpmeta>\n";
      const xrefOff = header.length + obj1.length + xmp.length;
      const rawPdf = Buffer.from(
        `${header}${obj1}${xmp}xref\n0 1\nstartxref\n${xrefOff}\n%%EOF\n`,
        "latin1",
      );

      expect(sniffMimeType(rawPdf, { declaredMime: "text/plain" })).toBe("application/pdf");
      const [dec] = await sc.preRoute({
        text: "scan",
        principal,
        mimeType: "text/plain",
        rawBytes: rawPdf,
      });
      expect(dec.stage_resolved).toBe("L0_mime_router");

      const prepPdf = sc.prepareDocumentIngress({
        rawBytes: rawPdf,
        mimeType: "text/plain",
        pageProbes: [
          [500, 0.05, false],
          [5, 0.9, false],
        ],
      });
      expect(prepPdf.effective_mime).toBe("application/pdf");
      expect(prepPdf.cleaned_bytes.length).toBe(rawPdf.length);
      expect(prepPdf.cleaned_bytes.subarray(xrefOff, xrefOff + 4).toString("latin1")).toBe("xref");
      expect(prepPdf.cleaned_bytes.toString("latin1")).not.toContain("Bob Secret");
      expect(prepPdf.page_routes.map((r) => r.tier)).toEqual(["flash_text", "vlm_crop"]);

      const docx = buildZipArchive({
        "word/document.xml": Buffer.from("<w:document>Contract</w:document>"),
        "docProps/core.xml": Buffer.from("<dc:creator>Hidden</dc:creator>"),
      });
      const prepDocx = gate.prepareDocumentForExtraction(docx, { filename: "agreement.docx" });
      expect(prepDocx.metadata_segments_stripped).toBe(1);
      const docxFiles = safeExtractZipBytes(prepDocx.cleaned_bytes);
      expect(Object.keys(docxFiles).some((k) => k.toLowerCase().startsWith("docprops/"))).toBe(false);

      const safePng = makePng(800, 600, [["tEXt", Buffer.from("Comment\0Internal")]]);
      const prepPng = gate.prepareDocumentForExtraction(safePng, { mimeType: "text/plain" });
      expect(prepPng.effective_mime).toBe("image/png");
      expect(prepPng.metadata_segments_stripped).toBe(1);
      expect(prepPng.image_dimensions?.width).toBe(800);

      expect(() =>
        gate.prepareDocumentForExtraction(makePng(30000, 30000), { mimeType: "image/png" }),
      ).toThrow(PolicyDeniedError);

      const mockFetch = async (url: string): Promise<Response> => {
        if (url.endsWith("/redir")) {
          return new Response(null, { status: 302, headers: { Location: "http://127.0.0.1/admin" } });
        }
        return new Response("clean-payload", { status: 200 });
      };
      const fetched = await sc.fetchUrlSafely({
        url: "https://files.example.com/doc.txt",
        allowedDomains: ["files.example.com"],
        resolverOverride: { "files.example.com": ["93.184.216.34"] },
        fetchImpl: mockFetch,
      });
      expect(fetched.body.toString("utf8")).toBe("clean-payload");
      expect(fetched.pinned.pinned_ip).toBe("93.184.216.34");

      await expect(
        sc.fetchUrlSafely({
          url: "https://files.example.com/redir",
          allowedDomains: ["files.example.com"],
          resolverOverride: { "files.example.com": ["93.184.216.34"] },
          fetchImpl: mockFetch,
        }),
      ).rejects.toThrow(PolicyDeniedError);

      const badZip = buildZipArchive({ "../escape.txt": Buffer.from("evil") });
      expect(() => sc.unpackBatchZip({ rawZip: badZip })).toThrow(PolicyDeniedError);

      const okZip = buildZipArchive({ "batch/a.txt": Buffer.from("item-a") });
      const unpacked = sc.unpackBatchZip({ rawZip: okZip });
      expect(unpacked["batch/a.txt"]?.toString("utf8")).toBe("item-a");
    } finally {
      await sc.aclose();
    }
  });
});
