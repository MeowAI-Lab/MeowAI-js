/**
 * Stage-1 Ingress Security Tests:
 * - Unicode / BiDi / Tag / NFKC normalization
 * - Unified Fail-Closed PII (Luhn bank card, JWT, PEM key, custom placeholder)
 * - Dial-time DNS-pinned `pinnedHttpFetch` (redirect block + streaming byte cap + SSRF block)
 * - Streaming Anti-Zip-Bomb `safeExtractZipBytes` (real post-inflate ratio, symlink, nested zip)
 * - Equal-length PDF `xref`-preserving scrub, DOCX `docProps/*` scrub, PNG chunk scrub & Image Bomb guard
 */

import { describe, expect, it } from "vitest";

import {
  FailClosedPiiRedactor,
  SandboxSecurityError,
  SsrfBlockedError,
  assertSafeImageDimensions,
  buildZipArchive,
  inspectImageDimensions,
  normalizeUntrustedText,
  pinnedHttpFetch,
  safeExtractZipBytes,
  stripEgressFileMetadata,
} from "../src/index.js";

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

function makeJpegWithSof(width: number, height: number): Buffer {
  const sofBody = Buffer.alloc(9);
  sofBody[0] = 8;
  sofBody.writeUInt16BE(height, 1);
  sofBody.writeUInt16BE(width, 3);
  sofBody[5] = 1;
  sofBody[6] = 1;
  sofBody[7] = 0x11;
  sofBody[8] = 0;
  const segLen = Buffer.alloc(2);
  segLen.writeUInt16BE(sofBody.length + 2, 0);
  return Buffer.concat([
    Buffer.from([0xff, 0xd8, 0xff, 0xc0]),
    segLen,
    sofBody,
    Buffer.from([0xff, 0xda, 0x00, 0x02, 0x00, 0xff, 0xd9]),
  ]);
}

function makeSymlinkZip(name: string, target: string): Buffer {
  const zip = buildZipArchive({ [name]: Buffer.from(target, "utf8") });
  // Set POSIX symlink mode (0o120777 << 16) in central directory externalAttr (offset +38 from CDH)
  const cdSig = Buffer.from([0x50, 0x4b, 0x01, 0x02]);
  const cdPos = zip.indexOf(cdSig);
  zip.writeUInt32LE((0o120777 << 16) >>> 0, cdPos + 38);
  return zip;
}

describe("Stage-1 Ingress Security Primitives (MeowCore)", () => {
  it("strips zero-width, BiDi, soft-hyphen, variation selector, Unicode Tags and applies NFKC", () => {
    const raw = "ＡＢＣ\u200b１２３\u202e\u00ad\ufe0f\u{e0041}\u{e0042}ok";
    expect(normalizeUntrustedText(raw)).toBe("ABC123ok");
  });

  it("redacts Luhn bank cards, JWTs, and PEM private keys while preserving non-Luhn IDs and failing closed", () => {
    const pii = new FailClosedPiiRedactor({
      failClosedPlaceholder: "[REDACTED]",
      requireLuhnForCards: true,
    });
    const jwtTok =
      "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMTIzIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    const pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----";
    const res = pii.redact(`card 4532015112830366 order 1234567890123456 tok ${jwtTok} ${pem}`);
    expect(res.redacted_text).not.toContain("4532015112830366");
    expect(res.redacted_text).toContain("1234567890123456");
    expect(res.redacted_text).not.toContain(jwtTok);
    expect(res.redacted_text).not.toContain("PRIVATE KEY");
    expect(res.triggered_labels).toContain("bank_card");
    expect(res.triggered_labels).toContain("bearer_jwt");
    expect(res.triggered_labels).toContain("private_key_pem");

    const broken = new FailClosedPiiRedactor({
      externalDetector: () => {
        throw new Error("detector down");
      },
      failClosedPlaceholder: "[REDACTED]",
    });
    const fc = broken.redact("plaintext secret");
    expect(fc.redacted_text).toBe("[REDACTED]");
    expect(fc.triggered_labels).toEqual(["fail_closed_error"]);
  });

  it("pins DNS IP, blocks 3xx redirects, caps streaming bodies, and blocks IMDS in pinnedHttpFetch", async () => {
    let seenHost = "";
    let seenPinned = "";
    const mockFetch = async (
      url: string,
      init: { headers: Record<string, string>; pinned: { pinned_ip: string } },
    ): Promise<Response> => {
      seenHost = init.headers["Host"] ?? "";
      seenPinned = init.pinned.pinned_ip;
      if (url.endsWith("/redirect")) {
        return new Response(null, {
          status: 302,
          headers: { Location: "http://169.254.169.254/latest/meta-data/" },
        });
      }
      if (url.endsWith("/huge")) {
        return new Response(Buffer.alloc(4096, 0x58), { status: 200 });
      }
      return new Response("hello-pinned", { status: 200 });
    };

    const ok = await pinnedHttpFetch("https://docs.example.com/report.pdf", {
      allowedDomains: ["docs.example.com"],
      resolverOverride: { "docs.example.com": ["93.184.216.34"] },
      fetchImpl: mockFetch,
    });
    expect(ok.status_code).toBe(200);
    expect(ok.body.toString("utf8")).toBe("hello-pinned");
    expect(seenHost).toBe("docs.example.com");
    expect(seenPinned).toBe("93.184.216.34");

    await expect(
      pinnedHttpFetch("https://docs.example.com/redirect", {
        allowedDomains: ["docs.example.com"],
        resolverOverride: { "docs.example.com": ["93.184.216.34"] },
        fetchImpl: mockFetch,
      }),
    ).rejects.toThrow(SsrfBlockedError);

    await expect(
      pinnedHttpFetch("https://docs.example.com/huge", {
        allowedDomains: ["docs.example.com"],
        resolverOverride: { "docs.example.com": ["93.184.216.34"] },
        maxResponseBytes: 512,
        fetchImpl: mockFetch,
      }),
    ).rejects.toThrow(/UPSTREAM_RESPONSE_EXCEEDS_CAP/);

    await expect(
      pinnedHttpFetch("https://evil.example.com/meta", {
        resolverOverride: { "evil.example.com": ["169.254.169.254"] },
        fetchImpl: mockFetch,
      }),
    ).rejects.toThrow(SsrfBlockedError);
  });

  it("enforces live compression ratio, symlink check, and nested zip defense in safeExtractZipBytes", () => {
    const clean = buildZipArchive({ "docs/a.txt": Buffer.from("Invoice INV-1") });
    const out = safeExtractZipBytes(clean);
    expect(out["docs/a.txt"]?.toString("utf8")).toBe("Invoice INV-1");

    const bomb = buildZipArchive({ "zeros.txt": Buffer.alloc(500_000, 0) });
    expect(() =>
      safeExtractZipBytes(bomb, {
        maxTotalUncompressedBytes: 10 * 1024 * 1024,
        maxSingleFileBytes: 10 * 1024 * 1024,
        maxCompressionRatio: 50,
      }),
    ).toThrow(/ZIP_BOMB_COMPRESSION_RATIO_EXCEEDED/);

    const sym = makeSymlinkZip("link.txt", "/etc/passwd");
    expect(() => safeExtractZipBytes(sym)).toThrow(SandboxSecurityError);

    const nested = buildZipArchive({ "inner.zip": clean });
    expect(() => safeExtractZipBytes(nested)).toThrow(/ZIP_NESTED_ARCHIVE_FORBIDDEN/);
  });

  it("preserves exact PDF xref offsets, strips DOCX docProps, strips PNG metadata & blocks image bombs", () => {
    const header = "%PDF-1.7\n";
    const obj1 =
      "1 0 obj << /Author (Alice \\(Corp\\) Secret) /Creator <41424344> /Annots [2 0 R] >> endobj\n";
    const xmp = "<x:xmpmeta xmlns:x='adobe:ns:meta/'>TOP_SECRET_XMP</x:xmpmeta>\n";
    const xrefOff = header.length + obj1.length + xmp.length;
    const rawPdf = Buffer.from(
      `${header}${obj1}${xmp}xref\n0 1\nstartxref\n${xrefOff}\n%%EOF\n`,
      "latin1",
    );

    const [cleanPdf, nPdf] = stripEgressFileMetadata({ mimeType: "application/pdf", raw: rawPdf });
    expect(cleanPdf.length).toBe(rawPdf.length);
    expect(Buffer.from(cleanPdf.subarray(xrefOff, xrefOff + 4)).toString("latin1")).toBe("xref");
    expect(nPdf).toBeGreaterThanOrEqual(4);
    const pdfTxt = Buffer.from(cleanPdf).toString("latin1");
    expect(pdfTxt).not.toContain("Secret");
    expect(pdfTxt).not.toContain("41424344");
    expect(pdfTxt).not.toContain("TOP_SECRET_XMP");
    expect(pdfTxt).toContain("/Annots []");

    const docx = buildZipArchive({
      "word/document.xml": Buffer.from("<w:document>Body</w:document>"),
      "docProps/core.xml": Buffer.from("<dc:creator>CEO</dc:creator>"),
      "docProps/app.xml": Buffer.from("<Company>Secret</Company>"),
    });
    const [cleanDocx, nDocx] = stripEgressFileMetadata({
      mimeType: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
      raw: docx,
      filename: "contract.docx",
    });
    expect(nDocx).toBe(2);
    const docxEntries = safeExtractZipBytes(cleanDocx);
    expect(docxEntries["word/document.xml"]?.toString("utf8")).toContain("Body");
    expect(Object.keys(docxEntries).some((k) => k.toLowerCase().startsWith("docprops/"))).toBe(false);

    const safePng = makePng(640, 480, [["tEXt", Buffer.from("Author\0Alice")]]);
    const dims = inspectImageDimensions(safePng);
    expect(dims).toEqual({ format: "png", width: 640, height: 480, pixel_count: 307_200 });
    expect(assertSafeImageDimensions(safePng)).toEqual(dims);
    const [cleanPng, nPng] = stripEgressFileMetadata({ mimeType: "image/png", raw: safePng });
    expect(nPng).toBe(1);
    expect(Buffer.from(cleanPng).toString("latin1")).not.toContain("Alice");

    expect(() => assertSafeImageDimensions(makePng(25000, 25000))).toThrow(
      /IMAGE_DECOMPRESSION_BOMB_BLOCKED:png:25000x25000/,
    );
    expect(() => assertSafeImageDimensions(makeJpegWithSof(20000, 20000))).toThrow(
      /IMAGE_DECOMPRESSION_BOMB_BLOCKED:jpeg:20000x20000/,
    );
  });
});
