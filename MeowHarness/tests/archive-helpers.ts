/**
 * Zero-dependency pure-Node ZIP & TAR archive builders for deterministic security tests.
 */

import zlib from "node:zlib";

function crc32(buf: Buffer): number {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    crc ^= buf[i]!;
    for (let j = 0; j < 8; j += 1) {
      crc = crc & 1 ? (crc >>> 1) ^ 0xedb88320 : crc >>> 1;
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

export interface ZipEntrySpec {
  name: string;
  content: string | Buffer;
  deflate?: boolean;
  externalAttr?: number;
}

export function buildZipBuffer(entries: readonly ZipEntrySpec[]): Buffer {
  const localParts: Buffer[] = [];
  const centralParts: Buffer[] = [];
  let offset = 0;

  for (const ent of entries) {
    const nameBuf = Buffer.from(ent.name, "utf8");
    const rawData = Buffer.isBuffer(ent.content)
      ? ent.content
      : Buffer.from(ent.content, "utf8");
    const useDeflate = ent.deflate ?? true;
    const compData = useDeflate ? zlib.deflateRawSync(rawData) : rawData;
    const method = useDeflate ? 8 : 0;
    const crc = crc32(rawData);
    const extAttr = ent.externalAttr ?? 0;

    const localHdr = Buffer.alloc(30);
    localHdr.writeUInt32LE(0x04034b50, 0);
    localHdr.writeUInt16LE(20, 4);
    localHdr.writeUInt16LE(0, 6);
    localHdr.writeUInt16LE(method, 8);
    localHdr.writeUInt16LE(0, 10);
    localHdr.writeUInt16LE(0, 12);
    localHdr.writeUInt32LE(crc, 14);
    localHdr.writeUInt32LE(compData.length, 18);
    localHdr.writeUInt32LE(rawData.length, 22);
    localHdr.writeUInt16LE(nameBuf.length, 26);
    localHdr.writeUInt16LE(0, 28);
    localParts.push(localHdr, nameBuf, compData);

    const centralHdr = Buffer.alloc(46);
    centralHdr.writeUInt32LE(0x02014b50, 0);
    centralHdr.writeUInt16LE(0x031e, 4);
    centralHdr.writeUInt16LE(20, 6);
    centralHdr.writeUInt16LE(0, 8);
    centralHdr.writeUInt16LE(method, 10);
    centralHdr.writeUInt16LE(0, 12);
    centralHdr.writeUInt16LE(0, 14);
    centralHdr.writeUInt32LE(crc, 16);
    centralHdr.writeUInt32LE(compData.length, 20);
    centralHdr.writeUInt32LE(rawData.length, 24);
    centralHdr.writeUInt16LE(nameBuf.length, 28);
    centralHdr.writeUInt16LE(0, 30);
    centralHdr.writeUInt16LE(0, 32);
    centralHdr.writeUInt16LE(0, 34);
    centralHdr.writeUInt16LE(0, 36);
    centralHdr.writeUInt32LE(extAttr, 38);
    centralHdr.writeUInt32LE(offset, 42);
    centralParts.push(centralHdr, nameBuf);

    offset += localHdr.length + nameBuf.length + compData.length;
  }

  const cdBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, cdBuf, eocd]);
}

export interface TarEntrySpec {
  name: string;
  content?: Buffer;
  typeflag?: string;
  linkname?: string;
}

export function buildTarBuffer(entries: readonly TarEntrySpec[]): Buffer {
  const parts: Buffer[] = [];
  for (const ent of entries) {
    const hdr = Buffer.alloc(512, 0);
    const data = ent.content ?? Buffer.alloc(0);
    hdr.write(ent.name, 0, 100, "utf8");
    hdr.write("0000644\0", 100, 8, "ascii");
    hdr.write("0000000\0", 108, 8, "ascii");
    hdr.write("0000000\0", 116, 8, "ascii");
    hdr.write(`${data.length.toString(8).padStart(11, "0")}\0`, 124, 12, "ascii");
    hdr.write("00000000000\0", 136, 12, "ascii");
    hdr.fill(0x20, 148, 156);
    hdr.write(ent.typeflag ?? "0", 156, 1, "ascii");
    if (ent.linkname) {
      hdr.write(ent.linkname, 157, 100, "utf8");
    }
    hdr.write("ustar\0", 257, 6, "ascii");
    hdr.write("00", 263, 2, "ascii");

    let chksum = 0;
    for (let i = 0; i < 512; i += 1) chksum += hdr[i]!;
    hdr.write(`${chksum.toString(8).padStart(6, "0")}\0 `, 148, 8, "ascii");

    parts.push(hdr);
    if (data.length > 0) {
      parts.push(data);
      const rem = data.length % 512;
      if (rem !== 0) {
        parts.push(Buffer.alloc(512 - rem, 0));
      }
    }
  }
  parts.push(Buffer.alloc(1024, 0));
  return Buffer.concat(parts);
}
