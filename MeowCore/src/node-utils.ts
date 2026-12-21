/**
 * Shared Node.js 24+ / TypeScript Runtime Primitives for the MeowAI-js Template Suite.
 *
 * Centralizes low-level filesystem, text, CLI, glob, RFC 3986, and hardened TAR/Gzip
 * helpers in Layer-0 `@meowai/core` (ADR-001) so the 7 sibling services never duplicate
 * subtle boundary/security bugs.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";

import { SandboxSecurityError } from "./security.js";

/**
 * Split lines consistently without producing a phantom trailing empty line when input
 * ends with `\n` or `\r\n` (empty string yields `[]`).
 */
export function splitLines(text: string): string[] {
  if (text.length === 0) return [];
  const trimmed = text.endsWith("\r\n")
    ? text.slice(0, -2)
    : text.endsWith("\n") || text.endsWith("\r")
      ? text.slice(0, -1)
      : text;
  return trimmed.split(/\r\n|\n|\r/);
}

/**
 * Truncate a string to at most `maxBytes` UTF-8 bytes without EVER splitting a UTF-16
 * surrogate pair (`0xD800..0xDBFF`). Returns `[truncatedText, wasTruncated]`.
 */
export function truncateUtf8Safe(text: string, maxBytes: number): [string, boolean] {
  if (maxBytes <= 0) {
    return ["", text.length > 0];
  }
  if (Buffer.byteLength(text, "utf8") <= maxBytes) {
    return [text, false];
  }
  let lo = 0;
  let hi = text.length;
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (Buffer.byteLength(text.slice(0, mid), "utf8") <= maxBytes) {
      lo = mid;
    } else {
      hi = mid - 1;
    }
  }
  // Never leave a dangling UTF-16 high surrogate at the cut boundary
  if (lo > 0) {
    const lastCode = text.charCodeAt(lo - 1);
    if (lastCode >= 0xd800 && lastCode <= 0xdbff) {
      lo -= 1;
    }
  }
  return [text.slice(0, lo), true];
}

/**
 * Determine whether the current ES module is the direct CLI entrypoint, resolving symlinks
 * (`npx`, `node_modules/.bin/*`) and Windows/POSIX path separators cleanly.
 */
export function isMainCliEntry(
  importMetaUrl: string,
  argv1: string | undefined = typeof process !== "undefined" ? process.argv[1] : undefined,
): boolean {
  if (!argv1) return false;
  try {
    const entryPath = fileURLToPath(importMetaUrl);
    return fs.realpathSync(argv1) === fs.realpathSync(entryPath);
  } catch {
    return false;
  }
}

/**
 * POSIX fnmatch with dotAll (`s`) semantics so embedded `\n` in file paths can NEVER
 * bypass protected-path globs (e.g. `*.pem`, `.env.*`), and leading `^` in `[...]` is
 * treated literally rather than negated (POSIX uses `!` for negation).
 */
export function fnmatch(text: string, pattern: string): boolean {
  let i = 0;
  const n = pattern.length;
  let regexStr = "^";
  while (i < n) {
    const c = pattern[i]!;
    i += 1;
    if (c === "*") {
      regexStr += ".*";
    } else if (c === "?") {
      regexStr += ".";
    } else if (c === "[") {
      let j = i;
      if (j < n && pattern[j] === "!") j += 1;
      if (j < n && pattern[j] === "]") j += 1;
      while (j < n && pattern[j] !== "]") j += 1;
      if (j >= n) {
        regexStr += "\\[";
      } else {
        let stuff = pattern.slice(i, j).replaceAll("\\", "\\\\");
        if (stuff.startsWith("!")) {
          stuff = `^${stuff.slice(1)}`;
        } else if (stuff.startsWith("^")) {
          stuff = `\\^${stuff.slice(1)}`;
        }
        regexStr += `[${stuff}]`;
        i = j + 1;
      }
    } else {
      regexStr += c.replace(/[.+^${}()|\\]/g, "\\$&");
    }
  }
  regexStr += "$";
  return new RegExp(regexStr, "s").test(text);
}

/**
 * Strict RFC 3986 percent-encoding (including `!`, `'`, `(`, `)`, `*` which JS
 * `encodeURIComponent` leaves unescaped) for DLP redaction and signature bases.
 */
export function rfc3986EncodeAll(raw: string): string {
  return encodeURIComponent(raw).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

/**
 * Resolve a potentially non-existent or dangling-symlink path by calling `fs.realpathSync`
 * on the deepest existing ancestor and explicitly chasing dangling symlink targets.
 */
export function resolveWithExistingRealpath(targetPath: string, maxSymlinkHops = 32): string {
  let current = path.resolve(targetPath);
  for (let hop = 0; hop < maxSymlinkHops; hop += 1) {
    const partsToReattach: string[] = [];
    let cursor = current;
    let resolvedViaLink = false;

    while (true) {
      let lstat: fs.Stats | null = null;
      try {
        lstat = fs.lstatSync(cursor);
      } catch {
        lstat = null;
      }

      if (lstat !== null) {
        if (lstat.isSymbolicLink()) {
          const linkTarget = fs.readlinkSync(cursor);
          const resolvedLink = path.isAbsolute(linkTarget)
            ? linkTarget
            : path.resolve(path.dirname(cursor), linkTarget);
          current =
            partsToReattach.length > 0
              ? path.join(resolvedLink, ...partsToReattach)
              : resolvedLink;
          resolvedViaLink = true;
          break;
        }
        let realBase: string;
        try {
          realBase = fs.realpathSync(cursor);
        } catch {
          realBase = cursor;
        }
        return partsToReattach.length > 0 ? path.join(realBase, ...partsToReattach) : realBase;
      }

      const parent = path.dirname(cursor);
      if (parent === cursor) {
        return partsToReattach.length > 0 ? path.join(cursor, ...partsToReattach) : cursor;
      }
      partsToReattach.unshift(path.basename(cursor));
      cursor = parent;
    }

    if (!resolvedViaLink) {
      return current;
    }
  }
  throw new SandboxSecurityError(`SYMLINK_LOOP_EXCEEDED:${targetPath}`);
}

// ---------------------------------------------------------------------------
// Hardened TAR / TAR.GZ Parser (Fail-Closed Checksum, Compression Magic, PAX Bytes)
// ---------------------------------------------------------------------------

export interface ParsedTarEntry {
  readonly name: string;
  readonly typeflag: string;
  readonly size: number;
  readonly linkname: string;
}

function parsePaxRecordsBytes(buf: Buffer): Record<string, string> {
  const out: Record<string, string> = {};
  let idx = 0;
  while (idx < buf.length) {
    const sp = buf.indexOf(0x20, idx);
    if (sp < 0) break;
    const lenStr = buf.subarray(idx, sp).toString("ascii");
    const recLen = Number.parseInt(lenStr, 10);
    if (!Number.isSafeInteger(recLen) || recLen <= sp - idx + 1 || idx + recLen > buf.length) {
      break;
    }
    // Strip trailing LF inside record
    const end = buf[idx + recLen - 1] === 0x0a ? idx + recLen - 1 : idx + recLen;
    const record = buf.subarray(sp + 1, end).toString("utf8");
    const eq = record.indexOf("=");
    if (eq > 0) {
      out[record.slice(0, eq)] = record.slice(eq + 1);
    }
    idx += recLen;
  }
  return out;
}

function verifyTarHeaderChecksum(block: Buffer): boolean {
  const storedRaw = block.subarray(148, 156).toString("ascii").replace(/\0.*$/, "").trim();
  if (!/^[0-7]+$/.test(storedRaw)) {
    return false;
  }
  const stored = Number.parseInt(storedRaw, 8);
  let unsignedSum = 0;
  let signedSum = 0;
  for (let i = 0; i < 512; i += 1) {
    const b = i >= 148 && i < 156 ? 0x20 : block[i]!;
    unsignedSum += b;
    signedSum += b >= 128 ? b - 256 : b;
  }
  return stored === unsignedSum || stored === signedSum;
}

function parseTarSizeField(sizeBuf: Buffer): number {
  if ((sizeBuf[0]! & 0x80) !== 0) {
    // GNU base-256 big-endian binary size (reject negative high bit 0x40)
    if ((sizeBuf[0]! & 0x40) !== 0) {
      throw new SandboxSecurityError("TAR_NEGATIVE_BINARY_SIZE_DENIED");
    }
    let val = BigInt(sizeBuf[0]! & 0x3f);
    for (let i = 1; i < sizeBuf.length; i += 1) {
      val = (val << 8n) | BigInt(sizeBuf[i]!);
    }
    if (val > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new SandboxSecurityError("TAR_SIZE_OVERFLOW_DENIED");
    }
    return Number(val);
  }
  const oct = sizeBuf.toString("ascii").replace(/\0.*$/, "").trim();
  if (oct === "") return 0;
  if (!/^[0-7]+$/.test(oct)) {
    throw new SandboxSecurityError(`TAR_INVALID_OCTAL_SIZE:${oct}`);
  }
  const parsed = Number.parseInt(oct, 8);
  if (!Number.isSafeInteger(parsed) || parsed < 0) {
    throw new SandboxSecurityError(`TAR_INVALID_SIZE:${oct}`);
  }
  return parsed;
}

/**
 * Parse a TAR or TAR.GZ archive fail-closed:
 * - Rejects unsupported compression formats (bzip2, xz) instead of silently skipping entries
 * - Bounds `gunzipSync` with `maxOutputLength` to block Gzip OOM bombs
 * - Verifies every 512-byte header checksum & strict octal/base-256 sizes
 * - Parses PAX extended headers (`x` local & `g` global) by UTF-8 byte length
 */
export function parseTarEntriesSafe(raw: Buffer, maxUncompressedBytes: number): ParsedTarEntry[] {
  if (raw.length === 0) return [];

  // Reject unsupported compression magic fail-closed
  if (raw.length >= 3 && raw[0] === 0x42 && raw[1] === 0x5a && raw[2] === 0x68) {
    throw new SandboxSecurityError("TAR_UNSUPPORTED_COMPRESSION:bzip2");
  }
  if (
    raw.length >= 6 &&
    raw[0] === 0xfd &&
    raw[1] === 0x37 &&
    raw[2] === 0x7a &&
    raw[3] === 0x58 &&
    raw[4] === 0x5a &&
    raw[5] === 0x00
  ) {
    throw new SandboxSecurityError("TAR_UNSUPPORTED_COMPRESSION:xz");
  }

  let data = raw;
  if (raw.length >= 2 && raw[0] === 0x1f && raw[1] === 0x8b) {
    const gzipCap = Math.max(1024, maxUncompressedBytes + 1024 * 1024);
    try {
      data = zlib.gunzipSync(raw, { maxOutputLength: gzipCap });
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code ?? "";
      const msg = err instanceof Error ? err.message : "";
      if (
        code === "ERR_BUFFER_TOO_LARGE" ||
        msg.includes("maxOutputLength") ||
        msg.includes("Cannot create a Buffer")
      ) {
        throw new SandboxSecurityError(`TAR_GZIP_BOMB_EXCEEDS_CAP:>${maxUncompressedBytes}`);
      }
      throw new SandboxSecurityError(`TAR_CORRUPT_GZIP:${msg}`);
    }
  }

  const entries: ParsedTarEntry[] = [];
  let offset = 0;
  let globalPax: Record<string, string> = {};
  let nextPax: Record<string, string> = {};
  let nextLongName: string | null = null;
  let nextLongLink: string | null = null;

  while (offset + 512 <= data.length) {
    const header = data.subarray(offset, offset + 512);
    // Standard end-of-archive zero block
    if (header.every((b) => b === 0)) {
      break;
    }
    if (!verifyTarHeaderChecksum(header)) {
      throw new SandboxSecurityError(`TAR_INVALID_HEADER_CHECKSUM:offset=${offset}`);
    }

    const nameField = header.subarray(0, 100).toString("utf8").replace(/\0.*$/, "");
    const prefixField = header.subarray(345, 500).toString("utf8").replace(/\0.*$/, "");
    const linkField = header.subarray(157, 257).toString("utf8").replace(/\0.*$/, "");
    const typeflag = String.fromCharCode(header[156] || 0x30);
    const size = parseTarSizeField(header.subarray(124, 136));

    const dataStart = offset + 512;
    const dataEnd = dataStart + size;
    if (dataEnd > data.length) {
      throw new SandboxSecurityError(`TAR_TRUNCATED_ENTRY:offset=${offset}`);
    }
    const paddedSize = Math.ceil(size / 512) * 512;
    const payload = data.subarray(dataStart, dataEnd);
    offset = dataStart + paddedSize;

    if (typeflag === "g") {
      globalPax = { ...globalPax, ...parsePaxRecordsBytes(payload) };
      continue;
    }
    if (typeflag === "x") {
      nextPax = { ...nextPax, ...parsePaxRecordsBytes(payload) };
      continue;
    }
    if (typeflag === "L") {
      nextLongName = payload.toString("utf8").replace(/\0.*$/, "");
      continue;
    }
    if (typeflag === "K") {
      nextLongLink = payload.toString("utf8").replace(/\0.*$/, "");
      continue;
    }

    const effectivePax = { ...globalPax, ...nextPax };
    const defaultName = prefixField ? `${prefixField}/${nameField}` : nameField;
    const name = effectivePax["path"] ?? nextLongName ?? defaultName;
    const linkname = effectivePax["linkpath"] ?? nextLongLink ?? linkField;
    const effectiveSize =
      effectivePax["size"] !== undefined ? Number.parseInt(effectivePax["size"], 10) : size;
    if (!Number.isSafeInteger(effectiveSize) || effectiveSize < 0) {
      throw new SandboxSecurityError(`TAR_INVALID_PAX_SIZE:${effectivePax["size"]}`);
    }

    entries.push({
      name,
      typeflag,
      size: effectiveSize,
      linkname,
    });
    nextPax = {};
    nextLongName = null;
    nextLongLink = null;
  }

  return entries;
}
