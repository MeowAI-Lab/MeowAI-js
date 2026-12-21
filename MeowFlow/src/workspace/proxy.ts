/**
 * Zero-Credential Control Plane: DNS-Pinning SSRF Guard, Egress Credential Proxy & Safe Archive Guard.
 */

import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import net from "node:net";
import zlib from "node:zlib";

import { isForbiddenIp } from "@meowai/core";

import { PolicyDeniedError } from "../domain/errors.js";

export type ResolverFn = (host: string, port: number) => string[];

function intToIpv4(val: number): string {
  return `${(val >>> 24) & 0xff}.${(val >>> 16) & 0xff}.${(val >>> 8) & 0xff}.${val & 0xff}`;
}

export function isIpBlocked(ipText: string): boolean {
  const [blocked] = isForbiddenIp(ipText);
  return blocked;
}

function defaultResolver(host: string, _port: number): string[] {
  const script =
    "const dns=require('node:dns');dns.lookup(process.argv[1],{all:true},(e,a)=>{if(e){process.exit(1);}console.log(JSON.stringify(a.map(x=>x.address)));});";
  try {
    const out = execFileSync(process.execPath, ["-e", script, host], {
      encoding: "utf8",
      timeout: 5000,
    }).trim();
    const parsed = JSON.parse(out) as string[];
    return [...new Set(parsed)].sort();
  } catch {
    return [];
  }
}

export interface PinnedEndpoint {
  readonly scheme: string;
  readonly host: string;
  readonly pinned_ip: string;
  readonly port: number;
  readonly path: string;
}

export class DnsPinningSsrfGuard {
  public readonly allowed_domains: ReadonlySet<string> | null;
  private readonly resolver: ResolverFn;

  public constructor(
    options: {
      allowedDomains?: Iterable<string> | null;
      resolver?: ResolverFn | null;
    } = {},
  ) {
    this.allowed_domains = options.allowedDomains
      ? new Set(Array.from(options.allowedDomains, (d) => d.toLowerCase()))
      : null;
    this.resolver = options.resolver ?? defaultResolver;
  }

  public validateAndPin(url: string): PinnedEndpoint {
    let parsed: URL;
    try {
      parsed = new URL(url);
    } catch {
      throw new PolicyDeniedError(`Invalid URL '${url}'.`, { ruleId: "SSRF_SCHEME_DENY" });
    }
    const scheme = parsed.protocol.replace(/:$/, "").toLowerCase();
    if (scheme !== "http" && scheme !== "https") {
      throw new PolicyDeniedError(
        `Disallowed URL scheme '${scheme}'; only http/https permitted.`,
        { ruleId: "SSRF_SCHEME_DENY" },
      );
    }
    const host = parsed.hostname.trim().toLowerCase().replace(/^\[|\]$/g, "");
    if (!host) {
      throw new PolicyDeniedError("URL missing hostname.", { ruleId: "SSRF_MISSING_HOST" });
    }
    if (this.allowed_domains !== null && !this.allowed_domains.has(host)) {
      throw new PolicyDeniedError(`Host '${host}' is outside egress domain allowlist.`, {
        ruleId: "EGRESS_DOMAIN_DENY",
      });
    }
    const port = parsed.port ? Number(parsed.port) : scheme === "https" ? 443 : 80;

    if (net.isIP(host) !== 0) {
      if (isIpBlocked(host)) {
        throw new PolicyDeniedError(`Blocked private/loopback/IMDS literal IP '${host}'.`, {
          ruleId: "SSRF_BLOCKED_IP",
        });
      }
      return Object.freeze({
        scheme,
        host,
        pinned_ip: host,
        port,
        path: parsed.pathname || "/",
      });
    }

    const resolvedIps = this.resolver(host, port);
    if (resolvedIps.length === 0) {
      throw new PolicyDeniedError(`DNS resolution returned no IPs for '${host}'.`, {
        ruleId: "SSRF_DNS_EMPTY",
      });
    }
    for (const ipText of resolvedIps) {
      if (isIpBlocked(ipText)) {
        throw new PolicyDeniedError(
          `Host '${host}' resolved to blocked internal/IMDS IP '${ipText}'.`,
          { ruleId: "SSRF_BLOCKED_IP" },
        );
      }
    }
    return Object.freeze({
      scheme,
      host,
      pinned_ip: resolvedIps[0]!,
      port,
      path: parsed.pathname || "/",
    });
  }
}

export function scrubCrossOriginRedirectHeaders(options: {
  sourceUrl: string;
  targetUrl: string;
  headers: Record<string, string>;
}): Record<string, string> {
  const s = new URL(options.sourceUrl);
  const t = new URL(options.targetUrl);
  const sPort = s.port || (s.protocol === "https:" ? "443" : "80");
  const tPort = t.port || (t.protocol === "https:" ? "443" : "80");
  const sameOrigin =
    s.protocol.toLowerCase() === t.protocol.toLowerCase() &&
    s.hostname.toLowerCase() === t.hostname.toLowerCase() &&
    sPort === tPort;
  if (sameOrigin) {
    return { ...options.headers };
  }
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(options.headers)) {
    const lower = k.toLowerCase();
    if (lower !== "authorization" && lower !== "cookie" && lower !== "proxy-authorization") {
      out[k] = v;
    }
  }
  return out;
}

export interface ReversedTunnelSession {
  readonly job_id: string;
  readonly uds_path: string;
  readonly ephemeral_token: string;
}

function timingSafeEqualString(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export class ZeroCredentialEgressProxy {
  public readonly ssrf_guard: DnsPinningSsrfGuard;
  private readonly hostCredentials = new Map<string, Record<string, string>>();
  private readonly activeTunnels = new Map<string, ReversedTunnelSession>();

  public constructor(options: {
    ssrfGuard: DnsPinningSsrfGuard;
    hostCredentials?: Record<string, Record<string, string>> | null;
  }) {
    this.ssrf_guard = options.ssrfGuard;
    for (const [host, creds] of Object.entries(options.hostCredentials ?? {})) {
      this.hostCredentials.set(host.toLowerCase(), { ...creds });
    }
  }

  public openTunnel(
    jobId: string,
    options: { udsDir?: string } = {},
  ): ReversedTunnelSession {
    const udsDir = options.udsDir ?? "/tmp/meowflow_uds";
    const session: ReversedTunnelSession = Object.freeze({
      job_id: jobId,
      uds_path: `${udsDir}/${jobId}/proxy.sock`,
      ephemeral_token: crypto.randomBytes(32).toString("hex"),
    });
    this.activeTunnels.set(jobId, session);
    return session;
  }

  public closeTunnel(jobId: string): void {
    this.activeTunnels.delete(jobId);
  }

  public prepareOutboundRequest(options: {
    jobId: string;
    tunnelToken: string;
    url: string;
    callerHeaders?: Record<string, string> | null;
  }): readonly [PinnedEndpoint, Record<string, string>] {
    const session = this.activeTunnels.get(options.jobId);
    if (!session || !timingSafeEqualString(session.ephemeral_token, options.tunnelToken)) {
      throw new PolicyDeniedError("Invalid or expired zero-credential tunnel token.", {
        ruleId: "TUNNEL_AUTH_DENY",
      });
    }
    const pinned = this.ssrf_guard.validateAndPin(options.url);
    const merged: Record<string, string> = { ...(options.callerHeaders ?? {}) };
    const injected = this.hostCredentials.get(pinned.host);
    if (injected) {
      Object.assign(merged, injected);
    }
    return [pinned, merged];
  }
}

interface ParsedZipEntry {
  filename: string;
  fileSize: number;
  externalAttr: number;
}

function parseZipCentralDirectory(buf: Buffer): ParsedZipEntry[] {
  // Locate End of Central Directory (EOCD) signature 0x06054b50 from end of buffer.
  const minEocd = 22;
  if (buf.length < minEocd) {
    throw new Error("Invalid ZIP archive: too short");
  }
  const searchStart = Math.max(0, buf.length - 65557);
  let eocdOffset = -1;
  for (let i = buf.length - minEocd; i >= searchStart; i -= 1) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset === -1) {
    throw new Error("Invalid ZIP archive: EOCD not found");
  }
  const totalEntries = buf.readUInt16LE(eocdOffset + 10);
  const cdOffset = buf.readUInt32LE(eocdOffset + 16);

  const entries: ParsedZipEntry[] = [];
  let cursor = cdOffset;
  for (let i = 0; i < totalEntries; i += 1) {
    if (cursor + 46 > buf.length || buf.readUInt32LE(cursor) !== 0x02014b50) {
      throw new Error("Invalid ZIP central directory header");
    }
    const uncompressedSize = buf.readUInt32LE(cursor + 24);
    const nameLen = buf.readUInt16LE(cursor + 28);
    const extraLen = buf.readUInt16LE(cursor + 30);
    const commentLen = buf.readUInt16LE(cursor + 32);
    const externalAttr = buf.readUInt32LE(cursor + 38);
    const filename = buf.subarray(cursor + 46, cursor + 46 + nameLen).toString("utf8");
    entries.push({ filename, fileSize: uncompressedSize, externalAttr });
    cursor += 46 + nameLen + extraLen + commentLen;
  }
  return entries;
}

interface ParsedTarEntry {
  name: string;
  size: number;
  typeflag: string;
}

function parsePaxRecords(data: Buffer): Record<string, string> {
  const out: Record<string, string> = {};
  let pos = 0;
  while (pos < data.length) {
    const spaceIdx = data.indexOf(0x20, pos);
    if (spaceIdx === -1) {
      throw new PolicyDeniedError("Malformed PAX extended header record (missing delimiter).", {
        ruleId: "TAR_INVALID_PAX",
      });
    }
    const lenStr = data.subarray(pos, spaceIdx).toString("latin1");
    if (!/^\d+$/.test(lenStr)) {
      throw new PolicyDeniedError(`Malformed PAX record length '${lenStr}'.`, {
        ruleId: "TAR_INVALID_PAX",
      });
    }
    const recLen = Number.parseInt(lenStr, 10);
    if (
      !Number.isSafeInteger(recLen) ||
      recLen <= spaceIdx - pos + 1 ||
      pos + recLen > data.length
    ) {
      throw new PolicyDeniedError(`Invalid PAX record length ${recLen}.`, {
        ruleId: "TAR_INVALID_PAX",
      });
    }
    const recordBuf = data.subarray(spaceIdx + 1, pos + recLen);
    if (recordBuf[recordBuf.length - 1] !== 0x0a) {
      throw new PolicyDeniedError("Malformed PAX record (missing trailing newline).", {
        ruleId: "TAR_INVALID_PAX",
      });
    }
    const bodyBuf = recordBuf.subarray(0, recordBuf.length - 1);
    const eqIdx = bodyBuf.indexOf(0x3d);
    if (eqIdx === -1) {
      throw new PolicyDeniedError("Malformed PAX record (missing '=').", {
        ruleId: "TAR_INVALID_PAX",
      });
    }
    const key = bodyBuf.subarray(0, eqIdx).toString("utf8");
    const val = bodyBuf.subarray(eqIdx + 1).toString("utf8");
    out[key] = val;
    pos += recLen;
  }
  return out;
}

function verifyTarHeaderChecksum(header: Buffer): void {
  const rawChksum = header.subarray(148, 156);
  const nulIdx = rawChksum.indexOf(0);
  const chksumSlice = nulIdx === -1 ? rawChksum : rawChksum.subarray(0, nulIdx);
  for (let i = 0; i < chksumSlice.length; i += 1) {
    if (chksumSlice[i]! >= 0x80) {
      throw new PolicyDeniedError("Malformed TAR header checksum (non-ASCII).", {
        ruleId: "TAR_INVALID_CHECKSUM",
      });
    }
  }
  const chksumStr = chksumSlice.toString("latin1").trim();
  if (!/^[0-7]+$/.test(chksumStr)) {
    throw new PolicyDeniedError("Malformed TAR header checksum (non-octal).", {
      ruleId: "TAR_INVALID_CHECKSUM",
    });
  }
  const stored = Number.parseInt(chksumStr, 8);
  let unsignedSum = 0;
  let signedSum = 0;
  for (let i = 0; i < 512; i += 1) {
    const b = i >= 148 && i < 156 ? 0x20 : header[i]!;
    unsignedSum += b;
    signedSum += b < 128 ? b : b - 256;
  }
  if (stored !== unsignedSum && stored !== signedSum) {
    throw new PolicyDeniedError(
      `TAR header checksum mismatch (stored=${stored}, computed=${unsignedSum}).`,
      { ruleId: "TAR_INVALID_CHECKSUM" },
    );
  }
}

function parseTarOctalSize(field: Buffer): number {
  const nulIdx = field.indexOf(0);
  const slice = nulIdx === -1 ? field : field.subarray(0, nulIdx);
  for (let i = 0; i < slice.length; i += 1) {
    if (slice[i]! >= 0x80) {
      throw new PolicyDeniedError("Malformed TAR header size (non-octal binary encoding).", {
        ruleId: "TAR_INVALID_SIZE",
      });
    }
  }
  const sizeOct = slice.toString("latin1").trim();
  if (sizeOct === "") {
    return 0;
  }
  if (!/^[0-7]+$/.test(sizeOct)) {
    throw new PolicyDeniedError(`Malformed TAR header size '${sizeOct}' (non-octal).`, {
      ruleId: "TAR_INVALID_SIZE",
    });
  }
  const size = Number.parseInt(sizeOct, 8);
  if (!Number.isSafeInteger(size) || size < 0) {
    throw new PolicyDeniedError(`Invalid TAR header size '${sizeOct}'.`, {
      ruleId: "TAR_INVALID_SIZE",
    });
  }
  return size;
}

function parseTarEntries(raw: Buffer, maxUncompressedBytes: number): ParsedTarEntry[] {
  // Reject unknown/unsupported compressed TAR streams fail-closed.
  if (raw.length >= 3 && raw[0] === 0x42 && raw[1] === 0x5a && raw[2] === 0x68) {
    throw new PolicyDeniedError(
      "Unsupported TAR compression magic (bzip2 'BZh') rejected fail-closed.",
      { ruleId: "TAR_UNSUPPORTED_COMPRESSION" },
    );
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
    throw new PolicyDeniedError(
      "Unsupported TAR compression magic (xz) rejected fail-closed.",
      { ruleId: "TAR_UNSUPPORTED_COMPRESSION" },
    );
  }

  let buf: Buffer;
  if (raw.length >= 2 && raw[0] === 0x1f && raw[1] === 0x8b) {
    try {
      buf = zlib.gunzipSync(raw, {
        maxOutputLength: maxUncompressedBytes + 1024 * 1024,
      });
    } catch (err) {
      const code = (err as NodeJS.ErrnoException | undefined)?.code;
      if (code === "ERR_BUFFER_TOO_LARGE" || code === "ERR_OUT_OF_RANGE") {
        throw new PolicyDeniedError(
          "Gzip TAR uncompressed byte cap exceeded (Gzip Bomb blocked).",
          { ruleId: "TAR_BOMB_BYTES" },
        );
      }
      throw new PolicyDeniedError(
        `Invalid gzip TAR archive: ${err instanceof Error ? err.message : String(err)}`,
        { ruleId: "TAR_INVALID_ARCHIVE" },
      );
    }
  } else {
    buf = raw;
  }

  if (buf.length > 0 && buf.length < 512) {
    throw new PolicyDeniedError("Truncated TAR archive header (< 512 bytes).", {
      ruleId: "TAR_INVALID_HEADER",
    });
  }

  const entries: ParsedTarEntry[] = [];
  let offset = 0;
  let globalPax: Record<string, string> = {};
  let localPax: Record<string, string> = {};
  let gnuLongName: string | null = null;

  while (offset + 512 <= buf.length) {
    const header = buf.subarray(offset, offset + 512);
    if (header.every((b) => b === 0)) {
      break;
    }
    verifyTarHeaderChecksum(header);
    const rawName = header.subarray(0, 100).toString("utf8").replace(/\0.*$/, "");
    const rawPrefix = header.subarray(345, 500).toString("utf8").replace(/\0.*$/, "");
    const size = parseTarOctalSize(header.subarray(124, 136));
    const typeflag = String.fromCharCode(header[156]!);
    offset += 512;

    if (offset + size > buf.length) {
      throw new PolicyDeniedError("Truncated TAR entry payload exceeds archive bounds.", {
        ruleId: "TAR_TRUNCATED_ENTRY",
      });
    }
    const dataSlice = buf.subarray(offset, offset + size);
    const paddedSize = Math.ceil(size / 512) * 512;
    offset += paddedSize;

    if (typeflag === "g") {
      globalPax = { ...globalPax, ...parsePaxRecords(dataSlice) };
      continue;
    }
    if (typeflag === "x") {
      localPax = { ...localPax, ...parsePaxRecords(dataSlice) };
      continue;
    }
    if (typeflag === "L") {
      gnuLongName = dataSlice.toString("utf8").replace(/\0.*$/, "");
      continue;
    }

    const effectivePax = { ...globalPax, ...localPax };
    const combinedName =
      effectivePax["path"] ??
      gnuLongName ??
      (rawPrefix ? `${rawPrefix}/${rawName}` : rawName);

    let effectiveSize = size;
    if (effectivePax["size"] !== undefined) {
      const paxSizeStr = effectivePax["size"].trim();
      if (!/^\d+$/.test(paxSizeStr)) {
        throw new PolicyDeniedError(`Malformed PAX size '${paxSizeStr}'.`, {
          ruleId: "TAR_INVALID_SIZE",
        });
      }
      effectiveSize = Number.parseInt(paxSizeStr, 10);
      if (!Number.isSafeInteger(effectiveSize) || effectiveSize < 0) {
        throw new PolicyDeniedError(`Invalid PAX size '${paxSizeStr}'.`, {
          ruleId: "TAR_INVALID_SIZE",
        });
      }
    }

    localPax = {};
    gnuLongName = null;

    entries.push({
      name: combinedName,
      size: effectiveSize,
      typeflag,
    });
  }
  return entries;
}

export class SafeArchiveGuard {
  public readonly max_entries: number;
  public readonly max_uncompressed_bytes: number;
  public readonly max_expansion_ratio: number;

  public constructor(
    options: {
      maxEntries?: number;
      maxUncompressedBytes?: number;
      maxExpansionRatio?: number;
    } = {},
  ) {
    this.max_entries = options.maxEntries ?? 200;
    this.max_uncompressed_bytes = options.maxUncompressedBytes ?? 20_000_000;
    this.max_expansion_ratio = options.maxExpansionRatio ?? 50.0;
  }

  public validateZipBytes(rawZip: Uint8Array): string[] {
    const buf = Buffer.from(rawZip);
    const compressedSize = Math.max(1, buf.length);
    let totalUncompressed = 0;
    const names: string[] = [];
    const infos = parseZipCentralDirectory(buf);

    if (infos.length > this.max_entries) {
      throw new PolicyDeniedError(
        `ZIP entry count ${infos.length} exceeds max_entries=${this.max_entries}`,
        { ruleId: "ZIP_ENTRY_CAP" },
      );
    }
    for (const info of infos) {
      if (info.filename.startsWith("/") || info.filename.split("/").includes("..")) {
        throw new PolicyDeniedError(`Zip-Slip traversal blocked: '${info.filename}'`, {
          ruleId: "ZIP_SLIP_DENY",
        });
      }
      const mode = info.externalAttr >>> 16;
      if ((mode & 0o170000) === 0o120000) {
        throw new PolicyDeniedError(`ZIP symlink blocked: '${info.filename}'`, {
          ruleId: "ZIP_SYMLINK_DENY",
        });
      }
      totalUncompressed += info.fileSize;
      if (totalUncompressed > this.max_uncompressed_bytes) {
        throw new PolicyDeniedError(
          "ZIP uncompressed byte limit exceeded (Zip Bomb blocked).",
          { ruleId: "ZIP_BOMB_BYTES" },
        );
      }
      if (totalUncompressed / compressedSize > this.max_expansion_ratio) {
        throw new PolicyDeniedError("ZIP expansion ratio exceeded (Zip Bomb blocked).", {
          ruleId: "ZIP_BOMB_RATIO",
        });
      }
      names.push(info.filename);
    }
    return names;
  }

  public validateTarBytes(rawTar: Uint8Array): string[] {
    const buf = Buffer.from(rawTar);
    let totalBytes = 0;
    const names: string[] = [];
    const members = parseTarEntries(buf, this.max_uncompressed_bytes);

    if (members.length > this.max_entries) {
      throw new PolicyDeniedError(
        `TAR entry count ${members.length} exceeds max_entries=${this.max_entries}`,
        { ruleId: "TAR_ENTRY_CAP" },
      );
    }
    for (const m of members) {
      if (m.name.startsWith("/") || m.name.split("/").includes("..")) {
        throw new PolicyDeniedError(`TAR path traversal blocked: '${m.name}'`, {
          ruleId: "TAR_TRAVERSAL_DENY",
        });
      }
      if (m.typeflag === "2" || m.typeflag === "1") {
        throw new PolicyDeniedError(
          `TAR symlink/hardlink credential smuggling blocked: '${m.name}'`,
          { ruleId: "TAR_LINK_SMUGGLE_DENY" },
        );
      }
      totalBytes += m.size;
      if (totalBytes > this.max_uncompressed_bytes) {
        throw new PolicyDeniedError("TAR uncompressed byte cap exceeded.", {
          ruleId: "TAR_BOMB_BYTES",
        });
      }
      names.push(m.name);
    }
    return names;
  }
}

export { intToIpv4 };
