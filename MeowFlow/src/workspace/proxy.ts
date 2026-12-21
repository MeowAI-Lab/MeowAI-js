/**
 * Zero-Credential Control Plane: DNS-Pinning SSRF Guard, Egress Credential Proxy & Safe Archive Guard.
 */

import crypto from "node:crypto";
import dns from "node:dns";
import net from "node:net";

import {
  type ParsedTarEntry,
  SandboxSecurityError,
  isForbiddenIp,
  parseTarEntriesSafe,
} from "@meowai/core";

import { PolicyDeniedError } from "../domain/errors.js";

export type ResolverFn = (host: string, port: number) => string[];
export type AsyncResolverFn = (host: string, port: number) => Promise<string[]>;

function intToIpv4(val: number): string {
  return `${(val >>> 24) & 0xff}.${(val >>> 16) & 0xff}.${(val >>> 8) & 0xff}.${val & 0xff}`;
}

export function isIpBlocked(ipText: string): boolean {
  const [blocked] = isForbiddenIp(ipText);
  return blocked;
}

export interface PinnedEndpoint {
  readonly scheme: string;
  readonly host: string;
  readonly pinned_ip: string;
  readonly port: number;
  readonly path: string;
}

interface ParsedUrlTarget {
  readonly scheme: string;
  readonly host: string;
  readonly port: number;
  readonly path: string;
}

export class DnsPinningSsrfGuard {
  public readonly allowed_domains: ReadonlySet<string> | null;
  private readonly resolver: ResolverFn | null;
  private readonly asyncResolver: AsyncResolverFn | null;

  public constructor(
    options: {
      allowedDomains?: Iterable<string> | null;
      resolver?: ResolverFn | null;
      asyncResolver?: AsyncResolverFn | null;
    } = {},
  ) {
    this.allowed_domains = options.allowedDomains
      ? new Set(Array.from(options.allowedDomains, (d) => d.toLowerCase()))
      : null;
    this.resolver = options.resolver ?? null;
    this.asyncResolver = options.asyncResolver ?? null;
  }

  private preValidateUrl(url: string): ParsedUrlTarget {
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
    return { scheme, host, port, path: parsed.pathname || "/" };
  }

  private tryPinLiteral(target: ParsedUrlTarget): PinnedEndpoint | null {
    if (net.isIP(target.host) === 0) {
      return null;
    }
    if (isIpBlocked(target.host)) {
      throw new PolicyDeniedError(`Blocked private/loopback/IMDS literal IP '${target.host}'.`, {
        ruleId: "SSRF_BLOCKED_IP",
      });
    }
    return Object.freeze({
      scheme: target.scheme,
      host: target.host,
      pinned_ip: target.host,
      port: target.port,
      path: target.path,
    });
  }

  private finalizePin(target: ParsedUrlTarget, resolvedIps: readonly string[]): PinnedEndpoint {
    if (resolvedIps.length === 0) {
      throw new PolicyDeniedError(`DNS resolution returned no IPs for '${target.host}'.`, {
        ruleId: "SSRF_DNS_EMPTY",
      });
    }
    for (const ipText of resolvedIps) {
      if (isIpBlocked(ipText)) {
        throw new PolicyDeniedError(
          `Host '${target.host}' resolved to blocked internal/IMDS IP '${ipText}'.`,
          { ruleId: "SSRF_BLOCKED_IP" },
        );
      }
    }
    return Object.freeze({
      scheme: target.scheme,
      host: target.host,
      pinned_ip: resolvedIps[0]!,
      port: target.port,
      path: target.path,
    });
  }

  public validateAndPin(url: string): PinnedEndpoint {
    const target = this.preValidateUrl(url);
    const literal = this.tryPinLiteral(target);
    if (literal !== null) {
      return literal;
    }
    if (this.resolver === null) {
      throw new PolicyDeniedError(
        `Synchronous live DNS resolution is not supported for '${target.host}'; use validateAndPinAsync() or supply an explicit sync resolver.`,
        { ruleId: "SSRF_ASYNC_DNS_REQUIRED" },
      );
    }
    const resolvedIps = this.resolver(target.host, target.port);
    return this.finalizePin(target, resolvedIps);
  }

  public async validateAndPinAsync(url: string): Promise<PinnedEndpoint> {
    const target = this.preValidateUrl(url);
    const literal = this.tryPinLiteral(target);
    if (literal !== null) {
      return literal;
    }
    let resolvedIps: string[];
    if (this.asyncResolver !== null) {
      resolvedIps = await this.asyncResolver(target.host, target.port);
    } else if (this.resolver !== null) {
      resolvedIps = this.resolver(target.host, target.port);
    } else {
      try {
        const records = await dns.promises.lookup(target.host, { all: true });
        resolvedIps = [...new Set(records.map((r) => r.address))].sort();
      } catch {
        resolvedIps = [];
      }
    }
    return this.finalizePin(target, resolvedIps);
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

  private assertTunnelSession(jobId: string, tunnelToken: string): void {
    const session = this.activeTunnels.get(jobId);
    if (!session || !timingSafeEqualString(session.ephemeral_token, tunnelToken)) {
      throw new PolicyDeniedError("Invalid or expired zero-credential tunnel token.", {
        ruleId: "TUNNEL_AUTH_DENY",
      });
    }
  }

  private mergeHostCredentials(
    pinned: PinnedEndpoint,
    callerHeaders?: Record<string, string> | null,
  ): readonly [PinnedEndpoint, Record<string, string>] {
    const merged: Record<string, string> = { ...(callerHeaders ?? {}) };
    const injected = this.hostCredentials.get(pinned.host);
    if (injected) {
      Object.assign(merged, injected);
    }
    return [pinned, merged];
  }

  public prepareOutboundRequest(options: {
    jobId: string;
    tunnelToken: string;
    url: string;
    callerHeaders?: Record<string, string> | null;
  }): readonly [PinnedEndpoint, Record<string, string>] {
    this.assertTunnelSession(options.jobId, options.tunnelToken);
    const pinned = this.ssrf_guard.validateAndPin(options.url);
    return this.mergeHostCredentials(pinned, options.callerHeaders);
  }

  public async prepareOutboundRequestAsync(options: {
    jobId: string;
    tunnelToken: string;
    url: string;
    callerHeaders?: Record<string, string> | null;
  }): Promise<readonly [PinnedEndpoint, Record<string, string>]> {
    this.assertTunnelSession(options.jobId, options.tunnelToken);
    const pinned = await this.ssrf_guard.validateAndPinAsync(options.url);
    return this.mergeHostCredentials(pinned, options.callerHeaders);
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

function mapTarSecurityError(err: unknown): never {
  if (err instanceof PolicyDeniedError) {
    throw err;
  }
  if (err instanceof SandboxSecurityError) {
    const msg = err.message;
    let ruleId = "TAR_INVALID_ARCHIVE";
    if (msg.startsWith("TAR_UNSUPPORTED_COMPRESSION")) {
      ruleId = "TAR_UNSUPPORTED_COMPRESSION";
    } else if (msg.startsWith("TAR_GZIP_BOMB")) {
      ruleId = "TAR_BOMB_BYTES";
    } else if (msg.startsWith("TAR_INVALID_HEADER_CHECKSUM")) {
      ruleId = "TAR_INVALID_CHECKSUM";
    } else if (
      msg.startsWith("TAR_INVALID_OCTAL_SIZE") ||
      msg.startsWith("TAR_INVALID_SIZE") ||
      msg.startsWith("TAR_INVALID_PAX_SIZE") ||
      msg.startsWith("TAR_NEGATIVE_BINARY_SIZE") ||
      msg.startsWith("TAR_SIZE_OVERFLOW")
    ) {
      ruleId = "TAR_INVALID_SIZE";
    } else if (msg.startsWith("TAR_TRUNCATED_ENTRY")) {
      ruleId = "TAR_TRUNCATED_ENTRY";
    }
    throw new PolicyDeniedError(msg, { ruleId });
  }
  throw new PolicyDeniedError(
    `Invalid TAR archive: ${err instanceof Error ? err.message : String(err)}`,
    { ruleId: "TAR_INVALID_ARCHIVE" },
  );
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
    const isGzip = buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b;
    const isBzip2 = buf.length >= 3 && buf[0] === 0x42 && buf[1] === 0x5a && buf[2] === 0x68;
    const isXz =
      buf.length >= 6 &&
      buf[0] === 0xfd &&
      buf[1] === 0x37 &&
      buf[2] === 0x7a &&
      buf[3] === 0x58 &&
      buf[4] === 0x5a &&
      buf[5] === 0x00;
    if (!isGzip && !isBzip2 && !isXz && buf.length > 0 && buf.length < 512) {
      throw new PolicyDeniedError("Truncated TAR archive header (< 512 bytes).", {
        ruleId: "TAR_INVALID_HEADER",
      });
    }
    let members: ParsedTarEntry[];
    try {
      members = parseTarEntriesSafe(buf, this.max_uncompressed_bytes);
    } catch (err) {
      mapTarSecurityError(err);
    }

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
