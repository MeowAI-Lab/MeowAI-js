/**
 * Zero-Credential Control Plane: DNS-Pinning SSRF Guard, Egress Credential Proxy & Safe Archive Guard.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";

import {
  DialTimeDnsPinningGuard,
  type ParsedTarEntry,
  type PinnedDialTarget,
  type PinnedFetchImpl,
  type PinnedHttpResponse,
  SandboxSecurityError,
  SsrfBlockedError,
  createPinnedUndiciAgent,
  isForbiddenIp,
  parseTarEntriesSafe,
  pinnedFetch,
  pinnedHttpFetch,
  resolveContainedPath,
  safeExtractZipBytes,
  stripCrossHostRedirectHeaders,
  timingSafeEqualStr,
} from "@meowai/core";

import { PolicyDeniedError } from "../domain/errors.js";
import { isProtectedPath } from "../harness/capabilities/policy-and-authz.js";

const SAFE_JOB_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
const WINDOWS_DRIVE_RE = /^[A-Za-z]:/;
const PROTECTED_ARCHIVE_SEGMENTS = new Set([
  ".git",
  ".vscode",
  ".gemini",
  ".claude",
  ".codex",
  ".husky",
]);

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

export class DnsPinningSsrfGuard {
  public readonly allowed_domains: ReadonlySet<string> | null;
  private readonly resolver: ResolverFn | null;
  private readonly asyncResolver: AsyncResolverFn | null;
  private readonly coreGuard: DialTimeDnsPinningGuard;

  public constructor(
    options: {
      allowedDomains?: Iterable<string> | null;
      resolver?: ResolverFn | null;
      asyncResolver?: AsyncResolverFn | null;
      blockDohDot?: boolean;
    } = {},
  ) {
    this.allowed_domains = options.allowedDomains
      ? new Set(Array.from(options.allowedDomains, (d) => d.trim().toLowerCase().replace(/\.+$/, "")))
      : null;
    this.resolver = options.resolver ?? null;
    this.asyncResolver = options.asyncResolver ?? null;
    this.coreGuard = new DialTimeDnsPinningGuard({
      allowedDomains: this.allowed_domains ?? [],
      blockDohDot: options.blockDohDot ?? true,
    });
  }

  private domainMatches(host: string): boolean {
    if (this.allowed_domains === null) return true;
    for (const allowed of this.allowed_domains) {
      if (allowed.startsWith("*.")) {
        const suffix = allowed.slice(1);
        if (host.endsWith(suffix) && host.length > suffix.length) return true;
      } else if (host === allowed) {
        return true;
      }
    }
    return false;
  }

  private mapCoreError(err: unknown, url: string): never {
    if (err instanceof PolicyDeniedError) throw err;
    if (err instanceof SsrfBlockedError) {
      const msg = err.message;
      if (msg.startsWith("DOMAIN_NOT_IN_ALLOWLIST:")) {
        const host = msg.slice("DOMAIN_NOT_IN_ALLOWLIST:".length);
        throw new PolicyDeniedError(`Host '${host}' is outside egress domain allowlist.`, {
          ruleId: "EGRESS_DOMAIN_DENY",
        });
      }
      if (msg.startsWith("FORBIDDEN_SCHEME:") || msg.startsWith("INVALID_URL:")) {
        throw new PolicyDeniedError(msg, { ruleId: "SSRF_SCHEME_DENY" });
      }
      if (msg.startsWith("SSRF_BLOCKED_DNS_PORT:")) {
        throw new PolicyDeniedError(`Blocked DNS Port 53 egress tunneling: ${msg}`, {
          ruleId: "SSRF_DNS_PORT_DENY",
        });
      }
      if (msg.startsWith("DOH_DOT_BYPASS_BLOCKED:")) {
        throw new PolicyDeniedError(`Blocked DoH/DoT bypass endpoint: ${msg}`, {
          ruleId: "SSRF_DOH_DOT_DENY",
        });
      }
      if (msg === "INLINE_URL_CREDENTIALS_FORBIDDEN") {
        throw new PolicyDeniedError("Inline URL credentials (user:pass@host) are forbidden.", {
          ruleId: "SSRF_INLINE_CREDENTIALS_DENY",
        });
      }
      if (msg.startsWith("DNS_RESOLUTION_SYNC_UNAVAILABLE:")) {
        throw new PolicyDeniedError(
          `Synchronous live DNS resolution is not supported for '${url}'; use validateAndPinAsync() or supply an explicit sync resolver.`,
          { ruleId: "SSRF_ASYNC_DNS_REQUIRED" },
        );
      }
      if (msg.startsWith("DNS_RESOLUTION_EMPTY:") || msg.startsWith("DNS_RESOLUTION_FAILED:")) {
        throw new PolicyDeniedError(`DNS resolution returned no IPs (${msg}).`, {
          ruleId: "SSRF_DNS_EMPTY",
        });
      }
      if (
        msg.startsWith("RESOLVED_TARGET_DENIED:") ||
        msg.startsWith("NON_PUBLIC_IP_BLOCKED:") ||
        msg.startsWith("CGNAT_") ||
        msg.startsWith("AWS_IMDSV6") ||
        msg.startsWith("EMBEDDED_IPV4_")
      ) {
        throw new PolicyDeniedError(
          `Target resolved to blocked internal/IMDS IP (${msg}).`,
          { ruleId: "SSRF_BLOCKED_IP" },
        );
      }
      throw new PolicyDeniedError(msg, { ruleId: "SSRF_BLOCKED" });
    }
    throw err;
  }

  private assertExplicitEmptyAllowlist(url: string): string {
    let parsed: URL;
    try {
      parsed = new URL(url.trim());
    } catch {
      throw new PolicyDeniedError(`Invalid URL '${url}'.`, { ruleId: "SSRF_SCHEME_DENY" });
    }
    const host = parsed.hostname.trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
    if (this.allowed_domains !== null && !this.domainMatches(host)) {
      throw new PolicyDeniedError(`Host '${host}' is outside egress domain allowlist.`, {
        ruleId: "EGRESS_DOMAIN_DENY",
      });
    }
    return parsed.search;
  }

  private toPinnedEndpoint(target: PinnedDialTarget, search: string): PinnedEndpoint {
    return Object.freeze({
      scheme: target.scheme,
      host: target.hostname,
      pinned_ip: target.pinned_ip,
      port: target.port,
      path: `${target.path}${search}`,
    });
  }

  public validateAndPin(
    url: string,
    options: { hostHeader?: string | null; allowHttpPlain?: boolean } = {},
  ): PinnedEndpoint {
    const search = this.assertExplicitEmptyAllowlist(url);
    try {
      const pinned = this.coreGuard.validateAndPin(url, {
        hostHeader: options.hostHeader,
        allowHttpPlain: options.allowHttpPlain ?? true,
        resolver: this.resolver ?? undefined,
      });
      return this.toPinnedEndpoint(pinned, search);
    } catch (err) {
      this.mapCoreError(err, url);
    }
  }

  public async validateAndPinAsync(
    url: string,
    options: { hostHeader?: string | null; allowHttpPlain?: boolean } = {},
  ): Promise<PinnedEndpoint> {
    const search = this.assertExplicitEmptyAllowlist(url);
    try {
      const resolver =
        this.asyncResolver !== null
          ? this.asyncResolver
          : this.resolver !== null
            ? async (h: string, p: number) => this.resolver!(h, p)
            : undefined;
      const pinned = await this.coreGuard.validateAndPinAsync(url, {
        hostHeader: options.hostHeader,
        allowHttpPlain: options.allowHttpPlain ?? true,
        resolver,
      });
      return this.toPinnedEndpoint(pinned, search);
    } catch (err) {
      this.mapCoreError(err, url);
    }
  }

  public createPinnedAgent(
    pinned: PinnedEndpoint,
    options: {
      connectTimeoutMs?: number;
      headersTimeoutMs?: number;
      bodyTimeoutMs?: number;
    } = {},
  ): ReturnType<typeof createPinnedUndiciAgent> {
    return createPinnedUndiciAgent(
      {
        scheme: pinned.scheme,
        hostname: pinned.host,
        port: pinned.port,
        path: pinned.path,
        pinned_ip: pinned.pinned_ip,
        sni_host: pinned.host,
        safe_accept_encoding: "identity, gzip",
      },
      options,
    );
  }
}

export function scrubCrossOriginRedirectHeaders(options: {
  sourceUrl: string;
  targetUrl: string;
  headers: Record<string, string>;
}): Record<string, string> {
  return stripCrossHostRedirectHeaders({
    originalUrl: options.sourceUrl,
    redirectUrl: options.targetUrl,
    headers: options.headers,
  });
}

export interface ReversedTunnelSession {
  readonly job_id: string;
  readonly uds_path: string;
  readonly ephemeral_token: string;
}

export class ZeroCredentialEgressProxy {
  public readonly ssrf_guard: DnsPinningSsrfGuard;
  public readonly max_active_tunnels: number;
  private readonly hostCredentials = new Map<string, Record<string, string>>();
  private readonly activeTunnels = new Map<string, ReversedTunnelSession>();

  public constructor(options: {
    ssrfGuard: DnsPinningSsrfGuard;
    hostCredentials?: Record<string, Record<string, string>> | null;
    maxActiveTunnels?: number;
  }) {
    this.ssrf_guard = options.ssrfGuard;
    const cap = options.maxActiveTunnels ?? 1024;
    if (!Number.isInteger(cap) || cap < 1) {
      throw new Error("maxActiveTunnels must be a positive integer");
    }
    this.max_active_tunnels = cap;
    for (const [host, creds] of Object.entries(options.hostCredentials ?? {})) {
      this.hostCredentials.set(host.trim().toLowerCase().replace(/\.+$/, ""), { ...creds });
    }
  }

  public openTunnel(
    jobId: string,
    options: { udsDir?: string } = {},
  ): ReversedTunnelSession {
    if (!SAFE_JOB_ID_RE.test(jobId)) {
      throw new PolicyDeniedError(
        `Invalid tunnel jobId '${jobId}': must match /^[A-Za-z0-9_-]{1,128}$/.`,
        { ruleId: "INVALID_JOB_ID" },
      );
    }
    if (!this.activeTunnels.has(jobId) && this.activeTunnels.size >= this.max_active_tunnels) {
      throw new PolicyDeniedError(
        `Active tunnel capacity exceeded (${this.max_active_tunnels}). Close idle tunnels first.`,
        { ruleId: "TUNNEL_LIMIT_EXCEEDED" },
      );
    }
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
    if (!session || !timingSafeEqualStr(session.ephemeral_token, tunnelToken)) {
      throw new PolicyDeniedError("Invalid or expired zero-credential tunnel token.", {
        ruleId: "TUNNEL_AUTH_DENY",
      });
    }
  }

  private static extractCallerHostHeader(
    callerHeaders?: Record<string, string> | null,
  ): string | null {
    let found: string | null = null;
    for (const [k, v] of Object.entries(callerHeaders ?? {})) {
      if (k.toLowerCase() === "host") {
        if (found !== null) {
          throw new PolicyDeniedError("Multiple Host headers are forbidden.", {
            ruleId: "HOST_HEADER_MISMATCH",
          });
        }
        found = String(v);
      }
    }
    return found;
  }

  private static validateCallerHostMatchesPinned(
    pinned: PinnedEndpoint,
    rawHostHeader: string | null,
  ): void {
    if (rawHostHeader === null) return;
    const trimmed = rawHostHeader.trim();
    if (!trimmed || /[\s@/?#\\]/.test(trimmed)) {
      throw new PolicyDeniedError(`Malformed caller Host header '${rawHostHeader}'.`, {
        ruleId: "HOST_HEADER_MISMATCH",
      });
    }
    let parsed: URL;
    try {
      parsed = new URL(`http://${trimmed}`);
    } catch {
      throw new PolicyDeniedError(`Malformed caller Host header '${rawHostHeader}'.`, {
        ruleId: "HOST_HEADER_MISMATCH",
      });
    }
    if (
      parsed.username ||
      parsed.password ||
      parsed.pathname !== "/" ||
      parsed.search ||
      parsed.hash
    ) {
      throw new PolicyDeniedError(`Malformed caller Host header '${rawHostHeader}'.`, {
        ruleId: "HOST_HEADER_MISMATCH",
      });
    }
    const headerHost = parsed.hostname
      .trim()
      .toLowerCase()
      .replace(/^\[|\]$/g, "")
      .replace(/\.+$/, "");
    if (!headerHost || headerHost !== pinned.host) {
      throw new PolicyDeniedError(
        `Caller Host header '${headerHost || rawHostHeader}' does not match pinned host '${pinned.host}'.`,
        { ruleId: "HOST_HEADER_MISMATCH" },
      );
    }
    if (parsed.port) {
      const parsedPort = Number.parseInt(parsed.port, 10);
      if (parsedPort !== pinned.port) {
        throw new PolicyDeniedError(
          `Caller Host header port '${parsed.port}' does not match pinned port '${pinned.port}'.`,
          { ruleId: "HOST_HEADER_MISMATCH" },
        );
      }
    }
  }

  private mergeHostCredentials(
    pinned: PinnedEndpoint,
    callerHeaders?: Record<string, string> | null,
    validatedHostHeader?: string | null,
  ): readonly [PinnedEndpoint, Record<string, string>] {
    const rawHost =
      validatedHostHeader !== undefined
        ? validatedHostHeader
        : ZeroCredentialEgressProxy.extractCallerHostHeader(callerHeaders);
    ZeroCredentialEgressProxy.validateCallerHostMatchesPinned(pinned, rawHost);

    const injected = this.hostCredentials.get(pinned.host);
    const hasInjected = injected !== undefined && Object.keys(injected).length > 0;
    if (hasInjected && pinned.scheme !== "https") {
      throw new PolicyDeniedError(
        `Refusing credential injection over plaintext '${pinned.scheme}://' for host '${pinned.host}'.`,
        { ruleId: "HTTPS_REQUIRED_FOR_CREDENTIALS" },
      );
    }
    const injectedLowerKeys = new Set(
      hasInjected ? Object.keys(injected!).map((k) => k.toLowerCase()) : [],
    );
    const merged: Record<string, string> = {};
    for (const [k, v] of Object.entries(callerHeaders ?? {})) {
      const lowerKey = k.toLowerCase();
      // Always strip caller Host header so spoofed Host cannot be smuggled upstream.
      if (lowerKey === "host") continue;
      if (!injectedLowerKeys.has(lowerKey)) {
        merged[k] = v;
      }
    }
    if (hasInjected) {
      for (const [k, v] of Object.entries(injected!)) {
        merged[k] = v;
      }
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
    const callerHost = ZeroCredentialEgressProxy.extractCallerHostHeader(options.callerHeaders);
    const pinned = this.ssrf_guard.validateAndPin(options.url, { hostHeader: callerHost });
    return this.mergeHostCredentials(pinned, options.callerHeaders, callerHost);
  }

  public async prepareOutboundRequestAsync(options: {
    jobId: string;
    tunnelToken: string;
    url: string;
    callerHeaders?: Record<string, string> | null;
  }): Promise<readonly [PinnedEndpoint, Record<string, string>]> {
    this.assertTunnelSession(options.jobId, options.tunnelToken);
    const callerHost = ZeroCredentialEgressProxy.extractCallerHostHeader(options.callerHeaders);
    const pinned = await this.ssrf_guard.validateAndPinAsync(options.url, {
      hostHeader: callerHost,
    });
    return this.mergeHostCredentials(pinned, options.callerHeaders, callerHost);
  }

  public async fetchOutboundAsync(options: {
    jobId: string;
    tunnelToken: string;
    url: string;
    method?: string;
    callerHeaders?: Record<string, string> | null;
    body?: string | Buffer | Uint8Array;
    timeoutMs?: number;
  }): Promise<{ response: Response; pinned: PinnedEndpoint; close: () => Promise<void> }> {
    const [pinned, headers] = await this.prepareOutboundRequestAsync({
      jobId: options.jobId,
      tunnelToken: options.tunnelToken,
      url: options.url,
      callerHeaders: options.callerHeaders,
    });
    const pinnedTarget: PinnedDialTarget = {
      scheme: pinned.scheme,
      hostname: pinned.host,
      port: pinned.port,
      path: pinned.path,
      pinned_ip: pinned.pinned_ip,
      sni_host: pinned.host,
      safe_accept_encoding: "identity, gzip",
    };
    const outboundHeaders: Record<string, string> = {};
    for (const [k, v] of Object.entries(headers)) {
      if (k.toLowerCase() === "accept-encoding") continue;
      outboundHeaders[k] = v;
    }
    outboundHeaders["Accept-Encoding"] = pinnedTarget.safe_accept_encoding;
    const res = await pinnedFetch(options.url, {
      method: options.method ?? "GET",
      headers: outboundHeaders,
      body: options.body,
      timeoutMs: options.timeoutMs ?? 15_000,
      redirect: "manual",
      pinnedTarget,
    });
    return { response: res.response, pinned, close: res.close };
  }

  public async executeOutboundRequest(options: {
    jobId: string;
    tunnelToken: string;
    url: string;
    method?: string;
    callerHeaders?: Record<string, string> | null;
    body?: string | Buffer | Uint8Array;
    timeoutSeconds?: number;
    maxResponseBytes?: number;
    fetchImpl?: PinnedFetchImpl;
  }): Promise<PinnedHttpResponse> {
    const [pinned, headers] = await this.prepareOutboundRequestAsync({
      jobId: options.jobId,
      tunnelToken: options.tunnelToken,
      url: options.url,
      callerHeaders: options.callerHeaders,
    });
    try {
      return await pinnedHttpFetch(options.url, {
        method: options.method ?? "GET",
        headers,
        body: options.body,
        allowedDomains: this.ssrf_guard.allowed_domains ? [...this.ssrf_guard.allowed_domains] : undefined,
        resolverOverride: { [pinned.host]: [pinned.pinned_ip] },
        allowHttpPlain: pinned.scheme === "http",
        timeoutMs: Math.max(500, Math.round((options.timeoutSeconds ?? 30.0) * 1000)),
        maxResponseBytes: options.maxResponseBytes ?? 16 * 1024 * 1024,
        fetchImpl: options.fetchImpl,
      });
    } catch (err) {
      if (err instanceof SsrfBlockedError) {
        throw new PolicyDeniedError(err.message, { ruleId: "SSRF_EGRESS_BLOCKED" });
      }
      throw err;
    }
  }
}

interface ParsedZipEntry {
  filename: string;
  compressionMethod: number;
  crc32: number;
  compressedSize: number;
  uncompressedSize: number;
  externalAttr: number;
  localHeaderOffset: number;
}

function parseZipCentralDirectory(buf: Buffer): ParsedZipEntry[] {
  const minEocd = 22;
  if (buf.length < minEocd) {
    throw new PolicyDeniedError("Invalid ZIP archive: too short.", {
      ruleId: "ZIP_INVALID_ARCHIVE",
    });
  }
  const searchStart = Math.max(0, buf.length - 65557);
  let eocdOffset = -1;
  for (let i = buf.length - minEocd; i >= searchStart; i -= 1) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      const commentLen = buf.readUInt16LE(i + 20);
      if (i + minEocd + commentLen === buf.length) {
        eocdOffset = i;
        break;
      }
    }
  }
  if (eocdOffset === -1) {
    throw new PolicyDeniedError("Invalid ZIP archive: EOCD not found.", {
      ruleId: "ZIP_INVALID_ARCHIVE",
    });
  }
  const totalEntries = buf.readUInt16LE(eocdOffset + 10);
  const cdOffset = buf.readUInt32LE(eocdOffset + 16);

  const entries: ParsedZipEntry[] = [];
  let cursor = cdOffset;
  for (let i = 0; i < totalEntries; i += 1) {
    if (cursor + 46 > buf.length || buf.readUInt32LE(cursor) !== 0x02014b50) {
      throw new PolicyDeniedError("Invalid ZIP central directory header.", {
        ruleId: "ZIP_INVALID_ARCHIVE",
      });
    }
    const compressionMethod = buf.readUInt16LE(cursor + 10);
    const crc32 = buf.readUInt32LE(cursor + 16);
    const compressedSize = buf.readUInt32LE(cursor + 20);
    const uncompressedSize = buf.readUInt32LE(cursor + 24);
    const nameLen = buf.readUInt16LE(cursor + 28);
    const extraLen = buf.readUInt16LE(cursor + 30);
    const commentLen = buf.readUInt16LE(cursor + 32);
    const externalAttr = buf.readUInt32LE(cursor + 38);
    const localHeaderOffset = buf.readUInt32LE(cursor + 42);
    const filename = buf.subarray(cursor + 46, cursor + 46 + nameLen).toString("utf8");
    entries.push({
      filename,
      compressionMethod,
      crc32,
      compressedSize,
      uncompressedSize,
      externalAttr,
      localHeaderOffset,
    });
    cursor += 46 + nameLen + extraLen + commentLen;
  }
  return entries;
}

function assertSafeArchiveEntryPath(rawName: string, kind: "ZIP" | "TAR"): void {
  const slipRule = kind === "ZIP" ? "ZIP_SLIP_DENY" : "TAR_TRAVERSAL_DENY";
  const label = kind === "ZIP" ? "Zip-Slip traversal" : "TAR path traversal";
  if (
    !rawName ||
    rawName.includes("\0") ||
    rawName.includes("\\") ||
    rawName.includes(":") ||
    rawName.startsWith("/") ||
    WINDOWS_DRIVE_RE.test(rawName)
  ) {
    throw new PolicyDeniedError(`${label} blocked: '${rawName}'`, { ruleId: slipRule });
  }
  const segments = rawName.split("/");
  if (segments.includes("..")) {
    throw new PolicyDeniedError(`${label} blocked: '${rawName}'`, { ruleId: slipRule });
  }
  for (const seg of segments) {
    if (seg !== "" && seg !== "." && (seg.endsWith(".") || seg.endsWith(" "))) {
      throw new PolicyDeniedError(
        `${label} blocked trailing dot/space segment in '${rawName}'`,
        { ruleId: slipRule },
      );
    }
    if (PROTECTED_ARCHIVE_SEGMENTS.has(seg.toLowerCase())) {
      throw new PolicyDeniedError(
        `${kind} protected path blocked: '${rawName}'`,
        { ruleId: `${kind}_PROTECTED_PATH_DENY` },
      );
    }
  }
  if (isProtectedPath(rawName)) {
    throw new PolicyDeniedError(`${kind} protected path blocked: '${rawName}'`, {
      ruleId: `${kind}_PROTECTED_PATH_DENY`,
    });
  }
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
    const seenNames = new Set<string>();
    for (const info of infos) {
      assertSafeArchiveEntryPath(info.filename, "ZIP");
      const normKey = info.filename.replace(/\/+$/, "").toLowerCase();
      if (seenNames.has(normKey)) {
        throw new PolicyDeniedError(`Duplicate ZIP entry blocked: '${info.filename}'.`, {
          ruleId: "ZIP_DUPLICATE_ENTRY",
        });
      }
      seenNames.add(normKey);
      const mode = info.externalAttr >>> 16;
      if ((mode & 0o170000) === 0o120000) {
        throw new PolicyDeniedError(`ZIP symlink blocked: '${info.filename}'`, {
          ruleId: "ZIP_SYMLINK_DENY",
        });
      }

      if (info.filename.endsWith("/")) {
        names.push(info.filename);
        continue;
      }

      const lfh = info.localHeaderOffset;
      if (lfh + 30 > buf.length || buf.readUInt32LE(lfh) !== 0x04034b50) {
        throw new PolicyDeniedError(`Invalid ZIP local header for '${info.filename}'.`, {
          ruleId: "ZIP_INVALID_ARCHIVE",
        });
      }
      const lfhNameLen = buf.readUInt16LE(lfh + 26);
      const lfhExtraLen = buf.readUInt16LE(lfh + 28);
      const lfhName = buf.subarray(lfh + 30, lfh + 30 + lfhNameLen).toString("utf8");
      if (lfhName !== info.filename) {
        throw new PolicyDeniedError(
          `ZIP local header filename mismatch ('${lfhName}' != '${info.filename}').`,
          { ruleId: "ZIP_HEADER_MISMATCH" },
        );
      }
      const dataStart = lfh + 30 + lfhNameLen + lfhExtraLen;
      const dataEnd = dataStart + info.compressedSize;
      if (dataEnd > buf.length) {
        throw new PolicyDeniedError(`Truncated ZIP entry data for '${info.filename}'.`, {
          ruleId: "ZIP_INVALID_ARCHIVE",
        });
      }
      const rawSlice = buf.subarray(dataStart, dataEnd);
      const remaining = this.max_uncompressed_bytes - totalUncompressed;

      // Never trust Central Directory uncompressedSize alone: verify actual inflated payload length!
      let actualPayload: Buffer;
      if (info.compressionMethod === 0) {
        if (rawSlice.length > remaining || info.uncompressedSize > remaining) {
          throw new PolicyDeniedError(
            "ZIP uncompressed byte limit exceeded (Zip Bomb blocked).",
            { ruleId: "ZIP_BOMB_BYTES" },
          );
        }
        actualPayload = rawSlice;
      } else if (info.compressionMethod === 8) {
        try {
          actualPayload = zlib.inflateRawSync(rawSlice, {
            maxOutputLength: Math.max(1, remaining),
          });
        } catch (err) {
          const code = (err as NodeJS.ErrnoException | undefined)?.code ?? "";
          const msg = err instanceof Error ? err.message : "";
          if (
            code === "ERR_BUFFER_TOO_LARGE" ||
            msg.includes("maxOutputLength") ||
            msg.includes("Cannot create a Buffer")
          ) {
            throw new PolicyDeniedError(
              "ZIP uncompressed byte limit exceeded during bounded inflation (Zip Bomb blocked).",
              { ruleId: "ZIP_BOMB_BYTES" },
            );
          }
          throw new PolicyDeniedError(`ZIP decompression failed for '${info.filename}'.`, {
            ruleId: "ZIP_INVALID_ARCHIVE",
          });
        }
        if (actualPayload.length > remaining) {
          throw new PolicyDeniedError(
            "ZIP uncompressed byte limit exceeded (Zip Bomb blocked).",
            { ruleId: "ZIP_BOMB_BYTES" },
          );
        }
      } else {
        throw new PolicyDeniedError(
          `Unsupported ZIP compression method ${info.compressionMethod} on '${info.filename}'.`,
          { ruleId: "ZIP_UNSUPPORTED_METHOD" },
        );
      }

      if ((zlib.crc32(actualPayload) >>> 0) !== info.crc32) {
        throw new PolicyDeniedError(`ZIP CRC-32 mismatch on '${info.filename}'.`, {
          ruleId: "ZIP_CRC_MISMATCH",
        });
      }

      const countedSize = Math.max(info.uncompressedSize, actualPayload.length);
      totalUncompressed += countedSize;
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

  public extractZipSafe(rawZip: Uint8Array, destRoot: string): string[] {
    this.validateZipBytes(rawZip);
    try {
      const extractedMap = safeExtractZipBytes(rawZip, {
        maxMembers: this.max_entries,
        maxTotalUncompressedBytes: this.max_uncompressed_bytes,
        maxCompressionRatio: this.max_expansion_ratio,
        allowNestedZip: false,
        allowProtectedMetadata: false,
        verifyCrc32: true,
      });
      const resolvedRoot = path.resolve(destRoot);
      fs.mkdirSync(resolvedRoot, { recursive: true });
      const written: string[] = [];
      const nofollowFlag = fs.constants.O_NOFOLLOW ?? 0;
      for (const [entryName, content] of Object.entries(extractedMap)) {
        if (isProtectedPath(entryName)) {
          throw new PolicyDeniedError(
            `ZIP extraction blocked protected path '${entryName}'.`,
            { ruleId: "ZIP_PROTECTED_PATH" },
          );
        }
        const safeDest = resolveContainedPath(resolvedRoot, entryName, {
          allowProtectedMetadata: false,
        });
        fs.mkdirSync(path.dirname(safeDest), { recursive: true });
        const fd = fs.openSync(
          safeDest,
          fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC | nofollowFlag,
          0o600,
        );
        try {
          fs.writeFileSync(fd, content);
        } finally {
          fs.closeSync(fd);
        }
        written.push(entryName);
      }
      return written;
    } catch (err) {
      if (err instanceof PolicyDeniedError) throw err;
      throw new PolicyDeniedError(
        err instanceof Error ? err.message : String(err),
        { ruleId: "ZIP_EXTRACT_DENY" },
      );
    }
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
    const compressedSize = Math.max(1, buf.length);
    for (const m of members) {
      assertSafeArchiveEntryPath(m.name, "TAR");
      if (m.typeflag === "2" || m.typeflag === "1") {
        throw new PolicyDeniedError(
          `TAR symlink/hardlink credential smuggling blocked: '${m.name}'`,
          { ruleId: "TAR_LINK_SMUGGLE_DENY" },
        );
      }
      const maybePax = m as ParsedTarEntry & {
        linkname?: string;
        paxHeaders?: Record<string, string>;
      };
      if (maybePax.linkname) {
        assertSafeArchiveEntryPath(maybePax.linkname, "TAR");
      }
      if (maybePax.paxHeaders) {
        for (const paxKey of ["path", "linkpath"] as const) {
          const paxVal = maybePax.paxHeaders[paxKey];
          if (typeof paxVal === "string" && paxVal.length > 0) {
            assertSafeArchiveEntryPath(paxVal, "TAR");
          }
        }
      }
      // Strictly whitelist TAR typeflags to regular files ("0", "\0", "") and directories ("5")
      if (m.typeflag !== "0" && m.typeflag !== "\0" && m.typeflag !== "" && m.typeflag !== "5") {
        throw new PolicyDeniedError(
          `TAR disallowed special entry typeflag '${m.typeflag}' blocked: '${m.name}'`,
          { ruleId: "TAR_DISALLOWED_TYPEFLAG" },
        );
      }
      totalBytes += m.size;
      if (totalBytes > this.max_uncompressed_bytes) {
        throw new PolicyDeniedError("TAR uncompressed byte cap exceeded.", {
          ruleId: "TAR_BOMB_BYTES",
        });
      }
      if (totalBytes / compressedSize > this.max_expansion_ratio) {
        throw new PolicyDeniedError("TAR expansion ratio exceeded (Tar Bomb blocked).", {
          ruleId: "TAR_BOMB_RATIO",
        });
      }
      names.push(m.name);
    }
    return names;
  }
}

export { intToIpv4 };
