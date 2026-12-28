/**
 * Unified Enterprise Security Defenses:
 * - Dial-Time DNS Pinning & Full-Spectrum SSRF Defense (IMDSv6 `fd00:ec2::254`, RFC 6052 NAT64,
 *   6to4, Teredo, numeric IPv4 obfuscation, DoH/DoT block, cross-host redirect header stripping)
 * - 8-Encoding Streaming Secret DLP Redactor + Invisible Unicode & URL Scrubber + BYOK Telemetry Scrubber
 * - Fail-Closed Dual-End PII Redactor
 * - Filesystem Containment (Windows 8.3 SFN, NTFS ADS, symlink escape), Streaming Anti-ZIP-Bomb, Safe Bare-Git Diff
 * - Exception cause scrubber
 * - Tool Rug-Pull Digest Pinning Guard
 */

import { execFile, execFileSync } from "node:child_process";
import dns from "node:dns";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import zlib from "node:zlib";

import { Agent, fetch as undiciFetch, type RequestInit as UndiciRequestInit } from "undici";

import { sha256JcsHex } from "./crypto.js";
import {
  SandboxSecurityError,
  resolveWithExistingRealpath,
  rfc3986EncodeAll,
} from "./node-utils.js";

export { SandboxSecurityError };

const execFileAsync = promisify(execFile);

const BLOCKED_DOH_HOSTS = new Set([
  "dns.google",
  "cloudflare-dns.com",
  "dns.quad9.net",
  "doh.opendns.com",
]);

const BOUNDED_ACCEPT_ENCODING = "identity, gzip";

const INVISIBLE_UNICODE_RE =
  /(?:\u00ad|\u200b|\u200c|\u200d|\u200e|\u200f|[\u202a-\u202e]|[\u2060-\u206f]|\ufeff|[\ufe00-\ufe0f]|[\u{e0000}-\u{e007f}])/gu;
const PII_PEM_KEY_RE =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g;
const PII_LUHN_CARD_RE = /(?<!\d)(?:\d[ -]?){13,19}(?!\d)/g;
const URL_QUERY_RE = /(https?|wss?):\/\/([^/\s]+)([^\s]*)/gi;
const GENERIC_SECRET_RE =
  /(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,})/g;

const WINDOWS_SFN_RE = /^[^/\\]*~\d+(?:\.[^/\\]{1,3})?$/i;
const PROTECTED_METADATA_SEGMENTS = new Set([
  ".git",
  ".vscode",
  ".gemini",
  ".claude",
  ".codex",
  ".husky",
]);

export const PII_PATTERNS: ReadonlyArray<readonly [string, RegExp]> = [
  [
    "SECRET",
    /\b(?:sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._-]{16,})\b/,
  ],
  [
    "IDCARD",
    /(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)/,
  ],
  ["PHONE", /(?<!\d)1[3-9]\d{9}(?!\d)/],
  ["BANKCARD", /(?<!\d)(?:62|4\d|5[1-5])\d{14,17}(?!\d)/],
  ["EMAIL", /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/],
];

const PII_RULES: ReadonlyArray<readonly [string, RegExp, string]> = [
  [
    "api_key",
    /\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b/g,
    "[REDACTED_API_KEY]",
  ],
  [
    "bearer_jwt",
    /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    "[REDACTED_JWT]",
  ],
  ["email", /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, "[REDACTED_EMAIL]"],
  ["cn_mobile", /(?<!\d)1[3-9]\d{9}(?!\d)/g, "[REDACTED_PHONE]"],
  [
    "cn_id_card",
    /(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)/g,
    "[REDACTED_CN_ID]",
  ],
  ["bank_card", /(?<!\d)(?:62|4\d|5[1-5])\d{14,17}(?!\d)/g, "[REDACTED_BANK_CARD]"],
];

export class SsrfBlockedError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "SsrfBlockedError";
  }
}

export class ToolRugPullError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "ToolRugPullError";
  }
}

// ---------------------------------------------------------------------------
// 1. 128-bit BigInt IPv4/IPv6 Parser, Dial-Time DNS Pinning & SSRF Defense
// ---------------------------------------------------------------------------

function ipv4IntToString(val: number): string {
  return [
    (val >>> 24) & 0xff,
    (val >>> 16) & 0xff,
    (val >>> 8) & 0xff,
    val & 0xff,
  ].join(".");
}

function parseStrictIpv4Int(raw: string): number | null {
  const parts = raw.split(".");
  if (parts.length !== 4) return null;
  let acc = 0;
  for (const p of parts) {
    if (!/^\d+$/.test(p)) return null;
    if (p.length > 1 && p.startsWith("0")) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    acc = (acc * 256) + n;
  }
  return acc;
}

function parseNumericIpv4Obfuscation(host: string): number | null {
  const stripped = host.trim().replace(/\.+$/, "");
  if (!stripped) return null;

  const parsePart = (p: string): number | null => {
    if (/^0x[0-9a-f]+$/i.test(p)) {
      const v = Number.parseInt(p.slice(2), 16);
      return Number.isSafeInteger(v) ? v : null;
    }
    if (p.length > 1 && p.startsWith("0")) {
      if (/^0[0-7]+$/.test(p)) {
        const v = Number.parseInt(p, 8);
        return Number.isSafeInteger(v) ? v : null;
      }
      // Reject invalid octal like "08" fail-closed (RFC 3986 / strict radix)
      return null;
    }
    if (/^\d+$/.test(p)) {
      const v = Number.parseInt(p, 10);
      return Number.isSafeInteger(v) ? v : null;
    }
    return null;
  };

  if (!stripped.includes(".")) {
    const val = parsePart(stripped);
    if (val !== null && val >= 0 && val <= 0xffffffff) {
      return val >>> 0;
    }
    return null;
  }

  const parts = stripped.split(".");
  if (parts.length < 2 || parts.length > 4) return null;
  const vals: number[] = [];
  for (const p of parts) {
    const v = parsePart(p);
    if (v === null) return null;
    vals.push(v);
  }
  if (vals.length === 2 && vals[0]! <= 0xff && vals[1]! <= 0xffffff) {
    return (((vals[0]! << 24) >>> 0) | vals[1]!) >>> 0;
  }
  if (vals.length === 3 && vals[0]! <= 0xff && vals[1]! <= 0xff && vals[2]! <= 0xffff) {
    return ((((vals[0]! << 24) >>> 0) | (vals[1]! << 16) | vals[2]!) >>> 0);
  }
  if (vals.length === 4 && vals.every((v) => v >= 0 && v <= 0xff)) {
    return ((((vals[0]! << 24) >>> 0) | (vals[1]! << 16) | (vals[2]! << 8) | vals[3]!) >>> 0);
  }
  return null;
}

function parseIpv6BigInt(rawInput: string): bigint | null {
  let raw = rawInput.trim();
  if (raw.startsWith("[") && raw.endsWith("]")) {
    raw = raw.slice(1, -1);
  }
  const zoneIdx = raw.indexOf("%");
  if (zoneIdx >= 0) {
    raw = raw.slice(0, zoneIdx);
  }
  if (!raw.includes(":")) return null;

  // Handle trailing dotted IPv4 (e.g. ::ffff:127.0.0.1 or 64:ff9b::169.254.169.254)
  const lastColon = raw.lastIndexOf(":");
  const tail = raw.slice(lastColon + 1);
  if (tail.includes(".")) {
    const v4 = parseStrictIpv4Int(tail);
    if (v4 === null) return null;
    const hi = ((v4 >>> 16) & 0xffff).toString(16);
    const lo = (v4 & 0xffff).toString(16);
    raw = `${raw.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const doubleColonParts = raw.split("::");
  if (doubleColonParts.length > 2) return null;

  const parseGroups = (segment: string): number[] | null => {
    if (segment === "") return [];
    const tokens = segment.split(":");
    const nums: number[] = [];
    for (const t of tokens) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(t)) return null;
      nums.push(Number.parseInt(t, 16));
    }
    return nums;
  };

  let groups: number[];
  if (doubleColonParts.length === 2) {
    const left = parseGroups(doubleColonParts[0]!);
    const right = parseGroups(doubleColonParts[1]!);
    if (!left || !right) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...Array<number>(missing).fill(0), ...right];
  } else {
    const all = parseGroups(raw);
    if (!all || all.length !== 8) return null;
    groups = all;
  }

  let acc = 0n;
  for (const g of groups) {
    acc = (acc << 16n) | BigInt(g);
  }
  return acc;
}

const AWS_IMDSV6 = parseIpv6BigInt("fd00:ec2::254")!;

function inIpv4Cidr(ip: number, network: number, prefixLen: number): boolean {
  const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
  return ((ip & mask) >>> 0) === ((network & mask) >>> 0);
}

function inIpv6Cidr(ip: bigint, network: bigint, prefixLen: number): boolean {
  const shift = BigInt(128 - prefixLen);
  return (ip >> shift) === (network >> shift);
}

const IPV4_NON_GLOBAL_CIDRS: ReadonlyArray<readonly [number, number]> = [
  [0x00000000, 8], // 0.0.0.0/8 unspecified/this-network
  [0x0a000000, 8], // 10.0.0.0/8 private
  [0x64400000, 10], // 100.64.0.0/10 CGNAT
  [0x7f000000, 8], // 127.0.0.0/8 loopback
  [0xa9fe0000, 16], // 169.254.0.0/16 link-local / IMDS
  [0xac100000, 12], // 172.16.0.0/12 private
  [0xc0000000, 24], // 192.0.0.0/24 IETF protocol assignments
  [0xc0000200, 24], // 192.0.2.0/24 TEST-NET-1
  [0xc0a80000, 16], // 192.168.0.0/16 private
  [0xc6120000, 15], // 198.18.0.0/15 benchmarking
  [0xc6336400, 24], // 198.51.100.0/24 TEST-NET-2
  [0xcb007100, 24], // 203.0.113.0/24 TEST-NET-3
  [0xe0000000, 4], // 224.0.0.0/4 multicast
  [0xf0000000, 4], // 240.0.0.0/4 reserved + 255.255.255.255
];

const IPV6_GLOBAL_UNICAST_NET = parseIpv6BigInt("2000::")!;

// Non-global / reserved subnets inside 2000::/3 (IANA IPv6 special-purpose registry)
const IPV6_GLOBAL_EXCLUSION_CIDRS: ReadonlyArray<readonly [bigint, number]> = [
  [parseIpv6BigInt("2001::")!, 23], // IETF protocol assignments (includes Teredo 2001:0::/32, ORCHID/ORCHIDv2, benchmarking 2001:2::/48)
  [parseIpv6BigInt("2001:db8::")!, 32], // Documentation
  [parseIpv6BigInt("2002::")!, 16], // 6to4
];

const IPV4_COMPAT_NET = 0n; // ::/96
const SIIT_TRANSLATED_NET = parseIpv6BigInt("::ffff:0:0:0")!; // ::ffff:0:0:0/96
const NAT64_NET = parseIpv6BigInt("64:ff9b::")!;
const IPV4_MAPPED_NET = parseIpv6BigInt("::ffff:0:0")!;
const SIXTOFOUR_NET = parseIpv6BigInt("2002::")!;
const TEREDO_NET = parseIpv6BigInt("2001:0000::")!;

/** Extract embedded IPv4 addresses from IPv4-mapped, IPv4-compatible, SIIT, 6to4, Teredo, and RFC 6052 NAT64 IPv6. */
export function unwrapEmbeddedIpv4s(ipStr: string): string[] {
  const obf = parseNumericIpv4Obfuscation(ipStr);
  if (obf !== null) {
    return [ipv4IntToString(obf)];
  }
  const v6 = parseIpv6BigInt(ipStr);
  if (v6 === null) {
    return [];
  }
  const embedded: string[] = [];
  if (inIpv6Cidr(v6, IPV4_MAPPED_NET, 96)) {
    embedded.push(ipv4IntToString(Number(v6 & 0xffffffffn)));
  }
  if (v6 > 1n && inIpv6Cidr(v6, IPV4_COMPAT_NET, 96)) {
    embedded.push(ipv4IntToString(Number(v6 & 0xffffffffn)));
  }
  if (inIpv6Cidr(v6, SIIT_TRANSLATED_NET, 96)) {
    embedded.push(ipv4IntToString(Number(v6 & 0xffffffffn)));
  }
  if (inIpv6Cidr(v6, SIXTOFOUR_NET, 16)) {
    embedded.push(ipv4IntToString(Number((v6 >> 80n) & 0xffffffffn)));
  }
  if (inIpv6Cidr(v6, TEREDO_NET, 32)) {
    const server = Number((v6 >> 64n) & 0xffffffffn);
    const client = Number((v6 & 0xffffffffn) ^ 0xffffffffn);
    embedded.push(ipv4IntToString(server), ipv4IntToString(client));
  }
  if (inIpv6Cidr(v6, NAT64_NET, 96)) {
    embedded.push(ipv4IntToString(Number(v6 & 0xffffffffn)));
  }
  return embedded;
}

export function isForbiddenIp(ipStr: string): [boolean, string] {
  const trimmed = ipStr.trim().replace(/^\[|\]$/g, "");
  const obfV4 = parseNumericIpv4Obfuscation(trimmed);
  if (obfV4 !== null) {
    if (inIpv4Cidr(obfV4, 0x64400000, 10)) {
      return [true, "CGNAT_100_64_BLOCKED"];
    }
    for (const [net, prefix] of IPV4_NON_GLOBAL_CIDRS) {
      if (inIpv4Cidr(obfV4, net, prefix)) {
        return [true, `NON_PUBLIC_IP_BLOCKED:${ipv4IntToString(obfV4)}`];
      }
    }
    return [false, "PUBLIC_OK"];
  }

  const v6 = parseIpv6BigInt(trimmed);
  if (v6 === null) {
    return [true, `UNPARSEABLE_IP:${ipStr}`];
  }
  if (v6 === AWS_IMDSV6) {
    return [true, "AWS_IMDSV6_BLOCKED"];
  }
  for (const innerV4 of unwrapEmbeddedIpv4s(trimmed)) {
    const [bad, reason] = isForbiddenIp(innerV4);
    if (bad) {
      return [true, `EMBEDDED_IPV4_${reason}`];
    }
  }
  // Fail-closed whitelist: ONLY global unicast 2000::/3 minus reserved/special-use exclusions is public
  if (!inIpv6Cidr(v6, IPV6_GLOBAL_UNICAST_NET, 3)) {
    return [true, `NON_PUBLIC_IP_BLOCKED:${trimmed}`];
  }
  for (const [net, prefix] of IPV6_GLOBAL_EXCLUSION_CIDRS) {
    if (inIpv6Cidr(v6, net, prefix)) {
      return [true, `NON_PUBLIC_IP_BLOCKED:${trimmed}`];
    }
  }
  return [false, "PUBLIC_OK"];
}

export interface PinnedDialTarget {
  readonly scheme: string;
  readonly hostname: string;
  readonly port: number;
  readonly path: string;
  readonly pinned_ip: string;
  readonly sni_host: string;
  readonly safe_accept_encoding: string;
}

export type SyncIpResolver = (hostname: string, port: number) => string[];
export type AsyncIpResolver = (hostname: string, port: number) => Promise<string[]>;

export class DialTimeDnsPinningGuard {
  public readonly allowedDomains: Set<string>;
  public readonly resolverOverride: Record<string, string[]>;
  public readonly blockDohDot: boolean;

  public constructor(options: {
    allowedDomains?: Iterable<string>;
    resolverOverride?: Record<string, string[]>;
    blockDohDot?: boolean;
  } = {}) {
    this.allowedDomains = new Set(
      [...(options.allowedDomains ?? [])].map((d) => d.toLowerCase().replace(/\.+$/, "")),
    );
    this.resolverOverride = options.resolverOverride ?? {};
    this.blockDohDot = options.blockDohDot ?? true;
  }

  public validateAndPin(
    urlStr: string,
    options: {
      hostHeader?: string | null;
      allowHttpPlain?: boolean;
      resolver?: SyncIpResolver;
    } = {},
  ): PinnedDialTarget {
    const { parsed, scheme, rawHost, port } = this.preValidateUrl(urlStr, options);

    const resolvedIps = this.resolveLiteralOrSync(rawHost, port, options.resolver);
    return this.finalizePin(parsed, scheme, rawHost, port, resolvedIps);
  }

  public async validateAndPinAsync(
    urlStr: string,
    options: {
      hostHeader?: string | null;
      allowHttpPlain?: boolean;
      resolver?: AsyncIpResolver;
    } = {},
  ): Promise<PinnedDialTarget> {
    const { parsed, scheme, rawHost, port } = this.preValidateUrl(urlStr, options);
    const literal = this.tryLiteralIp(rawHost);
    let resolvedIps: string[];
    if (literal !== null) {
      resolvedIps = [literal];
    } else if (rawHost in this.resolverOverride) {
      resolvedIps = [...(this.resolverOverride[rawHost] ?? [])];
    } else if (options.resolver) {
      resolvedIps = await options.resolver(rawHost, port);
    } else {
      try {
        const records = await dns.promises.lookup(rawHost, { all: true });
        resolvedIps = [...new Set(records.map((r) => r.address))];
      } catch {
        throw new SsrfBlockedError(`DNS_RESOLUTION_FAILED:${rawHost}`);
      }
    }
    return this.finalizePin(parsed, scheme, rawHost, port, resolvedIps);
  }

  private preValidateUrl(
    urlStr: string,
    options: { hostHeader?: string | null; allowHttpPlain?: boolean },
  ): { parsed: URL; scheme: string; rawHost: string; port: number } {
    const trimmed = urlStr.trim();
    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      throw new SsrfBlockedError(`INVALID_URL:${trimmed}`);
    }
    const scheme = parsed.protocol.replace(/:$/, "").toLowerCase();
    if (scheme !== "https" && scheme !== "http") {
      throw new SsrfBlockedError(`FORBIDDEN_SCHEME:${scheme}`);
    }
    if (scheme === "http" && !options.allowHttpPlain) {
      throw new SsrfBlockedError("HTTPS_REQUIRED_FOR_CREDENTIAL_EGRESS");
    }
    if (parsed.username || parsed.password || parsed.host.includes("@")) {
      throw new SsrfBlockedError("INLINE_URL_CREDENTIALS_FORBIDDEN");
    }

    const rawHost = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
    if (!rawHost) {
      throw new SsrfBlockedError("MISSING_HOSTNAME");
    }

    if (options.hostHeader !== undefined && options.hostHeader !== null) {
      const cleanedHeader = options.hostHeader.trim();
      let hdrHost = "";
      if (cleanedHeader) {
        try {
          hdrHost = new URL(`http://${cleanedHeader}`).hostname
            .toLowerCase()
            .replace(/^\[|\]$/g, "")
            .replace(/\.+$/, "");
        } catch {
          throw new SsrfBlockedError(`INVALID_HOST_HEADER:${cleanedHeader}`);
        }
      }
      if (!hdrHost || hdrHost !== rawHost) {
        throw new SsrfBlockedError(`HOST_AUTHORITY_MISMATCH:${hdrHost || "<empty>"}!=${rawHost}`);
      }
    }

    const port = parsed.port ? Number.parseInt(parsed.port, 10) : scheme === "https" ? 443 : 80;
    if (port === 53) {
      throw new SsrfBlockedError(`SSRF_BLOCKED_DNS_PORT:${rawHost}:53`);
    }
    if (this.blockDohDot && (port === 853 || BLOCKED_DOH_HOSTS.has(rawHost))) {
      throw new SsrfBlockedError(`DOH_DOT_BYPASS_BLOCKED:${rawHost}:${port}`);
    }
    if (this.allowedDomains.size > 0 && !this.domainMatches(rawHost)) {
      throw new SsrfBlockedError(`DOMAIN_NOT_IN_ALLOWLIST:${rawHost}`);
    }

    return { parsed, scheme, rawHost, port };
  }

  private tryLiteralIp(rawHost: string): string | null {
    const obfV4 = parseNumericIpv4Obfuscation(rawHost);
    if (obfV4 !== null) {
      const ipStr = ipv4IntToString(obfV4);
      const [bad, reason] = isForbiddenIp(ipStr);
      if (bad) throw new SsrfBlockedError(reason);
      return ipStr;
    }
    const v6 = parseIpv6BigInt(rawHost);
    if (v6 !== null) {
      const cleaned = rawHost.replace(/^\[|\]$/g, "");
      const [bad, reason] = isForbiddenIp(cleaned);
      if (bad) throw new SsrfBlockedError(reason);
      return cleaned;
    }
    return null;
  }

  private resolveLiteralOrSync(
    rawHost: string,
    port: number,
    resolver?: SyncIpResolver,
  ): string[] {
    const literal = this.tryLiteralIp(rawHost);
    if (literal !== null) {
      return [literal];
    }
    if (rawHost in this.resolverOverride) {
      return [...(this.resolverOverride[rawHost] ?? [])];
    }
    if (resolver) {
      return resolver(rawHost, port);
    }
    throw new SsrfBlockedError(
      `DNS_RESOLUTION_SYNC_UNAVAILABLE:${rawHost} (provide resolverOverride/resolver or use validateAndPinAsync)`,
    );
  }

  private finalizePin(
    parsed: URL,
    scheme: string,
    rawHost: string,
    port: number,
    resolvedIps: string[],
  ): PinnedDialTarget {
    if (resolvedIps.length === 0) {
      throw new SsrfBlockedError(`DNS_RESOLUTION_EMPTY:${rawHost}`);
    }
    for (const ipAddr of resolvedIps) {
      const [bad, reason] = isForbiddenIp(ipAddr);
      if (bad) {
        throw new SsrfBlockedError(`RESOLVED_TARGET_DENIED:${reason}`);
      }
    }
    const cleanPath = parsed.pathname === "" || parsed.pathname === "*" ? "/" : parsed.pathname;
    return {
      scheme,
      hostname: rawHost,
      port,
      path: cleanPath,
      pinned_ip: resolvedIps[0]!,
      sni_host: rawHost,
      safe_accept_encoding: BOUNDED_ACCEPT_ENCODING,
    };
  }

  private domainMatches(host: string): boolean {
    for (const allowed of this.allowedDomains) {
      if (allowed.startsWith("*.")) {
        const suffix = allowed.slice(1);
        if (host.endsWith(suffix) && host.length > suffix.length) {
          return true;
        }
      } else if (host === allowed) {
        return true;
      }
    }
    return false;
  }
}

export function stripCrossHostRedirectHeaders(params: {
  originalUrl: string;
  redirectUrl: string;
  headers: Record<string, string>;
}): Record<string, string> {
  let sameOrigin = false;
  try {
    const orig = new URL(params.originalUrl);
    const redir = new URL(params.redirectUrl);
    sameOrigin = orig.origin.toLowerCase() === redir.origin.toLowerCase();
  } catch {
    // Relative or malformed redirect target: fail-closed and strip sensitive headers
    sameOrigin = false;
  }
  if (sameOrigin) {
    return { ...params.headers };
  }
  const stripped: Record<string, string> = {};
  for (const [k, v] of Object.entries(params.headers)) {
    const lk = k.toLowerCase();
    if (
      lk !== "authorization" &&
      lk !== "cookie" &&
      lk !== "proxy-authorization" &&
      lk !== "x-api-key" &&
      lk !== "x-goog-api-key" &&
      lk !== "x-auth-token"
    ) {
      stripped[k] = v;
    }
  }
  return stripped;
}

/**
 * Build a dial-time IP-pinned `undici.Agent` that forces TCP connection exclusively to
 * `pinned.pinned_ip` while preserving TLS SNI (`servername: pinned.sni_host`).
 * Eliminates DNS Rebinding TOCTOU between SSRF validation and actual HTTP dispatch.
 */
export function createPinnedUndiciAgent(
  pinned: PinnedDialTarget,
  options: {
    connectTimeoutMs?: number;
    headersTimeoutMs?: number;
    bodyTimeoutMs?: number;
  } = {},
): Agent {
  const family: 4 | 6 = net.isIPv6(pinned.pinned_ip) ? 6 : 4;
  return new Agent({
    connections: 4,
    headersTimeout: options.headersTimeoutMs ?? 15_000,
    bodyTimeout: options.bodyTimeoutMs ?? 30_000,
    connect: {
      timeout: options.connectTimeoutMs ?? 10_000,
      servername: net.isIP(pinned.sni_host) === 0 ? pinned.sni_host : undefined,
      lookup: (_hostname, opts, callback) => {
        if (opts && typeof opts === "object" && opts.all) {
          callback(null, [{ address: pinned.pinned_ip, family }]);
        } else {
          (callback as unknown as (err: null, address: string, family: number) => void)(
            null,
            pinned.pinned_ip,
            family,
          );
        }
      },
    },
  });
}

/**
 * Perform an SSRF-safe, dial-time IP-pinned HTTP request with redirects rejected (`redirect: "error"`
 * or `"manual"`). Automatically closes the pinned agent after the response body is fully handled or
 * returns the agent alongside the response when `keepOpen` is true.
 */
export async function pinnedFetch(
  urlStr: string,
  options: {
    method?: string;
    headers?: Record<string, string>;
    body?: string | Buffer | Uint8Array;
    timeoutMs?: number;
    redirect?: "manual" | "error";
    allowedHosts?: Iterable<string> | null;
    resolver?: AsyncIpResolver | null;
    pinnedTarget?: PinnedDialTarget | null;
  } = {},
): Promise<{ response: Response; pinned: PinnedDialTarget; close: () => Promise<void> }> {
  const pinned =
    options.pinnedTarget ??
    (await validateUrlSsrfAsync(urlStr, {
      allowedHosts: options.allowedHosts,
      resolver: options.resolver,
    }));
  const agent = createPinnedUndiciAgent(pinned, {
    connectTimeoutMs: options.timeoutMs ?? 10_000,
    headersTimeoutMs: options.timeoutMs ?? 15_000,
    bodyTimeoutMs: options.timeoutMs ?? 30_000,
  });
  try {
    const outboundHeaders: Record<string, string> = {};
    if (options.headers) {
      for (const [k, v] of Object.entries(options.headers)) {
        if (k.toLowerCase() === "accept-encoding") continue;
        outboundHeaders[k] = v;
      }
    }
    outboundHeaders["Accept-Encoding"] = pinned.safe_accept_encoding;
    const reqInit: UndiciRequestInit = {
      method: options.method ?? "GET",
      headers: outboundHeaders,
      body: options.body,
      redirect: options.redirect ?? "manual",
      dispatcher: agent,
      signal: options.timeoutMs ? AbortSignal.timeout(options.timeoutMs) : undefined,
    };
    const resp = (await undiciFetch(urlStr, reqInit)) as unknown as Response;
    return {
      response: resp,
      pinned,
      close: async () => {
        if (resp.body && !resp.bodyUsed) {
          await resp.body.cancel().catch(() => undefined);
        }
        try {
          await agent.close();
        } catch {
          await agent.destroy().catch(() => undefined);
        }
      },
    };
  } catch (err) {
    await agent.destroy().catch(() => undefined);
    throw err;
  }
}

export interface PinnedHttpResponse {
  readonly status_code: number;
  readonly headers: Record<string, string>;
  readonly body: Buffer;
  readonly pinned: PinnedDialTarget;
  readonly request_url: string;
}

export type PinnedFetchImpl = (
  url: string,
  init: {
    method: string;
    headers: Record<string, string>;
    body?: string | Buffer | Uint8Array;
    redirect: "manual" | "error";
    dispatcher?: Agent;
    signal?: AbortSignal;
    pinned: PinnedDialTarget;
  },
) => Promise<Response>;

/**
 * High-level fail-closed, dial-time DNS-pinned HTTP fetch:
 * - Resolves DNS once via `DialTimeDnsPinningGuard.validateAndPinAsync`
 * - Enforces IP pinning + TLS SNI via `createPinnedUndiciAgent`
 * - Rejects ALL 3xx redirects fail-closed (`UPSTREAM_REDIRECT_BLOCKED_FAIL_CLOSED`)
 * - Streams response chunks enforcing `maxResponseBytes` cap (`UPSTREAM_RESPONSE_EXCEEDS_CAP`)
 */
export async function pinnedHttpFetch(
  urlStr: string,
  options: {
    method?: string;
    headers?: Record<string, string>;
    body?: string | Buffer | Uint8Array;
    allowedDomains?: Iterable<string> | null;
    resolverOverride?: Record<string, string[]>;
    resolver?: AsyncIpResolver | null;
    allowHttpPlain?: boolean;
    timeoutMs?: number;
    maxResponseBytes?: number;
    fetchImpl?: PinnedFetchImpl | null;
  } = {},
): Promise<PinnedHttpResponse> {
  const guard = new DialTimeDnsPinningGuard({
    allowedDomains: options.allowedDomains ?? undefined,
    resolverOverride: options.resolverOverride,
  });
  const reqHeaders = options.headers ?? {};
  const explicitHost = Object.entries(reqHeaders).find(([k]) => k.toLowerCase() === "host")?.[1];
  const pinned = await guard.validateAndPinAsync(urlStr, {
    hostHeader: explicitHost ?? null,
    allowHttpPlain: options.allowHttpPlain ?? false,
    resolver: options.resolver ?? undefined,
  });

  const outboundHeaders: Record<string, string> = {};
  for (const [k, v] of Object.entries(reqHeaders)) {
    const lk = k.toLowerCase();
    if (lk === "host" || lk === "accept-encoding") continue;
    outboundHeaders[k] = v;
  }
  outboundHeaders["Accept-Encoding"] = pinned.safe_accept_encoding;
  const defaultPort = pinned.scheme === "https" ? 443 : 80;
  outboundHeaders["Host"] =
    pinned.port === defaultPort ? pinned.hostname : `${pinned.hostname}:${pinned.port}`;

  const byteCap = Math.max(1, Math.floor(options.maxResponseBytes ?? 16 * 1024 * 1024));
  const method = (options.method ?? "GET").toUpperCase();
  const timeoutMs = options.timeoutMs ?? 30_000;

  let agent: Agent | null = null;
  let resp: Response | null = null;
  try {
    if (options.fetchImpl) {
      resp = await options.fetchImpl(urlStr, {
        method,
        headers: outboundHeaders,
        body: options.body,
        redirect: "manual",
        signal: AbortSignal.timeout(timeoutMs),
        pinned,
      });
    } else {
      agent = createPinnedUndiciAgent(pinned, {
        connectTimeoutMs: Math.min(timeoutMs, 10_000),
        headersTimeoutMs: timeoutMs,
        bodyTimeoutMs: timeoutMs,
      });
      const reqInit: UndiciRequestInit = {
        method,
        headers: outboundHeaders,
        body: options.body,
        redirect: "manual",
        dispatcher: agent,
        signal: AbortSignal.timeout(timeoutMs),
      };
      resp = (await undiciFetch(urlStr, reqInit)) as unknown as Response;
    }

    if (resp.status >= 300 && resp.status < 400) {
      throw new SsrfBlockedError(`UPSTREAM_REDIRECT_BLOCKED_FAIL_CLOSED:${resp.status}`);
    }

    const chunks: Buffer[] = [];
    let totalBytes = 0;
    if (resp.body) {
      const reader = resp.body.getReader();
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value && value.byteLength > 0) {
          totalBytes += value.byteLength;
          if (totalBytes > byteCap) {
            await reader.cancel().catch(() => undefined);
            throw new SsrfBlockedError(`UPSTREAM_RESPONSE_EXCEEDS_CAP:${byteCap}`);
          }
          chunks.push(Buffer.from(value));
        }
      }
    }

    const respHeaders: Record<string, string> = {};
    resp.headers.forEach((v, k) => {
      respHeaders[k] = v;
    });

    return {
      status_code: resp.status,
      headers: respHeaders,
      body: Buffer.concat(chunks),
      pinned,
      request_url: urlStr,
    };
  } finally {
    if (resp?.body && !resp.bodyUsed) {
      await resp.body.cancel().catch(() => undefined);
    }
    if (agent) {
      try {
        await agent.close();
      } catch {
        await agent.destroy().catch(() => undefined);
      }
    }
  }
}

export function validateUrlSsrf(
  urlStr: string,
  options: {
    allowedHosts?: Iterable<string> | null;
    resolver?: SyncIpResolver | null;
  } = {},
): PinnedDialTarget {
  let parsed: URL;
  try {
    parsed = new URL(urlStr);
  } catch {
    throw new SsrfBlockedError(`Invalid URL: ${urlStr}`);
  }
  const scheme = parsed.protocol.replace(/:$/, "").toLowerCase();
  if (scheme !== "http" && scheme !== "https") {
    throw new SsrfBlockedError(`Unsupported URL scheme: '${scheme}'`);
  }
  if (parsed.username || parsed.password) {
    throw new SsrfBlockedError("Credentials in URL are forbidden.");
  }
  const hostname = parsed.hostname
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, "")
    .replace(/\.+$/, "");
  if (!hostname) {
    throw new SsrfBlockedError("URL hostname is empty.");
  }
  if (options.allowedHosts != null) {
    const allowedSet = new Set(
      [...options.allowedHosts].map((h) => h.trim().toLowerCase().replace(/\.+$/, "")),
    );
    if (!allowedSet.has(hostname)) {
      throw new SsrfBlockedError(`Hostname '${hostname}' not in SSRF allowlist.`);
    }
  }
  const port = parsed.port ? Number.parseInt(parsed.port, 10) : scheme === "https" ? 443 : 80;
  if (port === 53) {
    throw new SsrfBlockedError(`SSRF_BLOCKED_DNS_PORT:${hostname}:53`);
  }
  if (port === 853 || BLOCKED_DOH_HOSTS.has(hostname)) {
    throw new SsrfBlockedError(`SSRF_BLOCKED_DOH_ENDPOINT:${hostname}:${port}`);
  }
  let resolvedIps: string[];
  const obf = parseNumericIpv4Obfuscation(hostname);
  if (obf !== null) {
    resolvedIps = [ipv4IntToString(obf)];
  } else if (parseIpv6BigInt(hostname) !== null) {
    resolvedIps = [hostname];
  } else if (options.resolver) {
    try {
      resolvedIps = options.resolver(hostname, port);
    } catch {
      throw new SsrfBlockedError(`DNS resolution failed for '${hostname}'.`);
    }
  } else {
    throw new SsrfBlockedError(`DNS resolution requires resolver or async lookup for '${hostname}'.`);
  }

  if (resolvedIps.length === 0) {
    throw new SsrfBlockedError(`No IP addresses resolved for '${hostname}'.`);
  }
  for (const ipStr of resolvedIps) {
    const [bad, reason] = isForbiddenIp(ipStr);
    if (bad) {
      throw new SsrfBlockedError(
        `SSRF blocked: '${hostname}' resolves to forbidden IP ${ipStr} (${reason}).`,
      );
    }
  }

  return {
    scheme,
    hostname,
    port,
    path: parsed.pathname || "/",
    pinned_ip: resolvedIps[0]!,
    sni_host: hostname,
    safe_accept_encoding: BOUNDED_ACCEPT_ENCODING,
  };
}

/** Async SSRF validator supporting live `dns.promises.lookup` resolution for public hostnames. */
export async function validateUrlSsrfAsync(
  urlStr: string,
  options: {
    allowedHosts?: Iterable<string> | null;
    resolver?: AsyncIpResolver | null;
  } = {},
): Promise<PinnedDialTarget> {
  let parsed: URL;
  try {
    parsed = new URL(urlStr);
  } catch {
    throw new SsrfBlockedError(`Invalid URL: ${urlStr}`);
  }
  const scheme = parsed.protocol.replace(/:$/, "").toLowerCase();
  if (scheme !== "http" && scheme !== "https") {
    throw new SsrfBlockedError(`Unsupported URL scheme: '${scheme}'`);
  }
  if (parsed.username || parsed.password) {
    throw new SsrfBlockedError("Credentials in URL are forbidden.");
  }
  const hostname = parsed.hostname
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, "")
    .replace(/\.+$/, "");
  if (!hostname) {
    throw new SsrfBlockedError("URL hostname is empty.");
  }
  if (options.allowedHosts != null) {
    const allowedSet = new Set(
      [...options.allowedHosts].map((h) => h.trim().toLowerCase().replace(/\.+$/, "")),
    );
    if (!allowedSet.has(hostname)) {
      throw new SsrfBlockedError(`Hostname '${hostname}' not in SSRF allowlist.`);
    }
  }
  const port = parsed.port ? Number.parseInt(parsed.port, 10) : scheme === "https" ? 443 : 80;
  if (port === 53) {
    throw new SsrfBlockedError(`SSRF_BLOCKED_DNS_PORT:${hostname}:53`);
  }
  if (port === 853 || BLOCKED_DOH_HOSTS.has(hostname)) {
    throw new SsrfBlockedError(`SSRF_BLOCKED_DOH_ENDPOINT:${hostname}:${port}`);
  }
  let resolvedIps: string[];
  const obf = parseNumericIpv4Obfuscation(hostname);
  if (obf !== null) {
    resolvedIps = [ipv4IntToString(obf)];
  } else if (parseIpv6BigInt(hostname) !== null) {
    resolvedIps = [hostname];
  } else if (options.resolver) {
    try {
      resolvedIps = await options.resolver(hostname, port);
    } catch {
      throw new SsrfBlockedError(`DNS resolution failed for '${hostname}'.`);
    }
  } else {
    try {
      const records = await dns.promises.lookup(hostname, { all: true });
      resolvedIps = [...new Set(records.map((r) => r.address))];
    } catch {
      throw new SsrfBlockedError(`DNS resolution failed for '${hostname}'.`);
    }
  }

  if (resolvedIps.length === 0) {
    throw new SsrfBlockedError(`No IP addresses resolved for '${hostname}'.`);
  }
  for (const ipStr of resolvedIps) {
    const [bad, reason] = isForbiddenIp(ipStr);
    if (bad) {
      throw new SsrfBlockedError(
        `SSRF blocked: '${hostname}' resolves to forbidden IP ${ipStr} (${reason}).`,
      );
    }
  }

  return {
    scheme,
    hostname,
    port,
    path: parsed.pathname || "/",
    pinned_ip: resolvedIps[0]!,
    sni_host: hostname,
    safe_accept_encoding: BOUNDED_ACCEPT_ENCODING,
  };
}

// ---------------------------------------------------------------------------
// 2. 8-Encoding Streaming DLP Redactor, Invisible Unicode & Fail-Closed PII
// ---------------------------------------------------------------------------

export function stripInvisibleUnicode(text: string): string {
  return text.replace(INVISIBLE_UNICODE_RE, "");
}

export function normalizeUntrustedText(text: string): string {
  const first = stripInvisibleUnicode(text);
  const normalized = first.normalize("NFKC");
  return stripInvisibleUnicode(normalized);
}

function luhnValidDigits(digits: string): boolean {
  if (!/^\d{13,19}$/.test(digits)) {
    return false;
  }
  let total = 0;
  for (let i = 0; i < digits.length; i += 1) {
    let d = digits.charCodeAt(digits.length - 1 - i) - 48;
    if (i % 2 === 1) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    total += d;
  }
  return total % 10 === 0;
}

export function scrubUrlsForLogs(text: string): string {
  return text.replace(URL_QUERY_RE, (_m, scheme: string, host: string) => `${scheme}://${host}/***`);
}

const SENSITIVE_TELEMETRY_KEYS: ReadonlySet<string> = new Set([
  "byok",
  "apikey",
  "xapikey",
  "xgoogapikey",
  "xauthtoken",
  "authorization",
  "proxyauthorization",
  "refreshtoken",
  "accesstoken",
  "idtoken",
  "sessiontoken",
  "clientsecret",
  "password",
  "passwd",
  "secret",
  "token",
  "cookie",
  "setcookie",
  "privatekey",
  "hmacsecret",
  "sessionsecret",
  "masterkey",
  "credential",
  "credentials",
  "prompt",
  "completion",
  "messages",
  "genaiprompt",
  "genaicompletion",
  "inputmessages",
  "outputmessages",
]);

const SENSITIVE_KEY_SUFFIX_RE =
  /(?:secret|token|apikey|password|passwd|privatekey|credential|authorization)$/;

const INLINE_TELEMETRY_SECRET_RE =
  /(?:AIza[0-9A-Za-z_-]{20,}|ya29\.[0-9A-Za-z._-]{16,}|\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/-]{12,}=*)/g;

function isSensitiveTelemetryKey(key: string): boolean {
  const norm = key.trim().toLowerCase().replace(/[-_.\s]/g, "");
  return SENSITIVE_TELEMETRY_KEYS.has(norm) || SENSITIVE_KEY_SUFFIX_RE.test(norm);
}

function scrubInlineTelemetryString(text: string): string {
  return text
    .replace(GENERIC_SECRET_RE, "[redacted]")
    .replace(INLINE_TELEMETRY_SECRET_RE, "[redacted]");
}

function redactTelemetryValue(value: unknown, activeStack: WeakSet<object>): unknown {
  if (typeof value === "string") {
    return scrubInlineTelemetryString(value);
  }
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (activeStack.has(value)) {
    return "[Circular]";
  }
  activeStack.add(value);
  try {
    if (Array.isArray(value)) {
      return value.map((item) => redactTelemetryValue(item, activeStack));
    }
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (isSensitiveTelemetryKey(k)) {
        out[k] = "[redacted]";
      } else {
        out[k] = redactTelemetryValue(v, activeStack);
      }
    }
    return out;
  } finally {
    activeStack.delete(value);
  }
}

export function redactByokTelemetryCopy(payload: Record<string, unknown>): Record<string, unknown> {
  return redactTelemetryValue(payload, new WeakSet<object>()) as Record<string, unknown>;
}

function htmlEscape(s: string): string {
  return s
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#x27;");
}

function asciiJsonEscapeInner(s: string): string {
  return JSON.stringify(s)
    .slice(1, -1)
    .replace(/[^\x20-\x7e]/g, (ch) => `\\u${ch.charCodeAt(0).toString(16).padStart(4, "0")}`);
}

function reprEscapeInner(s: string): string {
  return s
    .replaceAll("\\", "\\\\")
    .replaceAll("'", "\\'")
    .replaceAll("\n", "\\n")
    .replaceAll("\r", "\\r")
    .replaceAll("\t", "\\t");
}

function eightEncodingVariants(secret: string): Set<string> {
  const variants = new Set<string>([secret]);
  if (secret.length < 6) {
    return variants;
  }
  variants.add(JSON.stringify(secret).slice(1, -1));
  variants.add(asciiJsonEscapeInner(secret));
  variants.add(reprEscapeInner(secret));
  variants.add(htmlEscape(secret));
  variants.add([...secret].reverse().join(""));
  const raw = Buffer.from(secret, "utf8");
  for (const offset of [0, 1, 2]) {
    const padded = Buffer.concat([Buffer.alloc(offset, 0x58), raw]);
    for (const enc of [padded.toString("base64"), padded.toString("base64url")]) {
      const stripped = enc.replace(/=+$/, "");
      if (offset === 0) {
        if (stripped.length >= 6) {
          variants.add(stripped);
        }
        if (stripped.length > 10) {
          const core = stripped.slice(4, -2);
          if (core.length >= 8) variants.add(core);
        }
      } else {
        const core = stripped.length > 10 ? stripped.slice(4, -2) : stripped;
        if (core.length >= 8) {
          variants.add(core);
        }
      }
    }
  }
  const hexLower = raw.toString("hex");
  variants.add(hexLower);
  variants.add(hexLower.toUpperCase());
  const uriEnc = encodeURIComponent(secret);
  const rfcEnc = rfc3986EncodeAll(secret);
  variants.add(uriEnc);
  variants.add(uriEnc.replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase()));
  variants.add(rfcEnc);
  variants.add(rfcEnc.replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase()));
  return new Set([...variants].filter((v) => v.length >= 6));
}

export class EightEncodingStreamRedactor {
  private readonly variants: string[] = [];
  private maxVariantLen = 32;
  private tail = "";

  public constructor(secretsToGuard: readonly string[] = []) {
    for (const sec of secretsToGuard) {
      this.registerSecret(sec);
    }
  }

  public registerSecret(secret: string): void {
    if (!secret || secret.length < 6) return;
    for (const variant of eightEncodingVariants(secret)) {
      if (!this.variants.includes(variant)) {
        this.variants.push(variant);
        this.maxVariantLen = Math.max(this.maxVariantLen, variant.length);
      }
    }
    this.variants.sort((a, b) => b.length - a.length);
  }

  public redactText(text: string): [string, number] {
    let cleaned = stripInvisibleUnicode(text);
    let hits = 0;
    for (const variant of this.variants) {
      if (cleaned.includes(variant)) {
        const parts = cleaned.split(variant);
        hits += parts.length - 1;
        cleaned = parts.join("[REDACTED_SECRET]");
      }
    }
    let genHits = 0;
    cleaned = cleaned.replace(GENERIC_SECRET_RE, () => {
      genHits += 1;
      return "[REDACTED_KEY]";
    });
    return [cleaned, hits + genHits];
  }

  public feedChunk(chunk: string): string {
    let combined = stripInvisibleUnicode(this.tail + chunk);
    // 1. Redact ALL complete registered secret variants across the full sliding buffer BEFORE slicing
    // so registered secrets spanning the holdback cut (regardless of punctuation/encoding/length) never leak.
    for (const variant of this.variants) {
      if (combined.includes(variant)) {
        combined = combined.split(variant).join("[REDACTED_SECRET]");
      }
    }
    // 2. Redact GENERIC_SECRET_RE matches that are already terminated before the right edge of `combined`.
    // Matches touching `combined.length` may still be growing in the next chunk, so keep them intact in `tail`.
    let activeGenericStart: number | null = null;
    let shift = 0;
    combined = combined.replace(GENERIC_SECRET_RE, (match, offset: number, full: string) => {
      if (offset + match.length >= full.length) {
        activeGenericStart = offset + shift;
        return match;
      }
      shift += "[REDACTED_KEY]".length - match.length;
      return "[REDACTED_KEY]";
    });

    const holdback = Math.max(this.maxVariantLen - 1, 64);
    if (combined.length <= holdback) {
      this.tail = combined;
      return "";
    }
    let cut = combined.length - holdback;
    if (
      activeGenericStart !== null &&
      activeGenericStart < cut &&
      combined.length - activeGenericStart <= 4096
    ) {
      cut = activeGenericStart;
    }
    // Avoid splitting an emitted redaction marker across chunks (only widens tail, never weakens holdback)
    for (const marker of ["[REDACTED_SECRET]", "[REDACTED_KEY]"]) {
      const searchStart = Math.max(0, cut - marker.length + 1);
      const idx = combined.indexOf(marker, searchStart);
      if (idx !== -1 && idx < cut && idx + marker.length > cut) {
        cut = idx;
      }
    }
    const prefix = combined.slice(0, cut);
    this.tail = combined.slice(cut);
    return prefix;
  }

  public flush(): string {
    const [redacted] = this.redactText(this.tail);
    this.tail = "";
    return redacted;
  }
}

export interface PiiRedactionResult {
  readonly redacted_text: string;
  readonly triggered_labels: string[];
}

export class FailClosedPiiRedactor {
  private readonly externalDetector: ((text: string) => string) | null;
  private readonly failClosedPlaceholder: string;
  private readonly requireLuhnForCards: boolean;

  public constructor(
    options: {
      externalDetector?: ((text: string) => string) | null;
      failClosedPlaceholder?: string;
      requireLuhnForCards?: boolean;
    } = {},
  ) {
    this.externalDetector = options.externalDetector ?? null;
    this.failClosedPlaceholder =
      options.failClosedPlaceholder ?? "[REDACTED_PII_GATEWAY_FAIL_CLOSED]";
    this.requireLuhnForCards = options.requireLuhnForCards ?? false;
  }

  public redact(
    text: string,
    options: { forceFailureForTest?: boolean } = {},
  ): PiiRedactionResult {
    try {
      if (options.forceFailureForTest) {
        throw new Error("Simulated PII detector outage");
      }
      let out = normalizeUntrustedText(text);
      if (this.externalDetector !== null) {
        out = this.externalDetector(out);
      }
      const triggered: string[] = [];
      PII_PEM_KEY_RE.lastIndex = 0;
      if (PII_PEM_KEY_RE.test(out)) {
        triggered.push("private_key_pem");
        PII_PEM_KEY_RE.lastIndex = 0;
        out = out.replace(PII_PEM_KEY_RE, "[REDACTED_PRIVATE_KEY]");
      }
      for (const [label, pattern, replacement] of PII_RULES) {
        if (label === "bank_card" && this.requireLuhnForCards) {
          continue;
        }
        pattern.lastIndex = 0;
        if (pattern.test(out)) {
          triggered.push(label);
          pattern.lastIndex = 0;
          out = out.replace(pattern, replacement);
        }
      }
      if (this.requireLuhnForCards) {
        let cardHit = false;
        PII_LUHN_CARD_RE.lastIndex = 0;
        out = out.replace(PII_LUHN_CARD_RE, (raw) => {
          const digits = raw.replace(/[^0-9]/g, "");
          if (luhnValidDigits(digits)) {
            cardHit = true;
            return "[REDACTED_BANK_CARD]";
          }
          return raw;
        });
        if (cardHit) {
          triggered.push("bank_card");
        }
      }
      return { redacted_text: out, triggered_labels: triggered };
    } catch {
      return {
        redacted_text: this.failClosedPlaceholder,
        triggered_labels: ["fail_closed_error"],
      };
    }
  }
}

// ---------------------------------------------------------------------------
// 3. Filesystem Containment, Streaming ZIP Bomb, Bare-Git & Exception Hygiene
// ---------------------------------------------------------------------------

export function isPathRelativeTo(child: string, parent: string): boolean {
  const rel = path.relative(parent, child);
  return rel === "" || (rel !== ".." && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel));
}

export function resolveContainedPath(
  workspaceRoot: string,
  candidatePath: string,
  options: { allowProtectedMetadata?: boolean } = {},
): string {
  if (!candidatePath || candidatePath.includes("\0")) {
    throw new SandboxSecurityError("INVALID_EMPTY_OR_NUL_PATH");
  }
  if (candidatePath.includes("\\") || /^[A-Za-z]:/.test(candidatePath)) {
    throw new SandboxSecurityError(`WINDOWS_DRIVE_OR_BACKSLASH_FORBIDDEN:${candidatePath}`);
  }

  const checkSegment = (seg: string): void => {
    const cleanedSeg = seg.replace(/[ .]+$/, "");
    if (seg.includes(":")) {
      throw new SandboxSecurityError(`NTFS_ADS_STREAM_FORBIDDEN:${seg}`);
    }
    if (WINDOWS_SFN_RE.test(cleanedSeg)) {
      throw new SandboxSecurityError(`WINDOWS_8_3_SFN_BLOCKED:${seg}`);
    }
    if (!options.allowProtectedMetadata && PROTECTED_METADATA_SEGMENTS.has(cleanedSeg.toLowerCase())) {
      throw new SandboxSecurityError(`PROTECTED_METADATA_WRITE_FORBIDDEN:${cleanedSeg}`);
    }
  };

  for (const seg of candidatePath.split("/")) {
    checkSegment(seg);
  }

  const rootReal = resolveWithExistingRealpath(workspaceRoot);
  const joined = path.isAbsolute(candidatePath)
    ? candidatePath
    : path.join(rootReal, candidatePath);
  const resolved = resolveWithExistingRealpath(joined);

  if (!isPathRelativeTo(resolved, rootReal)) {
    throw new SandboxSecurityError(
      `PATH_ESCAPE_BLOCKED:target=${resolved} not inside root=${rootReal}`,
    );
  }

  // Re-verify resolved relative path segments after symlink expansion to block internal
  // symlink aliases pointing into `.git`, `.vscode`, `.claude`, etc.
  const resolvedRel = path.relative(rootReal, resolved);
  if (resolvedRel) {
    for (const seg of resolvedRel.split(path.sep)) {
      checkSegment(seg);
    }
  }
  return resolved;
}

interface ParsedZipEntry {
  filename: string;
  gpFlag: number;
  compressionMethod: number;
  crc32: number;
  compressedSize: number;
  uncompressedSize: number;
  externalAttr: number;
  localHeaderOffset: number;
}

function zipCrc32(buf: Buffer): number {
  // Node.js 24+ native C++ zlib.crc32 (replaces slow JS bit-by-bit loop)
  return zlib.crc32(buf) >>> 0;
}

function parseZipCentralDirectory(buf: Buffer): ParsedZipEntry[] {
  // Locate End of Central Directory signature 0x06054b50 from tail
  const minEocd = 22;
  const maxComment = Math.min(buf.length - minEocd, 0xffff);
  let eocdOffset = -1;
  for (let i = buf.length - minEocd; i >= Math.max(0, buf.length - minEocd - maxComment); i -= 1) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset < 0) {
    throw new SandboxSecurityError("INVALID_ZIP_ARCHIVE:EOCD_NOT_FOUND");
  }

  const totalEntries = buf.readUInt16LE(eocdOffset + 10);
  const cdOffset = buf.readUInt32LE(eocdOffset + 16);
  const entries: ParsedZipEntry[] = [];
  let cursor = cdOffset;

  for (let i = 0; i < totalEntries; i += 1) {
    if (cursor + 46 > buf.length || buf.readUInt32LE(cursor) !== 0x02014b50) {
      throw new SandboxSecurityError("INVALID_ZIP_ARCHIVE:CORRUPT_CENTRAL_DIR");
    }
    const gpFlag = buf.readUInt16LE(cursor + 8);
    const compressionMethod = buf.readUInt16LE(cursor + 10);
    const crc32 = buf.readUInt32LE(cursor + 16);
    const compressedSize = buf.readUInt32LE(cursor + 20);
    const uncompressedSize = buf.readUInt32LE(cursor + 24);
    const nameLen = buf.readUInt16LE(cursor + 28);
    const extraLen = buf.readUInt16LE(cursor + 30);
    const commentLen = buf.readUInt16LE(cursor + 32);
    const externalAttr = buf.readUInt32LE(cursor + 38);
    const localHeaderOffset = buf.readUInt32LE(cursor + 42);
    if (cursor + 46 + nameLen + extraLen + commentLen > buf.length) {
      throw new SandboxSecurityError("INVALID_ZIP_ARCHIVE:TRUNCATED_CENTRAL_DIR_ENTRY");
    }
    const filename = buf.subarray(cursor + 46, cursor + 46 + nameLen).toString("utf8");

    entries.push({
      filename,
      gpFlag,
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

function validateZipEntryName(name: string, allowProtectedMetadata: boolean): string {
  if (!name || name.includes("\0")) {
    throw new SandboxSecurityError(`ZIP_SLIP_PATH_FORBIDDEN:${name}`);
  }
  if (name.includes("\\") || name.startsWith("/") || /^[A-Za-z]:/.test(name)) {
    throw new SandboxSecurityError(`ZIP_SLIP_PATH_FORBIDDEN:${name}`);
  }
  const parts = name.split("/");
  if (parts.includes("..") || path.posix.isAbsolute(name)) {
    throw new SandboxSecurityError(`ZIP_SLIP_PATH_FORBIDDEN:${name}`);
  }
  for (const seg of parts) {
    const cleanedSeg = seg.replace(/[ .]+$/, "");
    if (seg.includes(":")) {
      throw new SandboxSecurityError(`NTFS_ADS_STREAM_FORBIDDEN:${seg}`);
    }
    if (WINDOWS_SFN_RE.test(cleanedSeg)) {
      throw new SandboxSecurityError(`WINDOWS_8_3_SFN_BLOCKED:${seg}`);
    }
    if (!allowProtectedMetadata && PROTECTED_METADATA_SEGMENTS.has(cleanedSeg.toLowerCase())) {
      throw new SandboxSecurityError(`PROTECTED_METADATA_WRITE_FORBIDDEN:${cleanedSeg}`);
    }
  }
  return path.posix.normalize(name);
}

/**
 * Extract ZIP archive into memory with strict Zip-Slip, symlink (0o120000), encrypted entry,
 * real streamed byte cap, live post-inflate compression ratio, and nested-zip defenses.
 */
export function safeExtractZipBytes(
  rawZip: Buffer | Uint8Array,
  options: {
    maxMembers?: number;
    maxTotalUncompressedBytes?: number;
    maxSingleFileBytes?: number;
    maxCompressionRatio?: number;
    allowNestedZip?: boolean;
    allowProtectedMetadata?: boolean;
    verifyCrc32?: boolean;
  } = {},
): Record<string, Buffer> {
  const maxMembers = options.maxMembers ?? 200;
  const maxTotal = options.maxTotalUncompressedBytes ?? 32 * 1024 * 1024;
  const maxSingle = options.maxSingleFileBytes ?? 8 * 1024 * 1024;
  const maxRatio = options.maxCompressionRatio ?? 50.0;
  const allowNestedZip = options.allowNestedZip ?? false;
  const allowProtectedMetadata = options.allowProtectedMetadata ?? false;
  const verifyCrc32 = options.verifyCrc32 ?? false;

  const buf = Buffer.from(rawZip);
  const entries = parseZipCentralDirectory(buf);
  if (entries.length > maxMembers) {
    throw new SandboxSecurityError(`ZIP_MEMBER_CAP_EXCEEDED:${entries.length}>${maxMembers}`);
  }

  const extracted = Object.create(null) as Record<string, Buffer>;
  const seenNames = new Set<string>();
  let totalWritten = 0;

  for (const entry of entries) {
    const name = entry.filename;
    if ((entry.gpFlag & 1) !== 0) {
      throw new SandboxSecurityError(`ZIP_ENCRYPTED_ENTRY_FORBIDDEN:${name}`);
    }
    if (name.endsWith("/")) {
      continue;
    }
    const unixMode = (entry.externalAttr >>> 16) & 0o170000;
    if (unixMode === 0o120000) {
      throw new SandboxSecurityError(`ZIP_SYMLINK_FORBIDDEN:${name}`);
    }

    const normName = validateZipEntryName(name, allowProtectedMetadata);
    if (seenNames.has(normName)) {
      throw new SandboxSecurityError(`ZIP_DUPLICATE_ENTRY_FORBIDDEN:${name}`);
    }
    seenNames.add(normName);

    if (!allowNestedZip && normName.toLowerCase().endsWith(".zip")) {
      throw new SandboxSecurityError(`ZIP_NESTED_ARCHIVE_FORBIDDEN:${name}`);
    }

    const lfh = entry.localHeaderOffset;
    if (lfh + 30 > buf.length || buf.readUInt32LE(lfh) !== 0x04034b50) {
      throw new SandboxSecurityError(`INVALID_ZIP_LOCAL_HEADER:${name}`);
    }
    const lfhGpFlag = buf.readUInt16LE(lfh + 6);
    if ((lfhGpFlag & 1) !== 0) {
      throw new SandboxSecurityError(`ZIP_ENCRYPTED_ENTRY_FORBIDDEN:${name}`);
    }
    const lfhNameLen = buf.readUInt16LE(lfh + 26);
    const lfhExtraLen = buf.readUInt16LE(lfh + 28);
    const dataStart = lfh + 30 + lfhNameLen + lfhExtraLen;
    const dataEnd = dataStart + entry.compressedSize;
    if (dataStart > buf.length || dataEnd > buf.length) {
      throw new SandboxSecurityError(`INVALID_ZIP_DATA_RANGE:${name}`);
    }
    const rawSlice = buf.subarray(dataStart, dataEnd);

    const allowedForEntry = Math.min(maxSingle, maxTotal - totalWritten);
    let payload: Buffer;
    if (entry.compressionMethod === 0) {
      if (rawSlice.length > allowedForEntry) {
        throw new SandboxSecurityError(
          `ZIP_BOMB_STREAM_BYTE_CAP_EXCEEDED:${totalWritten + rawSlice.length}>${maxTotal}`,
        );
      }
      payload = Buffer.from(rawSlice);
    } else if (entry.compressionMethod === 8) {
      try {
        payload = zlib.inflateRawSync(rawSlice, { maxOutputLength: Math.max(1, allowedForEntry) });
      } catch (err) {
        const code = (err as NodeJS.ErrnoException)?.code ?? "";
        const msg = err instanceof Error ? err.message : "";
        if (
          code === "ERR_BUFFER_TOO_LARGE" ||
          msg.includes("maxOutputLength") ||
          msg.includes("Cannot create a Buffer")
        ) {
          throw new SandboxSecurityError(`ZIP_BOMB_STREAM_BYTE_CAP_EXCEEDED:>${allowedForEntry}`);
        }
        throw new SandboxSecurityError(`ZIP_DECOMPRESSION_FAILED:${name}`);
      }
      if (payload.length > allowedForEntry) {
        throw new SandboxSecurityError(
          `ZIP_BOMB_STREAM_BYTE_CAP_EXCEEDED:${totalWritten + payload.length}>${maxTotal}`,
        );
      }
    } else {
      throw new SandboxSecurityError(`ZIP_UNSUPPORTED_METHOD:${entry.compressionMethod}`);
    }

    if (verifyCrc32 && zipCrc32(payload) !== entry.crc32) {
      throw new SandboxSecurityError(`ZIP_CRC32_MISMATCH:${name}`);
    }

    if (
      maxRatio > 0 &&
      entry.compressedSize > 0 &&
      payload.length >= 4096 &&
      payload.length / entry.compressedSize > maxRatio
    ) {
      throw new SandboxSecurityError(
        `ZIP_BOMB_COMPRESSION_RATIO_EXCEEDED:${name}:${(payload.length / entry.compressedSize).toFixed(1)}>${maxRatio}`,
      );
    }

    totalWritten += payload.length;
    if (totalWritten > maxTotal) {
      throw new SandboxSecurityError(`ZIP_BOMB_STREAM_BYTE_CAP_EXCEEDED:${totalWritten}>${maxTotal}`);
    }
    extracted[normName] = payload;
  }

  return extracted;
}

/** Zero-dependency deflated ZIP archive builder (used for repacking metadata-stripped DOCX). */
export function buildZipArchive(entries: Readonly<Record<string, Buffer | Uint8Array>>): Buffer {
  const localParts: Buffer[] = [];
  const centralParts: Buffer[] = [];
  let offset = 0;
  let count = 0;

  for (const [name, rawVal] of Object.entries(entries)) {
    const data = Buffer.from(rawVal);
    const compressed = zlib.deflateRawSync(data);
    const crc = zipCrc32(data);
    const nameBuf = Buffer.from(name, "utf8");

    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt16LE(0, 6);
    lfh.writeUInt16LE(8, 8);
    lfh.writeUInt16LE(0, 10);
    lfh.writeUInt16LE(0, 12);
    lfh.writeUInt32LE(crc, 14);
    lfh.writeUInt32LE(compressed.length, 18);
    lfh.writeUInt32LE(data.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    lfh.writeUInt16LE(0, 28);

    localParts.push(lfh, nameBuf, compressed);

    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE(20, 4);
    cdh.writeUInt16LE(20, 6);
    cdh.writeUInt16LE(0, 8);
    cdh.writeUInt16LE(8, 10);
    cdh.writeUInt16LE(0, 12);
    cdh.writeUInt16LE(0, 14);
    cdh.writeUInt32LE(crc, 16);
    cdh.writeUInt32LE(compressed.length, 20);
    cdh.writeUInt32LE(data.length, 24);
    cdh.writeUInt16LE(nameBuf.length, 28);
    cdh.writeUInt16LE(0, 30);
    cdh.writeUInt16LE(0, 32);
    cdh.writeUInt16LE(0, 34);
    cdh.writeUInt16LE(0, 36);
    cdh.writeUInt32LE(0, 38);
    cdh.writeUInt32LE(offset, 42);

    centralParts.push(cdh, nameBuf);
    offset += lfh.length + nameBuf.length + compressed.length;
    count += 1;
  }

  const centralDir = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(count, 8);
  eocd.writeUInt16LE(count, 10);
  eocd.writeUInt32LE(centralDir.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralDir, eocd]);
}

export function safeExtractZipStreaming(
  zipBytes: Buffer | Uint8Array,
  destRoot: string,
  options: {
    maxMembers?: number;
    maxExtractedBytes?: number;
    maxSingleFileBytes?: number;
    maxCompressionRatio?: number | null;
    allowNestedZip?: boolean;
  } = {},
): string[] {
  const maxMembers = options.maxMembers ?? 2000;
  const maxExtractedBytes = options.maxExtractedBytes ?? 32 * 1024 * 1024;
  const maxSingleFileBytes = options.maxSingleFileBytes ?? maxExtractedBytes;
  const maxCompressionRatio =
    options.maxCompressionRatio === undefined ? 100.0 : options.maxCompressionRatio;
  const allowNestedZip = options.allowNestedZip ?? true;
  const buf = Buffer.from(zipBytes);

  fs.mkdirSync(destRoot, { recursive: true });
  const root = resolveWithExistingRealpath(destRoot);
  const extractedPaths: string[] = [];
  const seenTargets = new Set<string>();
  let totalWritten = 0;

  const entries = parseZipCentralDirectory(buf);
  if (entries.length > maxMembers) {
    throw new SandboxSecurityError(`ZIP_MEMBER_CAP_EXCEEDED:${entries.length}>${maxMembers}`);
  }

  for (const entry of entries) {
    const name = entry.filename;
    if ((entry.gpFlag & 1) !== 0) {
      throw new SandboxSecurityError(`ZIP_ENCRYPTED_ENTRY_FORBIDDEN:${name}`);
    }
    if (name.endsWith("/")) {
      continue;
    }
    const unixMode = (entry.externalAttr >>> 16) & 0o170000;
    if (unixMode === 0o120000) {
      throw new SandboxSecurityError(`ZIP_SYMLINK_FORBIDDEN:${name}`);
    }
    if (name.includes("\\") || name.startsWith("/") || name.split("/").includes("..")) {
      throw new SandboxSecurityError(`ZIP_SLIP_PATH_FORBIDDEN:${name}`);
    }
    if (!allowNestedZip && name.toLowerCase().endsWith(".zip")) {
      throw new SandboxSecurityError(`ZIP_NESTED_ARCHIVE_FORBIDDEN:${name}`);
    }

    const target = resolveContainedPath(root, name, { allowProtectedMetadata: false });
    if (seenTargets.has(target)) {
      throw new SandboxSecurityError(`ZIP_DUPLICATE_ENTRY_FORBIDDEN:${name}`);
    }
    seenTargets.add(target);

    let cur = path.dirname(target);
    while (cur !== root && isPathRelativeTo(cur, root)) {
      if (fs.existsSync(cur) && fs.lstatSync(cur).isSymbolicLink()) {
        throw new SandboxSecurityError(`ZIP_PARENT_SYMLINK_ESCAPE:${cur}`);
      }
      const next = path.dirname(cur);
      if (next === cur) break;
      cur = next;
    }

    const lfh = entry.localHeaderOffset;
    if (lfh + 30 > buf.length || buf.readUInt32LE(lfh) !== 0x04034b50) {
      throw new SandboxSecurityError(`INVALID_ZIP_LOCAL_HEADER:${name}`);
    }
    const lfhGpFlag = buf.readUInt16LE(lfh + 6);
    if ((lfhGpFlag & 1) !== 0) {
      throw new SandboxSecurityError(`ZIP_ENCRYPTED_ENTRY_FORBIDDEN:${name}`);
    }
    const lfhNameLen = buf.readUInt16LE(lfh + 26);
    const lfhExtraLen = buf.readUInt16LE(lfh + 28);
    const dataStart = lfh + 30 + lfhNameLen + lfhExtraLen;
    const dataEnd = dataStart + entry.compressedSize;
    if (dataEnd > buf.length) {
      throw new SandboxSecurityError(`INVALID_ZIP_DATA_RANGE:${name}`);
    }
    const rawSlice = buf.subarray(dataStart, dataEnd);

    const remaining = Math.min(maxSingleFileBytes, maxExtractedBytes - totalWritten);
    let payload: Buffer;
    if (entry.compressionMethod === 0) {
      if (rawSlice.length > remaining) {
        throw new SandboxSecurityError(
          `ZIP_BOMB_STREAM_BYTE_CAP_EXCEEDED:${totalWritten + rawSlice.length}>${maxExtractedBytes}`,
        );
      }
      payload = rawSlice;
    } else if (entry.compressionMethod === 8) {
      try {
        payload = zlib.inflateRawSync(rawSlice, { maxOutputLength: Math.max(1, remaining) });
      } catch (err) {
        const code = (err as NodeJS.ErrnoException)?.code ?? "";
        const msg = err instanceof Error ? err.message : "";
        if (
          code === "ERR_BUFFER_TOO_LARGE" ||
          msg.includes("maxOutputLength") ||
          msg.includes("Cannot create a Buffer")
        ) {
          throw new SandboxSecurityError(`ZIP_BOMB_STREAM_BYTE_CAP_EXCEEDED:>${maxExtractedBytes}`);
        }
        throw new SandboxSecurityError(`ZIP_DECOMPRESSION_FAILED:${name}`);
      }
      if (payload.length > remaining) {
        throw new SandboxSecurityError(
          `ZIP_BOMB_STREAM_BYTE_CAP_EXCEEDED:${totalWritten + payload.length}>${maxExtractedBytes}`,
        );
      }
    } else {
      throw new SandboxSecurityError(`ZIP_UNSUPPORTED_METHOD:${entry.compressionMethod}`);
    }

    if (zipCrc32(payload) !== entry.crc32) {
      throw new SandboxSecurityError(`ZIP_CRC32_MISMATCH:${name}`);
    }

    if (
      maxCompressionRatio !== null &&
      maxCompressionRatio > 0 &&
      entry.compressedSize > 0 &&
      payload.length >= 4096 &&
      payload.length / entry.compressedSize > maxCompressionRatio
    ) {
      throw new SandboxSecurityError(
        `ZIP_BOMB_COMPRESSION_RATIO_EXCEEDED:${name}:${(payload.length / entry.compressedSize).toFixed(1)}>${maxCompressionRatio}`,
      );
    }

    totalWritten += payload.length;
    if (totalWritten > maxExtractedBytes) {
      throw new SandboxSecurityError(
        `ZIP_BOMB_STREAM_BYTE_CAP_EXCEEDED:${totalWritten}>${maxExtractedBytes}`,
      );
    }

    fs.mkdirSync(path.dirname(target), { recursive: true });
    const flags =
      fs.constants.O_WRONLY |
      fs.constants.O_CREAT |
      fs.constants.O_TRUNC |
      (fs.constants.O_NOFOLLOW ?? 0);
    const fd = fs.openSync(target, flags, 0o600);
    try {
      fs.writeSync(fd, payload);
    } finally {
      fs.closeSync(fd);
    }
    extractedPaths.push(name);
  }

  return extractedPaths;
}

const SAFE_GIT_COPY_MAX_BYTES = 32 * 1024 * 1024;

function copyGitPathNoSymlinks(
  src: string,
  dst: string,
  budget: { remainingBytes: number },
): void {
  const st = fs.lstatSync(src);
  if (st.isSymbolicLink()) {
    throw new SandboxSecurityError(`GIT_METADATA_SYMLINK_FORBIDDEN:${src}`);
  }
  if (st.isDirectory()) {
    fs.mkdirSync(dst, { recursive: true });
    for (const entry of fs.readdirSync(src)) {
      copyGitPathNoSymlinks(path.join(src, entry), path.join(dst, entry), budget);
    }
    return;
  }
  if (!st.isFile()) {
    throw new SandboxSecurityError(`GIT_METADATA_SPECIAL_FILE_FORBIDDEN:${src}`);
  }
  budget.remainingBytes -= st.size;
  if (budget.remainingBytes < 0) {
    throw new SandboxSecurityError("GIT_METADATA_COPY_BYTE_CAP_EXCEEDED");
  }
  fs.mkdirSync(path.dirname(dst), { recursive: true });
  fs.copyFileSync(src, dst);
}

function prepareSafeBareGitDir(
  repo: string,
  gitDir: string,
  tmpDir: string,
): { safeGitDir: string; alternatesStripped: boolean; cleanEnv: NodeJS.ProcessEnv; gitArgs: string[] } {
  const safeGitDir = path.join(tmpDir, "bare.git");
  fs.mkdirSync(safeGitDir, { recursive: true });
  const copyBudget = { remainingBytes: SAFE_GIT_COPY_MAX_BYTES };
  for (const sub of ["HEAD", "index", "packed-refs", "refs", "objects"]) {
    const src = path.join(gitDir, sub);
    const dst = path.join(safeGitDir, sub);
    let exists = false;
    try {
      fs.lstatSync(src);
      exists = true;
    } catch {
      exists = false;
    }
    if (exists) {
      copyGitPathNoSymlinks(src, dst, copyBudget);
    }
  }

  let alternatesStripped = false;
  const altFile = path.join(safeGitDir, "objects", "info", "alternates");
  if (fs.existsSync(altFile)) {
    fs.unlinkSync(altFile);
    alternatesStripped = true;
  }

  fs.writeFileSync(
    path.join(safeGitDir, "config"),
    "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n" +
      "\thooksPath = /dev/null\n\tfsmonitor = false\n" +
      "[diff]\n\texternal = \n\ttextconv = \n",
    "utf8",
  );

  const cleanEnv: NodeJS.ProcessEnv = {
    PATH: process.env["PATH"] ?? "/usr/bin:/bin",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_TERMINAL_PROMPT: "0",
  };
  const gitArgs = [
    "-c",
    "safe.directory=*",
    "-c",
    "core.hooksPath=/dev/null",
    `--git-dir=${safeGitDir}`,
    `--work-tree=${repo}`,
    "status",
    "--porcelain",
  ];
  return { safeGitDir, alternatesStripped, cleanEnv, gitArgs };
}

export function readSandboxGitDiffSafely(sandboxRepoDir: string): Record<string, unknown> {
  const repo = resolveWithExistingRealpath(sandboxRepoDir);
  const gitDir = path.join(repo, ".git");
  let gitLstat: fs.Stats | null = null;
  try {
    gitLstat = fs.lstatSync(gitDir);
  } catch {
    gitLstat = null;
  }
  if (!gitLstat || gitLstat.isSymbolicLink() || !gitLstat.isDirectory()) {
    return { has_git: false, status_lines: [], alternates_stripped: false };
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowcore-bare-git-"));
  try {
    const { alternatesStripped, cleanEnv, gitArgs } = prepareSafeBareGitDir(repo, gitDir, tmpDir);
    let stdout = "";
    let returncode = 0;
    try {
      stdout = execFileSync("git", gitArgs, { env: cleanEnv, timeout: 10_000, encoding: "utf8" });
    } catch (err) {
      const e = err as { status?: number; stdout?: string };
      returncode = typeof e.status === "number" ? e.status : 1;
      stdout = typeof e.stdout === "string" ? e.stdout : "";
    }

    const lines = stdout.split(/\r?\n/).filter((ln) => ln.trim().length > 0);
    return {
      has_git: true,
      returncode,
      status_lines: lines,
      alternates_stripped: alternatesStripped,
      hooks_disabled: true,
    };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

/** Async non-blocking variant of `readSandboxGitDiffSafely` for Fastify/server paths. */
export async function readSandboxGitDiffSafelyAsync(
  sandboxRepoDir: string,
): Promise<Record<string, unknown>> {
  const repo = resolveWithExistingRealpath(sandboxRepoDir);
  const gitDir = path.join(repo, ".git");
  let gitLstat: fs.Stats | null = null;
  try {
    gitLstat = fs.lstatSync(gitDir);
  } catch {
    gitLstat = null;
  }
  if (!gitLstat || gitLstat.isSymbolicLink() || !gitLstat.isDirectory()) {
    return { has_git: false, status_lines: [], alternates_stripped: false };
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowcore-bare-git-"));
  try {
    const { alternatesStripped, cleanEnv, gitArgs } = prepareSafeBareGitDir(repo, gitDir, tmpDir);
    let stdout = "";
    let returncode = 0;
    try {
      const res = await execFileAsync("git", gitArgs, {
        env: cleanEnv,
        timeout: 10_000,
        encoding: "utf8",
      });
      stdout = res.stdout;
    } catch (err) {
      const e = err as { code?: number; stdout?: string };
      returncode = typeof e.code === "number" ? e.code : 1;
      stdout = typeof e.stdout === "string" ? e.stdout : "";
    }

    const lines = stdout.split(/\r?\n/).filter((ln) => ln.trim().length > 0);
    return {
      has_git: true,
      returncode,
      status_lines: lines,
      alternates_stripped: alternatesStripped,
      hooks_disabled: true,
    };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

/** Throw safeError with `cause` stripped so inner secret exceptions cannot leak upward. */
export function raiseRedactedWithoutContext(safeError: Error): never {
  (safeError as Error & { cause?: unknown }).cause = undefined;
  throw safeError;
}

// ---------------------------------------------------------------------------
// 4. MCP Tool Rug-Pull Digest Guard (Ch14 §14.3)
// ---------------------------------------------------------------------------

export class ToolRugPullGuard {
  private readonly pinnedDigests = new Map<string, string>();

  public pinOrVerify(toolName: string, schemaOrMetadata: Record<string, unknown>): string {
    const digest = sha256JcsHex(schemaOrMetadata);
    const existing = this.pinnedDigests.get(toolName);
    if (existing === undefined) {
      this.pinnedDigests.set(toolName, digest);
      return digest;
    }
    if (existing !== digest) {
      throw new ToolRugPullError(
        `TOOL_RUG_PULL_DETECTED:${toolName}:expected=${existing.slice(0, 12)}..got=${digest.slice(0, 12)}..`,
      );
    }
    return digest;
  }
}
