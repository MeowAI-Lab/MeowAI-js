/**
 * Loose-coupled MeowWiki Connector for MeowHarness (Knowledge Tool, SKILL.md Puller & Anti-ASI06 Writeback).
 *
 * Zero cross-package imports, zero Token Passthrough (independent `aud=meowwiki` token):
 * 1. `MeowWikiKnowledgeTool`   : L0 read-only evidence lookup returning opaque `chunk://N` handles
 *                                + optional SHA-256 anti-Rug-Pull tool pinning.
 * 2. `MeowWikiSkillPuller`     : Downloads/unpacks MeowWiki exported `SKILL.md` ZIP packs with
 *                                strict Zip-Slip + Zip-Bomb + YAML Alias-Bomb defense.
 * 3. `MeowWikiPostmortemWriter`: Clean-session writeback gate — strictly blocks
 *                                `thread_polluted=true` or `verifier_passed=false` (anti-ASI06).
 */

import crypto from "node:crypto";
import dns from "node:dns";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import zlib from "node:zlib";

import {
  type AsyncIpResolver,
  type PinnedDialTarget,
  SsrfBlockedError,
  isForbiddenIp,
  isPathRelativeTo,
  pinnedFetch,
  resolveWithExistingRealpath,
  unwrapEmbeddedIpv4s,
  validateUrlSsrfAsync,
} from "@meowai/core";

import { PolicyDeniedError, ToolResultEnvelope } from "../../domain/errors.js";
import { PermissionTier, type Principal } from "../../domain/models.js";
import { sha256Hex } from "../../domain/ports.js";
import { type ToolProtocol, ToolSpec } from "../../domain/protocols.js";
import {
  type EvidenceItem,
  type ModelContextHandleRegistry,
  SkillCatalog,
  type SkillEntry,
  createEvidenceItem,
  parseSafeFrontmatter,
} from "./skills-mcp-rag.js";

export const DEFAULT_MEOWWIKI_JWT_AUDIENCE = "https://meowwiki.local/api";

export function issueMeowWikiHs256Jwt(options: {
  secret: string;
  principal: Principal;
  audience?: string;
  ttlSeconds?: number;
}): string {
  const nowSec = Math.floor(Date.now() / 1000);
  const headerB64 = Buffer.from(
    JSON.stringify({ alg: "HS256", typ: "JWT" }),
    "utf8",
  ).toString("base64url");
  const payloadB64 = Buffer.from(
    JSON.stringify({
      sub: options.principal.user_id,
      tenant_id: options.principal.tenant_id,
      acl_roles: [...options.principal.roles],
      scopes: [...options.principal.scopes],
      aud: options.audience ?? DEFAULT_MEOWWIKI_JWT_AUDIENCE,
      iat: nowSec,
      exp: nowSec + Math.max(30, Math.trunc(options.ttlSeconds ?? 300)),
    }),
    "utf8",
  ).toString("base64url");
  const signingInput = `${headerB64}.${payloadB64}`;
  const sig = crypto.createHmac("sha256", options.secret).update(signingInput).digest("base64url");
  return `${signingInput}.${sig}`;
}

function resolveMeowWikiJwtSecret(explicit?: string | null): string | null {
  const trimmed = explicit?.trim();
  if (trimmed) return trimmed;
  const wikiEnv = process.env["MEOWWIKI_JWT_SECRET"]?.trim();
  if (wikiEnv) return wikiEnv;
  const sharedEnv = process.env["MEOW_HMAC_SECRET"]?.trim();
  if (sharedEnv) return sharedEnv;
  return null;
}

export type WikiSearchBackendFn = (
  query: string,
  principal: Principal,
  topK: number,
) => Promise<EvidenceItem[]>;

export type WikiSkillPackFetchFn = (
  principal: Principal,
  skillName: string,
) => Promise<Uint8Array>;

export type WikiWritebackFn = (
  principal: Principal,
  payload: Record<string, unknown>,
) => Promise<Record<string, unknown>>;

const SKILL_NAME_RE = /^[a-zA-Z0-9_-]{1,64}$/;
const DEFAULT_MAX_WIKI_JSON_BYTES = 2 * 1024 * 1024;

export type WikiHttpFetchFn = (url: string, init: RequestInit) => Promise<Response>;

async function readResponseBytesCapped(resp: Response, maxBytes: number): Promise<Uint8Array> {
  const rawCl = resp.headers.get("content-length");
  if (rawCl !== null) {
    const parsedCl = Number.parseInt(rawCl, 10);
    if (Number.isFinite(parsedCl) && parsedCl > maxBytes) {
      throw new PolicyDeniedError(
        `MeowWiki response Content-Length ${parsedCl} exceeds cap ${maxBytes}.`,
        { ruleId: "WIKI_RESPONSE_TOO_LARGE" },
      );
    }
  }
  if (!resp.body) {
    const buf = new Uint8Array(await resp.arrayBuffer());
    if (buf.byteLength > maxBytes) {
      throw new PolicyDeniedError(
        `MeowWiki response size ${buf.byteLength} exceeds cap ${maxBytes}.`,
        { ruleId: "WIKI_RESPONSE_TOO_LARGE" },
      );
    }
    return buf;
  }
  const reader = resp.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel();
          throw new PolicyDeniedError(
            `MeowWiki streamed response exceeded cap ${maxBytes} bytes.`,
            { ruleId: "WIKI_RESPONSE_TOO_LARGE" },
          );
        }
        chunks.push(value);
      }
    }
  } finally {
    reader.releaseLock();
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return merged;
}

const DEFAULT_LOCAL_WIKI_HOSTS: ReadonlySet<string> = new Set([
  "127.0.0.1",
  "::1",
  "localhost",
  "meowwiki",
]);

function parseIpv4Octets(ip: string): [number, number, number, number] | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  const nums: number[] = [];
  for (const p of parts) {
    if (!/^\d+$/.test(p) || (p.length > 1 && p.startsWith("0"))) return null;
    const n = Number.parseInt(p, 10);
    if (n < 0 || n > 255) return null;
    nums.push(n);
  }
  return [nums[0]!, nums[1]!, nums[2]!, nums[3]!];
}

function isPermittedPrivateWikiIp(ipStr: string): boolean {
  const cleaned = ipStr.trim().toLowerCase().replace(/^\[|\]$/g, "");
  // Always reject IPv6 ULA / IMDSv6 (`fd00::/8`, `fc00::/7`), link-local (`fe80::/10`), etc.
  if (cleaned === "::1" || cleaned === "0:0:0:0:0:0:0:1") {
    return true;
  }
  if (cleaned.includes(":")) {
    // Allow ONLY IPv4-mapped loopback/RFC1918 if not metadata; block fd00::/fe80::/etc. permanently!
    const embedded = unwrapEmbeddedIpv4s(cleaned);
    if (
      cleaned.startsWith("::ffff:") &&
      embedded.length === 1 &&
      isPermittedPrivateWikiIp(embedded[0]!)
    ) {
      return true;
    }
    return false;
  }
  const octets = parseIpv4Octets(cleaned);
  if (!octets) return false;
  const [a, b] = octets;
  // Explicitly block link-local / cloud metadata (169.254.0.0/16), CGNAT/Alibaba IMDS (100.64.0.0/10), 0.0.0.0/8
  if (a === 169 && b === 254) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a === 0) return false;
  // Allow loopback (127.0.0.0/8) and RFC 1918 (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)
  if (a === 127) return true;
  if (a === 10) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  // Also allow public global unicast IPs
  return !isForbiddenIp(cleaned)[0];
}

async function validateWikiUrlSsrf(
  urlStr: string,
  options: {
    allowedHosts?: Iterable<string> | null;
    allowPrivateAllowedHosts?: boolean;
    resolver?: AsyncIpResolver | null;
  },
): Promise<PinnedDialTarget> {
  if (!options.allowPrivateAllowedHosts) {
    return await validateUrlSsrfAsync(urlStr, {
      allowedHosts: options.allowedHosts,
      resolver: options.resolver,
    });
  }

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

  const allowedSet =
    options.allowedHosts != null
      ? new Set(
          [...options.allowedHosts].map((h) =>
            h.trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, ""),
          ),
        )
      : null;

  if (allowedSet !== null && !allowedSet.has(hostname)) {
    throw new SsrfBlockedError(`Hostname '${hostname}' not in SSRF allowlist.`);
  }
  const isPrivateHostEligible =
    (allowedSet !== null && allowedSet.has(hostname)) || DEFAULT_LOCAL_WIKI_HOSTS.has(hostname);

  const port = parsed.port ? Number.parseInt(parsed.port, 10) : scheme === "https" ? 443 : 80;
  if (port === 853) {
    throw new SsrfBlockedError(`SSRF_BLOCKED_DOH_ENDPOINT:${hostname}:${port}`);
  }

  let resolvedIps: string[];
  if (net.isIP(hostname) !== 0) {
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
    if (!bad) continue;
    // Metadata IPs (169.254.169.254, fd00::, fd00:ec2::254, etc.) are PERMANENTLY blocked even with allowPrivateAllowedHosts!
    if (!isPrivateHostEligible || !isPermittedPrivateWikiIp(ipStr)) {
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
    safe_accept_encoding: "identity, gzip",
  };
}

async function wikiSsrfPost(options: {
  url: string;
  headers: Record<string, string>;
  body: string;
  timeoutSeconds: number;
  maxResponseBytes: number;
  allowedHosts?: Iterable<string> | null;
  allowPrivateAllowedHosts?: boolean;
  ssrfResolver?: AsyncIpResolver | null;
  fetchImpl?: WikiHttpFetchFn | null;
}): Promise<{ status: number; ok: boolean; bytes: Uint8Array }> {
  let pinned: PinnedDialTarget;
  try {
    pinned = await validateWikiUrlSsrf(options.url, {
      allowedHosts: options.allowedHosts,
      allowPrivateAllowedHosts: options.allowPrivateAllowedHosts,
      resolver: options.ssrfResolver,
    });
  } catch (err) {
    if (err instanceof SsrfBlockedError) {
      throw new PolicyDeniedError(`MeowWiki SSRF blocked: ${err.message}`, {
        ruleId: "WIKI_SSRF_BLOCKED",
      });
    }
    throw err;
  }

  const timeoutMs = Math.max(100, Math.round(options.timeoutSeconds * 1000));
  if (options.fetchImpl) {
    const resp = await options.fetchImpl(options.url, {
      method: "POST",
      headers: options.headers,
      body: options.body,
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (resp.status >= 300 && resp.status < 400) {
      throw new PolicyDeniedError(
        `MeowWiki HTTP redirect (${resp.status}) blocked fail-closed.`,
        { ruleId: "WIKI_REDIRECT_DENY" },
      );
    }
    const bytes = await readResponseBytesCapped(resp, options.maxResponseBytes);
    return { status: resp.status, ok: resp.ok, bytes };
  }

  const { response, close } = await pinnedFetch(options.url, {
    method: "POST",
    headers: options.headers,
    body: options.body,
    timeoutMs,
    redirect: "manual",
    pinnedTarget: pinned,
  });
  try {
    if (response.status >= 300 && response.status < 400) {
      throw new PolicyDeniedError(
        `MeowWiki HTTP redirect (${response.status}) blocked fail-closed.`,
        { ruleId: "WIKI_REDIRECT_DENY" },
      );
    }
    const bytes = await readResponseBytesCapped(response, options.maxResponseBytes);
    return { status: response.status, ok: response.ok, bytes };
  } finally {
    await close();
  }
}

interface ExtractedZipEntry {
  filename: string;
  isDir: boolean;
  data: Buffer;
}

function readZipEntries(
  rawZip: Uint8Array,
  maxUncompressedBytes: number,
  maxEntries = 200,
  maxExpansionRatio = 50.0,
): ExtractedZipEntry[] {
  const buf = Buffer.from(rawZip);
  const compLen = Math.max(1, buf.length);
  const maxByRatio = Math.floor(compLen * maxExpansionRatio);
  const effectiveCap = Math.min(maxUncompressedBytes, Math.max(0, maxByRatio));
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
  if (totalEntries > maxEntries) {
    throw new PolicyDeniedError(
      `Skill ZIP entry count ${totalEntries} exceeds cap ${maxEntries}.`,
      { ruleId: "SKILL_ZIP_ENTRY_CAP" },
    );
  }
  const cdOffset = buf.readUInt32LE(eocdOffset + 16);

  const entries: ExtractedZipEntry[] = [];
  let cursor = cdOffset;
  let totalBytes = 0;

  for (let i = 0; i < totalEntries; i += 1) {
    if (cursor + 46 > buf.length || buf.readUInt32LE(cursor) !== 0x02014b50) {
      throw new Error("Invalid ZIP central directory header");
    }
    const compressionMethod = buf.readUInt16LE(cursor + 10);
    const compressedSize = buf.readUInt32LE(cursor + 20);
    const uncompressedSize = buf.readUInt32LE(cursor + 24);
    const nameLen = buf.readUInt16LE(cursor + 28);
    const extraLen = buf.readUInt16LE(cursor + 30);
    const commentLen = buf.readUInt16LE(cursor + 32);
    const externalAttr = buf.readUInt32LE(cursor + 38);
    const localHeaderOffset = buf.readUInt32LE(cursor + 42);
    if (cursor + 46 + nameLen + extraLen + commentLen > buf.length) {
      throw new PolicyDeniedError("Skill ZIP central directory entry exceeds archive bounds.", {
        ruleId: "SKILL_ZIP_MALFORMED",
      });
    }
    const filename = buf.subarray(cursor + 46, cursor + 46 + nameLen).toString("utf8");
    cursor += 46 + nameLen + extraLen + commentLen;

    if (((externalAttr >>> 16) & 0o170000) === 0o120000) {
      throw new PolicyDeniedError(`Skill ZIP symlink blocked: '${filename}'.`, {
        ruleId: "SKILL_ZIP_SYMLINK",
      });
    }

    if (
      localHeaderOffset + 30 > buf.length ||
      buf.readUInt32LE(localHeaderOffset) !== 0x04034b50
    ) {
      throw new PolicyDeniedError(`Invalid ZIP local file header: '${filename}'.`, {
        ruleId: "SKILL_ZIP_MALFORMED",
      });
    }
    const localNameLen = buf.readUInt16LE(localHeaderOffset + 26);
    const localExtraLen = buf.readUInt16LE(localHeaderOffset + 28);
    const dataStart = localHeaderOffset + 30 + localNameLen + localExtraLen;
    if (dataStart > buf.length) {
      throw new PolicyDeniedError(`Invalid ZIP local header bounds: '${filename}'.`, {
        ruleId: "SKILL_ZIP_MALFORMED",
      });
    }
    const localFilename = buf
      .subarray(localHeaderOffset + 30, localHeaderOffset + 30 + localNameLen)
      .toString("utf8");
    if (localFilename !== filename) {
      throw new PolicyDeniedError(
        `Skill ZIP LFH/CD filename mismatch: lfh='${localFilename}' vs cd='${filename}'.`,
        { ruleId: "SKILL_ZIP_LFH_MISMATCH" },
      );
    }

    const isDir = filename.endsWith("/");
    if (isDir) {
      entries.push({ filename, isDir: true, data: Buffer.alloc(0) });
      continue;
    }

    if (totalBytes + uncompressedSize > effectiveCap) {
      throw new PolicyDeniedError(
        "Skill ZIP exceeds uncompressed size or expansion ratio cap (Zip-Bomb guard).",
        { ruleId: "SKILL_ZIP_BOMB" },
      );
    }

    if (dataStart + compressedSize > buf.length) {
      throw new PolicyDeniedError(`Invalid ZIP entry data range: '${filename}'.`, {
        ruleId: "SKILL_ZIP_MALFORMED",
      });
    }
    const rawSlice = buf.subarray(dataStart, dataStart + compressedSize);

    const remaining = effectiveCap - totalBytes;
    let data: Buffer;
    if (compressionMethod === 0) {
      if (rawSlice.length > remaining) {
        throw new PolicyDeniedError(
          "Skill ZIP exceeds uncompressed size or expansion ratio cap (Zip-Bomb guard).",
          { ruleId: "SKILL_ZIP_BOMB" },
        );
      }
      data = Buffer.from(rawSlice);
    } else if (compressionMethod === 8) {
      try {
        data = zlib.inflateRawSync(rawSlice, { maxOutputLength: Math.max(1, remaining) });
      } catch (err) {
        const code = (err as NodeJS.ErrnoException)?.code ?? "";
        const msg = err instanceof Error ? err.message : "";
        if (
          err instanceof RangeError ||
          code === "ERR_BUFFER_TOO_LARGE" ||
          msg.includes("maxOutputLength") ||
          msg.includes("Cannot create a Buffer")
        ) {
          throw new PolicyDeniedError(
            "Skill ZIP exceeds uncompressed size or expansion ratio cap (Zip-Bomb guard).",
            { ruleId: "SKILL_ZIP_BOMB" },
          );
        }
        throw err;
      }
    } else {
      throw new Error(`Unsupported ZIP compression method ${compressionMethod}`);
    }
    totalBytes += data.length;
    if (totalBytes > maxUncompressedBytes || totalBytes / compLen > maxExpansionRatio) {
      throw new PolicyDeniedError(
        "Skill ZIP exceeds uncompressed size or expansion ratio cap (Zip-Bomb guard).",
        { ruleId: "SKILL_ZIP_BOMB" },
      );
    }
    entries.push({ filename, isDir: false, data });
  }
  return entries;
}

/**
 * Zero-coupling L0 read-only tool mounting external MeowWiki evidence via `chunk://` handles.
 */
export class MeowWikiKnowledgeTool implements ToolProtocol {
  private readonly registry: ModelContextHandleRegistry;
  private readonly backend: WikiSearchBackendFn | null;
  private readonly baseUrl: string | null;
  private readonly serviceToken: string | null;
  private readonly hmacSecret: string | null;
  private readonly audience: string;
  private readonly timeoutSeconds: number;
  private readonly maxResponseBytes: number;
  private readonly allowedHosts: Iterable<string> | null;
  private readonly allowPrivateAllowedHosts: boolean;
  private readonly ssrfResolver: AsyncIpResolver | null;
  private readonly fetchImpl: WikiHttpFetchFn | null;
  private toolSpec: ToolSpec;
  public pinned_fingerprint: string;

  public constructor(options: {
    registry: ModelContextHandleRegistry;
    backend?: WikiSearchBackendFn | null;
    wikiBaseUrl?: string | null;
    serviceToken?: string | null;
    hmacSecret?: string | null;
    audience?: string | null;
    timeoutSeconds?: number;
    maxResponseBytes?: number;
    allowedHosts?: Iterable<string> | null;
    allowPrivateAllowedHosts?: boolean;
    ssrfResolver?: AsyncIpResolver | null;
    fetchImpl?: WikiHttpFetchFn | null;
  }) {
    this.registry = options.registry;
    this.backend = options.backend ?? null;
    this.baseUrl = options.wikiBaseUrl ? options.wikiBaseUrl.replace(/\/+$/, "") : null;
    this.serviceToken = options.serviceToken ?? null;
    this.hmacSecret = resolveMeowWikiJwtSecret(options.hmacSecret);
    this.audience = options.audience?.trim() || DEFAULT_MEOWWIKI_JWT_AUDIENCE;
    this.timeoutSeconds = options.timeoutSeconds ?? 5.0;
    this.maxResponseBytes = options.maxResponseBytes ?? DEFAULT_MAX_WIKI_JSON_BYTES;
    this.allowedHosts = options.allowedHosts ?? null;
    this.allowPrivateAllowedHosts = options.allowPrivateAllowedHosts ?? false;
    this.ssrfResolver = options.ssrfResolver ?? null;
    this.fetchImpl = options.fetchImpl ?? null;
    this.toolSpec = new ToolSpec({
      name: "meowwiki_search_knowledge",
      description:
        "Search standalone MeowWiki curated SOPs/runbooks and return verbatim `chunk://` handles.",
      input_schema: {
        type: "object",
        properties: { query: { type: "string" }, top_k: { type: "integer" } },
        required: ["query", "top_k"],
        additionalProperties: false,
      },
      strict: true,
      permission_tier: PermissionTier.L0_READ,
    });
    this.pinned_fingerprint = sha256Hex({
      description: this.toolSpec.description,
      input_schema: this.toolSpec.input_schema,
    });
  }

  public get spec(): ToolSpec {
    return this.toolSpec;
  }

  public setSpecForTest(nextSpec: ToolSpec): void {
    this.toolSpec = nextSpec;
  }

  public verifyPin(): void {
    const current = sha256Hex({
      description: this.toolSpec.description,
      input_schema: this.toolSpec.input_schema,
    });
    if (current !== this.pinned_fingerprint) {
      throw new PolicyDeniedError(
        "MeowWiki tool specification mutated mid-session (Rug-Pull blocked).",
        { ruleId: "WIKI_TOOL_RUG_PULL" },
      );
    }
  }

  public async execute(options: {
    arguments: Record<string, unknown>;
    principal: Principal;
    idempotencyKey?: string | null;
  }): Promise<ToolResultEnvelope> {
    this.verifyPin();
    const query = String(options.arguments["query"]);
    const topK = Math.max(1, Math.min(20, Number(options.arguments["top_k"] ?? 5)));
    const items = await this.fetch(query, options.principal, topK);
    const roles = new Set([...options.principal.roles, "public"]);
    const allowed = items
      .filter(
        (it) =>
          it.tenant_id === options.principal.tenant_id &&
          it.acl_roles.some((r) => roles.has(r)),
      )
      .sort((a, b) => b.score - a.score);

    return ToolResultEnvelope.success(
      {
        evidence: allowed.map((it) => ({
          handle: this.registry.register(it),
          locator: it.locator,
          verbatim_text: it.verbatim_text,
          score: Number(it.score.toFixed(4)),
        })),
      },
      { idempotencyKey: options.idempotencyKey ?? null },
    );
  }

  private async fetch(
    query: string,
    principal: Principal,
    topK: number,
  ): Promise<EvidenceItem[]> {
    if (this.backend !== null) {
      return await this.backend(query, principal, topK);
    }
    if (this.baseUrl !== null) {
      const headers: Record<string, string> = {
        Accept: "application/json",
        "Content-Type": "application/json",
        "X-Tenant-Id": principal.tenant_id,
        "X-User-Id": principal.user_id,
      };
      if (principal.roles.length > 0) {
        headers["X-Principal-Roles"] = principal.roles.join(",");
      }
      if (this.hmacSecret) {
        const jwt = issueMeowWikiHs256Jwt({
          secret: this.hmacSecret,
          principal,
          audience: this.audience,
        });
        headers["Authorization"] = `Bearer ${jwt}`;
      } else if (this.serviceToken) {
        headers["Authorization"] = `Bearer ${this.serviceToken}`;
      }
      const resp = await wikiSsrfPost({
        url: `${this.baseUrl}/v1/wiki/search`,
        headers,
        body: JSON.stringify({ query, top_k: topK }),
        timeoutSeconds: this.timeoutSeconds,
        maxResponseBytes: this.maxResponseBytes,
        allowedHosts: this.allowedHosts,
        allowPrivateAllowedHosts: this.allowPrivateAllowedHosts,
        ssrfResolver: this.ssrfResolver,
        fetchImpl: this.fetchImpl,
      });
      if (!resp.ok) {
        throw new Error(`MeowWiki search HTTP ${resp.status}`);
      }
      const body = JSON.parse(Buffer.from(resp.bytes).toString("utf8")) as Record<string, unknown>;
      const hits = Array.isArray(body["hits"]) ? body["hits"] : [];
      const out: EvidenceItem[] = [];
      for (const h of hits) {
        if (h && typeof h === "object" && "slug" in h) {
          const obj = h as Record<string, unknown>;
          const slug = String(obj["slug"]);
          const version = Number(obj["version"] ?? 1);
          const remoteTenantId =
            typeof obj["tenant_id"] === "string" && obj["tenant_id"].trim()
              ? obj["tenant_id"].trim()
              : principal.tenant_id;
          const remoteAclRoles = Array.isArray(obj["acl_roles"])
            ? obj["acl_roles"].map((r) => String(r))
            : ["public"];
          out.push(
            createEvidenceItem({
              evidence_id: `wiki::${slug}::v${version}`,
              tenant_id: remoteTenantId,
              acl_roles: remoteAclRoles,
              source_uri: `wiki://${slug}`,
              locator: `slug=${slug}@v${version}`,
              verbatim_text: String(obj["snippet"] || obj["title"] || ""),
              score: Math.max(0.0, Number(obj["score"] ?? 0.0)),
            }),
          );
        }
      }
      return out;
    }
    return [];
  }
}

/**
 * Safely pulls & verifies `SKILL.md` ZIP packs exported by standalone MeowWiki.
 */
function assertNoSymlinkSegments(baseDir: string, relPath: string): void {
  const parts = relPath.split(path.sep).filter((p) => p && p !== ".");
  let cur = baseDir;
  for (const part of parts) {
    cur = path.join(cur, part);
    try {
      const st = fs.lstatSync(cur);
      if (st.isSymbolicLink()) {
        throw new PolicyDeniedError(`Symlink segment blocked during skill install: '${cur}'.`, {
          ruleId: "SKILL_SYMLINK_DENY",
        });
      }
    } catch (err) {
      if (err instanceof PolicyDeniedError) throw err;
      // Non-existent path segment will be created cleanly
    }
  }
}

export class MeowWikiSkillPuller {
  private readonly skillsRoot: string;
  private readonly fetchZipFn: WikiSkillPackFetchFn | null;
  private readonly baseUrl: string | null;
  private readonly serviceToken: string | null;
  private readonly hmacSecret: string | null;
  private readonly audience: string;
  private readonly maxBytes: number;
  private readonly maxEntries: number;
  private readonly maxExpansionRatio: number;
  private readonly timeoutSeconds: number;
  private readonly allowedHosts: Iterable<string> | null;
  private readonly allowPrivateAllowedHosts: boolean;
  private readonly ssrfResolver: AsyncIpResolver | null;
  private readonly fetchImpl: WikiHttpFetchFn | null;

  public constructor(options: {
    skillsRoot: string;
    fetchZipFn?: WikiSkillPackFetchFn | null;
    wikiBaseUrl?: string | null;
    serviceToken?: string | null;
    hmacSecret?: string | null;
    audience?: string | null;
    maxUncompressedBytes?: number;
    maxEntries?: number;
    maxExpansionRatio?: number;
    timeoutSeconds?: number;
    allowedHosts?: Iterable<string> | null;
    allowPrivateAllowedHosts?: boolean;
    ssrfResolver?: AsyncIpResolver | null;
    fetchImpl?: WikiHttpFetchFn | null;
  }) {
    this.skillsRoot = path.resolve(options.skillsRoot);
    this.fetchZipFn = options.fetchZipFn ?? null;
    this.baseUrl = options.wikiBaseUrl ? options.wikiBaseUrl.replace(/\/+$/, "") : null;
    this.serviceToken = options.serviceToken ?? null;
    this.hmacSecret = resolveMeowWikiJwtSecret(options.hmacSecret);
    this.audience = options.audience?.trim() || DEFAULT_MEOWWIKI_JWT_AUDIENCE;
    this.maxBytes = options.maxUncompressedBytes ?? 5 * 1024 * 1024;
    this.maxEntries = options.maxEntries ?? 200;
    this.maxExpansionRatio = options.maxExpansionRatio ?? 50.0;
    this.timeoutSeconds = options.timeoutSeconds ?? 10.0;
    this.allowedHosts = options.allowedHosts ?? null;
    this.allowPrivateAllowedHosts = options.allowPrivateAllowedHosts ?? false;
    this.ssrfResolver = options.ssrfResolver ?? null;
    this.fetchImpl = options.fetchImpl ?? null;
  }

  public async pullAndInstall(options: {
    principal: Principal;
    skillName: string;
    catalog?: SkillCatalog | null;
  }): Promise<SkillEntry[]> {
    if (!SKILL_NAME_RE.test(options.skillName)) {
      throw new PolicyDeniedError(
        `Invalid skillName '${options.skillName}': must match /^[a-zA-Z0-9_-]{1,64}$/.`,
        { ruleId: "SKILL_PATH_ESCAPE" },
      );
    }
    const zipBytes = await this.download(options.principal, options.skillName);
    const rootReal = resolveWithExistingRealpath(this.skillsRoot);
    const safeSkillDir = path.resolve(rootReal, options.skillName);
    if (!isPathRelativeTo(safeSkillDir, rootReal)) {
      throw new PolicyDeniedError("Skill directory escapes skills_root.", {
        ruleId: "SKILL_PATH_ESCAPE",
      });
    }
    assertNoSymlinkSegments(rootReal, options.skillName);

    const entries = readZipEntries(
      zipBytes,
      this.maxBytes,
      this.maxEntries,
      this.maxExpansionRatio,
    );
    const staged: Array<readonly [string, Buffer]> = [];
    for (const ent of entries) {
      if (ent.isDir) continue;
      if (
        ent.filename.includes("\\") ||
        ent.filename.includes("\0") ||
        /^[A-Za-z]:/.test(ent.filename) ||
        ent.filename.startsWith("/") ||
        ent.filename.split("/").includes("..")
      ) {
        throw new PolicyDeniedError(`Zip-Slip traversal blocked for entry '${ent.filename}'.`, {
          ruleId: "SKILL_ZIP_SLIP",
        });
      }
      const target = path.resolve(safeSkillDir, ent.filename);
      const rel = path.relative(safeSkillDir, target);
      if (rel.startsWith("..") || path.isAbsolute(rel)) {
        throw new PolicyDeniedError(`Zip-Slip traversal blocked for entry '${ent.filename}'.`, {
          ruleId: "SKILL_ZIP_SLIP",
        });
      }
      assertNoSymlinkSegments(safeSkillDir, rel);
      const targetReal = resolveWithExistingRealpath(target);
      if (!isPathRelativeTo(targetReal, safeSkillDir)) {
        throw new PolicyDeniedError(
          `Symlink target escapes skill directory for entry '${ent.filename}'.`,
          { ruleId: "SKILL_SYMLINK_DENY" },
        );
      }
      if (path.basename(target).toLowerCase() === "skill.md") {
        parseSafeFrontmatter(ent.data.toString("utf8"));
      }
      staged.push([target, ent.data]);
    }

    fs.mkdirSync(safeSkillDir, { recursive: true });
    const safeSkillReal = fs.realpathSync(safeSkillDir);
    if (!isPathRelativeTo(safeSkillReal, rootReal)) {
      throw new PolicyDeniedError("Skill directory symlink escape detected.", {
        ruleId: "SKILL_SYMLINK_DENY",
      });
    }
    const writeFlags =
      fs.constants.O_WRONLY |
      fs.constants.O_CREAT |
      fs.constants.O_TRUNC |
      (fs.constants.O_NOFOLLOW ?? 0);
    for (const [dest, data] of staged) {
      const relToSkill = path.relative(safeSkillDir, dest);
      assertNoSymlinkSegments(safeSkillReal, relToSkill);
      const parentDir = path.dirname(dest);
      fs.mkdirSync(parentDir, { recursive: true });
      const parentReal = fs.realpathSync(parentDir);
      if (!isPathRelativeTo(parentReal, safeSkillReal)) {
        throw new PolicyDeniedError("Skill parent directory symlink escape detected.", {
          ruleId: "SKILL_SYMLINK_DENY",
        });
      }
      let fd: number;
      try {
        fd = fs.openSync(dest, writeFlags, 0o600);
      } catch (err) {
        if ((err as NodeJS.ErrnoException)?.code === "ELOOP") {
          throw new PolicyDeniedError("Symlink write blocked via O_NOFOLLOW.", {
            ruleId: "SKILL_SYMLINK_DENY",
          });
        }
        throw err;
      }
      try {
        fs.writeSync(fd, data);
      } finally {
        fs.closeSync(fd);
      }
    }

    const activeCatalog = options.catalog ?? new SkillCatalog(this.skillsRoot);
    return activeCatalog.discover();
  }

  private async download(principal: Principal, skillName: string): Promise<Uint8Array> {
    if (this.fetchZipFn !== null) {
      return await this.fetchZipFn(principal, skillName);
    }
    if (this.baseUrl !== null) {
      const headers: Record<string, string> = {
        Accept: "application/zip",
        "Content-Type": "application/json",
      };
      if (this.hmacSecret) {
        headers["Authorization"] = `Bearer ${issueMeowWikiHs256Jwt({
          secret: this.hmacSecret,
          principal,
          audience: this.audience,
        })}`;
      } else if (this.serviceToken) {
        headers["Authorization"] = `Bearer ${this.serviceToken}`;
      }
      const resp = await wikiSsrfPost({
        url: `${this.baseUrl}/v1/wiki/export/skill-pack`,
        headers,
        body: JSON.stringify({ skill_name: skillName }),
        timeoutSeconds: this.timeoutSeconds,
        maxResponseBytes: this.maxBytes,
        allowedHosts: this.allowedHosts,
        allowPrivateAllowedHosts: this.allowPrivateAllowedHosts,
        ssrfResolver: this.ssrfResolver,
        fetchImpl: this.fetchImpl,
      });
      if (!resp.ok) {
        throw new Error(`MeowWiki skill pack HTTP ${resp.status}`);
      }
      return resp.bytes;
    }
    throw new PolicyDeniedError("MeowWiki skill pack endpoint is not configured.", {
      ruleId: "WIKI_SKILL_UNCONFIGURED",
    });
  }
}

/**
 * Clean-session writeback gate feeding verified postmortems to MeowWiki `raw/sessions`.
 */
export class MeowWikiPostmortemWriter {
  private readonly writebackFn: WikiWritebackFn | null;
  private readonly baseUrl: string | null;
  private readonly serviceToken: string | null;
  private readonly hmacSecret: string | null;
  private readonly audience: string;
  private readonly timeoutSeconds: number;
  private readonly maxResponseBytes: number;
  private readonly allowedHosts: Iterable<string> | null;
  private readonly allowPrivateAllowedHosts: boolean;
  private readonly ssrfResolver: AsyncIpResolver | null;
  private readonly fetchImpl: WikiHttpFetchFn | null;

  public constructor(
    options: {
      writebackFn?: WikiWritebackFn | null;
      wikiBaseUrl?: string | null;
      serviceToken?: string | null;
      hmacSecret?: string | null;
      audience?: string | null;
      timeoutSeconds?: number;
      maxResponseBytes?: number;
      allowedHosts?: Iterable<string> | null;
      allowPrivateAllowedHosts?: boolean;
      ssrfResolver?: AsyncIpResolver | null;
      fetchImpl?: WikiHttpFetchFn | null;
    } = {},
  ) {
    this.writebackFn = options.writebackFn ?? null;
    this.baseUrl = options.wikiBaseUrl ? options.wikiBaseUrl.replace(/\/+$/, "") : null;
    this.serviceToken = options.serviceToken ?? null;
    this.hmacSecret = resolveMeowWikiJwtSecret(options.hmacSecret);
    this.audience = options.audience?.trim() || DEFAULT_MEOWWIKI_JWT_AUDIENCE;
    this.timeoutSeconds = options.timeoutSeconds ?? 5.0;
    this.maxResponseBytes = options.maxResponseBytes ?? DEFAULT_MAX_WIKI_JSON_BYTES;
    this.allowedHosts = options.allowedHosts ?? null;
    this.allowPrivateAllowedHosts = options.allowPrivateAllowedHosts ?? false;
    this.ssrfResolver = options.ssrfResolver ?? null;
    this.fetchImpl = options.fetchImpl ?? null;
  }

  public async writePostmortem(options: {
    principal: Principal;
    sessionId: string;
    title: string;
    markdownContent: string;
    threadPolluted: boolean;
    verifierPassed: boolean;
    traceparent?: string | null;
  }): Promise<Record<string, unknown>> {
    if (options.threadPolluted) {
      throw new PolicyDeniedError(
        "Refusing Wiki writeback: harness session is marked thread_polluted=true (anti-ASI06).",
        { ruleId: "WIKI_WRITEBACK_POLLUTED_SESSION" },
      );
    }
    if (!options.verifierPassed) {
      throw new PolicyDeniedError(
        "Refusing Wiki writeback: mandatory Verifier did not pass (verifier_passed=false).",
        { ruleId: "WIKI_WRITEBACK_UNVERIFIED" },
      );
    }
    const payload: Record<string, unknown> = {
      session_id: options.sessionId,
      title: options.title,
      content: options.markdownContent,
      thread_polluted: false,
      verifier_passed: true,
      origin: "meowharness",
    };
    if (this.writebackFn !== null) {
      return await this.writebackFn(options.principal, payload);
    }
    if (this.baseUrl !== null) {
      const headers: Record<string, string> = {
        Accept: "application/json",
        "Content-Type": "application/json",
      };
      if (this.hmacSecret) {
        headers["Authorization"] = `Bearer ${issueMeowWikiHs256Jwt({
          secret: this.hmacSecret,
          principal: options.principal,
          audience: this.audience,
        })}`;
      } else if (this.serviceToken) {
        headers["Authorization"] = `Bearer ${this.serviceToken}`;
      }
      if (options.traceparent) {
        headers["traceparent"] = options.traceparent;
      }
      const resp = await wikiSsrfPost({
        url: `${this.baseUrl}/v1/wiki/raw/sessions`,
        headers,
        body: JSON.stringify(payload),
        timeoutSeconds: this.timeoutSeconds,
        maxResponseBytes: this.maxResponseBytes,
        allowedHosts: this.allowedHosts,
        allowPrivateAllowedHosts: this.allowPrivateAllowedHosts,
        ssrfResolver: this.ssrfResolver,
        fetchImpl: this.fetchImpl,
      });
      if (!resp.ok) {
        throw new Error(`MeowWiki writeback HTTP ${resp.status}`);
      }
      return JSON.parse(Buffer.from(resp.bytes).toString("utf8")) as Record<string, unknown>;
    }
    return { accepted: false, reason: "wiki_not_configured" };
  }
}
