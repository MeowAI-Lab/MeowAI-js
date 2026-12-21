/**
 * Loose-coupled MeowWiki Connector for MeowHarness (Knowledge Tool, SKILL.md Puller & Anti-ASI06 Writeback).
 *
 * Zero cross-package imports, zero Token Passthrough (independent `aud=meowwiki` token):
 * 1. `MeowWikiKnowledgeTool`   : L0 read-only evidence lookup returning opaque `chunk://N` handles
 *                                + optional SHA-256 anti-Rug-Pull tool pinning.
 * 2. `MeowWikiSkillPuller`     : Downloads/unpacks MeowWiki exported `SKILL.md` ZIP packs with
 *                                strict Zip-Slip + Zip-Bomb + YAML Alias-Bomb defense.
 * 3. `MeowWikiPostmortemWriter`: Clean-session writeback gate — strictly blocks
 *                                `thread_polluted=True` or `verifier_passed=False` (anti-ASI06).
 */

import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";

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

interface ExtractedZipEntry {
  filename: string;
  isDir: boolean;
  data: Buffer;
}

function readZipEntries(rawZip: Uint8Array, maxUncompressedBytes: number): ExtractedZipEntry[] {
  const buf = Buffer.from(rawZip);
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
    const localHeaderOffset = buf.readUInt32LE(cursor + 42);
    const filename = buf.subarray(cursor + 46, cursor + 46 + nameLen).toString("utf8");
    cursor += 46 + nameLen + extraLen + commentLen;

    const isDir = filename.endsWith("/");
    if (isDir) {
      entries.push({ filename, isDir: true, data: Buffer.alloc(0) });
      continue;
    }

    if (totalBytes + uncompressedSize > maxUncompressedBytes) {
      throw new PolicyDeniedError(
        "Skill ZIP exceeds uncompressed size cap (Zip-Bomb guard).",
        { ruleId: "SKILL_ZIP_BOMB" },
      );
    }

    if (
      localHeaderOffset + 30 > buf.length ||
      buf.readUInt32LE(localHeaderOffset) !== 0x04034b50
    ) {
      throw new Error("Invalid ZIP local file header");
    }
    const localNameLen = buf.readUInt16LE(localHeaderOffset + 26);
    const localExtraLen = buf.readUInt16LE(localHeaderOffset + 28);
    const dataStart = localHeaderOffset + 30 + localNameLen + localExtraLen;
    const rawSlice = buf.subarray(dataStart, dataStart + compressedSize);

    const remaining = maxUncompressedBytes - totalBytes;
    let data: Buffer;
    if (compressionMethod === 0) {
      if (rawSlice.length > remaining) {
        throw new PolicyDeniedError(
          "Skill ZIP exceeds uncompressed size cap (Zip-Bomb guard).",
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
            "Skill ZIP exceeds uncompressed size cap (Zip-Bomb guard).",
            { ruleId: "SKILL_ZIP_BOMB" },
          );
        }
        throw err;
      }
    } else {
      throw new Error(`Unsupported ZIP compression method ${compressionMethod}`);
    }
    totalBytes += data.length;
    if (totalBytes > maxUncompressedBytes) {
      throw new PolicyDeniedError(
        "Skill ZIP exceeds uncompressed size cap (Zip-Bomb guard).",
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
  private readonly timeoutSeconds: number;
  private toolSpec: ToolSpec;
  public pinned_fingerprint: string;

  public constructor(options: {
    registry: ModelContextHandleRegistry;
    backend?: WikiSearchBackendFn | null;
    wikiBaseUrl?: string | null;
    serviceToken?: string | null;
    timeoutSeconds?: number;
  }) {
    this.registry = options.registry;
    this.backend = options.backend ?? null;
    this.baseUrl = options.wikiBaseUrl ? options.wikiBaseUrl.replace(/\/+$/, "") : null;
    this.serviceToken = options.serviceToken ?? null;
    this.timeoutSeconds = options.timeoutSeconds ?? 5.0;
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
      };
      if (this.serviceToken) {
        headers["Authorization"] = `Bearer ${this.serviceToken}`;
      }
      const resp = await fetch(`${this.baseUrl}/v1/wiki/search`, {
        method: "POST",
        headers,
        body: JSON.stringify({ query, top_k: topK }),
        signal: AbortSignal.timeout(Math.round(this.timeoutSeconds * 1000)),
      });
      if (!resp.ok) {
        throw new Error(`MeowWiki search HTTP ${resp.status}`);
      }
      const body = (await resp.json()) as Record<string, unknown>;
      const hits = Array.isArray(body["hits"]) ? body["hits"] : [];
      const out: EvidenceItem[] = [];
      for (const h of hits) {
        if (h && typeof h === "object" && "slug" in h) {
          const obj = h as Record<string, unknown>;
          const slug = String(obj["slug"]);
          const version = Number(obj["version"] ?? 1);
          out.push(
            createEvidenceItem({
              evidence_id: `wiki::${slug}::v${version}`,
              tenant_id: principal.tenant_id,
              acl_roles: principal.roles.length > 0 ? principal.roles : ["public"],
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
export class MeowWikiSkillPuller {
  private readonly skillsRoot: string;
  private readonly fetchZipFn: WikiSkillPackFetchFn | null;
  private readonly baseUrl: string | null;
  private readonly serviceToken: string | null;
  private readonly maxBytes: number;
  private readonly timeoutSeconds: number;

  public constructor(options: {
    skillsRoot: string;
    fetchZipFn?: WikiSkillPackFetchFn | null;
    wikiBaseUrl?: string | null;
    serviceToken?: string | null;
    maxUncompressedBytes?: number;
    timeoutSeconds?: number;
  }) {
    this.skillsRoot = path.resolve(options.skillsRoot);
    this.fetchZipFn = options.fetchZipFn ?? null;
    this.baseUrl = options.wikiBaseUrl ? options.wikiBaseUrl.replace(/\/+$/, "") : null;
    this.serviceToken = options.serviceToken ?? null;
    this.maxBytes = options.maxUncompressedBytes ?? 5 * 1024 * 1024;
    this.timeoutSeconds = options.timeoutSeconds ?? 10.0;
  }

  public async pullAndInstall(options: {
    principal: Principal;
    skillName: string;
    catalog?: SkillCatalog | null;
  }): Promise<SkillEntry[]> {
    const zipBytes = await this.download(options.principal, options.skillName);
    const safeSkillDir = path.resolve(this.skillsRoot, options.skillName);
    const rootRel = path.relative(this.skillsRoot, safeSkillDir);
    if (rootRel.startsWith("..") || path.isAbsolute(rootRel)) {
      throw new PolicyDeniedError("Skill directory escapes skills_root.", {
        ruleId: "SKILL_PATH_ESCAPE",
      });
    }

    const entries = readZipEntries(zipBytes, this.maxBytes);
    const staged: Array<readonly [string, Buffer]> = [];
    for (const ent of entries) {
      if (ent.isDir) continue;
      if (ent.filename.startsWith("/") || ent.filename.split("/").includes("..")) {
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
      if (path.basename(target) === "SKILL.md") {
        parseSafeFrontmatter(ent.data.toString("utf8"));
      }
      staged.push([target, ent.data]);
    }

    fs.mkdirSync(safeSkillDir, { recursive: true });
    for (const [dest, data] of staged) {
      fs.mkdirSync(path.dirname(dest), { recursive: true });
      fs.writeFileSync(dest, data);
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
      if (this.serviceToken) {
        headers["Authorization"] = `Bearer ${this.serviceToken}`;
      }
      const resp = await fetch(`${this.baseUrl}/v1/wiki/export/skill-pack`, {
        method: "POST",
        headers,
        body: JSON.stringify({ skill_name: skillName }),
        signal: AbortSignal.timeout(Math.round(this.timeoutSeconds * 1000)),
      });
      if (!resp.ok) {
        throw new Error(`MeowWiki skill pack HTTP ${resp.status}`);
      }
      return new Uint8Array(await resp.arrayBuffer());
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
  private readonly timeoutSeconds: number;

  public constructor(
    options: {
      writebackFn?: WikiWritebackFn | null;
      wikiBaseUrl?: string | null;
      serviceToken?: string | null;
      timeoutSeconds?: number;
    } = {},
  ) {
    this.writebackFn = options.writebackFn ?? null;
    this.baseUrl = options.wikiBaseUrl ? options.wikiBaseUrl.replace(/\/+$/, "") : null;
    this.serviceToken = options.serviceToken ?? null;
    this.timeoutSeconds = options.timeoutSeconds ?? 5.0;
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
        "Refusing Wiki writeback: harness session is marked thread_polluted=True (anti-ASI06).",
        { ruleId: "WIKI_WRITEBACK_POLLUTED_SESSION" },
      );
    }
    if (!options.verifierPassed) {
      throw new PolicyDeniedError(
        "Refusing Wiki writeback: mandatory Verifier did not pass (verifier_passed=False).",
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
      mode: "draft_only",
    };
    if (this.writebackFn !== null) {
      return await this.writebackFn(options.principal, payload);
    }
    if (this.baseUrl !== null) {
      const headers: Record<string, string> = {
        Accept: "application/json",
        "Content-Type": "application/json",
      };
      if (this.serviceToken) {
        headers["Authorization"] = `Bearer ${this.serviceToken}`;
      }
      if (options.traceparent) {
        headers["traceparent"] = options.traceparent;
      }
      const resp = await fetch(`${this.baseUrl}/v1/wiki/raw/sessions`, {
        method: "POST",
        headers,
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(Math.round(this.timeoutSeconds * 1000)),
      });
      if (!resp.ok) {
        throw new Error(`MeowWiki writeback HTTP ${resp.status}`);
      }
      return (await resp.json()) as Record<string, unknown>;
    }
    return { accepted: false, reason: "wiki_not_configured" };
  }
}
