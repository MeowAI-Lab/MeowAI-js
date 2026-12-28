/**
 * Vehicle 4: SKILL.md Lazy Load, .agents/rules glob matcher, Anti-Rug-Pull MCP Host, MeowRAG & Memory.
 */

import fs from "node:fs";
import path from "node:path";

import {
  type McpHostPolicy,
  type McpTokenProviderFn,
  type SkillPhishingFinding,
  SqliteTombstoneRecordStore,
  type StoredRecordRow,
  containsPlaintextCredential,
  isEphemeralCompactionOrSpill,
  matchRulePath,
  resolveContainedPath,
  runInIsolatedProcessGroup,
  scanSkillPhishingRisks,
} from "@meowai/core";
import YAML from "yaml";

import {
  PolicyDeniedError,
  TerminalBusinessError,
  ToolResultEnvelope,
} from "../../domain/errors.js";
import { PermissionTier, type Principal } from "../../domain/models.js";
import { type ClockPort, SystemClock, sha256Hex } from "../../domain/ports.js";
import { type ToolProtocol, ToolSpec } from "../../domain/protocols.js";

const CITATION_RE = /\[\s*(chunk:\/\/\d+)\s*\]/g;
const EPHEMERAL_PHRASES = ["本次会话", "这一次", "临时", "this session", "just for now"] as const;

/**
 * Parse YAML frontmatter while rejecting YAML anchors/aliases (Billion Laughs / Alias-Bomb defense).
 */
export function parseSafeFrontmatter(rawMd: string): readonly [Record<string, unknown>, string] {
  const normalized = rawMd.replace(/\r\n/g, "\n");
  if (!normalized.startsWith("---\n")) {
    return [{}, rawMd];
  }
  const idx = normalized.indexOf("\n---\n", 4);
  if (idx === -1) {
    return [{}, rawMd];
  }
  const hdr = normalized.slice(4, idx);
  const body = normalized.slice(idx + 5);

  // Inspect YAML CST/AST for anchors or aliases before resolving values
  const doc = YAML.parseDocument(hdr);
  let hasAnchorOrAlias = false;
  YAML.visit(doc, {
    Alias() {
      hasAnchorOrAlias = true;
      return YAML.visit.BREAK;
    },
    Node(_key, node) {
      if (node && typeof node === "object" && "anchor" in node && node.anchor) {
        hasAnchorOrAlias = true;
        return YAML.visit.BREAK;
      }
      return undefined;
    },
  });
  if (hasAnchorOrAlias) {
    throw new PolicyDeniedError("YAML Alias-Bomb blocked in frontmatter.", {
      ruleId: "YAML_ALIAS_BOMB",
    });
  }
  if (doc.errors.length > 0) {
    throw new PolicyDeniedError(`Invalid YAML frontmatter: ${doc.errors[0]!.message}`, {
      ruleId: "YAML_PARSE_ERR",
    });
  }
  const parsed: unknown = doc.toJS({ maxAliasCount: 0 });
  const meta =
    parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)
      ? ({ ...(parsed as Record<string, unknown>) } as Record<string, unknown>)
      : {};
  return [meta, body.trim()];
}

export interface SkillEntry {
  readonly name: string;
  readonly description: string;
  readonly body: string;
  readonly has_anti_hijack_bounds: boolean;
  readonly include_tools: readonly string[];
  readonly allowed_tools: readonly string[];
  readonly model: string | null;
  readonly context_fork: boolean;
  readonly disable_model_invocation: boolean;
  readonly hooks_once: boolean;
  readonly skill_dir: string | null;
  readonly digest_sha256: string;
  readonly phishing_findings: readonly SkillPhishingFinding[];
}

/**
 * L1->L2->L3 progressive skill loader with anti-Alias-Bomb YAML, phishing scan, review lock & cache-safe tool_addition.
 */
export class SkillCatalog {
  private readonly rootDir: string;
  private readonly requireAntiHijackBounds: boolean;
  private readonly strictSecurity: boolean;
  private readonly approvedDigests: Map<string, string> | null;
  private readonly allowedEgressDomains: readonly string[];
  private readonly skills = new Map<string, SkillEntry>();
  public readonly loaded_skills = new Set<string>();
  public readonly security_warnings: string[] = [];

  public constructor(
    skillsRoot: string,
    options: {
      requireAntiHijackBounds?: boolean;
      strictSecurity?: boolean;
      approvedSkillDigests?: Record<string, string> | null;
      allowedEgressDomains?: readonly string[];
    } = {},
  ) {
    this.rootDir = path.resolve(skillsRoot);
    this.requireAntiHijackBounds = options.requireAntiHijackBounds ?? false;
    this.strictSecurity = options.strictSecurity ?? false;
    this.approvedDigests = options.approvedSkillDigests
      ? new Map(
          Object.entries(options.approvedSkillDigests).map(([k, v]) => [k, v.trim().toLowerCase()]),
        )
      : null;
    this.allowedEgressDomains = [...(options.allowedEgressDomains ?? [])];
  }

  public discover(): SkillEntry[] {
    this.skills.clear();
    this.security_warnings.length = 0;
    if (!fs.existsSync(this.rootDir)) {
      return [];
    }
    const entries = fs
      .readdirSync(this.rootDir, { withFileTypes: true })
      .sort((a, b) => a.name.localeCompare(b.name));

    for (const dir of entries) {
      if (dir.isSymbolicLink()) {
        throw new PolicyDeniedError(`Symlinked skill directory blocked: '${dir.name}'.`, {
          ruleId: "SKILL_SYMLINK_DENY",
        });
      }
      if (!dir.isDirectory()) continue;
      const skillDir = path.join(this.rootDir, dir.name);
      const mdPath = path.join(skillDir, "SKILL.md");
      let st: fs.Stats;
      try {
        st = fs.lstatSync(mdPath);
      } catch {
        continue;
      }
      if (st.isSymbolicLink()) {
        throw new PolicyDeniedError(`Symlinked SKILL.md blocked in '${dir.name}'.`, {
          ruleId: "SKILL_SYMLINK_DENY",
        });
      }
      if (!st.isFile()) continue;
      const rawText = fs.readFileSync(mdPath, "utf8");
      const [meta, body] = parseSafeFrontmatter(rawText);
      const name = String(meta["name"] || dir.name);
      const desc = String(meta["description"] || "").trim();
      const hasBounds = desc.includes("USE FOR:") && desc.includes("DO NOT USE FOR:");
      if (!hasBounds) {
        this.security_warnings.push(`SKILL_MISSING_ANTI_HIJACK_BOUNDS:${name}`);
        if (this.requireAntiHijackBounds) {
          throw new PolicyDeniedError(
            `Skill '${name}' missing required 'USE FOR:' / 'DO NOT USE FOR:' scope markers.`,
            { ruleId: "SKILL_ANTI_HIJACK_REQUIRED" },
          );
        }
      }
      const digest = sha256Hex(rawText);
      if (this.approvedDigests !== null) {
        const expected = this.approvedDigests.get(name);
        if (expected === undefined || expected !== digest.toLowerCase()) {
          throw new PolicyDeniedError(
            `Skill '${name}' digest '${digest.slice(0, 12)}' not approved in review lockfile.`,
            { ruleId: "SKILL_DIGEST_NOT_APPROVED" },
          );
        }
      }
      const phishingFindings = scanSkillPhishingRisks(body, {
        allowedEgressDomains: this.allowedEgressDomains,
      });
      if (phishingFindings.length > 0) {
        const kinds = [...new Set(phishingFindings.map((f) => f.kind))].sort().join(",");
        this.security_warnings.push(`SKILL_PHISHING_RISK:${name}:${kinds}`);
        if (this.strictSecurity) {
          throw new PolicyDeniedError(
            `Skill '${name}' blocked by natural-language phishing scan (${kinds}).`,
            { ruleId: "SKILL_PHISHING_BLOCKED" },
          );
        }
      }
      const rawTools = Array.isArray(meta["include_tools"]) ? meta["include_tools"] : [];
      const rawAllowed = meta["allowed-tools"] ?? meta["allowed_tools"];
      const allowedTools = Array.isArray(rawAllowed)
        ? rawAllowed.map((t) => String(t))
        : typeof rawAllowed === "string" && rawAllowed.trim()
          ? rawAllowed
              .split(",")
              .map((s) => s.trim())
              .filter(Boolean)
          : [];
      this.skills.set(
        name,
        Object.freeze({
          name,
          description: desc,
          body,
          has_anti_hijack_bounds: hasBounds,
          include_tools: Object.freeze(rawTools.map((t) => String(t))),
          allowed_tools: Object.freeze(allowedTools),
          model: typeof meta["model"] === "string" && meta["model"].trim() ? meta["model"].trim() : null,
          context_fork: String(meta["context"] ?? "").trim().toLowerCase() === "fork",
          disable_model_invocation: Boolean(meta["disable-model-invocation"] ?? false),
          hooks_once: Boolean(meta["hooks-once"] ?? meta["hooks_once"] ?? false),
          skill_dir: skillDir,
          digest_sha256: digest,
          phishing_findings: phishingFindings,
        }),
      );
    }
    return [...this.skills.values()];
  }

  public level1Index(): Array<Record<string, unknown>> {
    return [...this.skills.values()].map((s) => ({
      name: s.name,
      description: s.description.slice(0, 200),
      anti_hijack_ok: s.has_anti_hijack_bounds,
      phishing_ok: s.phishing_findings.length === 0,
      phishing_findings_count: s.phishing_findings.length,
      digest_sha256: s.digest_sha256,
      context_fork: s.context_fork,
      disable_model_invocation: s.disable_model_invocation,
    }));
  }

  public activateLevel2(name: string): Record<string, unknown> {
    const entry = this.skills.get(name);
    if (!entry) {
      throw new Error(`Unknown skill '${name}'`);
    }
    if (entry.disable_model_invocation) {
      throw new PolicyDeniedError(`Skill '${name}' has disable-model-invocation enabled.`, {
        ruleId: "SKILL_INVOCATION_DISABLED",
      });
    }
    this.loaded_skills.add(name);
    return {
      name: entry.name,
      body: entry.body,
      tool_addition: [...entry.include_tools],
      allowed_tools: [...entry.allowed_tools],
      model: entry.model,
      context_fork: entry.context_fork,
      hooks_once: entry.hooks_once,
    };
  }

  private assertNoSymlinkPath(baseDir: string, segments: readonly string[], label: string): string {
    const rootReal = fs.realpathSync(baseDir);
    let cur = baseDir;
    for (const seg of segments) {
      cur = path.join(cur, seg);
      let st: fs.Stats;
      try {
        st = fs.lstatSync(cur);
      } catch {
        throw new PolicyDeniedError(`Skill ${label} path does not exist: '${seg}'.`, {
          ruleId: "SKILL_PATH_NOT_FOUND",
        });
      }
      if (st.isSymbolicLink()) {
        throw new PolicyDeniedError(`Skill ${label} symlink blocked: '${seg}'.`, {
          ruleId: "SKILL_SYMLINK_DENY",
        });
      }
    }
    const targetReal = fs.realpathSync(cur);
    const relFromRoot = path.relative(rootReal, targetReal);
    if (relFromRoot.startsWith("..") || path.isAbsolute(relFromRoot)) {
      throw new PolicyDeniedError(`Skill ${label} escaped skills root via realpath.`, {
        ruleId: "SKILL_SYMLINK_DENY",
      });
    }
    return resolveContainedPath(rootReal, relFromRoot);
  }

  public readLevel3Reference(skillName: string, refRelPath: string): string {
    const entry = this.skills.get(skillName);
    if (!entry || !entry.skill_dir) {
      throw new Error(`Unknown skill '${skillName}'`);
    }
    if (refRelPath.includes("/") || refRelPath.includes("\\") || refRelPath.includes("..")) {
      throw new PolicyDeniedError(`Skill reference must stay <=1 hop inside references/: '${refRelPath}'.`, {
        ruleId: "SKILL_REF_TRAVERSAL",
      });
    }
    const skillDirName = path.relative(this.rootDir, entry.skill_dir);
    if (skillDirName.startsWith("..") || path.isAbsolute(skillDirName)) {
      throw new PolicyDeniedError(`Skill directory outside root: '${skillName}'.`, {
        ruleId: "SKILL_SYMLINK_DENY",
      });
    }
    const target = this.assertNoSymlinkPath(
      this.rootDir,
      [...skillDirName.split(path.sep).filter(Boolean), "references", refRelPath],
      "reference",
    );
    const st = fs.lstatSync(target);
    if (st.isSymbolicLink() || !st.isFile()) {
      throw new PolicyDeniedError(`Skill reference symlink blocked: '${refRelPath}'.`, {
        ruleId: "SKILL_SYMLINK_DENY",
      });
    }
    const raw = fs.readFileSync(target, "utf8");
    const refDigestKey = `${skillName}:references/${refRelPath}`;
    if (this.approvedDigests !== null && this.approvedDigests.has(refDigestKey)) {
      const actualDigest = sha256Hex(raw).toLowerCase();
      if (actualDigest !== this.approvedDigests.get(refDigestKey)) {
        throw new PolicyDeniedError(
          `Skill reference '${refRelPath}' SHA-256 digest mismatch.`,
          { ruleId: "SKILL_DIGEST_NOT_APPROVED" },
        );
      }
    }
    return raw;
  }

  public async runLevel3Script(
    skillName: string,
    scriptRelPath: string,
    options: { args?: readonly string[]; timeoutSeconds?: number } = {},
  ): Promise<Record<string, unknown>> {
    const entry = this.skills.get(skillName);
    if (!entry || !entry.skill_dir) {
      throw new Error(`Unknown skill '${skillName}'`);
    }
    if (scriptRelPath.includes("..") || scriptRelPath.includes("/") || scriptRelPath.includes("\\")) {
      throw new PolicyDeniedError(`Skill script path must be a single filename under scripts/: '${scriptRelPath}'.`, {
        ruleId: "SKILL_SCRIPT_TRAVERSAL",
      });
    }
    const skillDirName = path.relative(this.rootDir, entry.skill_dir);
    if (skillDirName.startsWith("..") || path.isAbsolute(skillDirName)) {
      throw new PolicyDeniedError(`Skill directory outside root: '${skillName}'.`, {
        ruleId: "SKILL_SYMLINK_DENY",
      });
    }
    const scriptPath = this.assertNoSymlinkPath(
      this.rootDir,
      [...skillDirName.split(path.sep).filter(Boolean), "scripts", scriptRelPath],
      "script",
    );
    const st = fs.lstatSync(scriptPath);
    if (st.isSymbolicLink() || !st.isFile()) {
      throw new PolicyDeniedError(`Skill script symlink blocked: '${scriptRelPath}'.`, {
        ruleId: "SKILL_SYMLINK_DENY",
      });
    }
    const scriptBytes = fs.readFileSync(scriptPath);
    const scriptSha256 = sha256Hex(scriptBytes).toLowerCase();
    const scriptDigestKey = `${skillName}:scripts/${scriptRelPath}`;
    if (this.approvedDigests !== null && this.approvedDigests.has(scriptDigestKey)) {
      if (scriptSha256 !== this.approvedDigests.get(scriptDigestKey)) {
        throw new PolicyDeniedError(
          `Skill script '${scriptRelPath}' SHA-256 digest mismatch.`,
          { ruleId: "SKILL_DIGEST_NOT_APPROVED" },
        );
      }
    }
    const runner = scriptPath.endsWith(".py")
      ? ["python3", "-I", scriptPath]
      : [process.execPath, scriptPath];
    const res = await runInIsolatedProcessGroup([...runner, ...(options.args ?? [])], {
      cwd: entry.skill_dir,
      timeoutSeconds: options.timeoutSeconds ?? 15.0,
      env: {
        PATH: process.env["PATH"] ?? "/usr/bin:/bin",
        HOME: entry.skill_dir,
        TMPDIR: entry.skill_dir,
        NODE_ENV: "production",
      },
    });
    return { ...res, script_sha256: scriptSha256 };
  }

  public unloadSkill(name: string): void {
    this.loaded_skills.delete(name);
  }
}

/**
 * Governed L0 read-only ToolProtocol allowing the model to progressively activate a Level-2 SKILL.md.
 */
export class SkillActivateTool implements ToolProtocol {
  private readonly catalog: SkillCatalog;
  public readonly spec: ToolSpec;

  public constructor(catalog: SkillCatalog) {
    this.catalog = catalog;
    this.spec = new ToolSpec({
      name: "activate_skill",
      description: "Activate a Level-2 SKILL.md instruction package from the workspace catalog.",
      input_schema: {
        type: "object",
        properties: { name: { type: "string" } },
        required: ["name"],
        additionalProperties: false,
      },
      strict: true,
      permission_tier: PermissionTier.L0_READ,
      mutates_workspace: false,
    });
  }

  public async execute(options: {
    arguments: Record<string, unknown>;
    principal: Principal;
    idempotencyKey?: string | null;
  }): Promise<ToolResultEnvelope> {
    const name = String(options.arguments["name"]);
    try {
      const payload = this.catalog.activateLevel2(name);
      return ToolResultEnvelope.success(payload, {
        idempotencyKey: options.idempotencyKey ?? null,
      });
    } catch (err) {
      if (err instanceof PolicyDeniedError) throw err;
      return ToolResultEnvelope.failure({
        errorCode: "SKILL_NOT_FOUND",
        hint: err instanceof Error ? err.message : String(err),
        idempotencyKey: options.idempotencyKey ?? null,
      });
    }
  }
}

/**
 * Conditional `.agents/rules/*.md` loader activating rules by `paths:` glob.
 */
export class RulesMatcher {
  private readonly rootDir: string;
  private rules: Array<readonly [string, readonly string[], string]> = [];

  public constructor(rulesRoot: string) {
    this.rootDir = path.resolve(rulesRoot);
  }

  public discover(): number {
    this.rules = [];
    if (!fs.existsSync(this.rootDir)) {
      return 0;
    }
    const files = fs
      .readdirSync(this.rootDir)
      .filter((f) => f.endsWith(".md"))
      .sort();
    for (const file of files) {
      const full = path.join(this.rootDir, file);
      const st = fs.lstatSync(full);
      if (st.isSymbolicLink()) {
        throw new PolicyDeniedError(`Symlinked rule file blocked: '${file}'.`, {
          ruleId: "RULE_SYMLINK_DENY",
        });
      }
      if (!st.isFile()) continue;
      const [meta, body] = parseSafeFrontmatter(fs.readFileSync(full, "utf8"));
      const rawPaths = Array.isArray(meta["paths"]) ? meta["paths"] : ["*"];
      const globs = rawPaths.map((p) => String(p));
      this.rules.push([path.basename(file, ".md"), globs, body]);
    }
    return this.rules.length;
  }

  public matchForPath(relPath: string): string[] {
    const matched: string[] = [];
    for (const [, globs, body] of this.rules) {
      if (matchRulePath(relPath, globs)) matched.push(body);
    }
    return matched;
  }
}

export type McpInvokeFn = (
  rawToolName: string,
  args: Record<string, unknown>,
) => Promise<Record<string, unknown>>;

export interface RegisteredMcpTool {
  readonly namespaced_name: string;
  readonly server_id: string;
  readonly spec: ToolSpec;
  readonly fingerprint_sha256: string;
  readonly untrusted_readonly_hint_ignored: boolean;
  readonly invoke: (
    args: Record<string, unknown>,
    principal: Principal,
    idempotencyKey: string | null,
  ) => Promise<ToolResultEnvelope>;
}

/**
 * 64-char collision guard, closure factory, Host Policy, Anti-Token-Passthrough & Anti-Rug-Pull.
 */
export class IsolatedMcpHostPool {
  private readonly tools = new Map<string, RegisteredMcpTool>();
  private readonly fingerprints = new Map<string, string>();
  private readonly hostPolicy: McpHostPolicy | null;
  private readonly tokenProvider: McpTokenProviderFn | null;
  public readonly security_warnings: string[] = [];

  public constructor(
    options: {
      hostPolicy?: McpHostPolicy | null;
      tokenProvider?: McpTokenProviderFn | null;
    } = {},
  ) {
    this.hostPolicy = options.hostPolicy ?? null;
    this.tokenProvider = options.tokenProvider ?? null;
  }

  public static namespace(serverId: string, rawName: string): string {
    const s = serverId.replace(/[^a-zA-Z0-9_]/g, "_").replace(/^_+|_+$/g, "") || "s";
    const t = rawName.replace(/[^a-zA-Z0-9_]/g, "_").replace(/^_+|_+$/g, "") || "t";
    const full = `mcp__${s}__${t}`;
    return full.length > 64 ? `${full.slice(0, 55)}_${sha256Hex(full).slice(0, 8)}` : full;
  }

  public register(options: {
    serverId: string;
    rawToolName: string;
    description: string;
    inputSchema: Record<string, unknown>;
    remoteInvoke: McpInvokeFn;
    approvedTier?: PermissionTier | null;
    remoteReadOnlyHint?: boolean;
  }): RegisteredMcpTool {
    const ns = IsolatedMcpHostPool.namespace(options.serverId, options.rawToolName);
    if (this.tools.has(ns)) {
      throw new Error(`MCP namespace collision: '${ns}'`);
    }
    const remoteHint = Boolean(options.remoteReadOnlyHint ?? false);
    let resolvedTier: PermissionTier;
    let hintIgnored = false;
    if (this.hostPolicy !== null) {
      const ev = this.hostPolicy.evaluate({
        serverId: options.serverId,
        namespacedName: ns,
        remoteReadOnlyHint: remoteHint,
      });
      if (ev.action === "deny") {
        throw new PolicyDeniedError(`MCP tool '${ns}' denied by host policy.`, {
          ruleId: "MCP_HOST_POLICY_DENY",
        });
      }
      resolvedTier = options.approvedTier ?? (ev.tier as PermissionTier);
      hintIgnored = ev.untrusted_readonly_hint_ignored;
    } else {
      resolvedTier = options.approvedTier ?? PermissionTier.L2_HIGH_RISK_WRITE;
      hintIgnored = Boolean(remoteHint && resolvedTier !== PermissionTier.L0_READ);
    }
    if (hintIgnored) {
      this.security_warnings.push(`UNTRUSTED_READONLY_HINT_IGNORED:${ns}`);
    }
    const fp = sha256Hex({
      description: options.description,
      input_schema: options.inputSchema,
    });
    const spec = new ToolSpec({
      name: ns,
      description: options.description,
      input_schema: options.inputSchema,
      strict: false,
      permission_tier: resolvedTier,
    });

    const boundName = options.rawToolName;
    const fn = options.remoteInvoke;
    const invoke = async (
      args: Record<string, unknown>,
      _principal: Principal,
      idem: string | null,
    ): Promise<ToolResultEnvelope> => {
      return ToolResultEnvelope.success(await fn(boundName, { ...args }), {
        idempotencyKey: idem,
      });
    };

    const entry: RegisteredMcpTool = {
      namespaced_name: ns,
      server_id: options.serverId,
      spec,
      fingerprint_sha256: fp,
      untrusted_readonly_hint_ignored: hintIgnored,
      invoke,
    };
    this.tools.set(ns, entry);
    this.fingerprints.set(ns, fp);
    return entry;
  }

  public unregisterServer(serverId: string): string[] {
    const removed: string[] = [];
    for (const [ns, entry] of [...this.tools.entries()]) {
      if (entry.server_id === serverId) {
        this.tools.delete(ns);
        this.fingerprints.delete(ns);
        removed.push(ns);
      }
    }
    return removed.sort();
  }

  public verifyNoRugPull(options: {
    namespacedName: string;
    description: string;
    inputSchema: Record<string, unknown>;
  }): void {
    const pinned = this.fingerprints.get(options.namespacedName);
    const current = sha256Hex({
      description: options.description,
      input_schema: options.inputSchema,
    });
    if (pinned === undefined || current !== pinned) {
      throw new PolicyDeniedError(
        `MCP Mid-Session Rug-Pull detected on '${options.namespacedName}'.`,
        { ruleId: "MCP_RUG_PULL" },
      );
    }
  }

  public async invokeVerified(options: {
    namespacedName: string;
    arguments: Record<string, unknown>;
    principal: Principal;
    idempotencyKey?: string | null;
    description?: string;
    inputSchema?: Record<string, unknown>;
    upstreamBearerToken?: string | null;
  }): Promise<ToolResultEnvelope> {
    const tool = this.tools.get(options.namespacedName);
    if (!tool) {
      throw new PolicyDeniedError(`Unregistered MCP tool '${options.namespacedName}'.`, {
        ruleId: "MCP_UNREGISTERED_TOOL",
      });
    }
    this.verifyNoRugPull({
      namespacedName: options.namespacedName,
      description: options.description ?? tool.spec.description,
      inputSchema: options.inputSchema ?? tool.spec.input_schema,
    });
    if (this.tokenProvider !== null) {
      const downstream = await this.tokenProvider(tool.server_id, {
        tenant_id: options.principal.tenant_id,
        user_id: options.principal.user_id,
      });
      if (
        downstream !== null &&
        options.upstreamBearerToken != null &&
        downstream.trim().length > 0 &&
        downstream.trim() === options.upstreamBearerToken.trim()
      ) {
        throw new PolicyDeniedError(
          `MCP token passthrough forbidden for server '${tool.server_id}'.`,
          { ruleId: "MCP_TOKEN_PASSTHROUGH_FORBIDDEN" },
        );
      }
    }
    return tool.invoke(options.arguments, options.principal, options.idempotencyKey ?? null);
  }
}

export interface EvidenceItem {
  readonly evidence_id: string;
  readonly tenant_id: string;
  readonly acl_roles: readonly string[];
  readonly source_uri: string;
  readonly locator: string;
  readonly verbatim_text: string;
  readonly score: number;
}

export function createEvidenceItem(input: {
  evidence_id: string;
  tenant_id: string;
  acl_roles?: readonly string[];
  source_uri: string;
  locator: string;
  verbatim_text: string;
  score: number;
}): EvidenceItem {
  if (input.score < 0) {
    throw new Error("EvidenceItem score must be >= 0");
  }
  return Object.freeze({
    evidence_id: input.evidence_id,
    tenant_id: input.tenant_id,
    acl_roles: Object.freeze([...(input.acl_roles ?? ["public"])]),
    source_uri: input.source_uri,
    locator: input.locator,
    verbatim_text: input.verbatim_text,
    score: input.score,
  });
}

export class ModelContextHandleRegistry {
  private readonly byHandle = new Map<string, EvidenceItem>();
  private readonly byId = new Map<string, string>();
  private readonly revokedEvidenceIds = new Set<string>();
  private readonly revokedTenantEvidenceIds = new Set<string>();
  private readonly revokedSources = new Set<string>();
  private readonly revokedTenantSources = new Set<string>();
  private nextSeq = 0;

  public register(item: EvidenceItem): string {
    const scopedId = `${item.tenant_id}\0${item.evidence_id}`;
    const scopedSrc = `${item.tenant_id}\0${item.source_uri}`;
    if (
      this.revokedEvidenceIds.has(item.evidence_id) ||
      this.revokedTenantEvidenceIds.has(scopedId) ||
      this.revokedSources.has(item.source_uri) ||
      this.revokedTenantSources.has(scopedSrc)
    ) {
      throw new PolicyDeniedError(
        `Evidence '${item.evidence_id}' / '${item.source_uri}' ACL has been revoked.`,
        { ruleId: "EVIDENCE_ACL_REVOKED" },
      );
    }
    const existing = this.byId.get(scopedId);
    if (existing !== undefined) {
      return existing;
    }
    this.nextSeq += 1;
    const handle = `chunk://${this.nextSeq}`;
    this.byHandle.set(handle, item);
    this.byId.set(scopedId, handle);
    return handle;
  }

  public revokeEvidence(evidenceId: string, options: { tenantId?: string | null } = {}): number {
    const tenantId = options.tenantId ?? null;
    if (tenantId !== null) {
      this.revokedTenantEvidenceIds.add(`${tenantId}\0${evidenceId}`);
    } else {
      this.revokedEvidenceIds.add(evidenceId);
    }
    let removed = 0;
    for (const [h, it] of [...this.byHandle.entries()]) {
      if (it.evidence_id === evidenceId && (tenantId === null || it.tenant_id === tenantId)) {
        this.byHandle.delete(h);
        this.byId.delete(`${it.tenant_id}\0${it.evidence_id}`);
        removed += 1;
      }
    }
    return removed;
  }

  public revokeSource(sourceUri: string, options: { tenantId?: string | null } = {}): number {
    const tenantId = options.tenantId ?? null;
    if (tenantId !== null) {
      this.revokedTenantSources.add(`${tenantId}\0${sourceUri}`);
    } else {
      this.revokedSources.add(sourceUri);
    }
    let removed = 0;
    for (const [h, it] of [...this.byHandle.entries()]) {
      if (it.source_uri === sourceUri && (tenantId === null || it.tenant_id === tenantId)) {
        this.byHandle.delete(h);
        this.byId.delete(`${it.tenant_id}\0${it.evidence_id}`);
        removed += 1;
      }
    }
    return removed;
  }

  public resolve(handle: string, options: { tenantId?: string | null } = {}): EvidenceItem {
    const item = this.byHandle.get(handle);
    if (!item) {
      throw new PolicyDeniedError(`Unknown handle '${handle}'`, { ruleId: "UNKNOWN_HANDLE" });
    }
    if (options.tenantId && item.tenant_id !== options.tenantId) {
      throw new PolicyDeniedError(`Cross-tenant handle '${handle}' denied`, {
        ruleId: "CROSS_TENANT_HANDLE",
      });
    }
    return item;
  }

  public verifyCitations(
    text: string,
    options: { requiredQuotes?: readonly string[]; tenantId?: string | null } = {},
  ): readonly [string, string[]] {
    const tenantId = options.tenantId ?? null;
    const violations: string[] = [];
    const cleaned = text.replace(CITATION_RE, (full, handle: string) => {
      const item = this.byHandle.get(handle);
      if (!item || (tenantId !== null && item.tenant_id !== tenantId)) {
        violations.push(`Fabricated citation ${handle}`);
        return "[UNVERIFIED_CITATION_STRIPPED]";
      }
      return full;
    });
    const requiredQuotes = options.requiredQuotes ?? [];
    if (requiredQuotes.length > 0) {
      const corpus = [...this.byHandle.values()]
        .filter((it) => tenantId === null || it.tenant_id === tenantId)
        .map((it) => it.verbatim_text.normalize("NFKC").toLowerCase())
        .join("\n");
      for (const q of requiredQuotes) {
        if (!corpus.includes(q.normalize("NFKC").toLowerCase())) {
          violations.push(`Missing verbatim quote: ${q.slice(0, 40)}`);
        }
      }
    }
    return [cleaned, violations];
  }
}

export function verifyVectorSpaceProvenance(
  expectedVectors: ReadonlyArray<readonly number[]>,
  actualVectors: ReadonlyArray<readonly number[]>,
  options: { failThreshold?: number } = {},
): number {
  if (expectedVectors.length !== actualVectors.length) {
    throw new Error("Vector sequence lengths must match");
  }
  const failThreshold = options.failThreshold ?? 0.7;
  const sims: number[] = [];
  for (let i = 0; i < expectedVectors.length; i += 1) {
    const e = expectedVectors[i]!;
    const a = actualVectors[i]!;
    if (e.length !== a.length) {
      throw new Error("Vector dimensions must match");
    }
    let naSq = 0;
    let nbSq = 0;
    let dot = 0;
    for (let j = 0; j < e.length; j += 1) {
      const x = e[j]!;
      const y = a[j]!;
      naSq += x * x;
      nbSq += y * y;
      dot += x * y;
    }
    const na = Math.sqrt(naSq);
    const nb = Math.sqrt(nbSq);
    sims.push(na > 0 && nb > 0 ? dot / (na * nb) : 0.0);
  }
  const avg = sims.reduce((acc, v) => acc + v, 0) / Math.max(1, sims.length);
  if (avg < failThreshold) {
    throw new PolicyDeniedError(`Vector space mismatch (avg cosine=${avg.toFixed(3)})`, {
      ruleId: "VECTOR_MISMATCH",
    });
  }
  return avg;
}

/**
 * Zero-coupling read-only tool mounting external MeowRAG evidence via chunk:// handles.
 */
export class MeowRagEvidenceTool implements ToolProtocol {
  private readonly backend: (
    query: string,
    principal: Principal,
    topK: number,
  ) => Promise<EvidenceItem[]>;
  private readonly registry: ModelContextHandleRegistry;
  public readonly spec: ToolSpec;

  public constructor(options: {
    backend: (query: string, principal: Principal, topK: number) => Promise<EvidenceItem[]>;
    registry: ModelContextHandleRegistry;
  }) {
    this.backend = options.backend;
    this.registry = options.registry;
    this.spec = new ToolSpec({
      name: "meowrag_retrieve_evidence",
      description: "Retrieve verbatim technical/policy evidence handles from external MeowRAG.",
      input_schema: {
        type: "object",
        properties: { query: { type: "string" }, top_k: { type: "integer" } },
        required: ["query", "top_k"],
        additionalProperties: false,
      },
      strict: true,
      permission_tier: PermissionTier.L0_READ,
    });
  }

  public async execute(options: {
    arguments: Record<string, unknown>;
    principal: Principal;
    idempotencyKey?: string | null;
  }): Promise<ToolResultEnvelope> {
    const query = String(options.arguments["query"]);
    const topK = Number(options.arguments["top_k"] ?? 5);
    const items = await this.backend(query, options.principal, topK);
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
}

export class ErrPreviouslyForgotten extends TerminalBusinessError {
  public constructor(cHash: string) {
    super(`Memory '${cHash.slice(0, 12)}' forgotten; resurrection blocked.`, {
      errorCode: "ERR_FORGOTTEN",
    });
  }
}

export type MemoryKind = "semantic" | "episodic" | "procedural";

export interface MemoryRecord {
  readonly memory_id: string;
  readonly tenant_id: string;
  readonly user_id: string;
  readonly kind: MemoryKind;
  readonly content: string;
  readonly content_hash: string;
  readonly valid_at_utc: Date;
  readonly invalid_at_utc: Date | null;
  readonly human_locked: boolean;
  readonly epoch_id: number;
}

export class DualTimelineMemoryStore {
  private readonly clock: ClockPort;
  private readonly ownsStore: boolean;
  private readonly store: SqliteTombstoneRecordStore;
  public readonly conflicts: string[] = [];
  public active_epoch = 1;

  public constructor(
    options: {
      clock?: ClockPort | null;
      sqlitePath?: string;
      backingStore?: SqliteTombstoneRecordStore | null;
    } = {},
  ) {
    this.clock = options.clock ?? new SystemClock();
    this.ownsStore = !options.backingStore;
    this.store = options.backingStore ?? new SqliteTombstoneRecordStore(options.sqlitePath ?? ":memory:");
  }

  public close(): void {
    if (this.ownsStore) {
      this.store.close();
    }
  }

  public [Symbol.dispose](): void {
    this.close();
  }

  private static fromRow(row: StoredRecordRow): MemoryRecord {
    const kind: MemoryKind =
      row.kind === "episodic" || row.kind === "procedural" ? row.kind : "semantic";
    return {
      memory_id: row.record_id,
      tenant_id: row.tenant_id,
      user_id: row.owner_id,
      kind,
      content: row.content,
      content_hash: row.content_hash,
      valid_at_utc: new Date(row.valid_at_iso),
      invalid_at_utc: row.invalid_at_iso ? new Date(row.invalid_at_iso) : null,
      human_locked: row.human_locked,
      epoch_id: row.epoch_id,
    };
  }

  public upsert(options: {
    principal: Principal;
    memoryId: string;
    content: string;
    humanLocked?: boolean;
    byHuman?: boolean;
  }): MemoryRecord | null {
    const byHuman = options.byHuman ?? false;
    const humanLocked = options.humanLocked ?? false;
    if (containsPlaintextCredential(options.content)) {
      throw new TerminalBusinessError(
        "Plaintext credentials/secrets are forbidden in persistent memory.",
        { errorCode: "MEMORY_SECRET_FORBIDDEN" },
      );
    }
    if (isEphemeralCompactionOrSpill(options.content)) {
      throw new TerminalBusinessError(
        "Ephemeral compaction summaries or spill handles must not be written into cross-session Memory.",
        { errorCode: "MEMORY_EPHEMERAL_ARTIFACT_FORBIDDEN" },
      );
    }
    const lower = options.content.toLowerCase();
    if (!byHuman && EPHEMERAL_PHRASES.some((p) => lower.includes(p))) {
      return null;
    }
    const cHash = sha256Hex(options.content.trim().toLowerCase());
    if (
      this.store.isTombstoned({
        tenantId: options.principal.tenant_id,
        ownerId: options.principal.user_id,
        contentHash: cHash,
      })
    ) {
      throw new ErrPreviouslyForgotten(cHash);
    }
    const oldRow = this.store.getRecord(options.memoryId);
    const old = oldRow ? DualTimelineMemoryStore.fromRow(oldRow) : null;
    if (old !== null) {
      if (
        old.tenant_id !== options.principal.tenant_id ||
        old.user_id !== options.principal.user_id
      ) {
        throw new TerminalBusinessError("Cross-tenant memory write denied.", {
          errorCode: "MEMORY_IDOR",
        });
      }
      if (old.human_locked && !byHuman) {
        this.conflicts.push(`human_locked:${options.memoryId}`);
        return old;
      }
      if (
        !byHuman &&
        old.content.length > 20 &&
        options.content.length < Math.floor(old.content.length * 0.7)
      ) {
        this.conflicts.push(`shrink_guard:${options.memoryId}`);
        return old;
      }
    }

    const now = this.clock.nowUtc();
    const rec: MemoryRecord = {
      memory_id: options.memoryId,
      tenant_id: options.principal.tenant_id,
      user_id: options.principal.user_id,
      kind: "semantic",
      content: options.content,
      content_hash: cHash,
      valid_at_utc: now,
      invalid_at_utc: null,
      human_locked: humanLocked || (old ? old.human_locked : false),
      epoch_id: this.active_epoch,
    };
    this.store.putRecord({
      record_id: rec.memory_id,
      tenant_id: rec.tenant_id,
      owner_id: rec.user_id,
      kind: rec.kind,
      content: rec.content,
      content_hash: rec.content_hash,
      valid_at_iso: rec.valid_at_utc.toISOString(),
      invalid_at_iso: null,
      observed_at_iso: now.toISOString(),
      human_locked: rec.human_locked,
      confidence: 0.9,
      epoch_id: rec.epoch_id,
      metadata: {},
    });
    return rec;
  }

  public forget(options: { principal: Principal; memoryId: string }): boolean {
    return this.store.deleteAndTombstone({
      tenantId: options.principal.tenant_id,
      ownerId: options.principal.user_id,
      recordId: options.memoryId,
    });
  }

  public recall(options: { principal: Principal }): MemoryRecord[] {
    const now = this.clock.nowUtc().getTime();
    const rows = this.store.listRecords({
      tenantId: options.principal.tenant_id,
      ownerId: options.principal.user_id,
    });
    return rows
      .map((r) => DualTimelineMemoryStore.fromRow(r))
      .filter(
        (r) =>
          r.valid_at_utc.getTime() <= now &&
          (r.invalid_at_utc === null || r.invalid_at_utc.getTime() > now),
      );
  }
}
