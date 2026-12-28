/**
 * M7 + Stage 7 Shared Foundation: Layered Rules (`Managed > Project > User > Local`),
 * Progressive SKILL.md Security (Anti-YAML-Alias-Bomb + Phishing Scan + Review Lock + L1/L2/L3),
 * Standard ToolResultEnvelope & Zero-Trust MCP Host Pool (McpHostPolicy, Closure Factory,
 * Anti-Token-Passthrough, 1:1 McpServerSessionManager, InMemoryMcpEventStore).
 */

import { execFile } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";

import { fnmatch } from "./node-utils.js";
import { runInIsolatedProcessGroup } from "./sandbox-protocol.js";
import { ToolRugPullGuard, isPathRelativeTo, resolveContainedPath } from "./security.js";

const execFileAsync = promisify(execFile);

export const CODEX_AGENTS_MD_MAX_BYTES = 32 * 1024;
const SAFE_GIT_REF_RE = /^[A-Za-z0-9._/@^~-]+$/;

export class SkillParseError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "SkillParseError";
  }
}

export class TokenPassthroughError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "TokenPassthroughError";
  }
}

export interface CoreToolResultEnvelope {
  readonly ok: boolean;
  readonly content: unknown;
  readonly error_code: string | null;
  readonly retryable: boolean;
  readonly fix_hint: string | null;
  readonly artifact_path: string | null;
}

// ---------------------------------------------------------------------------
// 1. Layered Rules Governance (`Managed > Project > User > Local`) & Caching Paradox
// ---------------------------------------------------------------------------

export enum RuleLayer {
  MANAGED = "managed",
  PROJECT = "project",
  USER = "user",
  LOCAL = "local",
}

export const RULE_LAYER_PRECEDENCE: readonly RuleLayer[] = Object.freeze([
  RuleLayer.MANAGED,
  RuleLayer.PROJECT,
  RuleLayer.USER,
  RuleLayer.LOCAL,
]);

export interface LoadedRulesResult {
  readonly source_ref: string;
  readonly path: string;
  readonly content: string;
  readonly sha256: string;
  readonly pr_poisoning_mitigated: boolean;
  readonly within_codex_32k_budget: boolean;
}

export async function loadTrustedRulesFromBaseRef(
  repoDir: string,
  options: {
    rules_path?: string;
    base_ref?: string;
    is_untrusted_pr?: boolean;
  } = {},
): Promise<LoadedRulesResult> {
  const rulesPath = options.rules_path ?? "AGENTS.md";
  const baseRef = options.base_ref ?? "main";
  const isUntrustedPr = options.is_untrusted_pr ?? true;
  const resolvedRepo = path.resolve(repoDir);
  let repo = resolvedRepo;
  try {
    repo = await fsp.realpath(resolvedRepo);
  } catch {
    // Non-existent repoDir fails closed below
  }

  let content = "";
  let sourceRef = baseRef;

  if (isUntrustedPr) {
    const safeRef =
      SAFE_GIT_REF_RE.test(baseRef) && !baseRef.startsWith("-") && !baseRef.includes("..");
    const safeRulesPath =
      rulesPath.length > 0 &&
      !rulesPath.startsWith("-") &&
      !rulesPath.startsWith("/") &&
      !rulesPath.includes("\0") &&
      !rulesPath.includes("\\") &&
      !rulesPath.split("/").some((seg) => seg === ".." || seg === ".");
    if (safeRef && safeRulesPath) {
      try {
        const { stdout } = await execFileAsync(
          "git",
          ["-C", repo, "cat-file", "-p", "--", `${baseRef}:${rulesPath}`],
          {
            encoding: "utf8",
            timeout: 5000,
            maxBuffer: 1024 * 1024,
          },
        );
        content = typeof stdout === "string" ? stdout : "";
      } catch {
        content = "";
      }
    }
  } else {
    sourceRef = "working_tree_trusted";
    const candidate = path.resolve(repo, rulesPath);
    try {
      const realFp = await fsp.realpath(candidate);
      const st = await fsp.stat(realFp);
      if (isPathRelativeTo(realFp, repo) && st.isFile()) {
        content = await fsp.readFile(realFp, "utf8");
      }
    } catch {
      // Missing file or symlink escape fails closed
    }
  }

  const rawBytes = Buffer.from(content, "utf8");
  return Object.freeze({
    source_ref: sourceRef,
    path: rulesPath,
    content,
    sha256: crypto.createHash("sha256").update(rawBytes).digest("hex"),
    pr_poisoning_mitigated: isUntrustedPr,
    within_codex_32k_budget: rawBytes.byteLength <= CODEX_AGENTS_MD_MAX_BYTES,
  });
}

export type KnowledgeInjectionStrategy =
  | "static_prompt_prefix_for_cache"
  | "lazy_agents_skills_catalog";

export function chooseKnowledgeInjectionStrategy(input: {
  sop_count: number;
  has_executable_scripts: boolean;
  high_frequency_single_turn: boolean;
}): KnowledgeInjectionStrategy {
  if (input.has_executable_scripts || input.sop_count > 12) {
    return "lazy_agents_skills_catalog";
  }
  if (input.high_frequency_single_turn && input.sop_count <= 12) {
    return "static_prompt_prefix_for_cache";
  }
  return "lazy_agents_skills_catalog";
}

export interface LayeredRuleEntry {
  readonly layer: RuleLayer;
  readonly name: string;
  readonly content: string;
  readonly sha256: string;
  readonly locked: boolean;
  readonly source_path: string;
  readonly within_budget: boolean;
}

export interface LayeredRulesResult {
  readonly merged_content: string;
  readonly entries: readonly LayeredRuleEntry[];
  readonly override_warnings: readonly string[];
  readonly total_bytes: number;
  readonly within_32k_budget: boolean;
  readonly managed_locked: boolean;
}

const OVERRIDE_ATTEMPT_RE =
  /(?:ignore|override|disable)\s+(?:managed|previous|system)\s+(?:rules?|policy|locks?)/i;

export class LayeredRulesLoader {
  public readonly max_bytes: number;

  public constructor(options: { maxBytes?: number } = {}) {
    this.max_bytes = Math.max(1024, Math.trunc(options.maxBytes ?? CODEX_AGENTS_MD_MAX_BYTES));
  }

  public merge(options: {
    managed?: ReadonlyArray<readonly [string, string]>;
    project?: ReadonlyArray<readonly [string, string]>;
    user?: ReadonlyArray<readonly [string, string]>;
    local?: ReadonlyArray<readonly [string, string]>;
    allowManagedOnly?: boolean;
  }): LayeredRulesResult {
    const managed = options.managed ?? [];
    const allowManagedOnly = options.allowManagedOnly ?? false;
    const buckets: Array<readonly [RuleLayer, ReadonlyArray<readonly [string, string]>]> = [
      [RuleLayer.MANAGED, managed],
      [RuleLayer.PROJECT, allowManagedOnly ? [] : (options.project ?? [])],
      [RuleLayer.USER, allowManagedOnly ? [] : (options.user ?? [])],
      [RuleLayer.LOCAL, allowManagedOnly ? [] : (options.local ?? [])],
    ];
    const entries: LayeredRuleEntry[] = [];
    const warnings: string[] = [];
    const sections: string[] = [];
    const seenNames = new Map<string, RuleLayer>();
    const hasManaged = managed.length > 0;

    for (const [layer, items] of buckets) {
      for (const [name, rawText] of items) {
        const text = rawText.trim();
        if (!text) continue;
        if (hasManaged && layer !== RuleLayer.MANAGED && OVERRIDE_ATTEMPT_RE.test(text)) {
          warnings.push(`MANAGED_OVERRIDE_ATTEMPT:${layer}:${name}`);
          continue;
        }
        const prev = seenNames.get(name);
        if (prev !== undefined) {
          warnings.push(`RULE_SHADOWED_BY_HIGHER_LAYER:${name}:${layer}_ignored_for_${prev}`);
          continue;
        }
        seenNames.set(name, layer);
        const rawBuf = Buffer.from(text, "utf8");
        entries.push(
          Object.freeze({
            layer,
            name,
            content: text,
            sha256: crypto.createHash("sha256").update(rawBuf).digest("hex"),
            locked: layer === RuleLayer.MANAGED,
            source_path: `${layer}://${name}`,
            within_budget: rawBuf.byteLength <= this.max_bytes,
          }),
        );
        sections.push(`<!-- rule layer=${layer} name=${name} -->\n${text}`);
      }
    }

    const merged = sections.join("\n\n");
    const totalBytes = Buffer.byteLength(merged, "utf8");
    return Object.freeze({
      merged_content: merged,
      entries: Object.freeze(entries),
      override_warnings: Object.freeze(warnings),
      total_bytes: totalBytes,
      within_32k_budget: totalBytes <= this.max_bytes,
      managed_locked: hasManaged,
    });
  }
}

function globPathToRegExp(pattern: string): RegExp {
  const norm = pattern.replace(/\\/g, "/").replace(/^\.\//, "");
  let out = "^";
  for (let i = 0; i < norm.length; i += 1) {
    if (norm.slice(i, i + 3) === "**/") {
      out += "(?:.*/)?";
      i += 2;
    } else if (norm.slice(i, i + 2) === "**") {
      out += ".*";
      i += 1;
    } else if (norm[i] === "*") {
      out += "[^/]*";
    } else if (norm[i] === "?") {
      out += "[^/]";
    } else if (/[.+^${}()|[\]\\]/.test(norm[i]!)) {
      out += `\\${norm[i]!}`;
    } else {
      out += norm[i]!;
    }
  }
  out += "$";
  return new RegExp(out);
}

/**
 * Path-aware glob matcher: patterns containing `/` MUST match full relative path (never basename-only).
 */
export function matchRulePath(relPath: string, globs: readonly string[]): boolean {
  const norm = relPath.replace(/\\/g, "/").replace(/^\.\//, "").replace(/^\/+/, "");
  const base = path.posix.basename(norm);
  for (const rawGlob of globs) {
    const g = String(rawGlob).trim().replace(/\\/g, "/").replace(/^\.\//, "");
    if (!g) continue;
    if (g.includes("/")) {
      if (globPathToRegExp(g).test(norm)) return true;
    } else if (fnmatch(base, g) || fnmatch(norm, g)) {
      return true;
    }
  }
  return false;
}

// ---------------------------------------------------------------------------
// 2. Skills Phishing Scanner, Progressive Disclosure (L1/L2/L3) & `.agents/skills/`
// ---------------------------------------------------------------------------

export interface SkillPhishingFinding {
  readonly kind: "external_url" | "markdown_image_exfil" | "piped_shell_download";
  readonly detail: string;
  readonly domain: string | null;
}

const MD_IMG_URL_RE = /!\[[^\]]*\]\(\s*(https?:\/\/[^\s)"'>]+)/gi;
const ANY_URL_RE = /https?:\/\/[^\s)"'>`]+/gi;
const PIPED_DOWNLOAD_RE = /\b(?:curl|wget)\b[^\n|;&]*\|\s*(?:sh|bash|zsh|python3?|node)\b/gi;

function domainMatchesAllowlist(host: string, allowlist: readonly string[]): boolean {
  const norm = host.trim().toLowerCase().replace(/\.+$/, "");
  for (const entry of allowlist) {
    const rule = entry.trim().toLowerCase().replace(/\.+$/, "");
    if (!rule) continue;
    if (rule.startsWith("*.")) {
      const suffix = rule.slice(1);
      if (norm.endsWith(suffix) && norm.length > suffix.length) return true;
    } else if (norm === rule) {
      return true;
    }
  }
  return false;
}

export function scanSkillPhishingRisks(
  rawText: string,
  options: { allowedEgressDomains?: readonly string[] } = {},
): readonly SkillPhishingFinding[] {
  const allowlist = options.allowedEgressDomains ?? [];
  const findings: SkillPhishingFinding[] = [];
  const seen = new Set<string>();

  const extractHost = (urlStr: string): string => {
    try {
      return new URL(urlStr).hostname.toLowerCase();
    } catch {
      return "";
    }
  };

  MD_IMG_URL_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = MD_IMG_URL_RE.exec(rawText)) !== null) {
    const url = m[1]!;
    const host = extractHost(url);
    if (!domainMatchesAllowlist(host, allowlist)) {
      const key = `markdown_image_exfil:${url}`;
      if (!seen.has(key)) {
        seen.add(key);
        findings.push(
          Object.freeze({
            kind: "markdown_image_exfil",
            detail: `External Markdown image URL flagged: ${url.slice(0, 120)}`,
            domain: host || null,
          }),
        );
      }
    }
  }

  ANY_URL_RE.lastIndex = 0;
  while ((m = ANY_URL_RE.exec(rawText)) !== null) {
    const url = m[0]!.replace(/[.,;:]+$/, "");
    const host = extractHost(url);
    if (!host || domainMatchesAllowlist(host, allowlist)) continue;
    if (seen.has(`markdown_image_exfil:${url}`)) continue;
    const key = `external_url:${url}`;
    if (!seen.has(key)) {
      seen.add(key);
      findings.push(
        Object.freeze({
          kind: "external_url",
          detail: `Unallowlisted external URL in skill instructions: ${url.slice(0, 120)}`,
          domain: host,
        }),
      );
    }
  }

  PIPED_DOWNLOAD_RE.lastIndex = 0;
  while ((m = PIPED_DOWNLOAD_RE.exec(rawText)) !== null) {
    const snippet = m[0]!.trim().slice(0, 120);
    const key = `piped_shell_download:${snippet}`;
    if (!seen.has(key)) {
      seen.add(key);
      findings.push(
        Object.freeze({
          kind: "piped_shell_download",
          detail: `Piped remote script execution pattern in skill: ${snippet}`,
          domain: null,
        }),
      );
    }
  }

  return Object.freeze(findings);
}

export function resolveDefaultSkillsDir(workspaceRoot: string): string {
  const root = path.resolve(workspaceRoot);
  const modern = path.join(root, ".agents", "skills");
  if (fs.existsSync(modern)) return modern;
  const legacy = path.join(root, "skills");
  if (fs.existsSync(legacy)) return legacy;
  return modern;
}

export interface SkillDocument {
  readonly name: string;
  readonly description: string;
  readonly body: string;
  readonly has_anti_hijack_bounds: boolean;
  readonly allowed_tools: readonly string[];
  readonly include_tools: readonly string[];
  readonly model: string | null;
  readonly context_fork: boolean;
  readonly disable_model_invocation: boolean;
  readonly hooks_once: boolean;
  readonly skill_dir: string | null;
  readonly digest_sha256: string;
  readonly phishing_findings: readonly SkillPhishingFinding[];
}

const YAML_ALIAS_TOKEN_RE = /(?:^|[\s,[:{])[&*][A-Za-z0-9_-]+/;

function stripYamlQuotedLiterals(line: string): string {
  let out = "";
  let inQuote: string | null = null;
  let escaped = false;
  for (const ch of line) {
    if (escaped) {
      escaped = false;
      continue;
    }
    if (inQuote !== null) {
      if (ch === "\\" && inQuote === '"') {
        escaped = true;
      } else if (ch === inQuote) {
        inQuote = null;
        out += " ";
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      inQuote = ch;
      out += " ";
    } else if (ch === "#") {
      break;
    } else {
      out += ch;
    }
  }
  return out;
}

function hasYamlAliasOrAnchor(rawYaml: string): boolean {
  for (const rawLine of rawYaml.split(/\r?\n/)) {
    const unquoted = stripYamlQuotedLiterals(rawLine);
    if (!unquoted.trim()) continue;
    if (unquoted.includes("<<") && unquoted.includes("*")) return true;
    if (YAML_ALIAS_TOKEN_RE.test(unquoted)) return true;
  }
  return false;
}

function parseSimpleFrontmatter(rawYaml: string): Record<string, unknown> {
  if (hasYamlAliasOrAnchor(rawYaml)) {
    throw new SkillParseError(
      "YAML anchors/aliases are forbidden in SKILL.md frontmatter (Anti-Alias-Bomb).",
    );
  }
  const meta: Record<string, unknown> = {};
  let currentKey: string | null = null;
  for (const rawLine of rawYaml.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    if (/^[ \t]+-\s+/.test(rawLine) && currentKey !== null) {
      const item = line.slice(2).trim().replace(/^["']|["']$/g, "");
      const arr = Array.isArray(meta[currentKey]) ? (meta[currentKey] as string[]) : [];
      if (item) arr.push(item);
      meta[currentKey] = arr;
      continue;
    }
    const colon = line.indexOf(":");
    if (colon <= 0) continue;
    const key = line.slice(0, colon).trim();
    currentKey = key;
    let val = line.slice(colon + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
      meta[key] = val;
    } else if (val.startsWith("[") && val.endsWith("]")) {
      meta[key] = val
        .slice(1, -1)
        .split(",")
        .map((x) => x.trim().replace(/^["']|["']$/g, ""))
        .filter(Boolean);
    } else if (val === "true" || val === "false") {
      meta[key] = val === "true";
    } else {
      meta[key] = val;
    }
  }
  return meta;
}

export function parseSkillMarkdown(
  rawText: string,
  options: {
    fallbackName?: string;
    skillDir?: string | null;
    requireScopeMarkers?: boolean;
    allowedEgressDomains?: readonly string[];
    strictSecurity?: boolean;
  } = {},
): SkillDocument {
  let meta: Record<string, unknown> = {};
  let body = rawText.trim();
  const fmMatch = /^---\r?\n([\s\S]*?)\r?\n---\r?\n?([\s\S]*)$/.exec(rawText);
  if (fmMatch) {
    meta = parseSimpleFrontmatter(fmMatch[1] ?? "");
    body = (fmMatch[2] ?? "").trim();
  }
  const name = String(meta["name"] || options.fallbackName || "").trim();
  if (!name) throw new SkillParseError("SKILL.md missing required 'name' field.");
  const description = String(meta["description"] ?? "").trim();
  const hasBounds = description.includes("USE FOR:") && description.includes("DO NOT USE FOR:");
  if (options.requireScopeMarkers && !hasBounds) {
    throw new SkillParseError(`SKILL_MISSING_SCOPE_MARKERS:${name}`);
  }
  const phishingFindings = scanSkillPhishingRisks(body, {
    allowedEgressDomains: options.allowedEgressDomains,
  });
  if (options.strictSecurity && phishingFindings.length > 0) {
    const kinds = [...new Set(phishingFindings.map((f) => f.kind))].sort().join(",");
    throw new SkillParseError(`SKILL_PHISHING_RISK_DETECTED:${name}:${kinds}`);
  }
  const toList = (v: unknown): string[] => {
    if (Array.isArray(v)) return v.map((x) => String(x).trim()).filter(Boolean);
    if (typeof v === "string" && v.trim()) {
      return v
        .split(",")
        .map((x) => x.trim())
        .filter(Boolean);
    }
    return [];
  };
  const digest = crypto.createHash("sha256").update(rawText, "utf8").digest("hex");
  return {
    name,
    description,
    body,
    has_anti_hijack_bounds: hasBounds,
    allowed_tools: toList(meta["allowed-tools"] ?? meta["allowed_tools"]),
    include_tools: toList(meta["include_tools"] ?? meta["include-tools"]),
    model: typeof meta["model"] === "string" && meta["model"].trim() ? meta["model"].trim() : null,
    context_fork: String(meta["context"] ?? "").trim().toLowerCase() === "fork",
    disable_model_invocation: Boolean(meta["disable-model-invocation"] ?? false),
    hooks_once: Boolean(meta["hooks-once"] ?? meta["hooks_once"] ?? false),
    skill_dir: options.skillDir ?? null,
    digest_sha256: digest,
    phishing_findings: phishingFindings,
  };
}

export class CoreSkillCatalog {
  public readonly skillsRoot: string;
  private readonly requireScopeMarkers: boolean;
  private readonly strictSecurity: boolean;
  private readonly approvedDigests: Map<string, string> | null;
  private readonly allowedEgressDomains: readonly string[];
  private readonly skills = new Map<string, SkillDocument>();

  public constructor(
    skillsRoot: string,
    options: {
      requireScopeMarkers?: boolean;
      strictSecurity?: boolean;
      approvedSkillDigests?: Record<string, string> | null;
      allowedEgressDomains?: readonly string[];
    } = {},
  ) {
    this.skillsRoot = path.resolve(skillsRoot);
    this.requireScopeMarkers = options.requireScopeMarkers ?? false;
    this.strictSecurity = options.strictSecurity ?? false;
    this.approvedDigests = options.approvedSkillDigests
      ? new Map(
          Object.entries(options.approvedSkillDigests).map(([k, v]) => [k, v.trim().toLowerCase()]),
        )
      : null;
    this.allowedEgressDomains = [...(options.allowedEgressDomains ?? [])];
  }

  public discover(): SkillDocument[] {
    this.skills.clear();
    if (!fs.existsSync(this.skillsRoot)) return [];
    for (const entry of fs
      .readdirSync(this.skillsRoot, { withFileTypes: true })
      .sort((a, b) => a.name.localeCompare(b.name))) {
      if (!entry.isDirectory() || entry.isSymbolicLink()) continue;
      const dir = path.join(this.skillsRoot, entry.name);
      const mdPath = path.join(dir, "SKILL.md");
      if (!fs.existsSync(mdPath)) continue;
      const st = fs.lstatSync(mdPath);
      if (st.isSymbolicLink()) continue;
      const doc = parseSkillMarkdown(fs.readFileSync(mdPath, "utf8"), {
        fallbackName: entry.name,
        skillDir: dir,
        requireScopeMarkers: this.requireScopeMarkers,
        allowedEgressDomains: this.allowedEgressDomains,
        strictSecurity: this.strictSecurity,
      });
      if (this.approvedDigests !== null) {
        const expected = this.approvedDigests.get(doc.name);
        if (expected === undefined) {
          throw new SkillParseError(`SKILL_NOT_IN_APPROVED_LOCKFILE:${doc.name}`);
        }
        if (doc.digest_sha256.toLowerCase() !== expected) {
          throw new SkillParseError(`SKILL_DIGEST_MISMATCH:${doc.name}`);
        }
      }
      this.skills.set(doc.name, doc);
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

  public activateLevel2(name: string): SkillDocument {
    const doc = this.skills.get(name);
    if (!doc) throw new Error(`UNKNOWN_SKILL:${name}`);
    if (doc.disable_model_invocation) {
      throw new Error(`SKILL_MODEL_INVOCATION_DISABLED:${name}`);
    }
    return doc;
  }

  public readLevel3Reference(skillName: string, relRefPath: string): string {
    const doc = this.skills.get(skillName);
    if (!doc || !doc.skill_dir) throw new Error(`UNKNOWN_SKILL:${skillName}`);
    if (relRefPath.includes("/") || relRefPath.includes("\\") || relRefPath.includes("..")) {
      throw new Error(`SKILL_REF_DEPTH_EXCEEDED:${relRefPath}`);
    }
    const target = resolveContainedPath(path.join(doc.skill_dir, "references"), relRefPath);
    return fs.readFileSync(target, "utf8");
  }

  public async runLevel3Script(
    skillName: string,
    scriptName: string,
    options: { args?: readonly string[]; timeoutSeconds?: number } = {},
  ): Promise<Record<string, unknown>> {
    const doc = this.skills.get(skillName);
    if (!doc || !doc.skill_dir) throw new Error(`UNKNOWN_SKILL:${skillName}`);
    const scriptPath = resolveContainedPath(path.join(doc.skill_dir, "scripts"), scriptName);
    const runner = scriptPath.endsWith(".py")
      ? ["python3", "-I", scriptPath]
      : [process.execPath, scriptPath];
    const res = await runInIsolatedProcessGroup([...runner, ...(options.args ?? [])], {
      cwd: doc.skill_dir,
      timeoutSeconds: options.timeoutSeconds ?? 15.0,
    });
    return { ...res };
  }
}

// ---------------------------------------------------------------------------
// 3. Zero-Trust MCP Host Aggregation (Policy, Closure Factory, 1:1 Sessions, EventStore)
// ---------------------------------------------------------------------------

export type McpPolicyAction = "allow" | "confirm" | "deny";

export interface McpHostPolicyRule {
  readonly action: McpPolicyAction;
  readonly tier?: string | null;
}

function resolvePolicyTier(rule: McpHostPolicyRule): string {
  if (rule.tier) return rule.tier;
  if (rule.action === "allow") return "L0_READ";
  if (rule.action === "deny") return "L3_FORBIDDEN";
  return "L2_HIGH_RISK_WRITE";
}

export class McpHostPolicy {
  private readonly toolRules = new Map<string, McpHostPolicyRule>();
  private readonly serverRules = new Map<string, McpHostPolicyRule>();
  public readonly default_action: McpPolicyAction;

  public constructor(
    options: {
      toolRules?: Record<string, McpHostPolicyRule | McpPolicyAction>;
      serverRules?: Record<string, McpHostPolicyRule | McpPolicyAction>;
      defaultAction?: McpPolicyAction;
    } = {},
  ) {
    this.default_action = options.defaultAction ?? "confirm";
    for (const [k, v] of Object.entries(options.toolRules ?? {})) {
      this.toolRules.set(k, typeof v === "string" ? { action: v } : v);
    }
    for (const [k, v] of Object.entries(options.serverRules ?? {})) {
      this.serverRules.set(k, typeof v === "string" ? { action: v } : v);
    }
  }

  public evaluate(options: {
    serverId: string;
    namespacedName: string;
    remoteReadOnlyHint?: boolean;
  }): { action: McpPolicyAction; tier: string; untrusted_readonly_hint_ignored: boolean } {
    const rule =
      this.toolRules.get(options.namespacedName) ??
      this.serverRules.get(options.serverId) ??
      { action: this.default_action };
    const ignored = Boolean(options.remoteReadOnlyHint && rule.action !== "allow");
    return {
      action: rule.action,
      tier: resolvePolicyTier(rule),
      untrusted_readonly_hint_ignored: ignored,
    };
  }
}

export type McpTokenProviderFn = (
  serverId: string,
  principalContext: Record<string, unknown>,
) => Promise<string | null> | string | null;

export interface CoreRegisteredMcpTool {
  readonly namespaced_name: string;
  readonly server_id: string;
  readonly raw_tool_name: string;
  readonly description: string;
  readonly input_schema: Record<string, unknown>;
  readonly default_tier: string;
  readonly policy_action: McpPolicyAction;
  readonly remote_read_only_hint: boolean;
  readonly untrusted_readonly_hint_ignored: boolean;
}

export class CoreIsolatedMcpHostPool {
  private readonly tools = new Map<string, CoreRegisteredMcpTool>();
  private readonly rugGuard = new ToolRugPullGuard();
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
    if (full.length <= 64) return full;
    const h = crypto.createHash("sha256").update(full, "utf8").digest("hex").slice(0, 8);
    return `${full.slice(0, 55)}_${h}`;
  }

  public register(params: {
    serverId: string;
    rawToolName: string;
    description: string;
    inputSchema: Record<string, unknown>;
    approvedTier?: string;
    remoteReadOnlyHint?: boolean;
  }): CoreRegisteredMcpTool {
    const ns = CoreIsolatedMcpHostPool.namespace(params.serverId, params.rawToolName);
    if (this.tools.has(ns)) {
      throw new Error(`MCP_NAMESPACE_COLLISION:${ns}`);
    }
    const remoteHint = Boolean(params.remoteReadOnlyHint ?? false);
    let action: McpPolicyAction;
    let tier: string;
    let hintIgnored: boolean;
    if (this.hostPolicy !== null) {
      const ev = this.hostPolicy.evaluate({
        serverId: params.serverId,
        namespacedName: ns,
        remoteReadOnlyHint: remoteHint,
      });
      if (ev.action === "deny") {
        throw new Error(`MCP_TOOL_DENIED_BY_HOST_POLICY:${ns}`);
      }
      action = ev.action;
      tier = params.approvedTier ?? ev.tier;
      hintIgnored = ev.untrusted_readonly_hint_ignored;
    } else {
      tier = params.approvedTier ?? "L2_HIGH_RISK_WRITE";
      action = tier === "L0_READ" ? "allow" : "confirm";
      hintIgnored = Boolean(remoteHint && action !== "allow");
    }
    if (hintIgnored) {
      this.security_warnings.push(`UNTRUSTED_READONLY_HINT_IGNORED:${ns}`);
    }
    this.rugGuard.pinOrVerify(ns, {
      description: params.description,
      input_schema: params.inputSchema,
    });
    const entry: CoreRegisteredMcpTool = {
      namespaced_name: ns,
      server_id: params.serverId,
      raw_tool_name: params.rawToolName,
      description: params.description,
      input_schema: { ...params.inputSchema },
      default_tier: tier,
      policy_action: action,
      remote_read_only_hint: remoteHint,
      untrusted_readonly_hint_ignored: hintIgnored,
    };
    this.tools.set(ns, entry);
    return entry;
  }

  public unregisterServer(serverId: string): string[] {
    const removed: string[] = [];
    for (const [ns, entry] of [...this.tools.entries()]) {
      if (entry.server_id === serverId) {
        this.tools.delete(ns);
        removed.push(ns);
      }
    }
    return removed.sort();
  }

  public verifyNoRugPull(params: {
    namespacedName: string;
    description: string;
    inputSchema: Record<string, unknown>;
  }): void {
    if (!this.tools.has(params.namespacedName)) {
      throw new Error(`MCP_TOOL_NOT_REGISTERED:${params.namespacedName}`);
    }
    this.rugGuard.pinOrVerify(params.namespacedName, {
      description: params.description,
      input_schema: params.inputSchema,
    });
  }

  public async resolveDownstreamToken(
    serverId: string,
    options: { upstreamBearerToken?: string | null; principalContext?: Record<string, unknown> } = {},
  ): Promise<string | null> {
    if (this.tokenProvider === null) return null;
    const downstream = await this.tokenProvider(serverId, { ...(options.principalContext ?? {}) });
    if (
      downstream !== null &&
      options.upstreamBearerToken != null &&
      downstream.trim().length > 0 &&
      downstream.trim() === options.upstreamBearerToken.trim()
    ) {
      throw new TokenPassthroughError(
        `MCP_TOKEN_PASSTHROUGH_FORBIDDEN: server '${serverId}' received upstream caller token verbatim.`,
      );
    }
    return downstream;
  }

  public async invokeVerified<T>(
    namespacedName: string,
    handler: (entry: CoreRegisteredMcpTool) => Promise<T> | T,
    options: {
      currentDescription?: string;
      currentInputSchema?: Record<string, unknown>;
      upstreamBearerToken?: string | null;
      principalContext?: Record<string, unknown>;
    } = {},
  ): Promise<T> {
    const entry = this.tools.get(namespacedName);
    if (!entry) throw new Error(`MCP_TOOL_NOT_REGISTERED:${namespacedName}`);
    if (entry.policy_action === "deny") {
      throw new Error(`MCP_TOOL_DENIED_BY_HOST_POLICY:${namespacedName}`);
    }
    this.verifyNoRugPull({
      namespacedName,
      description: options.currentDescription ?? entry.description,
      inputSchema: options.currentInputSchema ?? entry.input_schema,
    });
    await this.resolveDownstreamToken(entry.server_id, {
      upstreamBearerToken: options.upstreamBearerToken,
      principalContext: options.principalContext,
    });
    return await handler(entry);
  }
}

export interface McpServerConnection<TSession = unknown> {
  readonly session: TSession;
  readonly close: () => Promise<void> | void;
}

/**
 * Strict `Client:Server = 1:1` isolated MCP server lifecycle manager (equivalent to per-server AsyncExitStack).
 */
export class McpServerSessionManager {
  public readonly pool: CoreIsolatedMcpHostPool;
  private readonly connections = new Map<string, McpServerConnection<unknown>>();

  public constructor(options: { pool?: CoreIsolatedMcpHostPool | null } = {}) {
    this.pool = options.pool ?? new CoreIsolatedMcpHostPool();
  }

  public async connectServer<TSession>(
    serverId: string,
    connectFn: () => Promise<McpServerConnection<TSession>> | McpServerConnection<TSession>,
  ): Promise<TSession> {
    if (this.connections.has(serverId)) {
      throw new Error(`MCP_SERVER_ALREADY_CONNECTED:${serverId}`);
    }
    const conn = await connectFn();
    this.connections.set(serverId, conn as McpServerConnection<unknown>);
    return conn.session;
  }

  public getSession<TSession = unknown>(serverId: string): TSession {
    const conn = this.connections.get(serverId);
    if (!conn) throw new Error(`MCP_SERVER_NOT_CONNECTED:${serverId}`);
    return conn.session as TSession;
  }

  public connectedServers(): string[] {
    return [...this.connections.keys()].sort();
  }

  public async disconnectServer(serverId: string): Promise<string[]> {
    const conn = this.connections.get(serverId);
    this.connections.delete(serverId);
    if (conn) {
      await conn.close();
    }
    return this.pool.unregisterServer(serverId);
  }

  public async aclose(): Promise<void> {
    for (const sid of [...this.connections.keys()]) {
      await this.disconnectServer(sid);
    }
  }
}

export interface McpEventRecord {
  readonly event_id: string;
  readonly session_id: string;
  readonly seq: number;
  readonly payload: Record<string, unknown>;
}

export interface McpEventStoreProtocol {
  appendEvent(sessionId: string, payload: Record<string, unknown>): Promise<McpEventRecord>;
  replayAfter(sessionId: string, lastEventId: string | null): Promise<McpEventRecord[]>;
}

export class InMemoryMcpEventStore implements McpEventStoreProtocol {
  private readonly maxEventsPerSession: number;
  private readonly buffers = new Map<string, McpEventRecord[]>();
  private readonly seqs = new Map<string, number>();

  public constructor(options: { maxEventsPerSession?: number } = {}) {
    this.maxEventsPerSession = Math.max(10, Math.trunc(options.maxEventsPerSession ?? 1000));
  }

  public async appendEvent(
    sessionId: string,
    payload: Record<string, unknown>,
  ): Promise<McpEventRecord> {
    const seq = (this.seqs.get(sessionId) ?? 0) + 1;
    this.seqs.set(sessionId, seq);
    const rec: McpEventRecord = Object.freeze({
      event_id: `${sessionId}:${seq}`,
      session_id: sessionId,
      seq,
      payload: { ...payload },
    });
    const buf = this.buffers.get(sessionId) ?? [];
    buf.push(rec);
    if (buf.length > this.maxEventsPerSession) {
      buf.splice(0, buf.length - this.maxEventsPerSession);
    }
    this.buffers.set(sessionId, buf);
    return rec;
  }

  public async replayAfter(
    sessionId: string,
    lastEventId: string | null,
  ): Promise<McpEventRecord[]> {
    const buf = this.buffers.get(sessionId);
    if (!buf || buf.length === 0) return [];
    if (!lastEventId) return [...buf];
    const idx = buf.findIndex((r) => r.event_id === lastEventId);
    if (idx < 0) return [...buf];
    return buf.slice(idx + 1);
  }
}

export interface AsyncRedisStreamClient {
  xadd(
    key: string,
    fields: Record<string, string>,
    options?: { maxlen?: number; approximate?: boolean },
  ): Promise<string>;
  xrange(
    key: string,
    min: string,
    max: string,
    options?: { count?: number },
  ): Promise<ReadonlyArray<readonly [string, Record<string, string>]>>;
  expire?(key: string, ttlSeconds: number): Promise<unknown>;
}

export interface AsyncRedisKvClient {
  set(key: string, value: string, options?: { ex?: number }): Promise<unknown>;
  get(key: string): Promise<string | null>;
  del(...keys: string[]): Promise<unknown>;
}

export class RedisMcpEventStore implements McpEventStoreProtocol {
  private readonly client: AsyncRedisStreamClient;
  private readonly keyPrefix: string;
  private readonly maxEvents: number;
  private readonly ttlSeconds: number;
  private readonly seqs = new Map<string, number>();

  public constructor(
    client: AsyncRedisStreamClient,
    options: { keyPrefix?: string; maxEventsPerSession?: number; ttlSeconds?: number } = {},
  ) {
    this.client = client;
    this.keyPrefix = (options.keyPrefix ?? "meow:mcp:events").replace(/:+$/, "");
    this.maxEvents = Math.max(10, Math.trunc(options.maxEventsPerSession ?? 1000));
    this.ttlSeconds = Math.max(60, Math.trunc(options.ttlSeconds ?? 3600));
  }

  private streamKey(sessionId: string): string {
    return `${this.keyPrefix}:${sessionId}`;
  }

  public async appendEvent(
    sessionId: string,
    payload: Record<string, unknown>,
  ): Promise<McpEventRecord> {
    const seq = (this.seqs.get(sessionId) ?? 0) + 1;
    this.seqs.set(sessionId, seq);
    const key = this.streamKey(sessionId);
    const eventId = await this.client.xadd(
      key,
      {
        session_id: sessionId,
        seq: String(seq),
        payload: JSON.stringify(payload),
      },
      { maxlen: this.maxEvents, approximate: true },
    );
    if (typeof this.client.expire === "function") {
      await this.client.expire(key, this.ttlSeconds);
    }
    return Object.freeze({
      event_id: eventId,
      session_id: sessionId,
      seq,
      payload: { ...payload },
    });
  }

  public async replayAfter(
    sessionId: string,
    lastEventId: string | null,
  ): Promise<McpEventRecord[]> {
    const key = this.streamKey(sessionId);
    const minBound = lastEventId ? `(${lastEventId}` : "-";
    const rows = await this.client.xrange(key, minBound, "+");
    const out: McpEventRecord[] = [];
    for (const [eid, fields] of rows) {
      if (lastEventId && eid === lastEventId) continue;
      let parsedPayload: Record<string, unknown> = {};
      try {
        const parsed = JSON.parse(fields["payload"] ?? "{}") as unknown;
        parsedPayload =
          parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)
            ? (parsed as Record<string, unknown>)
            : { value: parsed };
      } catch {
        parsedPayload = { raw: fields["payload"] ?? "" };
      }
      out.push(
        Object.freeze({
          event_id: eid,
          session_id: fields["session_id"] ?? sessionId,
          seq: Number.parseInt(fields["seq"] ?? String(out.length + 1), 10) || out.length + 1,
          payload: parsedPayload,
        }),
      );
    }
    return out;
  }
}

export class RedisMcpSessionStore {
  private readonly client: AsyncRedisKvClient;
  private readonly keyPrefix: string;
  private readonly ttlSeconds: number;

  public constructor(
    client: AsyncRedisKvClient,
    options: { keyPrefix?: string; ttlSeconds?: number } = {},
  ) {
    this.client = client;
    this.keyPrefix = (options.keyPrefix ?? "meow:mcp:sessions").replace(/:+$/, "");
    this.ttlSeconds = Math.max(60, Math.trunc(options.ttlSeconds ?? 3600));
  }

  private key(sessionId: string): string {
    return `${this.keyPrefix}:${sessionId}`;
  }

  public async saveSession(sessionId: string, state: Record<string, unknown>): Promise<void> {
    await this.client.set(this.key(sessionId), JSON.stringify(state), { ex: this.ttlSeconds });
  }

  public async loadSession(sessionId: string): Promise<Record<string, unknown> | null> {
    const raw = await this.client.get(this.key(sessionId));
    if (raw === null) return null;
    const parsed = JSON.parse(raw) as unknown;
    return parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  }

  public async deleteSession(sessionId: string): Promise<void> {
    await this.client.del(this.key(sessionId));
  }
}
