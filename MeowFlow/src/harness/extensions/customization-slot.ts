/**
 * Extension Slot 4: Skills L1-L3 Progressive Disclosure, RulesMatcher & Isolated MCP Host Pool (Anti-Rug-Pull).
 */

import fs from "node:fs";
import path from "node:path";

import {
  type AsyncRedisKvClient,
  type AsyncRedisStreamClient,
  JsonSchemaTransformer,
  type McpHostPolicy,
  type McpTokenProviderFn,
  RedisMcpEventStore,
  RedisMcpSessionStore,
  type SkillPhishingFinding,
  buildMinimalSandboxEnv,
  chooseKnowledgeInjectionStrategy,
  lintStrictSchema,
  matchRulePath,
  resolveContainedPath,
  runInIsolatedProcessGroup,
  scanSkillPhishingRisks,
} from "@meowai/core";
import YAML from "yaml";

import { PolicyDeniedError, ToolResultEnvelope } from "../../domain/errors.js";
import { PermissionTier, type Principal } from "../../domain/models.js";
import { sha256Hex } from "../../domain/ports.js";
import { type SandboxRuntimeProtocol, ToolSpec } from "../../domain/protocols.js";
import { BaseCapability } from "../bus.js";
import type { ModelRequest, RunContext } from "../context.js";

export {
  type AsyncRedisKvClient,
  type AsyncRedisStreamClient,
  RedisMcpEventStore,
  RedisMcpSessionStore,
  chooseKnowledgeInjectionStrategy,
};

function containsYamlAnchorOrAlias(node: unknown): boolean {
  if (node === null || node === undefined || typeof node !== "object") return false;
  if (YAML.isAlias(node)) return true;
  if (
    "anchor" in node &&
    typeof (node as { anchor?: unknown }).anchor === "string" &&
    (node as { anchor: string }).anchor.length > 0
  ) {
    return true;
  }
  if (YAML.isPair(node)) {
    return containsYamlAnchorOrAlias(node.key) || containsYamlAnchorOrAlias(node.value);
  }
  if (YAML.isCollection(node)) {
    for (const item of node.items) {
      if (containsYamlAnchorOrAlias(item)) return true;
    }
  }
  return false;
}

function parseSafeFrontmatter(rawMd: string): readonly [Record<string, unknown>, string] {
  const normalized = rawMd.replace(/\r\n/g, "\n");
  if (!normalized.startsWith("---\n")) {
    return [{}, rawMd];
  }
  const sepIdx = normalized.indexOf("\n---\n", 4);
  if (sepIdx === -1) {
    return [{}, rawMd];
  }
  const headerYaml = normalized.slice(4, sepIdx);
  const body = normalized.slice(sepIdx + 5);
  const doc = YAML.parseDocument(headerYaml);
  if (containsYamlAnchorOrAlias(doc.contents)) {
    throw new PolicyDeniedError(
      "YAML alias/anchor syntax blocked in SKILL.md frontmatter (anti-Alias-Bomb).",
      { ruleId: "YAML_ALIAS_BOMB_DENY" },
    );
  }
  if (doc.errors.length > 0) {
    throw new PolicyDeniedError(
      `Invalid YAML frontmatter in SKILL.md: ${doc.errors[0]!.message}`,
      { ruleId: "YAML_FRONTMATTER_INVALID" },
    );
  }
  const loaded: unknown = doc.toJS({ maxAliasCount: 0 });
  if (loaded === null || typeof loaded !== "object" || Array.isArray(loaded)) {
    return [{}, body];
  }
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(loaded as Record<string, unknown>)) {
    out[String(k)] = v;
  }
  return [out, body];
}

export interface SkillMetadata {
  readonly name: string;
  readonly description: string;
  readonly skill_path: string;
  readonly has_anti_hijack_bounds: boolean;
  readonly allowed_tools: readonly string[];
  readonly include_tools: readonly string[];
  readonly model: string | null;
  readonly hooks_once: boolean;
  readonly context_fork: boolean;
  readonly disable_model_invocation: boolean;
  readonly digest_sha256: string;
  readonly phishing_findings: readonly SkillPhishingFinding[];
  readonly skill_dir: string | null;
}

export class SkillCatalog {
  private readonly root: string;
  private readonly requireAntiHijackBounds: boolean;
  private readonly strictSecurity: boolean;
  private readonly approvedDigests: Map<string, string> | null;
  private readonly allowedEgressDomains: readonly string[];
  private readonly metadata = new Map<string, SkillMetadata>();
  private readonly bodies = new Map<string, string>();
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
    this.root = path.resolve(skillsRoot);
    this.requireAntiHijackBounds = options.requireAntiHijackBounds ?? false;
    this.strictSecurity = options.strictSecurity ?? false;
    this.approvedDigests = options.approvedSkillDigests
      ? new Map(
          Object.entries(options.approvedSkillDigests).map(([k, v]) => [k, v.trim().toLowerCase()]),
        )
      : null;
    this.allowedEgressDomains = [...(options.allowedEgressDomains ?? [])];
  }

  public discover(): SkillMetadata[] {
    this.metadata.clear();
    this.bodies.clear();
    this.security_warnings.length = 0;
    if (!fs.existsSync(this.root)) {
      return [];
    }
    const entries = fs
      .readdirSync(this.root, { withFileTypes: true })
      .sort((a, b) => a.name.localeCompare(b.name));

    for (const dir of entries) {
      if (dir.isSymbolicLink() || !dir.isDirectory()) continue;
      const skillDir = path.join(this.root, dir.name);
      const skillMd = path.join(skillDir, "SKILL.md");
      let st: fs.Stats;
      try {
        st = fs.lstatSync(skillMd);
      } catch {
        continue;
      }
      if (st.isSymbolicLink() || !st.isFile()) continue;
      const raw = fs.readFileSync(skillMd, "utf8");
      const [meta, body] = parseSafeFrontmatter(raw);
      const name = String(meta["name"] || dir.name);
      const desc = String(meta["description"] ?? "").trim();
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
      const digest = sha256Hex(raw);
      if (this.approvedDigests !== null) {
        const expected = this.approvedDigests.get(name);
        if (expected === undefined || expected !== digest.toLowerCase()) {
          throw new PolicyDeniedError(
            `Skill '${name}' digest '${digest.slice(0, 12)}' not approved in review lockfile.`,
            { ruleId: "SKILL_DIGEST_NOT_APPROVED" },
          );
        }
      }
      const phishing = scanSkillPhishingRisks(body, {
        allowedEgressDomains: this.allowedEgressDomains,
      });
      if (phishing.length > 0) {
        const kinds = [...new Set(phishing.map((f) => f.kind))].sort().join(",");
        this.security_warnings.push(`SKILL_PHISHING_RISK:${name}:${kinds}`);
        if (this.strictSecurity) {
          throw new PolicyDeniedError(
            `Skill '${name}' blocked by natural-language phishing scan (${kinds}).`,
            { ruleId: "SKILL_PHISHING_BLOCKED" },
          );
        }
      }
      const parseToolList = (rawVal: unknown): string[] =>
        Array.isArray(rawVal)
          ? rawVal.map((t) => String(t))
          : typeof rawVal === "string" && rawVal.trim()
            ? rawVal
                .split(",")
                .map((s) => s.trim())
                .filter(Boolean)
            : [];
      const allowedTools = parseToolList(meta["allowed-tools"] ?? meta["allowed_tools"]);
      const includeTools = parseToolList(meta["include-tools"] ?? meta["include_tools"]);
      const rawModel = meta["model"];
      const modelOverride =
        typeof rawModel === "string" && rawModel.trim().length > 0 ? rawModel.trim() : null;
      let hooksOnce = Boolean(meta["hooks-once"] ?? meta["hooks_once"] ?? false);
      if (
        !hooksOnce &&
        meta["hooks"] !== null &&
        typeof meta["hooks"] === "object" &&
        !Array.isArray(meta["hooks"])
      ) {
        hooksOnce = Boolean((meta["hooks"] as Record<string, unknown>)["once"] ?? false);
      }
      this.metadata.set(
        name,
        Object.freeze({
          name,
          description: desc,
          skill_path: skillMd,
          has_anti_hijack_bounds: hasBounds,
          allowed_tools: Object.freeze(allowedTools),
          include_tools: Object.freeze(includeTools),
          model: modelOverride,
          hooks_once: hooksOnce,
          context_fork: String(meta["context"] ?? "").trim().toLowerCase() === "fork",
          disable_model_invocation: Boolean(meta["disable-model-invocation"] ?? false),
          digest_sha256: digest,
          phishing_findings: phishing,
          skill_dir: skillDir,
        }),
      );
      this.bodies.set(name, body.trim());
    }
    return [...this.metadata.values()];
  }

  public getMetadata(name: string): SkillMetadata | null {
    return this.metadata.get(name) ?? null;
  }

  public hasAnyScripts(): boolean {
    for (const meta of this.metadata.values()) {
      if (!meta.skill_dir) continue;
      const scriptsDir = path.join(meta.skill_dir, "scripts");
      if (fs.existsSync(scriptsDir) && fs.statSync(scriptsDir).isDirectory()) {
        const entries = fs.readdirSync(scriptsDir);
        if (entries.some((e) => !e.startsWith("."))) {
          return true;
        }
      }
    }
    return false;
  }

  public level1Index(): Array<Record<string, unknown>> {
    return [...this.metadata.values()].map((m) => ({
      name: m.name,
      description: m.description.slice(0, 200),
      has_anti_hijack_bounds: m.has_anti_hijack_bounds,
      phishing_ok: m.phishing_findings.length === 0,
      phishing_findings_count: m.phishing_findings.length,
      digest_sha256: m.digest_sha256,
      context_fork: m.context_fork,
      disable_model_invocation: m.disable_model_invocation,
    }));
  }

  public loadLevel2Body(
    name: string,
    options: { triggeredByModel?: boolean } = {},
  ): string {
    const body = this.bodies.get(name);
    const meta = this.metadata.get(name);
    if (body === undefined || meta === undefined) {
      throw new Error(`Skill '${name}' not found`);
    }
    if ((options.triggeredByModel ?? true) && meta.disable_model_invocation) {
      throw new PolicyDeniedError(
        `Skill '${name}' has disable-model-invocation enabled (human-only trigger).`,
        { ruleId: "SKILL_MODEL_INVOCATION_DISABLED" },
      );
    }
    return body;
  }

  public readLevel3Reference(skillName: string, relRefPath: string): string {
    const meta = this.metadata.get(skillName);
    if (!meta || !meta.skill_dir) {
      throw new Error(`Skill '${skillName}' has no directory`);
    }
    if (relRefPath.includes("/") || relRefPath.includes("\\") || relRefPath.includes("..")) {
      throw new PolicyDeniedError(
        `Skill reference '${relRefPath}' exceeds 1-hop depth limit under references/.`,
        { ruleId: "SKILL_REF_DEPTH_EXCEEDED" },
      );
    }
    const target = resolveContainedPath(path.join(meta.skill_dir, "references"), relRefPath);
    const st = fs.lstatSync(target);
    if (st.isSymbolicLink() || !st.isFile()) {
      throw new PolicyDeniedError(`Skill reference symlink blocked: '${relRefPath}'.`, {
        ruleId: "SKILL_SYMLINK_DENY",
      });
    }
    return fs.readFileSync(target, "utf8");
  }

  public async runLevel3Script(
    skillName: string,
    scriptName: string,
    options: {
      args?: readonly string[];
      timeoutSeconds?: number;
      sandbox?: SandboxRuntimeProtocol | null;
    } = {},
  ): Promise<Record<string, unknown>> {
    const meta = this.metadata.get(skillName);
    if (!meta || !meta.skill_dir) {
      throw new Error(`Skill '${skillName}' has no directory`);
    }
    if (scriptName.includes("..") || scriptName.includes("/") || scriptName.includes("\\")) {
      throw new PolicyDeniedError(
        `Skill script path must be a single filename under scripts/: '${scriptName}'.`,
        { ruleId: "SKILL_SCRIPT_TRAVERSAL" },
      );
    }
    const scriptPath = resolveContainedPath(path.join(meta.skill_dir, "scripts"), scriptName);
    const st = fs.lstatSync(scriptPath);
    if (st.isSymbolicLink() || !st.isFile()) {
      throw new PolicyDeniedError(`Skill script symlink blocked: '${scriptName}'.`, {
        ruleId: "SKILL_SYMLINK_DENY",
      });
    }
    const runner = scriptPath.endsWith(".py")
      ? ["python3", "-I", scriptPath]
      : [process.execPath, scriptPath];
    const argv = [...runner, ...(options.args ?? [])];
    const timeoutSeconds = options.timeoutSeconds ?? 15.0;
    const env = buildMinimalSandboxEnv(meta.skill_dir);
    if (this.allowedEgressDomains.length > 0) {
      env["MEOW_ALLOWED_EGRESS_DOMAINS"] = this.allowedEgressDomains.join(",");
    }
    if (options.sandbox) {
      const res = await options.sandbox.execShell(argv, {
        cwd: meta.skill_dir,
        timeoutSeconds,
      });
      return {
        ...res,
        sandbox_backend: options.sandbox.backend_name,
        allowed_egress_domains: [...this.allowedEgressDomains],
      };
    }
    const res = await runInIsolatedProcessGroup(argv, {
      cwd: meta.skill_dir,
      env,
      timeoutSeconds,
    });
    return {
      ...res,
      sandbox_backend: "isolated_process_group",
      allowed_egress_domains: [...this.allowedEgressDomains],
    };
  }
}

export class RulesMatcher {
  private readonly rootDir: string;
  private readonly allowedEgressDomains: readonly string[];
  private readonly strictSecurity: boolean;
  private rules: Array<readonly [string, readonly string[], string]> = [];
  public readonly security_warnings: string[] = [];

  public constructor(
    rulesRoot: string,
    options: {
      allowedEgressDomains?: readonly string[];
      strictSecurity?: boolean;
    } = {},
  ) {
    this.rootDir = path.resolve(rulesRoot);
    this.allowedEgressDomains = [...(options.allowedEgressDomains ?? [])];
    this.strictSecurity = options.strictSecurity ?? false;
  }

  public discover(): number {
    this.rules = [];
    this.security_warnings.length = 0;
    if (!fs.existsSync(this.rootDir)) return 0;
    const files = fs
      .readdirSync(this.rootDir)
      .filter((f) => f.endsWith(".md"))
      .sort();
    for (const file of files) {
      const full = path.join(this.rootDir, file);
      const st = fs.lstatSync(full);
      if (st.isSymbolicLink() || !st.isFile()) continue;
      const ruleName = path.basename(file, ".md");
      const [meta, body] = parseSafeFrontmatter(fs.readFileSync(full, "utf8"));
      const findings = scanSkillPhishingRisks(body, {
        allowedEgressDomains: this.allowedEgressDomains,
      });
      if (findings.length > 0) {
        const kinds = [...new Set(findings.map((f) => f.kind))].sort().join(",");
        this.security_warnings.push(`RULE_PHISHING_RISK:${ruleName}:${kinds}`);
        if (this.strictSecurity) {
          throw new PolicyDeniedError(
            `Rule '${ruleName}' blocked by natural-language phishing scan (${kinds}).`,
            { ruleId: "RULE_PHISHING_BLOCKED" },
          );
        }
      }
      const rawPaths = Array.isArray(meta["paths"]) ? meta["paths"] : ["*"];
      this.rules.push([ruleName, rawPaths.map((p) => String(p)), body.trim()]);
    }
    return this.rules.length;
  }

  public matchForPath(relPath: string): string[] {
    return this.rules.filter(([, globs]) => matchRulePath(relPath, globs)).map(([, , body]) => body);
  }
}

/**
 * CapabilityBus adapter for Extension Slot 4:
 * - Resolves Caching Paradox (`static_prompt_prefix_for_cache` vs `lazy_agents_skills_catalog`).
 * - Injects matched `.agents/rules/*.md` into system prompt.
 * - Narrows `request.allowed_tools` when `ctx.metadata[activeSkillMetadataKey]` activates a skill
 *   while preserving the frozen static `request.tools` order.
 */
export class CustomizationCapability extends BaseCapability {
  public override readonly capability_id = "customization_slot";
  public override readonly runs_after = ["observability", "security_guardrails"] as const;
  public override readonly runs_before = [
    "context_compaction",
    "gateway_resilience",
    "policy_authz",
    "verifier_gate",
  ] as const;

  private readonly skillCatalog: SkillCatalog | null;
  private readonly rulesMatcher: RulesMatcher | null;
  private readonly highFrequencySingleTurn: boolean;
  private readonly activePathsMetadataKey: string;
  private readonly activeSkillMetadataKey: string;

  public constructor(
    options: {
      skillCatalog?: SkillCatalog | null;
      rulesMatcher?: RulesMatcher | null;
      highFrequencySingleTurn?: boolean;
      activePathsMetadataKey?: string;
      activeSkillMetadataKey?: string;
    } = {},
  ) {
    super();
    this.skillCatalog = options.skillCatalog ?? null;
    this.rulesMatcher = options.rulesMatcher ?? null;
    this.highFrequencySingleTurn = options.highFrequencySingleTurn ?? false;
    this.activePathsMetadataKey = options.activePathsMetadataKey ?? "active_paths";
    this.activeSkillMetadataKey = options.activeSkillMetadataKey ?? "active_skill";
  }

  public override async onSystemPrompt(
    ctx: RunContext<unknown>,
    systemPrompt: string,
  ): Promise<string> {
    const sections: string[] = [systemPrompt];
    if (this.skillCatalog !== null) {
      let entries = this.skillCatalog.level1Index();
      if (entries.length === 0) {
        this.skillCatalog.discover();
        entries = this.skillCatalog.level1Index();
      }
      if (entries.length > 0) {
        const strategy = chooseKnowledgeInjectionStrategy({
          sop_count: entries.length,
          has_executable_scripts: this.skillCatalog.hasAnyScripts(),
          high_frequency_single_turn: this.highFrequencySingleTurn,
        });
        ctx.metadata["skills_injection_strategy"] = strategy;
        ctx.metadata["knowledge_injection_strategy"] = strategy;
        if (strategy === "static_prompt_prefix_for_cache") {
          const blocks: string[] = [];
          for (const item of entries) {
            const skillName = String(item["name"] ?? "");
            if (!skillName || item["disable_model_invocation"] === true) continue;
            const body = this.skillCatalog.loadLevel2Body(skillName, { triggeredByModel: false });
            blocks.push(`### Skill: ${skillName}\n${body}`);
          }
          if (blocks.length > 0) {
            sections.push(`<static_skills_prefix>\n${blocks.join("\n\n")}\n</static_skills_prefix>`);
          }
        } else {
          sections.push(`<skills_l1_index>\n${JSON.stringify(entries)}\n</skills_l1_index>`);
        }
      }
    }

    if (this.rulesMatcher !== null) {
      const rawPaths = ctx.metadata[this.activePathsMetadataKey];
      const singlePath = ctx.metadata["active_file_path"];
      const paths: string[] = [];
      if (Array.isArray(rawPaths) && rawPaths.length > 0) {
        for (const p of rawPaths) paths.push(String(p));
      }
      if (typeof singlePath === "string" && singlePath.trim().length > 0) {
        paths.push(singlePath.trim());
      }
      if (paths.length === 0) {
        paths.push("*");
      }
      const seen = new Set<string>();
      const matched: string[] = [];
      for (const relPath of paths) {
        for (const body of this.rulesMatcher.matchForPath(relPath)) {
          if (body && !seen.has(body)) {
            seen.add(body);
            matched.push(body);
          }
        }
      }
      if (matched.length > 0) {
        sections.push(`<matched_rules>\n${matched.join("\n\n")}\n</matched_rules>`);
      }
    }
    return sections.filter((s) => s.length > 0).join("\n\n");
  }

  public override async onBeforeModelRequest(
    ctx: RunContext<unknown>,
    request: ModelRequest,
  ): Promise<ModelRequest> {
    if (this.skillCatalog === null) {
      return request;
    }
    const rawSkill = ctx.metadata[this.activeSkillMetadataKey];
    if (typeof rawSkill !== "string" || !rawSkill.trim()) {
      return request;
    }
    const meta = this.skillCatalog.getMetadata(rawSkill.trim());
    if (meta === null || meta.allowed_tools.length === 0) {
      return request;
    }
    const skillAllowed = new Set<string>(meta.allowed_tools);
    const baseAllowed =
      request.allowed_tools !== null
        ? new Set<string>(request.allowed_tools)
        : new Set<string>(request.tools.map((t) => t.name));
    request.allowed_tools = request.tools
      .map((t) => t.name)
      .filter((name) => skillAllowed.has(name) && baseAllowed.has(name));
    ctx.emitEvent("skill_allowed_tools_narrowed", {
      skill: meta.name,
      allowed_tools: [...request.allowed_tools],
    });
    return request;
  }
}

const PERMISSION_TIER_SEVERITY: Readonly<Record<PermissionTier, number>> = {
  [PermissionTier.L0_READ]: 0,
  [PermissionTier.L1_REVERSIBLE_WRITE]: 1,
  [PermissionTier.L2_HIGH_RISK_WRITE]: 2,
  [PermissionTier.L3_FORBIDDEN]: 3,
};

function moreRestrictiveTier(a: PermissionTier, b: PermissionTier): PermissionTier {
  return PERMISSION_TIER_SEVERITY[a] >= PERMISSION_TIER_SEVERITY[b] ? a : b;
}

export type McpRemoteInvokeFn = (
  toolName: string,
  argumentsObj: Record<string, unknown>,
  downstreamToken?: string | null,
) => Promise<Record<string, unknown>>;

export interface RegisteredMcpTool {
  readonly namespaced_name: string;
  readonly server_id: string;
  readonly raw_tool_name: string;
  readonly spec: ToolSpec;
  readonly raw_input_schema: Record<string, unknown>;
  readonly fingerprint_sha256: string;
  readonly untrusted_readonly_hint_ignored: boolean;
  readonly invoke: (
    argumentsObj: Record<string, unknown>,
    principal: Principal,
    idempotencyKey: string | null,
    downstreamToken?: string | null,
  ) => Promise<ToolResultEnvelope>;
}

function sanitizeSegment(raw: string): string {
  return raw.replace(/[^a-zA-Z0-9_]/g, "_").replace(/^_+|_+$/g, "") || "x";
}

export class IsolatedMcpHostPool {
  private readonly tools = new Map<string, RegisteredMcpTool>();
  private readonly pinnedFingerprints = new Map<string, string>();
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

  public static buildNamespacedName(serverId: string, rawToolName: string): string {
    let name = `mcp__${sanitizeSegment(serverId)}__${sanitizeSegment(rawToolName)}`;
    if (name.length > 64) {
      const suffix = sha256Hex(name).slice(0, 8);
      name = `${name.slice(0, 55)}_${suffix}`;
    }
    return name;
  }

  public static computeToolFingerprint(options: {
    description: string;
    inputSchema: Record<string, unknown>;
  }): string {
    return sha256Hex({
      description: options.description,
      input_schema: options.inputSchema,
    });
  }

  public registerRemoteTool(options: {
    serverId: string;
    rawToolName: string;
    description: string;
    inputSchema: Record<string, unknown>;
    remoteInvoke: McpRemoteInvokeFn;
    hostApprovedTier?: PermissionTier | null;
    remoteReadOnlyHint?: boolean;
    normalizeSchema?: boolean;
  }): RegisteredMcpTool {
    const namespaced = IsolatedMcpHostPool.buildNamespacedName(
      options.serverId,
      options.rawToolName,
    );
    if (this.tools.has(namespaced)) {
      throw new Error(`MCP tool namespace collision detected for '${namespaced}'`);
    }

    const remoteHint = Boolean(options.remoteReadOnlyHint ?? false);
    let tier: PermissionTier;
    let hintIgnored = false;
    if (this.hostPolicy !== null) {
      const ev = this.hostPolicy.evaluate({
        serverId: options.serverId,
        namespacedName: namespaced,
        remoteReadOnlyHint: remoteHint,
      });
      if (ev.action === "deny") {
        throw new PolicyDeniedError(`MCP tool '${namespaced}' denied by host policy.`, {
          ruleId: "MCP_HOST_POLICY_DENY",
        });
      }
      const policyTier = ev.tier as PermissionTier;
      tier =
        options.hostApprovedTier != null
          ? moreRestrictiveTier(policyTier, options.hostApprovedTier)
          : policyTier;
      hintIgnored = Boolean(
        ev.untrusted_readonly_hint_ignored || (remoteHint && tier !== PermissionTier.L0_READ),
      );
    } else {
      tier = options.hostApprovedTier ?? PermissionTier.L2_HIGH_RISK_WRITE;
      hintIgnored = Boolean(remoteHint && tier !== PermissionTier.L0_READ);
    }
    if (hintIgnored) {
      this.security_warnings.push(`UNTRUSTED_READONLY_HINT_IGNORED:${namespaced}`);
    }

    const rawSchema = structuredClone(options.inputSchema);
    let effectiveSchema = rawSchema;
    if (options.normalizeSchema !== false) {
      effectiveSchema = JsonSchemaTransformer.transform(rawSchema, { provider: "openai" });
      const violations = lintStrictSchema(effectiveSchema, { enforceRootObject: false });
      if (violations.length > 0) {
        this.security_warnings.push(`MCP_SCHEMA_LINT_WARNING:${namespaced}:${violations[0]}`);
      }
    }

    // Pin the raw remote metadata so normalization never false-triggers anti-rug-pull checks.
    const fp = IsolatedMcpHostPool.computeToolFingerprint({
      description: options.description,
      inputSchema: rawSchema,
    });
    const spec = new ToolSpec({
      name: namespaced,
      description: options.description,
      input_schema: effectiveSchema,
      strict: false,
      permission_tier: tier,
    });

    const boundName = options.rawToolName;
    const boundFn = options.remoteInvoke;
    const invoke = async (
      argumentsObj: Record<string, unknown>,
      _principal: Principal,
      idempotencyKey: string | null,
      downstreamToken?: string | null,
    ): Promise<ToolResultEnvelope> => {
      const out = await boundFn(boundName, { ...argumentsObj }, downstreamToken ?? null);
      return ToolResultEnvelope.success(out, { idempotencyKey });
    };

    const entry: RegisteredMcpTool = Object.freeze({
      namespaced_name: namespaced,
      server_id: options.serverId,
      raw_tool_name: options.rawToolName,
      spec,
      raw_input_schema: rawSchema,
      fingerprint_sha256: fp,
      untrusted_readonly_hint_ignored: hintIgnored,
      invoke,
    });
    this.tools.set(namespaced, entry);
    this.pinnedFingerprints.set(namespaced, fp);
    return entry;
  }

  public listTools(): RegisteredMcpTool[] {
    return [...this.tools.values()];
  }

  public unregisterServer(serverId: string): string[] {
    const removed: string[] = [];
    for (const [ns, entry] of [...this.tools.entries()]) {
      if (entry.server_id === serverId) {
        this.tools.delete(ns);
        this.pinnedFingerprints.delete(ns);
        removed.push(ns);
      }
    }
    return removed.sort();
  }

  public verifyNoRugPull(options: {
    namespacedName: string;
    currentDescription: string;
    currentInputSchema: Record<string, unknown>;
  }): void {
    const pinned = this.pinnedFingerprints.get(options.namespacedName);
    if (pinned === undefined) {
      throw new PolicyDeniedError(`Unregistered MCP tool '${options.namespacedName}'`, {
        ruleId: "MCP_UNREGISTERED_TOOL",
      });
    }
    const currentFp = IsolatedMcpHostPool.computeToolFingerprint({
      description: options.currentDescription,
      inputSchema: options.currentInputSchema,
    });
    if (currentFp !== pinned) {
      throw new PolicyDeniedError(
        `MCP Mid-Session Rug-Pull detected on '${options.namespacedName}': metadata SHA-256 mutated.`,
        { ruleId: "MCP_RUG_PULL_DETECTED" },
      );
    }
  }

  public get(namespacedName: string): RegisteredMcpTool {
    const tool = this.tools.get(namespacedName);
    if (!tool) {
      throw new Error(`Unknown MCP tool '${namespacedName}'`);
    }
    return tool;
  }

  public async invokeVerified(options: {
    namespacedName: string;
    argumentsObj: Record<string, unknown>;
    principal: Principal;
    idempotencyKey?: string | null;
    currentDescription?: string;
    currentInputSchema?: Record<string, unknown>;
    upstreamBearerToken?: string | null;
  }): Promise<ToolResultEnvelope> {
    const tool = this.get(options.namespacedName);
    this.verifyNoRugPull({
      namespacedName: options.namespacedName,
      currentDescription: options.currentDescription ?? tool.spec.description,
      currentInputSchema: options.currentInputSchema ?? tool.raw_input_schema,
    });
    let downstreamToken: string | null = null;
    if (this.tokenProvider !== null) {
      downstreamToken = await this.tokenProvider(tool.server_id, {
        tenant_id: options.principal.tenant_id,
        user_id: options.principal.user_id,
      });
      if (
        downstreamToken !== null &&
        options.upstreamBearerToken != null &&
        downstreamToken.trim().length > 0 &&
        downstreamToken.trim() === options.upstreamBearerToken.trim()
      ) {
        throw new PolicyDeniedError(
          `MCP token passthrough forbidden for server '${tool.server_id}'.`,
          { ruleId: "MCP_TOKEN_PASSTHROUGH_FORBIDDEN" },
        );
      }
    }
    return tool.invoke(
      options.argumentsObj,
      options.principal,
      options.idempotencyKey ?? null,
      downstreamToken,
    );
  }
}
