/**
 * Extension Slot 4: Skills L1-L3 Progressive Disclosure & Isolated MCP Host Pool (Anti-Rug-Pull).
 */

import fs from "node:fs";
import path from "node:path";

import YAML from "yaml";

import { PolicyDeniedError, ToolResultEnvelope } from "../../domain/errors.js";
import { PermissionTier, type Principal } from "../../domain/models.js";
import { sha256Hex } from "../../domain/ports.js";
import { ToolSpec } from "../../domain/protocols.js";

function containsYamlAnchorOrAlias(node: unknown): boolean {
  if (node === null || node === undefined || typeof node !== "object") return false;
  if (YAML.isAlias(node)) return true;
  if ("anchor" in node && typeof (node as { anchor?: unknown }).anchor === "string" && (node as { anchor: string }).anchor.length > 0) {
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
}

export class SkillCatalog {
  private readonly root: string;
  private readonly metadata = new Map<string, SkillMetadata>();
  private readonly bodies = new Map<string, string>();

  public constructor(skillsRoot: string) {
    this.root = path.resolve(skillsRoot);
  }

  public discover(): SkillMetadata[] {
    this.metadata.clear();
    this.bodies.clear();
    if (!fs.existsSync(this.root)) {
      return [];
    }
    const entries = fs
      .readdirSync(this.root, { withFileTypes: true })
      .filter((d) => d.isDirectory())
      .map((d) => d.name)
      .sort();

    for (const dirName of entries) {
      const skillMd = path.join(this.root, dirName, "SKILL.md");
      if (!fs.existsSync(skillMd)) continue;
      const raw = fs.readFileSync(skillMd, "utf8");
      const [meta, body] = parseSafeFrontmatter(raw);
      const name = String(meta["name"] || dirName);
      const desc = String(meta["description"] ?? "").trim();
      const hasBounds = desc.includes("USE FOR:") && desc.includes("DO NOT USE FOR:");
      this.metadata.set(
        name,
        Object.freeze({
          name,
          description: desc,
          skill_path: skillMd,
          has_anti_hijack_bounds: hasBounds,
        }),
      );
      this.bodies.set(name, body.trim());
    }
    return [...this.metadata.values()];
  }

  public level1Index(): Array<Record<string, unknown>> {
    return [...this.metadata.values()].map((m) => ({
      name: m.name,
      description: m.description.slice(0, 200),
      has_anti_hijack_bounds: m.has_anti_hijack_bounds,
    }));
  }

  public loadLevel2Body(name: string): string {
    const body = this.bodies.get(name);
    if (body === undefined) {
      throw new Error(`Skill '${name}' not found`);
    }
    return body;
  }
}

export type McpRemoteInvokeFn = (
  toolName: string,
  argumentsObj: Record<string, unknown>,
) => Promise<Record<string, unknown>>;

export interface RegisteredMcpTool {
  readonly namespaced_name: string;
  readonly server_id: string;
  readonly raw_tool_name: string;
  readonly spec: ToolSpec;
  readonly fingerprint_sha256: string;
  readonly invoke: (
    argumentsObj: Record<string, unknown>,
    principal: Principal,
    idempotencyKey: string | null,
  ) => Promise<ToolResultEnvelope>;
}

function sanitizeSegment(raw: string): string {
  return raw.replace(/[^a-zA-Z0-9_]/g, "_").replace(/^_+|_+$/g, "") || "x";
}

export class IsolatedMcpHostPool {
  private readonly tools = new Map<string, RegisteredMcpTool>();
  private readonly pinnedFingerprints = new Map<string, string>();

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
  }): RegisteredMcpTool {
    const namespaced = IsolatedMcpHostPool.buildNamespacedName(
      options.serverId,
      options.rawToolName,
    );
    if (this.tools.has(namespaced)) {
      throw new Error(`MCP tool namespace collision detected for '${namespaced}'`);
    }

    const fp = IsolatedMcpHostPool.computeToolFingerprint({
      description: options.description,
      inputSchema: options.inputSchema,
    });
    const tier = options.hostApprovedTier ?? PermissionTier.L2_HIGH_RISK_WRITE;
    const spec = new ToolSpec({
      name: namespaced,
      description: options.description,
      input_schema: options.inputSchema,
      strict: false,
      permission_tier: tier,
    });

    const boundName = options.rawToolName;
    const boundFn = options.remoteInvoke;
    const invoke = async (
      argumentsObj: Record<string, unknown>,
      _principal: Principal,
      idempotencyKey: string | null,
    ): Promise<ToolResultEnvelope> => {
      const out = await boundFn(boundName, { ...argumentsObj });
      return ToolResultEnvelope.success(out, { idempotencyKey });
    };

    const entry: RegisteredMcpTool = Object.freeze({
      namespaced_name: namespaced,
      server_id: options.serverId,
      raw_tool_name: options.rawToolName,
      spec,
      fingerprint_sha256: fp,
      invoke,
    });
    this.tools.set(namespaced, entry);
    this.pinnedFingerprints.set(namespaced, fp);
    return entry;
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
}
