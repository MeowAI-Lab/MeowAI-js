/**
 * M7 Shared Foundation: Progressive SKILL.md Parser (Anti-YAML-Alias-Bomb + L1/L2/L3),
 * Standard ToolResultEnvelope & IsolatedMcpHostPool (64-char namespace + ToolRugPullGuard).
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { runInIsolatedProcessGroup } from "./sandbox-protocol.js";
import { ToolRugPullGuard, resolveContainedPath } from "./security.js";

export class SkillParseError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "SkillParseError";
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
}

const YAML_ALIAS_RE = /(?:^|\s)[&*][A-Za-z0-9_-]+/m;

function parseSimpleFrontmatter(rawYaml: string): Record<string, unknown> {
  if (YAML_ALIAS_RE.test(rawYaml)) {
    throw new SkillParseError("YAML anchors/aliases are forbidden in SKILL.md frontmatter (Anti-Alias-Bomb).");
  }
  const meta: Record<string, unknown> = {};
  for (const rawLine of rawYaml.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const colon = line.indexOf(":");
    if (colon <= 0) continue;
    const key = line.slice(0, colon).trim();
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
  options: { fallbackName?: string; skillDir?: string | null } = {},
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
  const toList = (v: unknown): string[] => {
    if (Array.isArray(v)) return v.map((x) => String(x).trim()).filter(Boolean);
    if (typeof v === "string" && v.trim()) {
      return v.split(",").map((x) => x.trim()).filter(Boolean);
    }
    return [];
  };
  return {
    name,
    description,
    body,
    has_anti_hijack_bounds:
      description.includes("USE FOR:") && description.includes("DO NOT USE FOR:"),
    allowed_tools: toList(meta["allowed-tools"] ?? meta["allowed_tools"]),
    include_tools: toList(meta["include_tools"]),
    model: typeof meta["model"] === "string" && meta["model"].trim() ? meta["model"].trim() : null,
    context_fork: String(meta["context"] ?? "").trim().toLowerCase() === "fork",
    disable_model_invocation: Boolean(meta["disable-model-invocation"] ?? false),
    hooks_once: Boolean(meta["hooks-once"] ?? meta["hooks_once"] ?? false),
    skill_dir: options.skillDir ?? null,
  };
}

export class CoreSkillCatalog {
  public readonly skillsRoot: string;
  private readonly skills = new Map<string, SkillDocument>();

  public constructor(skillsRoot: string) {
    this.skillsRoot = path.resolve(skillsRoot);
  }

  public discover(): SkillDocument[] {
    this.skills.clear();
    if (!fs.existsSync(this.skillsRoot)) return [];
    for (const entry of fs.readdirSync(this.skillsRoot, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      if (!entry.isDirectory() || entry.isSymbolicLink()) continue;
      const dir = path.join(this.skillsRoot, entry.name);
      const mdPath = path.join(dir, "SKILL.md");
      if (!fs.existsSync(mdPath)) continue;
      const st = fs.lstatSync(mdPath);
      if (st.isSymbolicLink()) continue;
      const doc = parseSkillMarkdown(fs.readFileSync(mdPath, "utf8"), {
        fallbackName: entry.name,
        skillDir: dir,
      });
      this.skills.set(doc.name, doc);
    }
    return [...this.skills.values()];
  }

  public level1Index(): Array<Record<string, unknown>> {
    return [...this.skills.values()].map((s) => ({
      name: s.name,
      description: s.description.slice(0, 200),
      anti_hijack_ok: s.has_anti_hijack_bounds,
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
    const runner = scriptPath.endsWith(".py") ? ["python3", "-I", scriptPath] : [process.execPath, scriptPath];
    const res = await runInIsolatedProcessGroup([...runner, ...(options.args ?? [])], {
      cwd: doc.skill_dir,
      timeoutSeconds: options.timeoutSeconds ?? 15.0,
    });
    return { ...res };
  }
}

export interface CoreRegisteredMcpTool {
  readonly namespaced_name: string;
  readonly server_id: string;
  readonly raw_tool_name: string;
  readonly description: string;
  readonly input_schema: Record<string, unknown>;
  readonly default_tier: string;
}

export class CoreIsolatedMcpHostPool {
  private readonly tools = new Map<string, CoreRegisteredMcpTool>();
  private readonly rugGuard = new ToolRugPullGuard();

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
  }): CoreRegisteredMcpTool {
    const ns = CoreIsolatedMcpHostPool.namespace(params.serverId, params.rawToolName);
    if (this.tools.has(ns)) {
      throw new Error(`MCP_NAMESPACE_COLLISION:${ns}`);
    }
    this.rugGuard.pinOrVerify(ns, { description: params.description, input_schema: params.inputSchema });
    const entry: CoreRegisteredMcpTool = {
      namespaced_name: ns,
      server_id: params.serverId,
      raw_tool_name: params.rawToolName,
      description: params.description,
      input_schema: { ...params.inputSchema },
      default_tier: params.approvedTier ?? "L2_HIGH_RISK_WRITE",
    };
    this.tools.set(ns, entry);
    return entry;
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
}
