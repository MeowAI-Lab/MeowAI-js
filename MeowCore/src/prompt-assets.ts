/**
 * Zero-Framework Independent Versioning for Plain-Text Prompts, JSON Schemas & State Contracts.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { sha256JcsHex } from "./crypto.js";
import { lintStrictSchema } from "./tool-validation.js";

function sha256Text(text: string): string {
  return crypto.createHash("sha256").update(text, "utf8").digest("hex");
}

function parseOptionalFrontmatter(rawText: string): readonly [Record<string, string>, string] {
  const lines = rawText.split(/\r?\n/);
  if (lines.length < 3 || lines[0]?.trim() !== "---") {
    return [{}, rawText];
  }
  const meta: Record<string, string> = {};
  let endIdx: number | null = null;
  for (let i = 1; i < lines.length; i += 1) {
    if (lines[i]?.trim() === "---") {
      endIdx = i;
      break;
    }
    const line = lines[i] ?? "";
    const colonIdx = line.indexOf(":");
    if (colonIdx !== -1) {
      const k = line.slice(0, colonIdx).trim().toLowerCase();
      const v = line.slice(colonIdx + 1).trim().replace(/^["']|["']$/g, "");
      meta[k] = v;
    }
  }
  if (endIdx === null) {
    return [{}, rawText];
  }
  const body = lines.slice(endIdx + 1).join("\n").replace(/^\n+/, "");
  return [meta, body];
}

export interface PromptAsset {
  readonly asset_id: string;
  readonly version: string;
  readonly content: string;
  readonly sha256: string;
  readonly source_path: string | null;
  readonly metadata: Readonly<Record<string, string>>;
}

export function createPromptAsset(input: {
  assetId: string;
  content: string;
  version?: string;
  sourcePath?: string | null;
  metadata?: Record<string, string>;
}): PromptAsset {
  const assetId = input.assetId.trim();
  const version = (input.version ?? "1.0.0").trim();
  if (!assetId) throw new Error("PROMPT_ASSET_ID_EMPTY");
  if (!version) throw new Error("PROMPT_ASSET_VERSION_EMPTY");
  return Object.freeze({
    asset_id: assetId,
    version,
    content: input.content,
    sha256: sha256Text(`${assetId}@${version}\n${input.content}`),
    source_path: input.sourcePath ?? null,
    metadata: Object.freeze({ ...(input.metadata ?? {}) }),
  });
}

export interface SchemaAsset {
  readonly schema_id: string;
  readonly version: string;
  readonly schema: Record<string, unknown>;
  readonly sha256: string;
  readonly strict_lint_passed: boolean;
  readonly source_path: string | null;
}

export function createSchemaAsset(input: {
  schemaId: string;
  schema: Record<string, unknown>;
  version?: string;
  strict?: boolean;
  sourcePath?: string | null;
}): SchemaAsset {
  const schemaId = input.schemaId.trim();
  const version = (input.version ?? "1.0.0").trim();
  if (!schemaId) throw new Error("SCHEMA_ASSET_ID_EMPTY");
  if (!version) throw new Error("SCHEMA_ASSET_VERSION_EMPTY");
  const errs = lintStrictSchema(input.schema);
  if ((input.strict ?? true) && errs.length > 0) {
    throw new Error(`STRICT_SCHEMA_ASSET_INVALID:${schemaId}: ${errs.join("; ")}`);
  }
  return Object.freeze({
    schema_id: schemaId,
    version,
    schema: structuredClone(input.schema),
    sha256: sha256JcsHex({ schema_id: schemaId, version, schema: input.schema }),
    strict_lint_passed: errs.length === 0,
    source_path: input.sourcePath ?? null,
  });
}

export interface StateContractAsset {
  readonly state_id: string;
  readonly version: string;
  readonly fields: Readonly<Record<string, string>>;
  readonly sha256: string;
}

export function createStateContractAsset(input: {
  stateId: string;
  fields: Record<string, string>;
  version?: string;
}): StateContractAsset {
  const stateId = input.stateId.trim();
  const version = (input.version ?? "1.0.0").trim();
  if (!stateId) throw new Error("STATE_CONTRACT_ID_EMPTY");
  const normFields: Record<string, string> = {};
  for (const [k, v] of Object.entries(input.fields)) {
    normFields[k] = String(v);
  }
  return Object.freeze({
    state_id: stateId,
    version,
    fields: Object.freeze(normFields),
    sha256: sha256JcsHex({ state_id: stateId, version, fields: normFields }),
  });
}

function collectFilesSorted(root: string): string[] {
  const out: string[] = [];
  const walk = (dir: string): void => {
    const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    for (const ent of entries) {
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        walk(full);
      } else if (ent.isFile()) {
        out.push(full);
      }
    }
  };
  walk(root);
  return out;
}

export class VersionedPromptRegistry {
  private readonly prompts = new Map<string, PromptAsset>();
  private readonly schemas = new Map<string, SchemaAsset>();
  private readonly states = new Map<string, StateContractAsset>();

  public registerPrompt(asset: PromptAsset): PromptAsset {
    this.prompts.set(asset.asset_id, asset);
    return asset;
  }

  public registerSchema(asset: SchemaAsset): SchemaAsset {
    this.schemas.set(asset.schema_id, asset);
    return asset;
  }

  public registerState(asset: StateContractAsset): StateContractAsset {
    this.states.set(asset.state_id, asset);
    return asset;
  }

  public getPrompt(assetId: string): PromptAsset {
    const p = this.prompts.get(assetId);
    if (!p) throw new Error(`Prompt asset '${assetId}' not registered`);
    return p;
  }

  public getSchema(schemaId: string): SchemaAsset {
    const s = this.schemas.get(schemaId);
    if (!s) throw new Error(`Schema asset '${schemaId}' not registered`);
    return s;
  }

  public getState(stateId: string): StateContractAsset {
    const st = this.states.get(stateId);
    if (!st) throw new Error(`State contract '${stateId}' not registered`);
    return st;
  }

  public loadDirectory(
    directory: string,
    options: { strictSchemas?: boolean } = {},
  ): { prompts: number; schemas: number } {
    const root = path.resolve(directory);
    if (!fs.existsSync(root) || !fs.statSync(root).isDirectory()) {
      return { prompts: 0, schemas: 0 };
    }
    let promptCount = 0;
    let schemaCount = 0;
    for (const fp of collectFilesSorted(root)) {
      const rel = path.relative(root, fp).split(path.sep).join("/");
      const ext = path.extname(fp).toLowerCase();
      const stem = path.basename(fp, ext);
      if (ext === ".md" || ext === ".txt") {
        const [meta, body] = parseOptionalFrontmatter(fs.readFileSync(fp, "utf8"));
        const aid = meta["id"] || stem;
        const ver = meta["version"] || "1.0.0";
        this.registerPrompt(
          createPromptAsset({
            assetId: aid,
            content: body,
            version: ver,
            sourcePath: rel,
            metadata: meta,
          }),
        );
        promptCount += 1;
      } else if (ext === ".json") {
        const raw = JSON.parse(fs.readFileSync(fp, "utf8")) as unknown;
        if (!raw || typeof raw !== "object" || Array.isArray(raw)) continue;
        const obj = raw as Record<string, unknown>;
        const sid = String(obj["$id"] ?? obj["schema_id"] ?? stem);
        const ver = String(obj["version"] ?? "1.0.0");
        const rawSchema = obj["schema"];
        const schemaBody: Record<string, unknown> =
          rawSchema && typeof rawSchema === "object" && !Array.isArray(rawSchema)
            ? { ...(rawSchema as Record<string, unknown>) }
            : { ...obj };
        delete schemaBody["version"];
        delete schemaBody["schema_id"];
        delete schemaBody["$id"];
        this.registerSchema(
          createSchemaAsset({
            schemaId: sid,
            schema: schemaBody,
            version: ver,
            strict: options.strictSchemas ?? true,
            sourcePath: rel,
          }),
        );
        schemaCount += 1;
      }
    }
    return { prompts: promptCount, schemas: schemaCount };
  }

  public promptBundleSha256(): string {
    const items = [...this.prompts.values()]
      .sort((a, b) => a.asset_id.localeCompare(b.asset_id))
      .map((p) => ({ id: p.asset_id, version: p.version, sha256: p.sha256 }));
    return sha256JcsHex(items);
  }

  public schemaBundleSha256(): string {
    const items = {
      schemas: [...this.schemas.values()]
        .sort((a, b) => a.schema_id.localeCompare(b.schema_id))
        .map((s) => ({ id: s.schema_id, version: s.version, sha256: s.sha256 })),
      states: [...this.states.values()]
        .sort((a, b) => a.state_id.localeCompare(b.state_id))
        .map((st) => ({ id: st.state_id, version: st.version, sha256: st.sha256 })),
    };
    return sha256JcsHex(items);
  }

  public manifest(): Record<string, unknown> {
    const promptsOut: Record<string, unknown> = {};
    for (const [k, v] of [...this.prompts.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
      promptsOut[k] = { version: v.version, sha256: v.sha256, source_path: v.source_path };
    }
    const schemasOut: Record<string, unknown> = {};
    for (const [k, v] of [...this.schemas.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
      schemasOut[k] = {
        version: v.version,
        sha256: v.sha256,
        strict_lint_passed: v.strict_lint_passed,
      };
    }
    const statesOut: Record<string, unknown> = {};
    for (const [k, v] of [...this.states.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
      statesOut[k] = { version: v.version, sha256: v.sha256 };
    }
    return {
      prompt_bundle_sha256: this.promptBundleSha256(),
      schema_bundle_sha256: this.schemaBundleSha256(),
      prompts: promptsOut,
      schemas: schemasOut,
      states: statesOut,
    };
  }
}
