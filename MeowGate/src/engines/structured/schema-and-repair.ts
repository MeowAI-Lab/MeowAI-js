/**
 * Engine 2A: Cross-provider Strict JSON Schema transformer, safe state-machine repair, bounded retry & JSONL.
 */

import type { ZodType } from "zod";

import {
  LengthTruncatedError,
  ModelRefusalError,
  SchemaValidationError,
} from "../../domain/errors.js";
import {
  ProviderName,
  type RawModelResponse,
  ServiceTier,
  StopReason,
} from "../../domain/models.js";
import type { ModelGatewayProtocol } from "../../domain/protocols.js";

export type StructuredMode = "native_strict" | "forced_tool" | "no_think" | "prompted_repair";

const THINK_BLOCK_RE = /<think>[\s\S]*?(?:<\/think>|$)/gi;
const CODE_FENCE_RE = /```(?:json)?\s*([\s\S]*?)\s*```/i;
const INVALID_LATEX_ESC_RE = /(?<!\\)\\(?!["\\/bfnrtu])/g;

function stripTrailingCommasOutsideStrings(raw: string): string {
  const out: string[] = [];
  let inStr = false;
  let escaped = false;
  const n = raw.length;
  for (let i = 0; i < n; i += 1) {
    const ch = raw[i]!;
    if (inStr) {
      out.push(ch);
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inStr = false;
      }
      continue;
    }
    if (ch === '"') {
      inStr = true;
      out.push(ch);
      continue;
    }
    if (ch === ",") {
      let j = i + 1;
      while (j < n && (raw[j] === " " || raw[j] === "\t" || raw[j] === "\r" || raw[j] === "\n")) {
        j += 1;
      }
      if (j < n && (raw[j] === "}" || raw[j] === "]")) {
        continue;
      }
    }
    out.push(ch);
  }
  return out.join("");
}

function deepClone<T>(obj: T): T {
  return structuredClone(obj);
}

export function toolFreeSettings(
  providerOptions?: Record<string, unknown> | null,
): Record<string, unknown> {
  const cleaned: Record<string, unknown> = deepClone(providerOptions ?? {});
  for (const key of ["tools", "tool_choice", "mcp_servers", "functions", "function_call"]) {
    delete cleaned[key];
  }
  for (const nestedKey of ["model_kwargs", "extra_body"]) {
    const nested = cleaned[nestedKey];
    if (nested && typeof nested === "object" && !Array.isArray(nested)) {
      const rec = nested as Record<string, unknown>;
      for (const key of ["tools", "tool_choice", "mcp_servers", "functions", "function_call"]) {
        delete rec[key];
      }
    }
  }
  return cleaned;
}

export function lintStrictSchema(
  schema: Record<string, unknown>,
  options: { path?: string; depth?: number; maxDepth?: number } = {},
): string[] {
  const pathStr = options.path ?? "root";
  const depth = options.depth ?? 0;
  const maxDepth = options.maxDepth ?? 5;
  const issues: string[] = [];

  if (depth > maxDepth) {
    issues.push(`${pathStr}: nesting depth ${depth} exceeds strict max_depth=${maxDepth}`);
    return issues;
  }

  if (schema["type"] === "object") {
    if (schema["additionalProperties"] !== false) {
      issues.push(`${pathStr}: must explicitly declare additionalProperties: false`);
    }
    const props = schema["properties"];
    if (props && typeof props === "object" && !Array.isArray(props)) {
      const propRec = props as Record<string, unknown>;
      const reqArr = Array.isArray(schema["required"]) ? (schema["required"] as string[]) : [];
      const req = new Set(reqArr);
      const missing = Object.keys(propRec)
        .filter((k) => !req.has(k))
        .sort();
      if (missing.length > 0) {
        issues.push(
          `${pathStr}: Strict mode requires all properties in required; missing ${JSON.stringify(missing)}`,
        );
      }
      for (const [key, sub] of Object.entries(propRec)) {
        if (sub && typeof sub === "object" && !Array.isArray(sub)) {
          issues.push(
            ...lintStrictSchema(sub as Record<string, unknown>, {
              path: `${pathStr}.${key}`,
              depth: depth + 1,
              maxDepth,
            }),
          );
        }
      }
    }
  }

  const items = schema["items"];
  if (schema["type"] === "array" && items && typeof items === "object" && !Array.isArray(items)) {
    issues.push(
      ...lintStrictSchema(items as Record<string, unknown>, {
        path: `${pathStr}[]`,
        depth: depth + 1,
        maxDepth,
      }),
    );
  }

  for (const comb of ["anyOf", "oneOf", "allOf"]) {
    const branches = schema[comb];
    if (Array.isArray(branches)) {
      for (let idx = 0; idx < branches.length; idx += 1) {
        const branch = branches[idx];
        if (branch && typeof branch === "object" && !Array.isArray(branch)) {
          issues.push(
            ...lintStrictSchema(branch as Record<string, unknown>, {
              path: `${pathStr}.${comb}[${idx}]`,
              depth: depth + 1,
              maxDepth,
            }),
          );
        }
      }
    }
  }

  return issues;
}

export function validateFieldOrdering(
  schema: Record<string, unknown>,
  options: {
    evidenceFields?: readonly string[];
    verdictFields?: readonly string[];
  } = {},
): string[] {
  const evidenceFields = options.evidenceFields ?? [
    "evidence",
    "verbatim_evidence",
    "reason",
    "thought",
  ];
  const verdictFields = options.verdictFields ?? [
    "verdict",
    "label",
    "decision",
    "passed",
    "score",
    "action",
  ];
  const props = schema["properties"];
  if (!props || typeof props !== "object" || Array.isArray(props)) {
    return [];
  }
  const order = Object.keys(props as Record<string, unknown>);
  const evIndices = evidenceFields.map((f) => order.indexOf(f)).filter((i) => i >= 0);
  const vdIndices = verdictFields.map((f) => order.indexOf(f)).filter((i) => i >= 0);
  if (evIndices.length === 0 || vdIndices.length === 0) {
    return [];
  }
  if (Math.max(...evIndices) > Math.min(...vdIndices)) {
    return [
      `Causal field-order violation: evidence/reason fields must precede verdict fields; got order=${JSON.stringify(order)}`,
    ];
  }
  return [];
}

export class JsonSchemaTransformer {
  private readonly maxNodes: number;
  private readonly maxDepth: number;

  public constructor(options: { maxNodes?: number; maxDepth?: number } = {}) {
    this.maxNodes = options.maxNodes ?? 256;
    this.maxDepth = options.maxDepth ?? 5;
  }

  public transform(
    schema: Record<string, unknown>,
    options: { provider: ProviderName },
  ): Record<string, unknown> {
    const rawDefs = schema["$defs"];
    const defs =
      rawDefs && typeof rawDefs === "object" && !Array.isArray(rawDefs)
        ? deepClone(rawDefs as Record<string, unknown>)
        : {};
    const counter = { count: 0 };
    const transformed = this.walk(deepClone(schema), {
      provider: options.provider,
      defs,
      seenRefs: new Set(),
      depth: 0,
      counter,
    });
    delete transformed["$defs"];
    if (options.provider === ProviderName.ANTHROPIC) {
      for (const comb of ["oneOf", "anyOf", "allOf"]) {
        delete transformed[comb];
      }
    }
    return transformed;
  }

  private walk(
    node: Record<string, unknown>,
    ctx: {
      provider: ProviderName;
      defs: Record<string, unknown>;
      seenRefs: ReadonlySet<string>;
      depth: number;
      counter: { count: number };
    },
  ): Record<string, unknown> {
    ctx.counter.count += 1;
    if (ctx.counter.count > this.maxNodes || ctx.depth > this.maxDepth) {
      return { type: "object", additionalProperties: false, properties: {}, required: [] };
    }

    const ref = node["$ref"];
    if (typeof ref === "string" && ref.startsWith("#/$defs/")) {
      const name = ref.slice("#/$defs/".length);
      if (ctx.seenRefs.has(name) || !(name in ctx.defs)) {
        return { type: "string", description: `Cycle-truncated ref '${name}'` };
      }
      const target = deepClone(ctx.defs[name] as Record<string, unknown>);
      const nextSeen = new Set(ctx.seenRefs);
      nextSeen.add(name);
      return this.walk(target, { ...ctx, seenRefs: nextSeen, depth: ctx.depth + 1 });
    }

    const out: Record<string, unknown> = { ...node };
    if (ctx.provider === ProviderName.GEMINI) {
      delete out["additionalProperties"];
      delete out["prefixItems"];
      delete out["const"];
      if ("oneOf" in out && !("anyOf" in out)) {
        out["anyOf"] = out["oneOf"];
        delete out["oneOf"];
      }
    } else if (
      ctx.provider === ProviderName.OPENAI ||
      ctx.provider === ProviderName.ANTHROPIC ||
      ctx.provider === ProviderName.SCRIPTED
    ) {
      delete out["format"];
      if (out["type"] === "object") {
        out["additionalProperties"] = false;
        const props = out["properties"];
        if (props && typeof props === "object" && !Array.isArray(props)) {
          out["required"] = Object.keys(props as Record<string, unknown>);
        }
      }
    }

    const props = out["properties"];
    if (props && typeof props === "object" && !Array.isArray(props)) {
      const newProps: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(props as Record<string, unknown>)) {
        if (v && typeof v === "object" && !Array.isArray(v)) {
          newProps[k] = this.walk(v as Record<string, unknown>, { ...ctx, depth: ctx.depth + 1 });
        } else {
          newProps[k] = v;
        }
      }
      out["properties"] = newProps;
    }

    const items = out["items"];
    if (items && typeof items === "object" && !Array.isArray(items)) {
      out["items"] = this.walk(items as Record<string, unknown>, { ...ctx, depth: ctx.depth + 1 });
    }

    for (const comb of ["anyOf", "oneOf", "allOf"]) {
      const branches = out[comb];
      if (Array.isArray(branches)) {
        out[comb] = branches.map((b) =>
          b && typeof b === "object" && !Array.isArray(b)
            ? this.walk(b as Record<string, unknown>, { ...ctx, depth: ctx.depth + 1 })
            : b,
        );
      }
    }

    return out;
  }
}

export function reverseNullToUndefined(
  data: Record<string, unknown>,
  options: { optionalKeys: ReadonlySet<string> },
): Record<string, unknown> {
  const cleaned: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(data)) {
    if (options.optionalKeys.has(k) && v === null) {
      continue;
    }
    cleaned[k] = v;
  }
  return cleaned;
}

export function negotiateStructuredMode(options: {
  provider: ProviderName;
  model: string;
  reasoningEnabled?: boolean;
}): StructuredMode {
  const low = options.model.toLowerCase();
  if (
    options.provider === ProviderName.OPENAI ||
    options.provider === ProviderName.ANTHROPIC ||
    options.provider === ProviderName.GEMINI ||
    options.provider === ProviderName.SCRIPTED
  ) {
    if (low.includes("legacy")) return "forced_tool";
    if (options.reasoningEnabled && low.includes("deepseek-r1")) return "no_think";
    return "native_strict";
  }
  if (options.provider === ProviderName.LOCAL) {
    if (["qwen", "llama", "gemma"].some((k) => low.includes(k))) {
      return "prompted_repair";
    }
    return "forced_tool";
  }
  return "native_strict";
}

export function buildProviderWirePayload(options: {
  provider: ProviderName;
  model: string;
  schema: Record<string, unknown>;
  schemaName: string;
  maxTokens: number;
  temperature?: number | null;
  reasoningEffort?: string;
  useResponsesApi?: boolean;
}): Record<string, unknown> {
  const transformer = new JsonSchemaTransformer();
  const adaptedSchema = transformer.transform(options.schema, { provider: options.provider });
  const safeMaxTokens = Math.max(16, options.maxTokens);
  const payload: Record<string, unknown> = {
    model: options.model,
    max_output_tokens: safeMaxTokens,
    assistant_prefill_disabled: true,
  };
  const low = options.model.toLowerCase();
  const isReasoningSeries = ["gpt-5", "o1", "o3", "o4"].some((k) => low.includes(k));
  const temp = options.temperature !== undefined ? options.temperature : 0.0;
  if (!isReasoningSeries && temp !== null) {
    payload["temperature"] = temp;
  }
  const effort = options.reasoningEffort ?? "none";
  if (effort !== "none") {
    payload["reasoning"] = { effort };
  }

  const useResponsesApi = options.useResponsesApi ?? true;
  if (options.provider === ProviderName.OPENAI) {
    if (useResponsesApi) {
      payload["text"] = {
        format: {
          type: "json_schema",
          name: options.schemaName,
          strict: true,
          schema: adaptedSchema,
        },
      };
    } else {
      payload["response_format"] = {
        type: "json_schema",
        json_schema: { name: options.schemaName, strict: true, schema: adaptedSchema },
      };
    }
  } else if (options.provider === ProviderName.ANTHROPIC) {
    payload["output_config"] = { format: { type: "json_schema", schema: adaptedSchema } };
  } else if (options.provider === ProviderName.GEMINI) {
    payload["response_mime_type"] = "application/json";
    payload["response_schema"] = adaptedSchema;
  }
  return payload;
}

export function stripThinkTags(text: string): [string, string] {
  const thoughts = text.match(THINK_BLOCK_RE) ?? [];
  const cleaned = text.replace(THINK_BLOCK_RE, "").trim();
  return [cleaned, thoughts.join("\n").trim()];
}

export function hasUnterminatedString(text: string): boolean {
  let inStr = false;
  let escaped = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i]!;
    if (inStr) {
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inStr = false;
      }
    } else if (ch === '"') {
      inStr = true;
    }
  }
  return inStr;
}

function extractFirstJsonCandidate(text: string): string {
  const fence = CODE_FENCE_RE.exec(text);
  const candidate = fence ? (fence[1] ?? "").trim() : text.trim();
  if (candidate.startsWith('"')) {
    const leadingStr = extractBalancedJsonPrefix(candidate);
    if (leadingStr !== null) {
      let inner = leadingStr.slice(1, -1).trim();
      try {
        const parsed = strictJsonParse(leadingStr);
        if (typeof parsed === "string") {
          inner = parsed.trim();
        }
      } catch {
        // fall back to raw inner check for repairable escapes
      }
      if (
        (inner.startsWith("{") && inner.endsWith("}")) ||
        (inner.startsWith("[") && inner.endsWith("]"))
      ) {
        return candidate;
      }
    }
    if (candidate.endsWith('"')) {
      return candidate;
    }
  }
  for (let i = 0; i < candidate.length; i += 1) {
    const ch = candidate[i];
    if (ch === "{" || ch === "[") {
      return candidate.slice(i);
    }
  }
  return candidate;
}

function extractBalancedJsonPrefix(text: string): string | null {
  const first = text[0];
  if (first === '"') {
    let escaped = false;
    for (let i = 1; i < text.length; i += 1) {
      const ch = text[i]!;
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        return text.slice(0, i + 1);
      }
    }
    return null;
  }
  if (first !== "{" && first !== "[") {
    return null;
  }
  let depth = 0;
  let inStr = false;
  let escaped = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i]!;
    if (inStr) {
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inStr = false;
      }
      continue;
    }
    if (ch === '"') {
      inStr = true;
    } else if (ch === "{" || ch === "[") {
      depth += 1;
    } else if (ch === "}" || ch === "]") {
      depth -= 1;
      if (depth === 0) {
        return text.slice(0, i + 1);
      }
    }
  }
  return null;
}

function strictJsonParse(raw: string): unknown {
  // JS JSON.parse natively rejects NaN, Infinity, and -Infinity per RFC 8259
  return JSON.parse(raw) as unknown;
}

function rawDecodeFirstJson(raw: string): unknown {
  const prefix = extractBalancedJsonPrefix(raw);
  if (prefix !== null) {
    return strictJsonParse(prefix);
  }
  return strictJsonParse(raw);
}

export function safeJsonParseAndRepair(
  rawText: string,
  options: { expectedKeys?: ReadonlySet<string> | null } = {},
): [unknown, boolean, string] {
  const [cleaned, thinking] = stripThinkTags(rawText);
  const candidate = extractFirstJsonCandidate(cleaned);

  if (hasUnterminatedString(candidate)) {
    throw new LengthTruncatedError(
      "Unterminated JSON string detected; refusing blind jsonrepair to prevent silent truncation.",
      { partialText: candidate },
    );
  }

  let val: unknown;
  let repaired = false;
  try {
    val = strictJsonParse(candidate);
  } catch {
    repaired = true;
    try {
      val = rawDecodeFirstJson(candidate);
    } catch {
      const fixed = stripTrailingCommasOutsideStrings(
        candidate.replace(INVALID_LATEX_ESC_RE, "\\\\"),
      );
      try {
        val = rawDecodeFirstJson(fixed);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        throw new SchemaValidationError(`JSON parse failed after safe repair: ${msg}`, {
          violations: [msg],
        });
      }
    }
  }

  // Unwrap double-encoded JSON string
  if (typeof val === "string") {
    const inner = val.trim();
    if (
      (inner.startsWith("{") && inner.endsWith("}")) ||
      (inner.startsWith("[") && inner.endsWith("]"))
    ) {
      if (hasUnterminatedString(inner)) {
        throw new LengthTruncatedError("Double-encoded JSON has unterminated string.", {
          partialText: inner,
        });
      }
      try {
        val = strictJsonParse(inner);
        repaired = true;
      } catch {
        // leave as string
      }
    }
  }

  // Dropped-key guard
  if (options.expectedKeys && val && typeof val === "object" && !Array.isArray(val)) {
    const rec = val as Record<string, unknown>;
    const missing = [...options.expectedKeys].filter((k) => !(k in rec)).sort();
    if (missing.length > 0) {
      throw new SchemaValidationError(
        `Missing required keys after parse: ${JSON.stringify(missing)}`,
        { violations: missing.map((k) => `missing:${k}`) },
      );
    }
  }

  return [val, repaired, thinking];
}

export function rejectBoolAsNumber(
  data: Record<string, unknown>,
  options: { numericFields: ReadonlySet<string> },
): string[] {
  const violations: string[] = [];
  for (const key of options.numericFields) {
    if (key in data && typeof data[key] === "boolean") {
      violations.push(
        `Field '${key}' got boolean ${String(data[key])} where numeric value is required.`,
      );
    }
  }
  return violations;
}

export interface TypedSchemaContract<T extends Record<string, unknown>> {
  readonly name: string;
  readonly zodSchema: ZodType<T>;
  readonly jsonSchema: Record<string, unknown>;
  readonly strictNumericFields?: ReadonlySet<string>;
}

export function isOptionalSchema(schema: Record<string, unknown>): boolean {
  if (schema["nullable"] === true) {
    return true;
  }
  const t = schema["type"];
  if (Array.isArray(t) && t.includes("null")) {
    return true;
  }
  for (const comb of ["anyOf", "oneOf"]) {
    const branches = schema[comb];
    if (
      Array.isArray(branches) &&
      branches.some(
        (b) => b && typeof b === "object" && (b as Record<string, unknown>)["type"] === "null",
      )
    ) {
      return true;
    }
  }
  return false;
}

export function validateTypedPayload<T extends Record<string, unknown>>(
  data: unknown,
  contract: TypedSchemaContract<T>,
): T {
  if (!data || typeof data !== "object" || Array.isArray(data)) {
    throw new SchemaValidationError(
      `Expected JSON object for ${contract.name}, got ${typeof data}`,
      { violations: ["top_level_not_object"] },
    );
  }
  const rec = data as Record<string, unknown>;

  // Auto-detect numeric fields from JSON schema (including nullable anyOf/oneOf unions, excluding boolean unions) + explicit strictNumericFields
  const numericFields = new Set<string>(contract.strictNumericFields ?? []);
  const props = contract.jsonSchema["properties"];
  const branchAllowsType = (b: unknown, target: string): boolean => {
    if (!b || typeof b !== "object") return false;
    const bt = (b as Record<string, unknown>)["type"];
    if (bt === target) return true;
    if (Array.isArray(bt)) return bt.includes(target);
    return false;
  };
  if (props && typeof props === "object" && !Array.isArray(props)) {
    for (const [k, v] of Object.entries(props as Record<string, unknown>)) {
      if (v && typeof v === "object") {
        const propObj = v as Record<string, unknown>;
        const t = propObj["type"];
        if (t === "integer" || t === "number") {
          numericFields.add(k);
        } else if (
          Array.isArray(t) &&
          (t.includes("integer") || t.includes("number")) &&
          !t.includes("boolean")
        ) {
          numericFields.add(k);
        } else {
          let hasNumericBranch = false;
          let hasBooleanBranch = false;
          for (const comb of ["anyOf", "oneOf"]) {
            const branches = propObj[comb];
            if (Array.isArray(branches)) {
              for (const b of branches) {
                if (branchAllowsType(b, "integer") || branchAllowsType(b, "number")) {
                  hasNumericBranch = true;
                }
                if (branchAllowsType(b, "boolean")) {
                  hasBooleanBranch = true;
                }
              }
            }
          }
          if (hasNumericBranch && !hasBooleanBranch) {
            numericFields.add(k);
          }
        }
      }
    }
  }
  if (numericFields.size > 0) {
    const boolErrs = rejectBoolAsNumber(rec, { numericFields });
    if (boolErrs.length > 0) {
      throw new SchemaValidationError(boolErrs.join("; "), { violations: boolErrs });
    }
  }

  const parsed = contract.zodSchema.safeParse(rec);
  if (!parsed.success) {
    const errs = parsed.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`);
    throw new SchemaValidationError(`Zod validation failed: ${errs.join("; ")}`, {
      violations: errs,
    });
  }
  return parsed.data;
}

export function normalizeToolArguments(rawArgs: unknown): Record<string, unknown> {
  if (rawArgs && typeof rawArgs === "object" && !Array.isArray(rawArgs)) {
    return { ...(rawArgs as Record<string, unknown>) };
  }
  if (typeof rawArgs === "string") {
    const [parsed] = safeJsonParseAndRepair(rawArgs);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new SchemaValidationError("Normalized tool arguments must be a JSON object");
    }
    return parsed as Record<string, unknown>;
  }
  throw new SchemaValidationError(`Unsupported tool_arguments type: ${typeof rawArgs}`);
}

export class SchemaFlowPostGuards {
  public readonly valid_ids: ReadonlySet<string> | null;
  public readonly id_field: string | null;
  public readonly arithmetic_check: ((payload: Record<string, unknown>) => string | null) | null;
  public readonly state_sequence_check:
    | ((payload: Record<string, unknown>) => string | null)
    | null;
  public readonly source_corpus: string | null;
  public readonly evidence_field: string | null;

  public constructor(
    options: {
      validIds?: ReadonlySet<string> | null;
      idField?: string | null;
      arithmeticCheck?: ((payload: Record<string, unknown>) => string | null) | null;
      stateSequenceCheck?: ((payload: Record<string, unknown>) => string | null) | null;
      sourceCorpus?: string | null;
      evidenceField?: string | null;
    } = {},
  ) {
    this.valid_ids = options.validIds ?? null;
    this.id_field = options.idField ?? null;
    this.arithmetic_check = options.arithmeticCheck ?? null;
    this.state_sequence_check = options.stateSequenceCheck ?? null;
    this.source_corpus = options.sourceCorpus ?? null;
    this.evidence_field = options.evidenceField ?? null;
  }

  public check(payload: Record<string, unknown>): string[] {
    const violations: string[] = [];
    if (this.valid_ids && this.id_field) {
      const val = payload[this.id_field];
      if (val !== undefined && val !== null && !this.valid_ids.has(String(val))) {
        violations.push(
          `EXISTENCE_404: '${this.id_field}'=${JSON.stringify(val)} not found in authoritative registry.`,
        );
      }
    }
    if (this.arithmetic_check) {
      const err = this.arithmetic_check(payload);
      if (err !== null) {
        violations.push(`ARITHMETIC_MISMATCH: ${err}`);
      }
    }
    if (this.state_sequence_check) {
      const err = this.state_sequence_check(payload);
      if (err !== null) {
        violations.push(`STATE_SEQUENCE_INVALID: ${err}`);
      }
    }
    if (this.source_corpus !== null && this.evidence_field !== null) {
      const ev = payload[this.evidence_field];
      if (typeof ev === "string" && ev.trim() && !this.source_corpus.includes(ev.trim())) {
        violations.push(
          `UNGROUNDED_QUOTE: '${this.evidence_field}' not verbatim in source document.`,
        );
      } else if (Array.isArray(ev)) {
        for (let idx = 0; idx < ev.length; idx += 1) {
          const quote = ev[idx];
          if (typeof quote === "string" && quote.trim() && !this.source_corpus.includes(quote.trim())) {
            violations.push(`UNGROUNDED_QUOTE[${idx}]: quote not verbatim in source document.`);
          }
        }
      }
    }
    return violations;
  }
}

export interface StructuredCallResult<T extends Record<string, unknown>> {
  readonly parsed: T;
  readonly raw_response: RawModelResponse;
  readonly mode_used: StructuredMode;
  readonly repairs_used: number;
  readonly thinking_trace: string;
  readonly post_guard_ok: boolean;
}

export class StructuredOutputPipeline {
  private readonly gateway: ModelGatewayProtocol;
  public readonly max_repair_retries: number;
  public readonly max_length_escalations: number;

  public constructor(
    gateway: ModelGatewayProtocol,
    options: { maxRepairRetries?: number; maxLengthEscalations?: number } = {},
  ) {
    this.gateway = gateway;
    this.max_repair_retries = Math.min(Math.max(0, options.maxRepairRetries ?? 2), 2);
    this.max_length_escalations = Math.min(Math.max(0, options.maxLengthEscalations ?? 2), 2);
  }

  public async extractTyped<T extends Record<string, unknown>>(options: {
    provider: ProviderName;
    model: string;
    systemPrompt: string;
    userPrompt: string;
    contract: TypedSchemaContract<T>;
    reasoningEffort?: string;
    serviceTier?: ServiceTier;
    maxTokens?: number;
    postGuards?: SchemaFlowPostGuards | null;
    enforceEvidenceFirst?: boolean;
    providerOptions?: Record<string, unknown> | null;
    tenantId?: string;
  }): Promise<StructuredCallResult<T>> {
    const rawSchema = options.contract.jsonSchema;
    if (options.enforceEvidenceFirst) {
      const orderIssues = validateFieldOrdering(rawSchema);
      if (orderIssues.length > 0) {
        throw new SchemaValidationError(orderIssues.join("; "), { violations: orderIssues });
      }
    }

    const transformer = new JsonSchemaTransformer();
    const adapted = transformer.transform(rawSchema, { provider: options.provider });
    const effort = options.reasoningEffort ?? "none";
    const mode = negotiateStructuredMode({
      provider: options.provider,
      model: options.model,
      reasoningEnabled: effort !== "none",
    });
    const safeOpts = toolFreeSettings(options.providerOptions);

    let curUserPrompt = options.userPrompt;
    let curMaxTokens = Math.max(16, options.maxTokens ?? 512);
    let repairsUsed = 0;
    let lengthEscalations = 0;
    let lastViolations: readonly string[] = [];

    for (;;) {
      const isReasoning = ["gpt-5", "o1", "o3", "o4"].some((k) =>
        options.model.toLowerCase().includes(k),
      );
      const resp = await this.gateway.invoke({
        provider: options.provider,
        model: options.model,
        systemPrompt: options.systemPrompt,
        userPrompt: curUserPrompt,
        jsonSchema: adapted,
        schemaName: options.contract.name,
        strictSchema: mode === "native_strict",
        temperature: isReasoning ? null : 0.0,
        maxTokens: curMaxTokens,
        reasoningEffort: mode === "no_think" ? "none" : effort,
        serviceTier: options.serviceTier ?? ServiceTier.STANDARD,
        providerOptions: safeOpts,
        toolFree: true,
        tenantId: options.tenantId,
      });

      if (
        resp.stop_reason === StopReason.REFUSAL ||
        resp.stop_reason === StopReason.CONTENT_FILTER
      ) {
        throw new ModelRefusalError(
          `Model refused structured request (${resp.stop_reason}): ${resp.text.slice(0, 200)}`,
          { refusalReason: resp.stop_reason },
        );
      }

      if (resp.stop_reason === StopReason.LENGTH) {
        if (lengthEscalations < this.max_length_escalations) {
          lengthEscalations += 1;
          curMaxTokens = Math.min(curMaxTokens * 2, 16_384);
          continue;
        }
        throw new LengthTruncatedError(
          `Structured output truncated at max_tokens=${curMaxTokens} after ${lengthEscalations} escalations.`,
          { partialText: resp.text },
        );
      }

      try {
        let rawObj: unknown;
        let thinking = "";
        if (resp.tool_arguments !== null && resp.tool_arguments !== undefined) {
          rawObj = normalizeToolArguments(resp.tool_arguments);
        } else {
          const [obj, , think] = safeJsonParseAndRepair(resp.text);
          rawObj = obj;
          thinking = think;
        }

        const parsed = validateTypedPayload(rawObj, options.contract);
        if (options.postGuards) {
          const pgErrs = options.postGuards.check(parsed);
          if (pgErrs.length > 0) {
            throw new SchemaValidationError(pgErrs.join("; "), { violations: pgErrs });
          }
        }
        return Object.freeze({
          parsed,
          raw_response: resp,
          mode_used: mode,
          repairs_used: repairsUsed,
          thinking_trace: thinking,
          post_guard_ok: true,
        });
      } catch (err) {
        if (err instanceof LengthTruncatedError) {
          if (lengthEscalations < this.max_length_escalations) {
            lengthEscalations += 1;
            curMaxTokens = Math.min(curMaxTokens * 2, 16_384);
            continue;
          }
          throw err;
        }
        if (err instanceof SchemaValidationError) {
          lastViolations = err.violations.length > 0 ? err.violations : [err.message];
          if (repairsUsed >= this.max_repair_retries) {
            throw new SchemaValidationError(
              `Bounded repair cap (${this.max_repair_retries}) exhausted: ${lastViolations.join("; ")}`,
              { violations: lastViolations },
            );
          }
          repairsUsed += 1;
          curUserPrompt =
            `${options.userPrompt}\n\n` +
            `[VIOLATION] ${lastViolations.join("; ")} | ` +
            `[FIX] Return a single valid JSON object strictly matching ${options.contract.name}.`;
          continue;
        }
        throw err;
      }
    }
  }
}

export async function* parseJsonlStream<T extends Record<string, unknown>>(
  lines: AsyncIterable<string>,
  contract: TypedSchemaContract<T>,
): AsyncGenerator<[number, T | null, string | null]> {
  let lineNo = 0;
  for await (const rawLine of lines) {
    lineNo += 1;
    const stripped = rawLine.trim();
    if (!stripped) {
      continue;
    }
    try {
      const [obj] = safeJsonParseAndRepair(stripped);
      const parsed = validateTypedPayload(obj, contract);
      yield [lineNo, parsed, null];
    } catch (err) {
      yield [lineNo, null, err instanceof Error ? err.message : String(err)];
    }
  }
}

export function safeExtractNonFalsy<T = unknown>(
  payload: Record<string, unknown>,
  key: string,
  defaultValue: T,
): T {
  const val = payload[key];
  return val !== undefined && val !== null ? (val as T) : defaultValue;
}

export function isFiniteScore(value: unknown): boolean {
  return typeof value === "number" && Number.isFinite(value);
}
