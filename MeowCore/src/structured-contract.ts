/**
 * Stage 1 Canonical Structured Output Contract & Open-Source Channel Isolation Primitives.
 *
 * Single source of truth shared across @meowai/core, @meowai/gate, @meowai/flow, and @meowai/harness:
 * - Open-source reasoning & channel stripping: DeepSeek-R1 `<think>...</think>` and OpenAI Harmony
 *   `<|channel|>analysis` / `commentary` / `final` channel separation (never leak `analysis` to users).
 * - Defense 1 (Protocol & Strict Schema): `lintStrictSchema()`, `validateFieldOrdering()`,
 *   `lintNoAssistantPrefill()`, `ResponseFormatSpec` (Strict JSON Schema + LARK CFG / `guided_grammar`),
 *   and cross-provider `JsonSchemaTransformer` (OpenAI / Anthropic / Gemini with `$ref` cycle budget).
 * - Defense 2 (Parsing & Type Validation): `hasUnterminatedJsonString()`, `safeJsonParseAndRepair()`
 *   (fence strip -> raw_decode -> LaTeX escape fix -> trailing comma strip -> opt-in zero-eval
 *   recursive-descent single-quoted literal parser, NEVER `eval()`), `rejectBoolAsNumber()`,
 *   `validateTypedPayload()` (Zod v4), `normalizeToolArguments()`, `reverseNullToUndefined()`, and
 *   upgraded `ToolArgumentValidator` validating `anyOf`/`oneOf`/`allOf`, `pattern`, `format`,
 *   `minItems`/`maxItems`/`uniqueItems`, and `multipleOf`.
 * - Defense 3 (Business Post-Guards): `SchemaFlowPostGuards`.
 */

import type { ZodType } from "zod";

export class StructuredContractError extends Error {
  public readonly error_code: string;
  public readonly violations: readonly string[];

  public constructor(
    message: string,
    options: { errorCode?: string; violations?: readonly string[] } = {},
  ) {
    super(message);
    this.name = "StructuredContractError";
    this.error_code = options.errorCode ?? "SCHEMA_VALIDATION_ERROR";
    this.violations = Object.freeze([...(options.violations ?? [])]);
  }
}

export class TruncatedStructuredOutputError extends StructuredContractError {
  public readonly partial_text: string;

  public constructor(message: string, options: { partialText?: string } = {}) {
    super(message, {
      errorCode: "LENGTH_TRUNCATED",
      violations: ["unterminated_json_string"],
    });
    this.name = "TruncatedStructuredOutputError";
    this.partial_text = options.partialText ?? "";
  }
}

function isPlainObject(val: unknown): val is Record<string, unknown> {
  return val !== null && typeof val === "object" && !Array.isArray(val);
}

// ---------------------------------------------------------------------------
// Open-Source Multi-Channel & `<think>` Stripping (DeepSeek-R1 + OpenAI Harmony)
// ---------------------------------------------------------------------------

const THINK_CAPTURE_RE = /<think>([\s\S]*?)(?:<\/think>|$)/gi;
const THINK_FULL_RE = /<think>[\s\S]*?(?:<\/think>|$)/gi;
const HARMONY_SEGMENT_RE =
  /(?:<\|start\|>assistant)?<\|channel\|>([a-zA-Z0-9_.-]+)(?:<\|constrain\|>[^<]*)?<\|message\|>([\s\S]*?)(?=(?:<\|end\|>|<\|return\|>|<\|call\|>|<\|start\|>|<\|channel\|>|$))/g;
const HARMONY_CONTROL_TOKEN_RE =
  /<\|(?:start\|>assistant|start\|>|end\|>|return\|>|call\|>|message\|>|channel\|>[a-zA-Z0-9_.-]*|constrain\|>[^<\s]*)/g;

export interface ChannelSplitResult {
  readonly visible_text: string;
  readonly thinking_blocks: readonly string[];
  readonly analysis_blocks: readonly string[];
  readonly commentary_blocks: readonly string[];
  readonly leaked_analysis_stripped: boolean;
  readonly combined_reasoning_trace: string;
}

export function stripThinkAndHarmonyChannels(text: string): ChannelSplitResult {
  if (!text) {
    return Object.freeze({
      visible_text: "",
      thinking_blocks: [],
      analysis_blocks: [],
      commentary_blocks: [],
      leaked_analysis_stripped: false,
      combined_reasoning_trace: "",
    });
  }

  const analysisBlocks: string[] = [];
  const commentaryBlocks: string[] = [];
  const finalBlocks: string[] = [];
  let leakedAnalysis = false;
  let working = text;

  if (working.includes("<|channel|>")) {
    HARMONY_SEGMENT_RE.lastIndex = 0;
    const matches = [...working.matchAll(HARMONY_SEGMENT_RE)];
    if (matches.length > 0) {
      for (const m of matches) {
        const ch = (m[1] ?? "").trim().toLowerCase();
        const body = (m[2] ?? "").trim();
        if (ch === "analysis") {
          leakedAnalysis = true;
          if (body) analysisBlocks.push(body);
        } else if (ch === "commentary" && body) {
          commentaryBlocks.push(body);
        } else if (ch === "final" && body) {
          finalBlocks.push(body);
        }
      }
      if (finalBlocks.length > 0) {
        working = finalBlocks.join("\n").trim();
      } else {
        working = working
          .replace(HARMONY_SEGMENT_RE, "")
          .replace(HARMONY_CONTROL_TOKEN_RE, "")
          .trim();
      }
    }
  }

  THINK_CAPTURE_RE.lastIndex = 0;
  const thinkingBlocks: string[] = [];
  for (const m of working.matchAll(THINK_CAPTURE_RE)) {
    const inner = (m[1] ?? "").trim();
    if (inner) thinkingBlocks.push(inner);
  }
  const visible = working.replace(THINK_FULL_RE, "").trim();

  const traceParts = [
    ...thinkingBlocks.map((t) => `<think>${t}</think>`),
    ...analysisBlocks.map((a) => `<analysis>${a}</analysis>`),
  ];

  return Object.freeze({
    visible_text: visible,
    thinking_blocks: Object.freeze(thinkingBlocks),
    analysis_blocks: Object.freeze(analysisBlocks),
    commentary_blocks: Object.freeze(commentaryBlocks),
    leaked_analysis_stripped: leakedAnalysis,
    combined_reasoning_trace: traceParts.join("\n").trim(),
  });
}

export function stripThinkTags(text: string): [string, string] {
  const split = stripThinkAndHarmonyChannels(text);
  return [split.visible_text, split.combined_reasoning_trace];
}

// ---------------------------------------------------------------------------
// Defense 1: Strict JSON Schema Linting, Causal Order, Anti-Prefill & LARK CFG
// ---------------------------------------------------------------------------

export interface ResponseFormatSpec {
  readonly mode: "json_schema" | "json_object" | "lark_cfg" | "guided_grammar";
  readonly name?: string;
  readonly json_schema?: Record<string, unknown> | null;
  readonly strict?: boolean;
  readonly grammar?: string | null;
}

export function validateResponseFormatSpec(spec: ResponseFormatSpec): ResponseFormatSpec {
  if (spec.mode === "json_schema" && !isPlainObject(spec.json_schema)) {
    throw new StructuredContractError("ResponseFormatSpec(mode='json_schema') requires a json_schema object");
  }
  if ((spec.mode === "lark_cfg" || spec.mode === "guided_grammar") && (!spec.grammar || !spec.grammar.trim())) {
    throw new StructuredContractError(`ResponseFormatSpec(mode='${spec.mode}') requires a non-empty grammar string`);
  }
  return Object.freeze({
    mode: spec.mode,
    name: spec.name ?? "structured_output",
    json_schema: spec.json_schema ?? null,
    strict: spec.strict ?? true,
    grammar: spec.grammar ?? null,
  });
}

const DEFAULT_EVIDENCE_FIELDS = [
  "evidence",
  "verbatim_evidence",
  "reason",
  "rationale",
  "reasoning",
  "analysis",
  "citations",
  "thought",
] as const;

const DEFAULT_DECISION_FIELDS = [
  "decision",
  "verdict",
  "label",
  "passed",
  "score",
  "target",
  "action",
  "action_index",
  "winner",
] as const;

export function validateFieldOrdering(
  schema: Record<string, unknown>,
  options: {
    evidenceFields?: readonly string[];
    decisionFields?: readonly string[];
    verdictFields?: readonly string[];
    recursive?: boolean;
  } = {},
): string[] {
  const evidence = new Set((options.evidenceFields ?? DEFAULT_EVIDENCE_FIELDS).map((k) => k.toLowerCase()));
  const decision = new Set(
    (options.decisionFields ?? options.verdictFields ?? DEFAULT_DECISION_FIELDS).map((k) => k.toLowerCase()),
  );
  const recursive = options.recursive ?? false;
  const violations: string[] = [];

  const checkObj = (node: unknown, nodePath: string): void => {
    if (!isPlainObject(node)) return;
    const props = node["properties"];
    if (isPlainObject(props)) {
      const keys = Object.keys(props).map((k) => k.toLowerCase());
      let lastEvidence = -1;
      let firstDecision = Number.POSITIVE_INFINITY;
      keys.forEach((k, idx) => {
        if (evidence.has(k)) lastEvidence = Math.max(lastEvidence, idx);
        if (decision.has(k)) firstDecision = Math.min(firstDecision, idx);
      });
      if (lastEvidence !== -1 && firstDecision < lastEvidence) {
        violations.push(
          `Decision field appears before evidence field (${nodePath}: decision@${firstDecision} < evidence@${lastEvidence}); place reasoning/evidence first.`,
        );
      }
      if (recursive) {
        for (const [k, sub] of Object.entries(props)) {
          checkObj(sub, `${nodePath}.${k}`);
        }
      }
    }
    if (recursive) {
      if (isPlainObject(node["items"])) {
        checkObj(node["items"], `${nodePath}[]`);
      }
      for (const comb of ["anyOf", "oneOf", "allOf"] as const) {
        const branches = node[comb];
        if (Array.isArray(branches)) {
          branches.forEach((b, idx) => checkObj(b, `${nodePath}.${comb}[${idx}]`));
        }
      }
    }
  };

  checkObj(schema, "$");
  return violations;
}

function schemaAllowsNull(node: unknown): boolean {
  if (!isPlainObject(node)) return false;
  const t = node["type"];
  if (t === "null" || (Array.isArray(t) && t.includes("null"))) return true;
  if (node["nullable"] === true) return true;
  for (const comb of ["anyOf", "oneOf"] as const) {
    const branches = node[comb];
    if (Array.isArray(branches) && branches.some((b) => schemaAllowsNull(b))) return true;
  }
  return false;
}

function schemaHasAbstentionEnum(node: unknown, tokens: ReadonlySet<string>): boolean {
  if (!isPlainObject(node)) return false;
  const enumVals = node["enum"];
  if (Array.isArray(enumVals)) {
    for (const v of enumVals) {
      if (v === null) return true;
      if (typeof v === "string" && tokens.has(v.trim().toLowerCase())) return true;
    }
  }
  if (typeof node["const"] === "string" && tokens.has(node["const"].trim().toLowerCase())) {
    return true;
  }
  for (const comb of ["anyOf", "oneOf"] as const) {
    const branches = node[comb];
    if (Array.isArray(branches) && branches.some((b) => schemaHasAbstentionEnum(b, tokens))) {
      return true;
    }
  }
  return false;
}

export function lintAbstentionCapableSchema(
  schema: Record<string, unknown>,
  options: {
    fields?: readonly string[];
    abstentionTokens?: readonly string[];
  } = {},
): string[] {
  const props = schema["properties"];
  if (!isPlainObject(props)) {
    return ["$: schema has no object properties to audit for abstention support"];
  }
  const tokens = new Set(
    (options.abstentionTokens ?? ["insufficient_evidence", "unknown", "unverifiable", "n/a"])
      .map((t) => t.trim().toLowerCase())
      .filter(Boolean),
  );
  const evidenceSet = new Set<string>(DEFAULT_EVIDENCE_FIELDS);
  const targetKeys =
    options.fields !== undefined
      ? [...options.fields]
      : Object.keys(props).filter((k) => !evidenceSet.has(k.toLowerCase()));
  const issues: string[] = [];
  for (const k of targetKeys) {
    if (!Object.hasOwn(props, k)) {
      issues.push(`$.${k}: field missing from schema properties`);
      continue;
    }
    const sub = props[k];
    if (!schemaAllowsNull(sub) && !schemaHasAbstentionEnum(sub, tokens)) {
      issues.push(
        `$.${k}: extraction field must allow null or an explicit abstention enum (e.g. 'insufficient_evidence') to prevent forced hallucination.`,
      );
    }
  }
  return issues;
}

export const UNSUPPORTED_STRICT_SCHEMA_KEYWORDS: ReadonlySet<string> = new Set([
  "patternProperties",
  "unevaluatedProperties",
  "dependentSchemas",
  "dependentRequired",
  "propertyNames",
  "dependencies",
]);

export function lintStrictSchema(
  schema: Record<string, unknown>,
  depthOrOptions:
    | number
    | {
        maxDepth?: number;
        maxNodes?: number;
        enforceEvidenceFirst?: boolean;
        enforceRootObject?: boolean;
        forbidUnsupportedKeywords?: boolean;
      } = 0,
): string[] {
  const initialDepth = typeof depthOrOptions === "number" ? depthOrOptions : 0;
  const maxDepth = typeof depthOrOptions === "object" ? (depthOrOptions.maxDepth ?? 5) : 5;
  const maxNodes = typeof depthOrOptions === "object" ? (depthOrOptions.maxNodes ?? 256) : 256;
  const enforceEvidenceFirst =
    typeof depthOrOptions === "object" ? (depthOrOptions.enforceEvidenceFirst ?? false) : false;
  const enforceRootObject =
    typeof depthOrOptions === "object" ? (depthOrOptions.enforceRootObject ?? true) : true;
  const forbidUnsupportedKeywords =
    typeof depthOrOptions === "object" ? (depthOrOptions.forbidUnsupportedKeywords ?? true) : true;

  const violations: string[] = [];
  let nodeCount = 0;

  if (enforceRootObject && initialDepth === 0) {
    const rootType = schema["type"];
    if (rootType !== "object" && !(rootType === undefined && Object.hasOwn(schema, "properties"))) {
      violations.push("$: root schema must declare type='object'");
    }
    for (const comb of ["anyOf", "oneOf", "allOf"] as const) {
      if (Object.hasOwn(schema, comb)) {
        violations.push(`$: root schema must not use top-level '${comb}'`);
      }
    }
  }

  const walk = (node: unknown, nodePath: string, depth: number): void => {
    if (!isPlainObject(node)) return;
    nodeCount += 1;
    if (nodeCount > maxNodes) {
      violations.push(`${nodePath}: schema exceeds max_nodes=${maxNodes}`);
      return;
    }
    if (depth > maxDepth) {
      violations.push(`${nodePath}: schema nesting depth ${depth} exceeds strict max depth ${maxDepth}`);
      return;
    }
    if (forbidUnsupportedKeywords) {
      for (const badKw of [...UNSUPPORTED_STRICT_SCHEMA_KEYWORDS].sort()) {
        if (Object.hasOwn(node, badKw)) {
          violations.push(`${nodePath}: unsupported strict schema keyword '${badKw}'`);
        }
      }
    }
    if (node["type"] === "object" || Object.hasOwn(node, "properties")) {
      if (node["additionalProperties"] !== false) {
        violations.push(`${nodePath}: Strict object schema must set additionalProperties=false`);
      }
      const props = isPlainObject(node["properties"]) ? node["properties"] : {};
      const req = new Set(Array.isArray(node["required"]) ? node["required"].map(String) : []);
      for (const key of Object.keys(props)) {
        if (!req.has(key)) {
          violations.push(`${nodePath}.${key}: Strict object schema missing required key '${key}'`);
        }
        walk(props[key], `${nodePath}.${key}`, depth + 1);
      }
    }
    if (isPlainObject(node["items"])) {
      walk(node["items"], `${nodePath}[]`, depth + 1);
    }
    for (const comb of ["anyOf", "oneOf", "allOf"] as const) {
      const branches = node[comb];
      if (Array.isArray(branches)) {
        branches.forEach((b, idx) => walk(b, `${nodePath}.${comb}[${idx}]`, depth + 1));
      }
    }
  };

  walk(schema, "$", initialDepth);
  if (enforceEvidenceFirst) {
    violations.push(...validateFieldOrdering(schema));
  }
  return violations;
}

export function lintNoAssistantPrefill(messages: ReadonlyArray<Record<string, unknown>>): string[] {
  if (messages.length === 0) return [];
  const last = messages[messages.length - 1]!;
  if (String(last["role"] ?? "").toLowerCase() !== "assistant") return [];
  if (last["pause_turn_continuation"] || (Array.isArray(last["tool_calls"]) && last["tool_calls"].length > 0)) {
    return [];
  }
  const content = last["content"];
  if (typeof content === "string" && content.trim().length > 0) {
    return [
      "ASSISTANT_PREFILL_FORBIDDEN: trailing assistant message prefill (e.g. '{') is deprecated; " +
        "use Strict JSON Schema or LARK CFG response_format instead.",
    ];
  }
  if (Array.isArray(content)) {
    const hasText = content.some(
      (b) => isPlainObject(b) && b["type"] === "text" && String(b["text"] ?? "").trim().length > 0,
    );
    const hasToolUse = content.some(
      (b) => isPlainObject(b) && (b["type"] === "tool_use" || b["type"] === "server_tool_use"),
    );
    if (hasText && !hasToolUse) {
      return ["ASSISTANT_PREFILL_FORBIDDEN: trailing assistant text block prefill is forbidden."];
    }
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
    options: { provider: string; strictBudget?: boolean },
  ): Record<string, unknown> {
    return JsonSchemaTransformer.transform(schema, {
      provider: options.provider,
      maxDepth: this.maxDepth,
      maxNodes: this.maxNodes,
      strictBudget: options.strictBudget,
    });
  }

  public static compileForProvider(
    schema: Record<string, unknown>,
    provider: "openai" | "anthropic" | "gemini" | string,
  ): Record<string, unknown> {
    return JsonSchemaTransformer.transform(schema, { provider });
  }

  public static transform(
    schema: Record<string, unknown>,
    options: { provider?: string; maxDepth?: number; maxNodes?: number; strictBudget?: boolean } = {},
  ): Record<string, unknown> {
    const prov = String(options.provider ?? "openai").trim().toLowerCase();
    const maxDepth = options.maxDepth ?? 5;
    const maxNodes = options.maxNodes ?? 256;
    const strictBudget = options.strictBudget ?? false;
    const rawDefs = schema["$defs"] ?? schema["definitions"];
    const defs = isPlainObject(rawDefs) ? structuredClone(rawDefs) : {};
    let count = 0;

    const visit = (node: unknown, depth: number, seenRefs: ReadonlySet<string>): unknown => {
      if (!isPlainObject(node)) return node;
      count += 1;
      if (count > maxNodes || depth > maxDepth) {
        if (strictBudget) {
          throw new StructuredContractError(
            `Schema exceeded strict budget (depth=${depth}/${maxDepth}, nodes=${count}/${maxNodes}).`,
            { errorCode: "SCHEMA_BUDGET_EXCEEDED", violations: ["schema_budget_exceeded"] },
          );
        }
        return { type: "object", additionalProperties: false, properties: {}, required: [] };
      }

      const ref = node["$ref"];
      if (typeof ref === "string") {
        const refName = ref.split("/").pop() ?? "";
        if (!refName || seenRefs.has(refName) || !Object.hasOwn(defs, refName)) {
          return { type: "string", description: `Cycle-truncated ref '${refName}'` };
        }
        const nextSeen = new Set(seenRefs);
        nextSeen.add(refName);
        return visit(structuredClone(defs[refName]), depth + 1, nextSeen);
      }

      const hasExplicitRequired = Array.isArray(node["required"]);
      const origRequired = new Set<string>(
        hasExplicitRequired ? (node["required"] as unknown[]).map(String) : [],
      );

      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(node)) {
        if (k === "$defs" || k === "definitions" || k === "$schema" || k === "title") {
          continue;
        }
        if (
          prov === "gemini" &&
          (k === "additionalProperties" || k === "default" || k === "prefixItems" || k === "const")
        ) {
          continue;
        }
        if (
          (prov === "openai" ||
            prov === "openai_compat" ||
            prov === "openai_responses" ||
            prov === "anthropic" ||
            prov === "scripted") &&
          k === "format"
        ) {
          continue;
        }
        if (k === "properties" && isPlainObject(v)) {
          const newProps: Record<string, unknown> = {};
          for (const [pk, pv] of Object.entries(v)) {
            let visitedProp = visit(pv, depth + 1, seenRefs);
            if (
              prov !== "gemini" &&
              hasExplicitRequired &&
              !origRequired.has(pk) &&
              isPlainObject(visitedProp) &&
              !schemaAllowsNull(visitedProp)
            ) {
              visitedProp = { anyOf: [visitedProp, { type: "null" }] };
            }
            newProps[pk] = visitedProp;
          }
          out["properties"] = newProps;
        } else if (k === "items" && isPlainObject(v)) {
          out["items"] = visit(v, depth + 1, seenRefs);
        } else if ((k === "anyOf" || k === "oneOf" || k === "allOf") && Array.isArray(v)) {
          const targetKey = prov === "gemini" && k === "oneOf" && !Object.hasOwn(node, "anyOf") ? "anyOf" : k;
          out[targetKey] = v.map((b) => visit(b, depth + 1, seenRefs));
        } else {
          out[k] = structuredClone(v);
        }
      }

      if ((out["type"] === "object" || Object.hasOwn(out, "properties")) && prov !== "gemini") {
        out["additionalProperties"] = false;
        if (isPlainObject(out["properties"])) {
          out["required"] = Object.keys(out["properties"]);
        }
      }
      return out;
    };

    const res = visit(structuredClone(schema), 0, new Set());
    if (!isPlainObject(res)) {
      return { type: "object", additionalProperties: false, properties: {}, required: [] };
    }
    delete res["$defs"];
    delete res["definitions"];
    if (prov === "anthropic") {
      for (const comb of ["oneOf", "anyOf", "allOf"]) {
        delete res[comb];
      }
    }
    return res;
  }
}

// ---------------------------------------------------------------------------
// Defense 2: Robust Parsing, Bounded Repair, Zero-Eval Single-Quoted Parser & Validator
// ---------------------------------------------------------------------------

const FENCE_SEARCH_RE = /```(?:json)?\s*\n?([\s\S]*?)\n?\s*```/i;
const FENCE_FULL_RE = /^\s*```(?:json)?\s*\n?([\s\S]*?)\n?\s*```\s*$/i;
const HEX_DIGITS_RE = /^[0-9a-fA-F]{4}$/;
const VALID_SHORT_ESCAPES = new Set(['"', "\\", "/", "b", "f", "n", "r", "t"]);

export function repairInvalidJsonEscapes(text: string): string {
  let out = "";
  let inStr = false;
  let i = 0;
  const n = text.length;
  while (i < n) {
    const ch = text[i]!;
    if (!inStr) {
      out += ch;
      if (ch === '"') inStr = true;
      i += 1;
      continue;
    }
    if (ch === '"') {
      out += ch;
      inStr = false;
      i += 1;
      continue;
    }
    if (ch === "\\") {
      if (i + 1 >= n) {
        out += "\\\\";
        i += 1;
        continue;
      }
      const nxt = text[i + 1]!;
      if (VALID_SHORT_ESCAPES.has(nxt)) {
        out += `\\${nxt}`;
        i += 2;
        continue;
      }
      if (nxt === "u") {
        const hex = text.slice(i + 2, i + 6);
        if (hex.length === 4 && HEX_DIGITS_RE.test(hex)) {
          out += text.slice(i, i + 6);
          i += 6;
          continue;
        }
        out += "\\\\u";
        i += 2;
        continue;
      }
      out += `\\\\${nxt}`;
      i += 2;
      continue;
    }
    out += ch;
    i += 1;
  }
  return out;
}
const EMAIL_RE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;
const URI_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/\S+$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const ISO_DATETIME_RE = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?$/;

const MAX_REGEX_PATTERN_LEN = 256;
const MAX_REGEX_TARGET_LEN = 16_384;

export function isOptionalSchema(schema: Record<string, unknown>): boolean {
  if (schema["nullable"] === true) return true;
  const t = schema["type"];
  if (Array.isArray(t) && t.includes("null")) return true;
  for (const comb of ["anyOf", "oneOf"] as const) {
    const branches = schema[comb];
    if (
      Array.isArray(branches) &&
      branches.some((b) => isPlainObject(b) && b["type"] === "null")
    ) {
      return true;
    }
  }
  return false;
}

export function reverseNullToUndefined(
  data: Record<string, unknown>,
  options: { optionalKeys: ReadonlySet<string> },
): Record<string, unknown> {
  const cleaned: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(data)) {
    if (options.optionalKeys.has(k) && v === null) continue;
    cleaned[k] = v;
  }
  return cleaned;
}

export function safeExtractNonFalsy<T = unknown>(
  payload: Record<string, unknown>,
  key: string,
  defaultValue: T,
): T {
  const val = payload[key];
  return val !== undefined && val !== null ? (val as T) : defaultValue;
}

export function stripTrailingCommasOutsideStrings(raw: string): string {
  let out = "";
  let inStr = false;
  let esc = false;
  const n = raw.length;
  for (let i = 0; i < n; i += 1) {
    const ch = raw[i]!;
    if (esc) {
      out += ch;
      esc = false;
      continue;
    }
    if (ch === "\\" && inStr) {
      out += ch;
      esc = true;
      continue;
    }
    if (ch === '"') {
      inStr = !inStr;
      out += ch;
      continue;
    }
    if (!inStr && ch === ",") {
      let j = i + 1;
      while (j < n && (raw[j] === " " || raw[j] === "\t" || raw[j] === "\r" || raw[j] === "\n")) {
        j += 1;
      }
      if (j < n && (raw[j] === "}" || raw[j] === "]")) {
        continue;
      }
    }
    out += ch;
  }
  return out;
}

export function hasUnterminatedJsonString(raw: string): boolean {
  let inString = false;
  let escaped = false;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\" && inString) {
      escaped = true;
      continue;
    }
    if (ch === '"') {
      inString = !inString;
    }
  }
  return inString;
}

function balanceUnclosedDelimiters(candidate: string): string {
  const openStack: Array<"{" | "["> = [];
  let inStr = false;
  let esc = false;
  for (let i = 0; i < candidate.length; i += 1) {
    const ch = candidate[i];
    if (esc) {
      esc = false;
      continue;
    }
    if (ch === "\\" && inStr) {
      esc = true;
      continue;
    }
    if (ch === '"') {
      inStr = !inStr;
      continue;
    }
    if (!inStr) {
      if (ch === "{" || ch === "[") {
        openStack.push(ch);
      } else if (ch === "}" && openStack[openStack.length - 1] === "{") {
        openStack.pop();
      } else if (ch === "]" && openStack[openStack.length - 1] === "[") {
        openStack.pop();
      }
    }
  }
  let result = candidate;
  for (let k = openStack.length - 1; k >= 0; k -= 1) {
    result += openStack[k] === "{" ? "}" : "]";
  }
  return result;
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

function extractFirstJsonCandidate(text: string): string {
  const fence = FENCE_SEARCH_RE.exec(text);
  const candidate = fence ? (fence[1] ?? "").trim() : text.trim();
  if (candidate.startsWith('"')) {
    const leadingStr = extractBalancedJsonPrefix(candidate);
    if (leadingStr !== null) {
      let inner = leadingStr.slice(1, -1).trim();
      try {
        const parsed = JSON.parse(leadingStr) as unknown;
        if (typeof parsed === "string") inner = parsed.trim();
      } catch {
        // fall through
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

function rawDecodeFirstJson(raw: string): unknown {
  const prefix = extractBalancedJsonPrefix(raw);
  if (prefix !== null) {
    return JSON.parse(prefix) as unknown;
  }
  return JSON.parse(raw) as unknown;
}

/**
 * Pure zero-eval recursive-descent parser for Python/JS single-quoted literal dicts & arrays
 * (equivalent to AST-allowlisted `ast.literal_eval`, NEVER executes code or calls `eval()`).
 */
export function parseSafeSingleQuotedLiteral(raw: string): Record<string, unknown> | unknown[] {
  const src = raw.trim();
  let pos = 0;
  let steps = 0;
  const maxSteps = 5_000;
  const maxDepth = 16;

  const bump = (): void => {
    steps += 1;
    if (steps > maxSteps) throw new Error("Literal parser step budget exceeded");
  };

  const skipWs = (): void => {
    while (pos < src.length && /\s/.test(src[pos]!)) pos += 1;
  };

  const parseString = (quote: "'" | '"'): string => {
    pos += 1; // skip opening quote
    let out = "";
    while (pos < src.length) {
      bump();
      const ch = src[pos]!;
      if (ch === "\\") {
        pos += 1;
        if (pos >= src.length) throw new Error("Unterminated escape in literal string");
        const esc = src[pos]!;
        if (esc === "n") out += "\n";
        else if (esc === "r") out += "\r";
        else if (esc === "t") out += "\t";
        else if (esc === "b") out += "\b";
        else if (esc === "f") out += "\f";
        else if (esc === "\\" || esc === "'" || esc === '"' || esc === "/") out += esc;
        else if (esc === "u") {
          const hex = src.slice(pos + 1, pos + 5);
          if (!/^[0-9a-fA-F]{4}$/.test(hex)) throw new Error("Invalid \\u escape");
          out += String.fromCharCode(Number.parseInt(hex, 16));
          pos += 4;
        } else {
          out += "\\" + esc;
        }
        pos += 1;
        continue;
      }
      if (ch === quote) {
        pos += 1;
        return out;
      }
      out += ch;
      pos += 1;
    }
    throw new Error("Unterminated literal string");
  };

  const parseValue = (depth: number): unknown => {
    bump();
    if (depth > maxDepth) throw new Error("Literal nesting depth exceeded");
    skipWs();
    if (pos >= src.length) throw new Error("Unexpected end of literal");
    const ch = src[pos]!;
    if (ch === "{") return parseObject(depth + 1);
    if (ch === "[") return parseArray(depth + 1);
    if (ch === "'" || ch === '"') return parseString(ch);
    if (ch === "-" || ch === "+" || (ch >= "0" && ch <= "9")) {
      const m = /^[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?/.exec(src.slice(pos));
      if (!m) throw new Error("Invalid numeric literal");
      const num = Number(m[0]);
      if (!Number.isFinite(num)) throw new Error("Non-finite number forbidden");
      pos += m[0].length;
      return num;
    }
    for (const [kw, val] of [
      ["true", true],
      ["True", true],
      ["false", false],
      ["False", false],
      ["null", null],
      ["None", null],
    ] as const) {
      if (src.startsWith(kw, pos)) {
        const nextCh = src[pos + kw.length];
        if (!nextCh || !/[a-zA-Z0-9_$]/.test(nextCh)) {
          pos += kw.length;
          return val;
        }
      }
    }
    throw new Error(`Disallowed token in literal fallback at offset ${pos}`);
  };

  const parseObject = (depth: number): Record<string, unknown> => {
    pos += 1; // '{'
    const obj: Record<string, unknown> = {};
    skipWs();
    if (src[pos] === "}") {
      pos += 1;
      return obj;
    }
    while (pos < src.length) {
      bump();
      skipWs();
      const ch = src[pos];
      if (ch !== "'" && ch !== '"') {
        throw new Error(`Expected quoted object key at offset ${pos}`);
      }
      const key = parseString(ch);
      skipWs();
      if (src[pos] !== ":") throw new Error(`Expected ':' at offset ${pos}`);
      pos += 1;
      obj[key] = parseValue(depth);
      skipWs();
      if (src[pos] === ",") {
        pos += 1;
        skipWs();
        if (src[pos] === "}") {
          pos += 1;
          return obj;
        }
        continue;
      }
      if (src[pos] === "}") {
        pos += 1;
        return obj;
      }
      throw new Error(`Expected ',' or '}' at offset ${pos}`);
    }
    throw new Error("Unterminated literal object");
  };

  const parseArray = (depth: number): unknown[] => {
    pos += 1; // '['
    const arr: unknown[] = [];
    skipWs();
    if (src[pos] === "]") {
      pos += 1;
      return arr;
    }
    while (pos < src.length) {
      bump();
      arr.push(parseValue(depth));
      skipWs();
      if (src[pos] === ",") {
        pos += 1;
        skipWs();
        if (src[pos] === "]") {
          pos += 1;
          return arr;
        }
        continue;
      }
      if (src[pos] === "]") {
        pos += 1;
        return arr;
      }
      throw new Error(`Expected ',' or ']' at offset ${pos}`);
    }
    throw new Error("Unterminated literal array");
  };

  const parsed = parseValue(0);
  skipWs();
  if (pos !== src.length) {
    throw new Error(`Unexpected trailing characters at offset ${pos}`);
  }
  if (!isPlainObject(parsed) && !Array.isArray(parsed)) {
    throw new Error("Literal fallback must produce an object or array");
  }
  return parsed;
}

export function safeJsonParseAndRepair(
  rawText: string,
  options: {
    expectedKeys?: ReadonlySet<string> | null;
    allowSingleQuotedLiteralFallback?: boolean;
    allowBracketClosing?: boolean;
  } = {},
): [unknown, boolean, string] {
  const split = stripThinkAndHarmonyChannels(rawText);
  const thinking = split.combined_reasoning_trace;
  const candidate = extractFirstJsonCandidate(split.visible_text);

  if (hasUnterminatedJsonString(candidate)) {
    throw new TruncatedStructuredOutputError(
      "Refusing blind repair on truncated JSON: unterminated string literal detected.",
      { partialText: candidate },
    );
  }

  let val: unknown;
  let repaired = false;
  try {
    val = JSON.parse(candidate) as unknown;
  } catch {
    repaired = true;
    try {
      val = rawDecodeFirstJson(candidate);
    } catch {
      let fixed = stripTrailingCommasOutsideStrings(
        repairInvalidJsonEscapes(candidate),
      );
      if (options.allowBracketClosing) {
        fixed = balanceUnclosedDelimiters(fixed);
      }
      try {
        val = rawDecodeFirstJson(fixed);
      } catch (jsonErr) {
        if (options.allowSingleQuotedLiteralFallback) {
          try {
            val = parseSafeSingleQuotedLiteral(fixed);
          } catch (litErr) {
            const jMsg = jsonErr instanceof Error ? jsonErr.message : String(jsonErr);
            const lMsg = litErr instanceof Error ? litErr.message : String(litErr);
            throw new StructuredContractError(
              `JSON parse failed after safe repair and literal fallback: ${lMsg}`,
              { violations: [jMsg, lMsg] },
            );
          }
        } else {
          const jMsg = jsonErr instanceof Error ? jsonErr.message : String(jsonErr);
          throw new StructuredContractError(`JSON parse failed after safe repair: ${jMsg}`, {
            violations: [jMsg],
          });
        }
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
      if (hasUnterminatedJsonString(inner)) {
        throw new TruncatedStructuredOutputError("Double-encoded JSON has unterminated string.", {
          partialText: inner,
        });
      }
      try {
        val = JSON.parse(inner) as unknown;
        repaired = true;
      } catch {
        // leave as string
      }
    }
  }

  if (options.expectedKeys && isPlainObject(val)) {
    const missing = [...options.expectedKeys].filter((k) => !Object.hasOwn(val, k)).sort();
    if (missing.length > 0) {
      throw new StructuredContractError(
        `Missing required keys after parse: ${JSON.stringify(missing)}`,
        { violations: missing.map((k) => `missing:${k}`) },
      );
    }
  }

  return [val, repaired, thinking];
}

export function repairToolJsonBounded(
  raw: string,
  options: {
    maxAttempts?: number;
    allowBracketClosing?: boolean;
    allowSingleQuotedLiteralFallback?: boolean;
  } = {},
): [Record<string, unknown> | null, boolean] {
  const maxAttempts = options.maxAttempts ?? 2;
  const allowBracketClosing = options.allowBracketClosing ?? true;
  const text = raw.trim();
  if (!text || text.toLowerCase() === "null") {
    return [{}, Boolean(text)];
  }

  try {
    const loaded: unknown = JSON.parse(text);
    if (loaded === null) return [{}, true];
    if (isPlainObject(loaded)) return [{ ...loaded }, false];
    return [null, false];
  } catch {
    // proceed to bounded repair
  }

  if (hasUnterminatedJsonString(text)) {
    return [null, false];
  }

  let candidate = text;
  const attempts = Math.max(1, Math.min(maxAttempts, 2));
  for (let pass = 0; pass < attempts; pass += 1) {
    const m = FENCE_FULL_RE.exec(candidate);
    if (m && m[1] !== undefined) {
      candidate = m[1].trim();
    }
    candidate = repairInvalidJsonEscapes(candidate);
    candidate = stripTrailingCommasOutsideStrings(candidate);
    if (allowBracketClosing) {
      candidate = balanceUnclosedDelimiters(candidate);
    }

    try {
      const loaded: unknown = JSON.parse(candidate);
      if (isPlainObject(loaded)) {
        return [{ ...loaded }, true];
      }
    } catch {
      if (options.allowSingleQuotedLiteralFallback) {
        try {
          const lit = parseSafeSingleQuotedLiteral(candidate);
          if (isPlainObject(lit)) {
            return [{ ...lit }, true];
          }
        } catch {
          // continue
        }
      }
    }
  }

  return [null, false];
}

export function rejectBoolAsNumber(
  data: Record<string, unknown>,
  options: { numericFields: ReadonlySet<string> },
): string[] {
  const violations: string[] = [];
  for (const key of options.numericFields) {
    if (Object.hasOwn(data, key) && typeof data[key] === "boolean") {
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

function collectBoolAsNumberViolationsFromSchema(
  data: unknown,
  schema: Record<string, unknown>,
  nodePath: string,
  violations: string[],
): void {
  if (!isPlainObject(data)) return;
  const props = schema["properties"];
  if (!isPlainObject(props)) return;

  const branchAllowsType = (b: unknown, target: string): boolean => {
    if (!isPlainObject(b)) return false;
    const bt = b["type"];
    if (bt === target) return true;
    if (Array.isArray(bt)) return bt.includes(target);
    return false;
  };

  for (const [k, rawProp] of Object.entries(props)) {
    if (!Object.hasOwn(data, k) || !isPlainObject(rawProp)) continue;
    const val = data[k];
    const t = rawProp["type"];
    let isNumOnly = t === "integer" || t === "number";
    if (Array.isArray(t) && (t.includes("integer") || t.includes("number")) && !t.includes("boolean")) {
      isNumOnly = true;
    }
    if (!isNumOnly) {
      let hasNum = false;
      let hasBool = false;
      for (const comb of ["anyOf", "oneOf"] as const) {
        const branches = rawProp[comb];
        if (Array.isArray(branches)) {
          for (const b of branches) {
            if (branchAllowsType(b, "integer") || branchAllowsType(b, "number")) hasNum = true;
            if (branchAllowsType(b, "boolean")) hasBool = true;
          }
        }
      }
      if (hasNum && !hasBool) isNumOnly = true;
    }
    if (isNumOnly && typeof val === "boolean") {
      violations.push(`Field '${nodePath}.${k}' got boolean ${String(val)} where numeric value is required.`);
      continue;
    }
    if (isPlainObject(val) && (rawProp["type"] === "object" || isPlainObject(rawProp["properties"]))) {
      collectBoolAsNumberViolationsFromSchema(val, rawProp, `${nodePath}.${k}`, violations);
    } else if (Array.isArray(val) && isPlainObject(rawProp["items"])) {
      for (let i = 0; i < val.length; i += 1) {
        collectBoolAsNumberViolationsFromSchema(val[i], rawProp["items"], `${nodePath}.${k}[${i}]`, violations);
      }
    }
  }
}

export function validateTypedPayload<T extends Record<string, unknown>>(
  data: unknown,
  contract: TypedSchemaContract<T>,
): T {
  if (!isPlainObject(data)) {
    throw new StructuredContractError(
      `Expected JSON object for ${contract.name}, got ${typeof data}`,
      { violations: ["top_level_not_object"] },
    );
  }
  const violations: string[] = [];
  if (contract.strictNumericFields && contract.strictNumericFields.size > 0) {
    violations.push(...rejectBoolAsNumber(data, { numericFields: contract.strictNumericFields }));
  }
  collectBoolAsNumberViolationsFromSchema(data, contract.jsonSchema, "$", violations);
  if (violations.length > 0) {
    throw new StructuredContractError(violations.join("; "), { violations });
  }

  const parsed = contract.zodSchema.safeParse(data);
  if (!parsed.success) {
    const errs = parsed.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`);
    throw new StructuredContractError(`Zod validation failed: ${errs.join("; ")}`, {
      violations: errs,
    });
  }
  return parsed.data;
}

export function normalizeToolArguments(
  rawArgs: unknown,
  options: { allowSingleQuotedLiteralFallback?: boolean } = {},
): Record<string, unknown> {
  if (isPlainObject(rawArgs)) {
    return { ...rawArgs };
  }
  if (typeof rawArgs === "string") {
    const [parsed] = safeJsonParseAndRepair(rawArgs, {
      allowSingleQuotedLiteralFallback: options.allowSingleQuotedLiteralFallback ?? false,
    });
    if (!isPlainObject(parsed)) {
      throw new StructuredContractError("Normalized tool arguments must be a JSON object");
    }
    return parsed;
  }
  throw new StructuredContractError(`Unsupported tool_arguments type: ${typeof rawArgs}`);
}

export interface ToolArgValidationResult {
  readonly ok: boolean;
  readonly arguments: Record<string, unknown>;
  readonly error_code: string | null;
  readonly hint: string | null;
  readonly repaired: boolean;
  readonly violations: readonly string[];
}

function matchesJsonType(value: unknown, expected: string): boolean {
  if (expected === "null") return value === null;
  if (expected === "boolean") return typeof value === "boolean";
  if (expected === "integer") return typeof value === "number" && Number.isInteger(value);
  if (expected === "number") return typeof value === "number" && Number.isFinite(value);
  if (expected === "string") return typeof value === "string";
  if (expected === "array") return Array.isArray(value);
  if (expected === "object") return isPlainObject(value);
  return true;
}

function runtimeTypeName(value: unknown): string {
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  return typeof value;
}

function validateStringFormat(value: string, fmt: string): boolean {
  if (fmt === "date") {
    if (!ISO_DATE_RE.test(value)) return false;
    const d = new Date(`${value}T00:00:00Z`);
    return !Number.isNaN(d.getTime()) && d.toISOString().startsWith(value);
  }
  if (fmt === "date-time") {
    if (!ISO_DATETIME_RE.test(value)) return false;
    return !Number.isNaN(Date.parse(value));
  }
  if (fmt === "uuid") return UUID_RE.test(value);
  if (fmt === "email") return EMAIL_RE.test(value);
  if (fmt === "uri") return URI_RE.test(value);
  return true;
}

function validateNode(
  value: unknown,
  schema: Record<string, unknown>,
  nodePath: string,
  violations: string[],
): void {
  if (Array.isArray(schema["anyOf"])) {
    const branches = schema["anyOf"] as unknown[];
    const matched = branches.some((b) => {
      if (!isPlainObject(b)) return false;
      const sub: string[] = [];
      validateNode(value, b, nodePath, sub);
      return sub.length === 0;
    });
    if (!matched) {
      violations.push(`${nodePath}: value did not match any branch of anyOf`);
      return;
    }
  }

  if (Array.isArray(schema["oneOf"])) {
    const branches = schema["oneOf"] as unknown[];
    let matchCount = 0;
    for (const b of branches) {
      if (!isPlainObject(b)) continue;
      const sub: string[] = [];
      validateNode(value, b, nodePath, sub);
      if (sub.length === 0) matchCount += 1;
    }
    if (matchCount !== 1) {
      violations.push(`${nodePath}: value must match exactly 1 branch of oneOf (matched ${matchCount})`);
      return;
    }
  }

  if (Array.isArray(schema["allOf"])) {
    const branches = schema["allOf"] as unknown[];
    branches.forEach((b, idx) => {
      if (isPlainObject(b)) validateNode(value, b, `${nodePath}.allOf[${idx}]`, violations);
    });
  }

  const expectedType = schema["type"];
  if (typeof expectedType === "string") {
    if (!matchesJsonType(value, expectedType)) {
      violations.push(`${nodePath}: expected type '${expectedType}', got '${runtimeTypeName(value)}'`);
      return;
    }
  } else if (Array.isArray(expectedType)) {
    const matched = expectedType.some((t) => typeof t === "string" && matchesJsonType(value, t));
    if (!matched) {
      violations.push(
        `${nodePath}: expected one of ${JSON.stringify(expectedType)}, got '${runtimeTypeName(value)}'`,
      );
      return;
    }
  }

  if (Object.hasOwn(schema, "const")) {
    const expectedConst = schema["const"];
    if (!Object.is(value, expectedConst)) {
      violations.push(`${nodePath}: value must equal const ${JSON.stringify(expectedConst)}`);
    }
  }

  if (Array.isArray(schema["enum"])) {
    const allowed = schema["enum"] as unknown[];
    if (!allowed.some((opt) => Object.is(opt, value))) {
      violations.push(`${nodePath}: value must be one of ${JSON.stringify(allowed)}`);
    }
  }

  if (typeof value === "string") {
    const codePointLen = Array.from(value).length;
    const minLen = schema["minLength"];
    const maxLen = schema["maxLength"];
    if (typeof minLen === "number" && Number.isInteger(minLen) && codePointLen < minLen) {
      violations.push(`${nodePath}: string length ${codePointLen} < minLength ${minLen}`);
    }
    if (typeof maxLen === "number" && Number.isInteger(maxLen) && codePointLen > maxLen) {
      violations.push(`${nodePath}: string length ${codePointLen} > maxLength ${maxLen}`);
    }
    const pattern = schema["pattern"];
    if (typeof pattern === "string" && pattern.length <= MAX_REGEX_PATTERN_LEN) {
      if (value.length > MAX_REGEX_TARGET_LEN) {
        violations.push(`${nodePath}: string exceeds max length for pattern validation`);
      } else {
        try {
          const re = new RegExp(pattern);
          if (!re.test(value)) {
            violations.push(`${nodePath}: string does not match pattern ${JSON.stringify(pattern)}`);
          }
        } catch {
          violations.push(`${nodePath}: invalid regex pattern ${JSON.stringify(pattern)}`);
        }
      }
    }
    const fmt = schema["format"];
    if (typeof fmt === "string" && !validateStringFormat(value, fmt)) {
      violations.push(`${nodePath}: string does not match format '${fmt}'`);
    }
  }

  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      violations.push(`${nodePath}: non-finite number ${String(value)} is forbidden`);
      return;
    }
    const minimum = schema["minimum"];
    const maximum = schema["maximum"];
    const excMin = schema["exclusiveMinimum"];
    const excMax = schema["exclusiveMaximum"];
    const multipleOf = schema["multipleOf"];
    if (typeof minimum === "number" && value < minimum) {
      violations.push(`${nodePath}: value ${value} < minimum ${minimum}`);
    }
    if (typeof maximum === "number" && value > maximum) {
      violations.push(`${nodePath}: value ${value} > maximum ${maximum}`);
    }
    if (typeof excMin === "number" && value <= excMin) {
      violations.push(`${nodePath}: value ${value} <= exclusiveMinimum ${excMin}`);
    }
    if (typeof excMax === "number" && value >= excMax) {
      violations.push(`${nodePath}: value ${value} >= exclusiveMaximum ${excMax}`);
    }
    if (typeof multipleOf === "number" && multipleOf > 0) {
      const ratio = value / multipleOf;
      if (Math.abs(ratio - Math.round(ratio)) > 1e-9) {
        violations.push(`${nodePath}: value ${value} is not a multiple of ${multipleOf}`);
      }
    }
  }

  if (Array.isArray(value)) {
    const minItems = schema["minItems"];
    const maxItems = schema["maxItems"];
    if (typeof minItems === "number" && Number.isInteger(minItems) && value.length < minItems) {
      violations.push(`${nodePath}: array length ${value.length} < minItems ${minItems}`);
    }
    if (typeof maxItems === "number" && Number.isInteger(maxItems) && value.length > maxItems) {
      violations.push(`${nodePath}: array length ${value.length} > maxItems ${maxItems}`);
    }
    if (schema["uniqueItems"] === true) {
      const seen = new Set<string>();
      for (const item of value) {
        const key = JSON.stringify(item);
        if (seen.has(key)) {
          violations.push(`${nodePath}: array violates uniqueItems`);
          break;
        }
        seen.add(key);
      }
    }
    const itemSchema = schema["items"];
    if (isPlainObject(itemSchema)) {
      for (let idx = 0; idx < value.length; idx += 1) {
        validateNode(value[idx], itemSchema, `${nodePath}[${idx}]`, violations);
      }
    }
  }

  if (isPlainObject(value)) {
    const props = schema["properties"];
    const propMap = isPlainObject(props) ? props : {};
    const required = schema["required"];
    if (Array.isArray(required)) {
      for (const reqKey of required) {
        if (typeof reqKey === "string" && !Object.hasOwn(value, reqKey)) {
          violations.push(`${nodePath}.${reqKey}: missing required field`);
        }
      }
    }
    const addl = schema["additionalProperties"] ?? true;
    if (addl === false) {
      for (const key of Object.keys(value).sort()) {
        if (!Object.hasOwn(propMap, key)) {
          violations.push(`${nodePath}.${key}: unexpected additional property`);
        }
      }
    }
    for (const [key, subVal] of Object.entries(value)) {
      const subSchema = Object.hasOwn(propMap, key) ? propMap[key] : undefined;
      if (isPlainObject(subSchema)) {
        validateNode(subVal, subSchema, `${nodePath}.${key}`, violations);
      }
    }
  }
}

export class ToolArgumentValidator {
  public static validate(
    schema: Record<string, unknown> | null | undefined,
    rawArgs: unknown,
    options: {
      malformedJson?: boolean;
      rawJsonText?: string | null;
      allowSingleQuotedLiteralFallback?: boolean;
    } = {},
  ): ToolArgValidationResult {
    let repaired = false;
    let args: Record<string, unknown>;
    const props = isPlainObject(schema?.["properties"]) ? schema["properties"] : {};
    const propNames = new Set(Object.keys(props));

    if (
      options.malformedJson ||
      (isPlainObject(rawArgs) && Object.hasOwn(rawArgs, "_raw") && !propNames.has("_raw"))
    ) {
      const rawStr =
        options.rawJsonText != null
          ? options.rawJsonText
          : String(isPlainObject(rawArgs) ? (rawArgs["_raw"] ?? "") : rawArgs);
      const isTruncatedMarker = isPlainObject(rawArgs) && Boolean(rawArgs["_truncated"]);
      const [parsed, didRepair] = repairToolJsonBounded(rawStr, {
        allowBracketClosing: !isTruncatedMarker,
        allowSingleQuotedLiteralFallback: options.allowSingleQuotedLiteralFallback ?? false,
      });
      if (parsed === null) {
        const reason = isTruncatedMarker
          ? "truncated tool call arguments (finish_reason=length)"
          : hasUnterminatedJsonString(rawStr)
            ? "unterminated JSON string literal (truncated output)"
            : "malformed JSON arguments";
        return {
          ok: false,
          arguments: {},
          error_code: "INVALID_ARGUMENTS",
          hint: `Tool call rejected: ${reason}. Re-emit valid complete JSON matching the tool schema.`,
          repaired: false,
          violations: [`$: ${reason}`],
        };
      }
      args = parsed;
      repaired = didRepair;
    } else if (rawArgs === null || rawArgs === undefined) {
      args = {};
    } else if (typeof rawArgs === "string") {
      const [parsed, didRepair] = repairToolJsonBounded(rawArgs, {
        allowSingleQuotedLiteralFallback: options.allowSingleQuotedLiteralFallback ?? false,
      });
      if (parsed === null) {
        return {
          ok: false,
          arguments: {},
          error_code: "INVALID_ARGUMENTS",
          hint: "Tool call rejected: arguments string is not valid JSON object.",
          repaired: false,
          violations: ["$: invalid JSON string"],
        };
      }
      args = parsed;
      repaired = didRepair;
    } else if (isPlainObject(rawArgs)) {
      args = { ...rawArgs };
    } else {
      return {
        ok: false,
        arguments: {},
        error_code: "INVALID_ARGUMENTS",
        hint: `Tool arguments must be a JSON object, got ${runtimeTypeName(rawArgs)}.`,
        repaired: false,
        violations: [`$: expected object, got ${runtimeTypeName(rawArgs)}`],
      };
    }

    if (!schema || !isPlainObject(schema)) {
      return {
        ok: true,
        arguments: args,
        error_code: null,
        hint: null,
        repaired,
        violations: [],
      };
    }

    const violations: string[] = [];
    validateNode(args, schema, "$", violations);
    if (violations.length > 0) {
      return {
        ok: false,
        arguments: args,
        error_code: "INVALID_ARGUMENTS",
        hint: `Fix tool argument schema errors: ${violations.slice(0, 6).join("; ")}`,
        repaired,
        violations,
      };
    }

    return {
      ok: true,
      arguments: args,
      error_code: null,
      hint: null,
      repaired,
      violations: [],
    };
  }
}

// ---------------------------------------------------------------------------
// Defense 3: Deterministic Business Post-Parse Guards (SchemaFlow)
// ---------------------------------------------------------------------------

function extractPathValues(
  payload: Record<string, unknown>,
  pathExpr: string,
): Array<[string, unknown]> {
  const segments = pathExpr.split(".").filter(Boolean);
  const walk = (cur: unknown, idx: number, prefix: string): Array<[string, unknown]> => {
    if (idx >= segments.length) {
      return [[prefix || "$", cur]];
    }
    const seg = segments[idx]!;
    const isArr = seg.endsWith("[]");
    const key = isArr ? seg.slice(0, -2) : seg;
    if (!isPlainObject(cur) || !Object.prototype.hasOwnProperty.call(cur, key)) {
      return [];
    }
    const nxt = cur[key];
    const curPath = prefix ? `${prefix}.${key}` : key;
    if (isArr) {
      if (!Array.isArray(nxt)) return [];
      const out: Array<[string, unknown]> = [];
      for (let i = 0; i < nxt.length; i += 1) {
        out.push(...walk(nxt[i], idx + 1, `${curPath}[${i}]`));
      }
      return out;
    }
    return walk(nxt, idx + 1, curPath);
  };
  return walk(payload, 0, "");
}

export class SchemaFlowPostGuards {
  public readonly valid_ids: ReadonlySet<string> | null;
  public readonly id_field: string | null;
  public readonly master_registries: Readonly<Record<string, ReadonlySet<string>>> | null;
  public readonly arithmetic_check: ((payload: Record<string, unknown>) => string | null) | null;
  public readonly state_sequence_check:
    | ((payload: Record<string, unknown>) => string | null)
    | null;
  public readonly source_corpus: string | null;
  public readonly evidence_field: string | null;
  public readonly evidence_fields: readonly string[] | null;

  public constructor(
    options: {
      validIds?: ReadonlySet<string> | null;
      idField?: string | null;
      masterRegistries?: Readonly<Record<string, ReadonlySet<string>>> | null;
      arithmeticCheck?: ((payload: Record<string, unknown>) => string | null) | null;
      stateSequenceCheck?: ((payload: Record<string, unknown>) => string | null) | null;
      sourceCorpus?: string | null;
      evidenceField?: string | null;
      evidenceFields?: readonly string[] | null;
    } = {},
  ) {
    this.valid_ids = options.validIds ?? null;
    this.id_field = options.idField ?? null;
    this.master_registries = options.masterRegistries ?? null;
    this.arithmetic_check = options.arithmeticCheck ?? null;
    this.state_sequence_check = options.stateSequenceCheck ?? null;
    this.source_corpus = options.sourceCorpus ?? null;
    this.evidence_field = options.evidenceField ?? null;
    this.evidence_fields = options.evidenceFields ?? null;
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
    if (this.master_registries) {
      for (const [pathExpr, allowedIds] of Object.entries(this.master_registries)) {
        for (const [resolvedPath, val] of extractPathValues(payload, pathExpr)) {
          if (val !== undefined && val !== null && !allowedIds.has(String(val))) {
            violations.push(
              `EXISTENCE_404[${resolvedPath}]: ${JSON.stringify(val)} not found in authoritative registry.`,
            );
          }
        }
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
    if (this.source_corpus !== null && this.evidence_fields) {
      for (const pathExpr of this.evidence_fields) {
        for (const [resolvedPath, ev] of extractPathValues(payload, pathExpr)) {
          if (typeof ev === "string" && ev.trim() && !this.source_corpus.includes(ev.trim())) {
            violations.push(
              `UNGROUNDED_QUOTE[${resolvedPath}]: quote not verbatim in source document.`,
            );
          } else if (Array.isArray(ev)) {
            for (let idx = 0; idx < ev.length; idx += 1) {
              const quote = ev[idx];
              if (
                typeof quote === "string" &&
                quote.trim() &&
                !this.source_corpus.includes(quote.trim())
              ) {
                violations.push(
                  `UNGROUNDED_QUOTE[${resolvedPath}[${idx}]]: quote not verbatim in source document.`,
                );
              }
            }
          }
        }
      }
    }
    return violations;
  }
}
