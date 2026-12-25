/**
 * Wave A-05: Safe Bounded Tool JSON Repair & Strict JSON Schema Argument Validator.
 *
 * 1. Detects unterminated JSON strings (`hasUnterminatedJsonString`) before any repair so truncated
 *    payloads NEVER silently write half-finished files.
 * 2. Performs bounded safe JSON repair (strip code fences, remove trailing commas, close braces, max 2 passes).
 * 3. Validates `required`, `additionalProperties`, `type`, `enum`, `minimum`/`maximum`,
 *    `minLength`/`maxLength`, and nested objects/arrays.
 * 4. Returns structured `INVALID_ARGUMENTS` with exact JSON paths for model self-healing.
 */

const FENCE_RE = /^\s*```(?:json)?\s*\n?([\s\S]*?)\n?\s*```\s*$/i;

/** Strip trailing commas before `}` or `]` strictly outside JSON string literals. */
function stripTrailingCommasOutsideStrings(raw: string): string {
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

function isPlainObject(val: unknown): val is Record<string, unknown> {
  return val !== null && typeof val === "object" && !Array.isArray(val);
}

export function repairToolJsonBounded(
  raw: string,
  options: { maxAttempts?: number } = {},
): [Record<string, unknown> | null, boolean] {
  const maxAttempts = options.maxAttempts ?? 2;
  const text = raw.trim();
  if (!text || text.toLowerCase() === "null") {
    return [{}, Boolean(text)];
  }

  try {
    const loaded: unknown = JSON.parse(text);
    if (loaded === null) {
      return [{}, true];
    }
    if (isPlainObject(loaded)) {
      return [{ ...loaded }, false];
    }
    return [null, false];
  } catch {
    // proceed to bounded repair
  }

  // Never auto-close an unterminated string literal (prevents silent partial writes!)
  if (hasUnterminatedJsonString(text)) {
    return [null, false];
  }

  let candidate = text;
  const attempts = Math.max(1, Math.min(maxAttempts, 2));
  for (let pass = 0; pass < attempts; pass += 1) {
    const m = FENCE_RE.exec(candidate);
    if (m && m[1] !== undefined) {
      candidate = m[1].trim();
    }
    candidate = stripTrailingCommasOutsideStrings(candidate);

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
    for (let k = openStack.length - 1; k >= 0; k -= 1) {
      candidate += openStack[k] === "{" ? "}" : "]";
    }

    try {
      const loaded: unknown = JSON.parse(candidate);
      if (isPlainObject(loaded)) {
        return [{ ...loaded }, true];
      }
    } catch {
      // continue to next bounded pass
    }
  }

  return [null, false];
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

function validateNode(
  value: unknown,
  schema: Record<string, unknown>,
  nodePath: string,
  violations: string[],
): void {
  const expectedType = schema["type"];
  if (typeof expectedType === "string") {
    if (!matchesJsonType(value, expectedType)) {
      violations.push(
        `${nodePath}: expected type '${expectedType}', got '${runtimeTypeName(value)}'`,
      );
      return;
    }
  } else if (Array.isArray(expectedType)) {
    const matched = expectedType.some(
      (t) => typeof t === "string" && matchesJsonType(value, t),
    );
    if (!matched) {
      violations.push(
        `${nodePath}: expected one of ${JSON.stringify(expectedType)}, got '${runtimeTypeName(value)}'`,
      );
      return;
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
  }

  if (typeof value === "number") {
    const minimum = schema["minimum"];
    const maximum = schema["maximum"];
    if (typeof minimum === "number" && value < minimum) {
      violations.push(`${nodePath}: value ${value} < minimum ${minimum}`);
    }
    if (typeof maximum === "number" && value > maximum) {
      violations.push(`${nodePath}: value ${value} > maximum ${maximum}`);
    }
  }

  if (Array.isArray(value)) {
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
    options: { malformedJson?: boolean; rawJsonText?: string | null } = {},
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
      const [parsed, didRepair] = repairToolJsonBounded(rawStr);
      if (parsed === null) {
        const reason = hasUnterminatedJsonString(rawStr)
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
      const [parsed, didRepair] = repairToolJsonBounded(rawArgs);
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

export function validateFieldOrdering(
  schema: Record<string, unknown>,
  options: { evidenceFields?: readonly string[]; decisionFields?: readonly string[] } = {},
): string[] {
  const props = schema["properties"];
  if (!isPlainObject(props)) return [];
  const keys = Object.keys(props);
  const evidence = new Set(options.evidenceFields ?? ["evidence", "reason", "rationale", "verbatim_evidence"]);
  const decision = new Set(options.decisionFields ?? ["decision", "verdict", "label", "passed", "action_index"]);
  let lastEvidence = -1;
  let firstDecision = Number.POSITIVE_INFINITY;
  keys.forEach((k, idx) => {
    if (evidence.has(k)) lastEvidence = Math.max(lastEvidence, idx);
    if (decision.has(k)) firstDecision = Math.min(firstDecision, idx);
  });
  if (lastEvidence !== -1 && firstDecision < lastEvidence) {
    return [
      `Decision field appears before evidence field (decision@${firstDecision} < evidence@${lastEvidence}); place reasoning/evidence first.`,
    ];
  }
  return [];
}

export function lintStrictSchema(schema: Record<string, unknown>, depth = 0): string[] {
  const violations: string[] = [];
  if (depth > 5) {
    violations.push(`Schema nesting depth ${depth} exceeds strict max depth 5`);
    return violations;
  }
  if (schema["type"] === "object") {
    if (schema["additionalProperties"] !== false) {
      violations.push("Strict object schema must set additionalProperties=false");
    }
    const props = isPlainObject(schema["properties"]) ? schema["properties"] : {};
    const req = new Set(Array.isArray(schema["required"]) ? schema["required"].map(String) : []);
    for (const key of Object.keys(props)) {
      if (!req.has(key)) {
        violations.push(`Strict object schema missing required key '${key}'`);
      }
      const child = props[key];
      if (isPlainObject(child)) {
        violations.push(...lintStrictSchema(child, depth + 1));
      }
    }
  } else if (schema["type"] === "array" && isPlainObject(schema["items"])) {
    violations.push(...lintStrictSchema(schema["items"], depth + 1));
  }
  return violations;
}

export class JsonSchemaTransformer {
  public static compileForProvider(
    schema: Record<string, unknown>,
    provider: "openai" | "anthropic" | "gemini",
  ): Record<string, unknown> {
    const clone = JSON.parse(JSON.stringify(schema)) as Record<string, unknown>;
    const walk = (node: Record<string, unknown>): void => {
      if (provider === "gemini") {
        delete node["additionalProperties"];
        delete node["$schema"];
      }
      if (provider === "openai" && node["type"] === "object") {
        node["additionalProperties"] = false;
        const props = isPlainObject(node["properties"]) ? node["properties"] : {};
        node["required"] = Object.keys(props);
      }
      if (isPlainObject(node["properties"])) {
        for (const child of Object.values(node["properties"])) {
          if (isPlainObject(child)) walk(child);
        }
      }
      if (isPlainObject(node["items"])) {
        walk(node["items"]);
      }
    };
    walk(clone);
    return clone;
  }
}
