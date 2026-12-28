/**
 * Pure Node.js Zero-Dependency Strict Safe YAML Loader for Ontology-as-Code 5-File Packs.
 *
 * Security invariants:
 * - Explicitly blocks YAML anchors (`&`), aliases (`*`), merge keys (`<<:`), and custom tags (`!tag`, `!!js/...`)
 *   to prevent Billion Laughs / Alias Bomb DoS and arbitrary object deserialization.
 * - Enforces maximum input byte size and maximum nesting depth.
 * - Rejects prototype-polluting keys (`__proto__`, `constructor`, `prototype`).
 */

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

export class YamlSecurityError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "YamlSecurityError";
  }
}

export class YamlParseError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "YamlParseError";
  }
}

const FORBIDDEN_KEYS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

const DEFAULT_MAX_BYTES = 2 * 1024 * 1024;
const DEFAULT_MAX_DEPTH = 24;

interface YamlLine {
  lineNo: number;
  indent: number;
  content: string;
}

function stripUnquotedComment(raw: string): string {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle && raw[i - 1] !== "\\") {
      inDouble = !inDouble;
    } else if (ch === "#" && !inSingle && !inDouble) {
      if (i === 0 || raw[i - 1] === " " || raw[i - 1] === "\t") {
        return raw.slice(0, i).trimEnd();
      }
    }
  }
  return raw.trimEnd();
}

function assertNoForbiddenYamlConstructs(line: string, lineNo: number): void {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle && line[i - 1] !== "\\") {
      inDouble = !inDouble;
      continue;
    }
    if (inSingle || inDouble) continue;

    const prev = i === 0 ? " " : line[i - 1];
    const next = i + 1 < line.length ? line[i + 1] : "";
    const isTokenStart = prev === " " || prev === "\t" || prev === "[" || prev === "{" || prev === "," || prev === ":";

    if (ch === "&" && isTokenStart && /[A-Za-z0-9_-]/.test(next ?? "")) {
      throw new YamlSecurityError(
        `YAML anchor (&) is forbidden at line ${lineNo} (alias bomb protection).`,
      );
    }
    if (ch === "*" && isTokenStart && /[A-Za-z0-9_-]/.test(next ?? "")) {
      throw new YamlSecurityError(
        `YAML alias (*) is forbidden at line ${lineNo} (alias bomb protection).`,
      );
    }
    if (ch === "!" && isTokenStart && next !== "=" && next !== "") {
      throw new YamlSecurityError(
        `YAML custom tag (!) is forbidden at line ${lineNo}.`,
      );
    }
  }

  if (/^\s*<<\s*:/.test(line)) {
    throw new YamlSecurityError(`YAML merge key (<<) is forbidden at line ${lineNo}.`);
  }
}

function findUnquotedColon(text: string): number {
  let inSingle = false;
  let inDouble = false;
  let bracketDepth = 0;
  let braceDepth = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle && text[i - 1] !== "\\") {
      inDouble = !inDouble;
    } else if (!inSingle && !inDouble) {
      if (ch === "[") bracketDepth++;
      else if (ch === "]") bracketDepth = Math.max(0, bracketDepth - 1);
      else if (ch === "{") braceDepth++;
      else if (ch === "}") braceDepth = Math.max(0, braceDepth - 1);
      else if (ch === ":" && bracketDepth === 0 && braceDepth === 0) {
        const next = text[i + 1];
        if (next === undefined || next === " " || next === "\t") {
          return i;
        }
      }
    }
  }
  return -1;
}

function splitFlowElements(inner: string, lineNo: number): string[] {
  const parts: string[] = [];
  let current = "";
  let inSingle = false;
  let inDouble = false;
  let depth = 0;
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      current += ch;
    } else if (ch === '"' && !inSingle && inner[i - 1] !== "\\") {
      inDouble = !inDouble;
      current += ch;
    } else if (!inSingle && !inDouble) {
      if (ch === "[" || ch === "{") {
        depth++;
        current += ch;
      } else if (ch === "]" || ch === "}") {
        depth--;
        if (depth < 0) {
          throw new YamlParseError(`Unbalanced closing delimiter at line ${lineNo}.`);
        }
        current += ch;
      } else if (ch === "," && depth === 0) {
        parts.push(current.trim());
        current = "";
      } else {
        current += ch;
      }
    } else {
      current += ch;
    }
  }
  if (inSingle || inDouble || depth !== 0) {
    throw new YamlParseError(`Unterminated flow expression at line ${lineNo}.`);
  }
  const tail = current.trim();
  if (tail.length > 0) {
    parts.push(tail);
  }
  return parts;
}

function parseScalarOrFlow(raw: string, lineNo: number, depth: number, maxDepth: number): unknown {
  if (depth > maxDepth) {
    throw new YamlSecurityError(`YAML nesting depth exceeded maximum (${maxDepth}) at line ${lineNo}.`);
  }
  const val = raw.trim();
  if (val === "" || val === "null" || val === "~" || val === "Null" || val === "NULL") {
    return null;
  }
  if (val === "true" || val === "True" || val === "TRUE") return true;
  if (val === "false" || val === "False" || val === "FALSE") return false;

  if (val.startsWith('"') && val.endsWith('"') && val.length >= 2) {
    try {
      return JSON.parse(val);
    } catch {
      throw new YamlParseError(`Invalid double-quoted string at line ${lineNo}.`);
    }
  }
  if (val.startsWith("'") && val.endsWith("'") && val.length >= 2) {
    return val.slice(1, -1).replace(/''/g, "'");
  }

  if (val.startsWith("[") && val.endsWith("]")) {
    const inner = val.slice(1, -1).trim();
    if (!inner) return [];
    const elems = splitFlowElements(inner, lineNo);
    return elems.map((el) => parseScalarOrFlow(el, lineNo, depth + 1, maxDepth));
  }

  if (val.startsWith("{") && val.endsWith("}")) {
    const inner = val.slice(1, -1).trim();
    const obj: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
    if (!inner) return { ...obj };
    const elems = splitFlowElements(inner, lineNo);
    for (const el of elems) {
      const colonIdx = findUnquotedColon(el);
      if (colonIdx === -1) {
        throw new YamlParseError(`Invalid flow mapping entry ${JSON.stringify(el)} at line ${lineNo}.`);
      }
      const keyRaw = el.slice(0, colonIdx).trim();
      const key = String(parseScalarOrFlow(keyRaw, lineNo, depth + 1, maxDepth));
      if (FORBIDDEN_KEYS.has(key)) {
        throw new YamlSecurityError(`Forbidden YAML key ${JSON.stringify(key)} at line ${lineNo}.`);
      }
      const valueRaw = el.slice(colonIdx + 1).trim();
      obj[key] = parseScalarOrFlow(valueRaw, lineNo, depth + 1, maxDepth);
    }
    return { ...obj };
  }

  if (/^[+-]?(?:0|[1-9][0-9]*)$/.test(val)) {
    const n = Number(val);
    if (Number.isSafeInteger(n)) return n;
  }
  if (/^[+-]?(?:\d+\.\d*|\.\d+)(?:[eE][+-]?\d+)?$/.test(val)) {
    const n = Number(val);
    if (Number.isFinite(n)) return n;
  }

  return val;
}

function preprocessLines(input: string): YamlLine[] {
  const rawLines = input.replace(/\r\n/g, "\n").split("\n");
  const lines: YamlLine[] = [];
  for (let i = 0; i < rawLines.length; i++) {
    const raw = rawLines[i] ?? "";
    const lineNo = i + 1;
    if (raw.includes("\t")) {
      const leadingTabs = /^\t+/.exec(raw);
      if (leadingTabs) {
        throw new YamlParseError(`Tabs are not allowed for YAML indentation at line ${lineNo}.`);
      }
    }
    const stripped = stripUnquotedComment(raw);
    const trimmed = stripped.trim();
    if (!trimmed || trimmed === "---" || trimmed === "...") continue;
    assertNoForbiddenYamlConstructs(trimmed, lineNo);
    const indent = stripped.length - stripped.trimStart().length;
    lines.push({ lineNo, indent, content: trimmed });
  }
  return lines;
}

function parseBlock(
  lines: readonly YamlLine[],
  startIdx: number,
  expectedIndent: number,
  depth: number,
  maxDepth: number,
): [unknown, number] {
  if (depth > maxDepth) {
    const lineNo = lines[startIdx]?.lineNo ?? 0;
    throw new YamlSecurityError(`YAML nesting depth exceeded maximum (${maxDepth}) at line ${lineNo}.`);
  }
  const first = lines[startIdx];
  if (!first) return [null, startIdx];

  if (first.content === "-" || first.content.startsWith("- ")) {
    return parseSequence(lines, startIdx, expectedIndent, depth, maxDepth);
  }
  return parseMapping(lines, startIdx, expectedIndent, depth, maxDepth);
}

function parseSequence(
  lines: readonly YamlLine[],
  startIdx: number,
  seqIndent: number,
  depth: number,
  maxDepth: number,
): [unknown[], number] {
  const out: unknown[] = [];
  let idx = startIdx;

  while (idx < lines.length) {
    const line = lines[idx];
    if (!line || line.indent < seqIndent) break;
    if (line.indent > seqIndent) {
      throw new YamlParseError(`Unexpected indentation at line ${line.lineNo}.`);
    }
    if (line.content !== "-" && !line.content.startsWith("- ")) break;

    const rest = line.content.length === 1 ? "" : line.content.slice(2).trim();
    idx++;

    if (!rest) {
      const next = lines[idx];
      if (!next || next.indent <= seqIndent) {
        out.push(null);
      } else {
        const [nested, nextIdx] = parseBlock(lines, idx, next.indent, depth + 1, maxDepth);
        out.push(nested);
        idx = nextIdx;
      }
      continue;
    }

    const colonIdx = findUnquotedColon(rest);
    if (colonIdx !== -1 && !rest.startsWith("{") && !rest.startsWith("[")) {
      // Inline mapping item inside sequence: `- key: value`
      const itemObj: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
      const keyRaw = rest.slice(0, colonIdx).trim();
      const key = String(parseScalarOrFlow(keyRaw, line.lineNo, depth + 1, maxDepth));
      if (FORBIDDEN_KEYS.has(key)) {
        throw new YamlSecurityError(`Forbidden YAML key ${JSON.stringify(key)} at line ${line.lineNo}.`);
      }
      const valRaw = rest.slice(colonIdx + 1).trim();
      const itemIndent = seqIndent + 2;

      if (valRaw === "") {
        const next = lines[idx];
        if (next && next.indent > itemIndent) {
          const [nestedVal, nextIdx] = parseBlock(lines, idx, next.indent, depth + 1, maxDepth);
          itemObj[key] = nestedVal;
          idx = nextIdx;
        } else {
          itemObj[key] = null;
        }
      } else {
        itemObj[key] = parseScalarOrFlow(valRaw, line.lineNo, depth + 1, maxDepth);
      }

      // Parse subsequent sibling keys of this inline mapping item
      while (idx < lines.length) {
        const sub = lines[idx];
        if (!sub || sub.indent < itemIndent) break;
        if (sub.indent === seqIndent && (sub.content === "-" || sub.content.startsWith("- "))) break;
        if (sub.indent > itemIndent) {
          throw new YamlParseError(`Unexpected indentation at line ${sub.lineNo}.`);
        }
        const [subMap, nextIdx] = parseMapping(lines, idx, itemIndent, depth + 1, maxDepth);
        Object.assign(itemObj, subMap);
        idx = nextIdx;
        break;
      }

      out.push({ ...itemObj });
    } else {
      out.push(parseScalarOrFlow(rest, line.lineNo, depth + 1, maxDepth));
    }
  }

  return [out, idx];
}

function parseMapping(
  lines: readonly YamlLine[],
  startIdx: number,
  mapIndent: number,
  depth: number,
  maxDepth: number,
): [Record<string, unknown>, number] {
  const obj: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
  let idx = startIdx;

  while (idx < lines.length) {
    const line = lines[idx];
    if (!line || line.indent < mapIndent) break;
    if (line.indent > mapIndent) {
      throw new YamlParseError(`Unexpected indentation at line ${line.lineNo}.`);
    }
    if (line.content === "-" || line.content.startsWith("- ")) {
      break;
    }

    const colonIdx = findUnquotedColon(line.content);
    if (colonIdx === -1) {
      throw new YamlParseError(`Expected key: value mapping at line ${line.lineNo}.`);
    }
    const keyRaw = line.content.slice(0, colonIdx).trim();
    const key = String(parseScalarOrFlow(keyRaw, line.lineNo, depth + 1, maxDepth));
    if (FORBIDDEN_KEYS.has(key)) {
      throw new YamlSecurityError(`Forbidden YAML key ${JSON.stringify(key)} at line ${line.lineNo}.`);
    }

    const valRaw = line.content.slice(colonIdx + 1).trim();
    idx++;

    if (valRaw === "") {
      const next = lines[idx];
      if (!next || next.indent < mapIndent) {
        obj[key] = null;
      } else if (next.indent === mapIndent && (next.content === "-" || next.content.startsWith("- "))) {
        const [seq, nextIdx] = parseSequence(lines, idx, next.indent, depth + 1, maxDepth);
        obj[key] = seq;
        idx = nextIdx;
      } else if (next.indent > mapIndent) {
        const [nested, nextIdx] = parseBlock(lines, idx, next.indent, depth + 1, maxDepth);
        obj[key] = nested;
        idx = nextIdx;
      } else {
        obj[key] = null;
      }
    } else {
      obj[key] = parseScalarOrFlow(valRaw, line.lineNo, depth + 1, maxDepth);
    }
  }

  return [{ ...obj }, idx];
}

export function parseStrictYaml(
  input: string,
  opts?: { maxBytes?: number; maxDepth?: number },
): unknown {
  const maxBytes = opts?.maxBytes ?? DEFAULT_MAX_BYTES;
  const maxDepth = opts?.maxDepth ?? DEFAULT_MAX_DEPTH;
  if (Buffer.byteLength(input, "utf8") > maxBytes) {
    throw new YamlSecurityError(`YAML input exceeds maximum size (${maxBytes} bytes).`);
  }
  const lines = preprocessLines(input);
  if (lines.length === 0) return {};
  const first = lines[0];
  if (!first) return {};
  const [result, nextIdx] = parseBlock(lines, 0, first.indent, 0, maxDepth);
  if (nextIdx < lines.length) {
    throw new YamlParseError(`Trailing unexpected YAML content at line ${lines[nextIdx]?.lineNo ?? 0}.`);
  }
  return result;
}

export interface RawOntologyPackFiles {
  manifest: Record<string, unknown>;
  glossary: Record<string, unknown>;
  taxonomy: Record<string, unknown>;
  schema: Record<string, unknown>;
  rules_actions: Record<string, unknown>;
  ontology_sha256: string;
}

const PACK_FILENAMES = [
  "manifest.yaml",
  "glossary.yaml",
  "taxonomy.yaml",
  "schema.yaml",
  "rules_actions.yaml",
] as const;

export function loadRawOntologyPackDir(packDir: string): RawOntologyPackFiles {
  const hasher = createHash("sha256");
  const loaded: Record<string, Record<string, unknown>> = {};

  for (const fileName of PACK_FILENAMES) {
    const raw = readFileSync(join(packDir, fileName), "utf8");
    hasher.update(`${fileName}\n${raw}\n`);
    const parsed = parseStrictYaml(raw);
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      throw new YamlParseError(`Ontology pack file ${fileName} must contain a top-level mapping.`);
    }
    loaded[fileName] = parsed as Record<string, unknown>;
  }

  return {
    manifest: loaded["manifest.yaml"] ?? {},
    glossary: loaded["glossary.yaml"] ?? {},
    taxonomy: loaded["taxonomy.yaml"] ?? {},
    schema: loaded["schema.yaml"] ?? {},
    rules_actions: loaded["rules_actions.yaml"] ?? {},
    ontology_sha256: hasher.digest("hex"),
  };
}
