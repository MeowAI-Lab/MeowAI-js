/**
 * Stage-3 Lossless Non-JSON Compact Tabular Codecs (CSV / TSV / TOON) + Typed Row Validation.
 */

import {
  StructuredContractError,
  type TypedSchemaContract,
  maybeEncodeToon,
  validateTypedPayload,
} from "@meowai/core";

import { SchemaValidationError } from "../../domain/errors.js";

export type TabularFormat = "csv" | "tsv" | "toon";

const TOON_HEADER_RE = /^[A-Za-z0-9_]+\[(\d+)\]\{([^}]+)\}\s*:$/;

function escapeCell(value: unknown, delimiter: string): string {
  const s = value === null || value === undefined ? "" : String(value);
  if (s.includes(delimiter) || s.includes('"') || s.includes("\n") || s.includes("\r")) {
    return `"${s.replaceAll('"', '""')}"`;
  }
  return s;
}

function parseDelimitedRows(text: string, delimiter: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let cell = "";
  let inQuotes = false;
  let i = 0;
  const n = text.length;
  while (i < n) {
    const ch = text[i]!;
    if (inQuotes) {
      if (ch === '"') {
        if (i + 1 < n && text[i + 1] === '"') {
          cell += '"';
          i += 2;
          continue;
        }
        inQuotes = false;
        i += 1;
        continue;
      }
      cell += ch;
      i += 1;
      continue;
    }
    if (ch === '"' && cell.length === 0) {
      inQuotes = true;
      i += 1;
      continue;
    }
    if (ch === delimiter) {
      row.push(cell);
      cell = "";
      i += 1;
      continue;
    }
    if (ch === "\r" || ch === "\n") {
      if (ch === "\r" && i + 1 < n && text[i + 1] === "\n") i += 1;
      row.push(cell);
      cell = "";
      if (row.some((c) => c.trim().length > 0)) rows.push(row);
      row = [];
      i += 1;
      continue;
    }
    cell += ch;
    i += 1;
  }
  if (cell.length > 0 || row.length > 0) {
    row.push(cell);
    if (row.some((c) => c.trim().length > 0)) rows.push(row);
  }
  return rows;
}

function coerceRowBySchema(
  rawRow: Readonly<Record<string, string>>,
  schema: Record<string, unknown>,
): Record<string, unknown> {
  const props =
    schema["properties"] && typeof schema["properties"] === "object"
      ? (schema["properties"] as Record<string, Record<string, unknown>>)
      : {};
  const out: Record<string, unknown> = {};
  for (const [k, rawVal] of Object.entries(rawRow)) {
    const stripped = rawVal.trim();
    if (stripped === "" || stripped.toLowerCase() === "null" || stripped.toLowerCase() === "none") {
      out[k] = null;
      continue;
    }
    const fieldSchema = props[k];
    const t = fieldSchema?.["type"];
    const wantsNumber =
      t === "integer" ||
      t === "number" ||
      (Array.isArray(t) && (t.includes("integer") || t.includes("number")));
    const wantsBool = t === "boolean" || (Array.isArray(t) && t.includes("boolean"));
    if (wantsNumber && /^-?\d+(?:\.\d+)?$/.test(stripped)) {
      out[k] = Number(stripped);
    } else if (wantsBool && (stripped.toLowerCase() === "true" || stripped.toLowerCase() === "false")) {
      out[k] = stripped.toLowerCase() === "true";
    } else {
      out[k] = stripped;
    }
  }
  return out;
}

export class TabularStructuredCodec {
  public static encodeCsv(
    rows: ReadonlyArray<Readonly<Record<string, unknown>>>,
    options: { fields?: readonly string[]; delimiter?: string } = {},
  ): string {
    if (rows.length === 0) return "";
    const delimiter = options.delimiter ?? ",";
    const cols = options.fields
      ? [...options.fields]
      : [...new Set(rows.flatMap((r) => Object.keys(r)))];
    const lines: string[] = [cols.map((c) => escapeCell(c, delimiter)).join(delimiter)];
    for (const row of rows) {
      lines.push(cols.map((c) => escapeCell(row[c], delimiter)).join(delimiter));
    }
    return lines.join("\n");
  }

  public static decodeCsv(
    text: string,
    options: { delimiter?: string } = {},
  ): Array<Record<string, string>> {
    const cleaned = text.trim();
    if (!cleaned) return [];
    const parsedRows = parseDelimitedRows(cleaned, options.delimiter ?? ",");
    if (parsedRows.length === 0) return [];
    const header = parsedRows[0]!.map((h) => h.trim());
    const records: Array<Record<string, string>> = [];
    for (let i = 1; i < parsedRows.length; i += 1) {
      const row = parsedRows[i]!;
      if (row.length !== header.length) {
        throw new SchemaValidationError(
          `Tabular row ${i + 1} column count mismatch: expected ${header.length}, got ${row.length}.`,
          { violations: [`row_${i + 1}_col_mismatch`] },
        );
      }
      const rec: Record<string, string> = {};
      for (let c = 0; c < header.length; c += 1) {
        rec[header[c]!] = row[c]!;
      }
      records.push(rec);
    }
    return records;
  }

  public static encodeTsv(
    rows: ReadonlyArray<Readonly<Record<string, unknown>>>,
    options: { fields?: readonly string[] } = {},
  ): string {
    return TabularStructuredCodec.encodeCsv(rows, { fields: options.fields, delimiter: "\t" });
  }

  public static decodeTsv(text: string): Array<Record<string, string>> {
    return TabularStructuredCodec.decodeCsv(text, { delimiter: "\t" });
  }

  public static encodeToonLossless(
    rows: ReadonlyArray<Readonly<Record<string, unknown>>>,
    options: { tableName?: string; fields?: readonly string[] } = {},
  ): string {
    const tableName = options.tableName ?? "items";
    if (rows.length === 0) return `${tableName}[0]{}:`;
    const cols = options.fields
      ? [...options.fields]
      : [...new Set(rows.flatMap((r) => Object.keys(r)))];
    const header = `${tableName}[${rows.length}]{${cols.join(",")}}:`;
    const body = rows.map((row) => cols.map((c) => escapeCell(row[c], ",")).join(","));
    return `${header}\n${body.join("\n")}`;
  }

  public static encodeToonOrJson(
    rows: ReadonlyArray<Readonly<Record<string, unknown>>>,
    options: { tableName?: string; minRows?: number; minColOverlap?: number } = {},
  ): readonly [string, "toon" | "json"] {
    const [, useToon] = maybeEncodeToon(rows, {
      minRows: options.minRows ?? 2,
      minColOverlap: options.minColOverlap ?? 0.7,
    });
    if (!useToon) {
      return [JSON.stringify(rows), "json"] as const;
    }
    return [TabularStructuredCodec.encodeToonLossless(rows, { tableName: options.tableName }), "toon"] as const;
  }

  public static decodeToon(text: string): Array<Record<string, string>> {
    const cleaned = text.trim();
    if (!cleaned) return [];
    const lines = cleaned.split(/\r?\n/);
    const m = TOON_HEADER_RE.exec(lines[0]!.trim());
    if (!m) {
      throw new SchemaValidationError(`Invalid TOON header: ${lines[0]!.slice(0, 80)}`, {
        violations: ["invalid_toon_header"],
      });
    }
    const declaredCount = Number.parseInt(m[1]!, 10);
    const cols = m[2]!
      .split(",")
      .map((c) => c.trim())
      .filter(Boolean);
    const body = lines.slice(1).join("\n").trim();
    if (declaredCount === 0 && !body) return [];
    const rows = parseDelimitedRows(body, ",");
    if (rows.length !== declaredCount) {
      throw new SchemaValidationError(
        `TOON row count mismatch: header declared ${declaredCount}, parsed ${rows.length}.`,
        { violations: ["toon_row_count_mismatch"] },
      );
    }
    const records: Array<Record<string, string>> = [];
    for (let i = 0; i < rows.length; i += 1) {
      const row = rows[i]!;
      if (row.length !== cols.length) {
        throw new SchemaValidationError(
          `TOON row ${i + 1} column count mismatch: expected ${cols.length}, got ${row.length}.`,
          { violations: [`toon_row_${i + 1}_col_mismatch`] },
        );
      }
      const rec: Record<string, string> = {};
      for (let c = 0; c < cols.length; c += 1) {
        rec[cols[c]!] = row[c]!;
      }
      records.push(rec);
    }
    return records;
  }

  public static decodeTypedRows<T extends Record<string, unknown>>(
    text: string,
    contract: TypedSchemaContract<T>,
    options: { fmt?: TabularFormat } = {},
  ): T[] {
    let cleaned = text.trim();
    if (cleaned.startsWith("```")) {
      const lines = cleaned.split(/\r?\n/);
      if (lines.length >= 2 && lines[lines.length - 1]!.trim() === "```") {
        cleaned = lines.slice(1, -1).join("\n").trim();
      }
    }
    const fmt = options.fmt ?? "csv";
    const rawRows =
      fmt === "csv"
        ? TabularStructuredCodec.decodeCsv(cleaned)
        : fmt === "tsv"
          ? TabularStructuredCodec.decodeTsv(cleaned)
          : TabularStructuredCodec.decodeToon(cleaned);
    const typed: T[] = [];
    for (let i = 0; i < rawRows.length; i += 1) {
      const coerced = coerceRowBySchema(rawRows[i]!, contract.jsonSchema);
      try {
        typed.push(validateTypedPayload(coerced, contract));
      } catch (err) {
        if (err instanceof StructuredContractError) {
          throw new SchemaValidationError(
            `Tabular row ${i + 1} failed typed validation: ${err.message}`,
            { violations: err.violations },
          );
        }
        throw err;
      }
    }
    return typed;
  }
}
