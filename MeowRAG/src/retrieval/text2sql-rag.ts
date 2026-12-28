/**
 * Phase 8B: High-Precision Text2SQL Zero-Hallucination Helpers.
 *
 * 1. `SchemaFormulaRegistry`: ER / Schema / Authoritative KPI Formula RAG registry
 *    rendering compact grounded schema & formula context before SQL synthesis.
 * 2. `ChainOfTableExecutor`: Deterministic, zero-`eval()` multi-step tabular reasoning
 *    engine (`filter_rows`, `add_computed_column`, `sort_rows`, `top_n`, `group_aggregate`,
 *    `select_columns`) with step-by-step audit trace.
 */

import { tokenizeBm25 } from "./bm25.js";

export interface TableSchemaSpec {
  readonly table_name: string;
  readonly description: string;
  readonly columns: Readonly<Record<string, string>>;
  readonly primary_key?: string;
  readonly sample_values?: Readonly<Record<string, readonly unknown[]>>;
}

export interface ERRelationSpec {
  readonly left_table: string;
  readonly left_column: string;
  readonly right_table: string;
  readonly right_column: string;
  readonly relation_type?: string;
  readonly description?: string;
}

export interface FormulaSpec {
  readonly metric_name: string;
  readonly sql_expression: string;
  readonly description: string;
  readonly tables_required?: readonly string[];
  readonly unit?: string;
}

export interface OntologySchemaImportResult {
  readonly tables_imported: number;
  readonly relations_imported: number;
  readonly formulas_imported: number;
  readonly aliases_imported: number;
  readonly ontology_version: string | null;
}

export class SchemaFormulaRegistry {
  private readonly tables = new Map<string, TableSchemaSpec>();
  private readonly relations: ERRelationSpec[] = [];
  private readonly formulas = new Map<string, FormulaSpec>();
  private readonly glossaryAliases = new Map<string, string>();
  private ontologyVersion: string | null = null;

  public registerTable(spec: TableSchemaSpec): void {
    this.tables.set(spec.table_name.toLowerCase(), spec);
  }

  public registerRelation(spec: ERRelationSpec): void {
    this.relations.push(spec);
  }

  public registerFormula(spec: FormulaSpec): void {
    this.formulas.set(spec.metric_name.toLowerCase(), spec);
  }

  public registerGlossaryAlias(alias: string, canonicalTerm: string): void {
    const cleanAlias = alias.trim().toLowerCase();
    const cleanCanonical = canonicalTerm.trim();
    if (!cleanAlias || !cleanCanonical) return;
    this.glossaryAliases.set(cleanAlias, cleanCanonical);
  }

  public getOntologyVersion(): string | null {
    return this.ontologyVersion;
  }

  public getGlossaryAliases(): ReadonlyMap<string, string> {
    return this.glossaryAliases;
  }

  public resolveGlossaryAlias(term: string): string | null {
    return this.glossaryAliases.get(term.trim().toLowerCase()) ?? null;
  }

  public importOntologySchemaHints(hints: Record<string, unknown>): OntologySchemaImportResult {
    let tablesImported = 0;
    let relationsImported = 0;
    let formulasImported = 0;
    let aliasesImported = 0;

    const rawVersion = hints["ontology_version"];
    if (typeof rawVersion === "string" && rawVersion.trim()) {
      this.ontologyVersion = rawVersion.trim();
    }

    const rawTables = hints["tables"];
    if (Array.isArray(rawTables)) {
      for (const item of rawTables) {
        if (!item || typeof item !== "object") continue;
        const rec = item as Record<string, unknown>;
        const tblName = String(rec["table_name"] ?? "").trim();
        if (!tblName) continue;
        const rawCols = rec["columns"];
        const cols: Record<string, string> = {};
        if (rawCols && typeof rawCols === "object") {
          for (const [k, v] of Object.entries(rawCols as Record<string, unknown>)) {
            cols[k] = String(v);
          }
        }
        this.registerTable({
          table_name: tblName,
          description: String(rec["description"] ?? rec["type_name"] ?? ""),
          columns: cols,
          primary_key: String(rec["primary_key"] ?? "id"),
        });
        tablesImported += 1;
      }
    }

    const rawLinks = hints["er_links"];
    if (Array.isArray(rawLinks)) {
      for (const item of rawLinks) {
        if (!item || typeof item !== "object") continue;
        const rec = item as Record<string, unknown>;
        const src = String(rec["source_type"] ?? "").toLowerCase();
        const dst = String(rec["target_type"] ?? "").toLowerCase();
        if (!src || !dst) continue;
        this.registerRelation({
          left_table: src,
          left_column: String(rec["source_column"] ?? "id"),
          right_table: dst,
          right_column: String(rec["target_column"] ?? `${src}_id`),
          relation_type: String(rec["cardinality"] ?? "1:N"),
          description: String(rec["description"] ?? rec["link_name"] ?? ""),
        });
        relationsImported += 1;
      }
    }

    const rawFormulas = hints["formulas"];
    if (Array.isArray(rawFormulas)) {
      for (const item of rawFormulas) {
        if (!item || typeof item !== "object") continue;
        const rec = item as Record<string, unknown>;
        const metricName = String(rec["metric_name"] ?? rec["name"] ?? "").trim();
        const sqlExpr = String(
          rec["sql_expression"] ?? rec["expression"] ?? rec["formula"] ?? "",
        ).trim();
        if (!metricName || !sqlExpr) continue;
        const rawTablesReq = rec["tables_required"] ?? rec["tables"];
        const tablesReq = Array.isArray(rawTablesReq)
          ? rawTablesReq.map((t) => String(t).trim()).filter(Boolean)
          : undefined;
        const unitRaw = rec["unit"];
        const unit = typeof unitRaw === "string" && unitRaw.trim() ? unitRaw.trim() : undefined;
        this.registerFormula({
          metric_name: metricName,
          sql_expression: sqlExpr,
          description: String(rec["description"] ?? ""),
          ...(tablesReq && tablesReq.length > 0 ? { tables_required: tablesReq } : {}),
          ...(unit ? { unit } : {}),
        });
        formulasImported += 1;
      }
    }

    const rawAliases = hints["glossary_aliases"];
    if (Array.isArray(rawAliases)) {
      for (const item of rawAliases) {
        if (!item || typeof item !== "object") continue;
        const rec = item as Record<string, unknown>;
        const canonical = String(rec["canonical"] ?? rec["term"] ?? rec["target"] ?? "").trim();
        if (!canonical) continue;
        if (typeof rec["alias"] === "string" && rec["alias"].trim()) {
          this.registerGlossaryAlias(rec["alias"], canonical);
          aliasesImported += 1;
        }
        if (Array.isArray(rec["aliases"])) {
          for (const a of rec["aliases"]) {
            if (typeof a === "string" && a.trim()) {
              this.registerGlossaryAlias(a, canonical);
              aliasesImported += 1;
            }
          }
        }
      }
    } else if (rawAliases && typeof rawAliases === "object") {
      for (const [key, val] of Object.entries(rawAliases as Record<string, unknown>)) {
        if (typeof val === "string" && val.trim()) {
          this.registerGlossaryAlias(key, val);
          aliasesImported += 1;
        } else if (Array.isArray(val)) {
          // Support canonical -> [alias1, alias2] shape
          for (const alias of val) {
            if (typeof alias === "string" && alias.trim()) {
              this.registerGlossaryAlias(alias, key);
              aliasesImported += 1;
            }
          }
        }
      }
    }

    return {
      tables_imported: tablesImported,
      relations_imported: relationsImported,
      formulas_imported: formulasImported,
      aliases_imported: aliasesImported,
      ontology_version: this.ontologyVersion,
    };
  }

  public ingestOntologyHints(hints: Record<string, unknown>): void {
    this.importOntologySchemaHints(hints);
  }

  public retrieveContext(
    query: string,
    options: { maxTables?: number; maxFormulas?: number } = {},
  ): {
    tables: TableSchemaSpec[];
    relations: ERRelationSpec[];
    formulas: FormulaSpec[];
  } {
    const maxTables = Math.max(1, options.maxTables ?? 4);
    const maxFormulas = Math.max(1, options.maxFormulas ?? 4);
    let expandedQuery = query;
    const rawLower = query.toLowerCase();
    for (const [alias, canonical] of this.glossaryAliases.entries()) {
      if (rawLower.includes(alias)) {
        expandedQuery = `${expandedQuery} ${canonical}`;
      }
    }
    const qToks = new Set(tokenizeBm25(expandedQuery));
    const qLower = expandedQuery.toLowerCase();

    const overlapScore = (text: string): number => {
      const toks = new Set(tokenizeBm25(text));
      let hits = 0;
      for (const t of qToks) {
        if (toks.has(t)) hits += 1;
      }
      return qToks.size > 0 ? hits / qToks.size : 0;
    };

    const scoredFormulas: Array<[number, FormulaSpec]> = [];
    for (const f of this.formulas.values()) {
      const text = `${f.metric_name} ${f.description} ${f.sql_expression} ${(f.tables_required ?? []).join(" ")}`;
      let score = overlapScore(text);
      if (qLower.includes(f.metric_name.toLowerCase())) score += 0.5;
      if (score > 0) scoredFormulas.push([score, f]);
    }
    scoredFormulas.sort((a, b) => b[0] - a[0]);
    const selectedFormulas = scoredFormulas.slice(0, maxFormulas).map(([, f]) => f);

    const requiredFromFormulas = new Set<string>();
    for (const f of selectedFormulas) {
      for (const t of f.tables_required ?? []) {
        requiredFromFormulas.add(t.toLowerCase());
      }
    }

    const scoredTables: Array<[number, TableSchemaSpec]> = [];
    for (const t of this.tables.values()) {
      const colDesc = Object.entries(t.columns)
        .map(([k, v]) => `${k} ${v}`)
        .join(" ");
      let score = overlapScore(`${t.table_name} ${t.description} ${colDesc}`);
      if (qLower.includes(t.table_name.toLowerCase())) score += 0.6;
      if (requiredFromFormulas.has(t.table_name.toLowerCase())) score += 0.8;
      if (score > 0) scoredTables.push([score, t]);
    }
    scoredTables.sort((a, b) => b[0] - a[0]);
    const selectedTables = scoredTables.slice(0, maxTables).map(([, t]) => t);
    const selectedNames = new Set(selectedTables.map((t) => t.table_name.toLowerCase()));

    const selectedRelations = this.relations.filter(
      (r) =>
        selectedNames.has(r.left_table.toLowerCase()) ||
        selectedNames.has(r.right_table.toLowerCase()),
    );

    return {
      tables: selectedTables,
      relations: selectedRelations,
      formulas: selectedFormulas,
    };
  }

  public renderPromptBlock(query: string): string {
    const ctx = this.retrieveContext(query);
    const lines: string[] = [];
    if (ctx.tables.length > 0) {
      lines.push("### Grounded SQL Tables");
      for (const t of ctx.tables) {
        const cols = Object.entries(t.columns)
          .map(([k, v]) => `${k}(${v})`)
          .join(", ");
        lines.push(`- ${t.table_name}: ${t.description} | Columns: ${cols}`);
      }
    }
    if (ctx.relations.length > 0) {
      lines.push("### Grounded ER Joins");
      for (const r of ctx.relations) {
        lines.push(
          `- ${r.left_table}.${r.left_column} = ${r.right_table}.${r.right_column} (${r.relation_type ?? "N:1"}) ${r.description ?? ""}`.trim(),
        );
      }
    }
    if (ctx.formulas.length > 0) {
      lines.push("### Authoritative Metric Formulas");
      for (const f of ctx.formulas) {
        const unitStr = f.unit ? ` [unit=${f.unit}]` : "";
        lines.push(`- ${f.metric_name}: \`${f.sql_expression}\`${unitStr} — ${f.description}`);
      }
    }
    return lines.join("\n");
  }
}

export type TableStepOp =
  | "filter_rows"
  | "add_computed_column"
  | "sort_rows"
  | "top_n"
  | "group_aggregate"
  | "select_columns";

export interface TableStep {
  readonly op: TableStepOp;
  readonly params: Readonly<Record<string, unknown>>;
}

export interface ChainOfTableTrace {
  readonly final_rows: Array<Record<string, unknown>>;
  readonly step_history: Array<Record<string, unknown>>;
}

function asFloat(val: unknown): number {
  const n = Number(val);
  if (Number.isNaN(n)) {
    throw new Error(`Expected numeric value, got ${JSON.stringify(val)}`);
  }
  return n;
}

function matchTableFilter(val: unknown, op: string, target: unknown): boolean {
  if (op === "eq") return val === target;
  if (op === "neq") return val !== target;
  if (op === "gt") return asFloat(val) > asFloat(target);
  if (op === "gte") return asFloat(val) >= asFloat(target);
  if (op === "lt") return asFloat(val) < asFloat(target);
  if (op === "lte") return asFloat(val) <= asFloat(target);
  if (op === "contains") return String(val).toLowerCase().includes(String(target).toLowerCase());
  return false;
}

export class ChainOfTableExecutor {
  public execute(
    rows: ReadonlyArray<Record<string, unknown>>,
    steps: readonly TableStep[],
  ): ChainOfTableTrace {
    let current: Array<Record<string, unknown>> = rows.map((r) => ({ ...r }));
    const history: Array<Record<string, unknown>> = [];

    for (let idx = 0; idx < steps.length; idx += 1) {
      const step = steps[idx]!;
      const beforeCnt = current.length;

      if (step.op === "filter_rows") {
        const col = String(step.params["column"]);
        const op = String(step.params["op"] ?? "eq");
        const target = step.params["value"];
        current = current.filter((row) => {
          const val = row[col];
          return val !== undefined && val !== null && matchTableFilter(val, op, target);
        });
      } else if (step.op === "add_computed_column") {
        const newCol = String(step.params["new_column"]);
        const expr = String(step.params["expression"]); // add | sub | mul | div | ratio_pct
        const leftCol = String(step.params["left"]);
        const rightKey = step.params["right"];
        const rightScalar = step.params["right_scalar"];

        for (const row of current) {
          const lhs = asFloat(row[leftCol]);
          const rhs = rightScalar !== undefined ? asFloat(rightScalar) : asFloat(row[String(rightKey)]);
          let out: number | null;
          if (expr === "add") out = lhs + rhs;
          else if (expr === "sub") out = lhs - rhs;
          else if (expr === "mul") out = lhs * rhs;
          else if (expr === "div") out = rhs !== 0 ? Number((lhs / rhs).toFixed(6)) : null;
          else if (expr === "ratio_pct") out = rhs !== 0 ? Number(((lhs / rhs) * 100).toFixed(4)) : null;
          else throw new Error(`Unsupported arithmetic expression: ${JSON.stringify(expr)}`);
          row[newCol] = out;
        }
      } else if (step.op === "sort_rows") {
        const col = String(step.params["column"]);
        const desc = Boolean(step.params["descending"] ?? false);
        current = [...current].sort((a, b) => {
          const av = a[col];
          const bv = b[col];
          const aNum = typeof av === "number" ? av : Number.NaN;
          const bNum = typeof bv === "number" ? bv : Number.NaN;
          let cmp: number;
          if (!Number.isNaN(aNum) && !Number.isNaN(bNum)) {
            cmp = aNum - bNum;
          } else {
            cmp = String(av ?? "").localeCompare(String(bv ?? ""));
          }
          return desc ? -cmp : cmp;
        });
      } else if (step.op === "top_n") {
        const n = Math.max(0, Math.trunc(Number(step.params["n"] ?? 5)));
        current = current.slice(0, n);
      } else if (step.op === "group_aggregate") {
        const groupCol = String(step.params["group_by"]);
        const aggCol = String(step.params["agg_column"]);
        const aggFn = String(step.params["agg_fn"] ?? "sum");
        const outCol = String(step.params["output_column"] ?? `${aggFn}_${aggCol}`);
        const buckets = new Map<unknown, Array<Record<string, unknown>>>();
        for (const row of current) {
          const g = row[groupCol];
          const arr = buckets.get(g) ?? [];
          arr.push(row);
          buckets.set(g, arr);
        }
        const aggregated: Array<Record<string, unknown>> = [];
        for (const [gVal, grpRows] of buckets.entries()) {
          const nums = grpRows
            .map((r) => r[aggCol])
            .filter((v) => v !== undefined && v !== null)
            .map(asFloat);
          let resVal: number | null;
          if (aggFn === "count") resVal = grpRows.length;
          else if (nums.length === 0) resVal = null;
          else if (aggFn === "sum") resVal = Number(nums.reduce((a, b) => a + b, 0).toFixed(6));
          else if (aggFn === "avg")
            resVal = Number((nums.reduce((a, b) => a + b, 0) / nums.length).toFixed(6));
          else if (aggFn === "min") resVal = Math.min(...nums);
          else if (aggFn === "max") resVal = Math.max(...nums);
          else throw new Error(`Unsupported agg_fn: ${JSON.stringify(aggFn)}`);
          aggregated.push({ [groupCol]: gVal, [outCol]: resVal });
        }
        current = aggregated;
      } else if (step.op === "select_columns") {
        const cols = Array.isArray(step.params["columns"])
          ? (step.params["columns"] as unknown[]).map(String)
          : [];
        current = current.map((r) => {
          const out: Record<string, unknown> = {};
          for (const c of cols) out[c] = r[c];
          return out;
        });
      }

      history.push({
        step: idx + 1,
        op: step.op,
        rows_before: beforeCnt,
        rows_after: current.length,
      });
    }

    return { final_rows: current, step_history: history };
  }
}
