/**
 * Ontology-as-Code Compiler (`OntologyCompiler`):
 * - `validatePack()`: reference integrity, taxonomy acyclicity, rule contradiction checks, L2/L3 legality.
 * - `emitJsonSchema()`: JSON Schema 2020-12 for object types.
 * - `emitPgDdl()`: PostgreSQL 16 DDL with FORCE ROW LEVEL SECURITY + NULLIF tenant isolation.
 * - `emitCypherConstraints()`: Neo4j Cypher uniqueness constraints & indexes.
 * - `emitPromptBundle()`: LLM-safe prompt bundle (strips hidden_from_llm, redacts pii_fields, excludes L3_FORBIDDEN).
 */

import type { ObjectType } from "./domain/models.js";
import type { OntologyPack } from "./domain/specs.js";

export interface PackDiagnostic {
  severity: "error" | "warning";
  code: string;
  path: string;
  message: string;
}

export interface PackValidationReport {
  valid: boolean;
  ontology_version: string;
  ontology_sha256: string;
  errors: PackDiagnostic[];
  warnings: PackDiagnostic[];
}

export interface PromptBundle {
  ontology_version: string;
  ontology_sha256: string;
  object_types: Array<{
    type_name: string;
    description: string;
    aliases: string[];
    taxonomy_node: string | null;
    properties: Record<string, string>;
    redacted_pii_fields: string[];
  }>;
  link_types: Array<{
    link_name: string;
    source_type: string;
    target_type: string;
    cardinality: string;
    temporality: string;
    description: string;
  }>;
  glossary_terms: Array<{
    canonical_name: string;
    aliases: string[];
    definition: string;
  }>;
  metric_formulas: Array<{
    name: string;
    expression: string;
    unit: string;
    description: string;
  }>;
  allowed_actions: Array<{
    action_name: string;
    target_type: string;
    permission_level: string;
    description: string;
    required_params: string[];
    requires_hitl_approval: boolean;
  }>;
  system_prompt_text: string;
}

function mapTypeToJsonSchema(typeStr: string): Record<string, unknown> {
  const lower = typeStr.trim().toLowerCase();
  if (lower === "number" || lower === "float" || lower === "double" || lower === "decimal") {
    return { type: "number" };
  }
  if (lower === "int" || lower === "integer") {
    return { type: "integer" };
  }
  if (lower === "bool" || lower === "boolean") {
    return { type: "boolean" };
  }
  if (lower === "array" || lower.endsWith("[]")) {
    return { type: "array" };
  }
  if (lower === "object" || lower === "json" || lower === "jsonb") {
    return { type: "object" };
  }
  return { type: "string" };
}

function mapTypeToPg(typeStr: string): string {
  const lower = typeStr.trim().toLowerCase();
  if (lower === "int" || lower === "integer") return "BIGINT";
  if (lower === "number" || lower === "float" || lower === "double" || lower === "decimal") {
    return "DOUBLE PRECISION";
  }
  if (lower === "bool" || lower === "boolean") return "BOOLEAN";
  if (lower === "object" || lower === "json" || lower === "jsonb" || lower === "array") {
    return "JSONB";
  }
  if (lower === "timestamp" || lower === "datetime") return "TIMESTAMPTZ";
  return "TEXT";
}

function sanitizeIdent(raw: string): string {
  const cleaned = raw.replace(/[^A-Za-z0-9_]/g, "_");
  return /^[A-Za-z_]/.test(cleaned) ? cleaned : `t_${cleaned}`;
}

export class OntologyCompiler {
  public validatePack(pack: OntologyPack): PackValidationReport {
    const errors: PackDiagnostic[] = [];
    const warnings: PackDiagnostic[] = [];

    const objectTypeMap = new Map<string, ObjectType>();
    for (const ot of pack.object_types) {
      if (objectTypeMap.has(ot.type_name)) {
        errors.push({
          severity: "error",
          code: "DUPLICATE_OBJECT_TYPE",
          path: `object_types.${ot.type_name}`,
          message: `Duplicate ObjectType ${JSON.stringify(ot.type_name)}.`,
        });
      }
      objectTypeMap.set(ot.type_name, ot);
    }

    const taxonomyMap = new Map<string, string | null>();
    for (const node of pack.taxonomy.nodes) {
      if (taxonomyMap.has(node.node_id)) {
        errors.push({
          severity: "error",
          code: "DUPLICATE_TAXONOMY_NODE",
          path: `taxonomy.nodes.${node.node_id}`,
          message: `Duplicate TaxonomyNode ${JSON.stringify(node.node_id)}.`,
        });
      }
      taxonomyMap.set(node.node_id, node.parent_id);
    }

    // 1. Taxonomy dangling parent & acyclicity check
    for (const [nodeId, parentId] of taxonomyMap.entries()) {
      if (parentId !== null && !taxonomyMap.has(parentId)) {
        errors.push({
          severity: "error",
          code: "DANGLING_TAXONOMY_PARENT",
          path: `taxonomy.nodes.${nodeId}`,
          message: `TaxonomyNode ${JSON.stringify(nodeId)} references missing parent ${JSON.stringify(parentId)}.`,
        });
      }
    }
    const visitState = new Map<string, 0 | 1 | 2>(); // 0=unvisited, 1=visiting, 2=done
    const detectCycle = (nodeId: string): void => {
      visitState.set(nodeId, 1);
      const parent = taxonomyMap.get(nodeId);
      if (parent && taxonomyMap.has(parent)) {
        const st = visitState.get(parent) ?? 0;
        if (st === 1) {
          errors.push({
            severity: "error",
            code: "TAXONOMY_CYCLE",
            path: `taxonomy.nodes.${nodeId}`,
            message: `Taxonomy cycle detected involving node ${JSON.stringify(nodeId)} -> ${JSON.stringify(parent)}.`,
          });
        } else if (st === 0) {
          detectCycle(parent);
        }
      }
      visitState.set(nodeId, 2);
    };
    for (const nodeId of taxonomyMap.keys()) {
      if ((visitState.get(nodeId) ?? 0) === 0) {
        detectCycle(nodeId);
      }
    }

    // 2. ObjectType taxonomy_node reference integrity
    for (const ot of pack.object_types) {
      if (ot.taxonomy_node && !taxonomyMap.has(ot.taxonomy_node)) {
        errors.push({
          severity: "error",
          code: "MISSING_TAXONOMY_REF",
          path: `object_types.${ot.type_name}.taxonomy_node`,
          message: `ObjectType ${JSON.stringify(ot.type_name)} references unknown taxonomy_node ${JSON.stringify(ot.taxonomy_node)}.`,
        });
      }
    }

    // 3. LinkType endpoint reference integrity
    const linkTypeSet = new Set<string>();
    for (const lt of pack.link_types) {
      if (linkTypeSet.has(lt.link_name)) {
        errors.push({
          severity: "error",
          code: "DUPLICATE_LINK_TYPE",
          path: `link_types.${lt.link_name}`,
          message: `Duplicate LinkType ${JSON.stringify(lt.link_name)}.`,
        });
      }
      linkTypeSet.add(lt.link_name);
      if (!objectTypeMap.has(lt.source_type)) {
        errors.push({
          severity: "error",
          code: "MISSING_LINK_SOURCE_TYPE",
          path: `link_types.${lt.link_name}.source_type`,
          message: `LinkType ${JSON.stringify(lt.link_name)} references unknown source_type ${JSON.stringify(lt.source_type)}.`,
        });
      }
      if (!objectTypeMap.has(lt.target_type)) {
        errors.push({
          severity: "error",
          code: "MISSING_LINK_TARGET_TYPE",
          path: `link_types.${lt.link_name}.target_type`,
          message: `LinkType ${JSON.stringify(lt.link_name)} references unknown target_type ${JSON.stringify(lt.target_type)}.`,
        });
      }
    }

    // 4. Glossary & Formula reference integrity
    for (const term of pack.glossary.terms) {
      for (const linked of term.linked_object_types) {
        if (!objectTypeMap.has(linked)) {
          errors.push({
            severity: "error",
            code: "MISSING_GLOSSARY_OBJECT_TYPE",
            path: `glossary.terms.${term.term_id}`,
            message: `GlossaryTerm ${JSON.stringify(term.term_id)} references unknown ObjectType ${JSON.stringify(linked)}.`,
          });
        }
      }
    }
    for (const formula of pack.glossary.formulas) {
      for (const srcType of formula.source_types) {
        if (!objectTypeMap.has(srcType)) {
          errors.push({
            severity: "error",
            code: "MISSING_FORMULA_SOURCE_TYPE",
            path: `glossary.formulas.${formula.formula_id}`,
            message: `MetricFormula ${JSON.stringify(formula.formula_id)} references unknown ObjectType ${JSON.stringify(srcType)}.`,
          });
        }
      }
    }

    // 5. Rules & Actions maps + reference integrity + contradiction checks
    const ruleMap = new Map<string, (typeof pack.rules)[number]>();
    const actionMap = new Map<string, (typeof pack.actions)[number]>();
    for (const act of pack.actions) {
      if (actionMap.has(act.action_name)) {
        errors.push({
          severity: "error",
          code: "DUPLICATE_ACTION",
          path: `actions.${act.action_name}`,
          message: `Duplicate ActionBinding ${JSON.stringify(act.action_name)}.`,
        });
      }
      actionMap.set(act.action_name, act);
    }

    for (const rule of pack.rules) {
      if (ruleMap.has(rule.rule_id)) {
        errors.push({
          severity: "error",
          code: "DUPLICATE_RULE",
          path: `rules.${rule.rule_id}`,
          message: `Duplicate CausalRule ${JSON.stringify(rule.rule_id)}.`,
        });
      }
      ruleMap.set(rule.rule_id, rule);

      if (!objectTypeMap.has(rule.target_type)) {
        errors.push({
          severity: "error",
          code: "MISSING_RULE_TARGET_TYPE",
          path: `rules.${rule.rule_id}.target_type`,
          message: `Rule ${JSON.stringify(rule.rule_id)} references unknown target_type ${JSON.stringify(rule.target_type)}.`,
        });
      }
      if (rule.recommended_action && !actionMap.has(rule.recommended_action)) {
        errors.push({
          severity: "error",
          code: "MISSING_RULE_RECOMMENDED_ACTION",
          path: `rules.${rule.rule_id}.recommended_action`,
          message: `Rule ${JSON.stringify(rule.rule_id)} references unknown recommended_action ${JSON.stringify(rule.recommended_action)}.`,
        });
      }

      // Contradiction checks within single rule conditions
      const eqByField = new Map<string, unknown>();
      const neqByField = new Map<string, Set<unknown>>();
      const lowerBound = new Map<string, { val: number; strict: boolean }>();
      const upperBound = new Map<string, { val: number; strict: boolean }>();

      for (const cond of rule.conditions) {
        if (cond.op === "eq") {
          if (eqByField.has(cond.field) && eqByField.get(cond.field) !== cond.value) {
            errors.push({
              severity: "error",
              code: "RULE_CONTRADICTION",
              path: `rules.${rule.rule_id}.conditions`,
              message: `Contradictory eq conditions on field ${JSON.stringify(cond.field)} in rule ${JSON.stringify(rule.rule_id)}.`,
            });
          }
          eqByField.set(cond.field, cond.value);
        } else if (cond.op === "neq") {
          let s = neqByField.get(cond.field);
          if (!s) {
            s = new Set<unknown>();
            neqByField.set(cond.field, s);
          }
          s.add(cond.value);
        } else if ((cond.op === "gt" || cond.op === "gte") && typeof cond.value === "number") {
          const prev = lowerBound.get(cond.field);
          if (!prev || cond.value > prev.val || (cond.value === prev.val && cond.op === "gt")) {
            lowerBound.set(cond.field, { val: cond.value, strict: cond.op === "gt" });
          }
        } else if ((cond.op === "lt" || cond.op === "lte") && typeof cond.value === "number") {
          const prev = upperBound.get(cond.field);
          if (!prev || cond.value < prev.val || (cond.value === prev.val && cond.op === "lt")) {
            upperBound.set(cond.field, { val: cond.value, strict: cond.op === "lt" });
          }
        }
      }

      for (const [field, eqVal] of eqByField.entries()) {
        if (neqByField.get(field)?.has(eqVal)) {
          errors.push({
            severity: "error",
            code: "RULE_CONTRADICTION",
            path: `rules.${rule.rule_id}.conditions`,
            message: `Field ${JSON.stringify(field)} has both eq and neq for ${JSON.stringify(eqVal)} in rule ${JSON.stringify(rule.rule_id)}.`,
          });
        }
      }
      for (const [field, lo] of lowerBound.entries()) {
        const hi = upperBound.get(field);
        if (hi && (lo.val > hi.val || (lo.val === hi.val && (lo.strict || hi.strict)))) {
          errors.push({
            severity: "error",
            code: "RULE_CONTRADICTION",
            path: `rules.${rule.rule_id}.conditions`,
            message: `Impossible numeric range on field ${JSON.stringify(field)} in rule ${JSON.stringify(rule.rule_id)}.`,
          });
        }
      }
    }

    // 6. Action reference integrity + L2/L3 legality
    for (const act of pack.actions) {
      if (!objectTypeMap.has(act.target_type)) {
        errors.push({
          severity: "error",
          code: "MISSING_ACTION_TARGET_TYPE",
          path: `actions.${act.action_name}.target_type`,
          message: `Action ${JSON.stringify(act.action_name)} references unknown target_type ${JSON.stringify(act.target_type)}.`,
        });
      }
      for (const preId of act.precondition_rule_ids) {
        if (!ruleMap.has(preId)) {
          errors.push({
            severity: "error",
            code: "MISSING_PRECONDITION_RULE",
            path: `actions.${act.action_name}.precondition_rule_ids`,
            message: `Action ${JSON.stringify(act.action_name)} references unknown precondition rule ${JSON.stringify(preId)}.`,
          });
        }
      }
      for (const blkId of act.blocking_rule_ids) {
        if (!ruleMap.has(blkId)) {
          errors.push({
            severity: "error",
            code: "MISSING_BLOCKING_RULE",
            path: `actions.${act.action_name}.blocking_rule_ids`,
            message: `Action ${JSON.stringify(act.action_name)} references unknown blocking rule ${JSON.stringify(blkId)}.`,
          });
        }
        if (act.precondition_rule_ids.includes(blkId)) {
          errors.push({
            severity: "error",
            code: "RULE_CONTRADICTION",
            path: `actions.${act.action_name}`,
            message: `Action ${JSON.stringify(act.action_name)} lists rule ${JSON.stringify(blkId)} as both precondition and blocking.`,
          });
        }
      }

      if (act.permission_level === "L2_APPROVAL" && !act.requires_hitl_approval) {
        errors.push({
          severity: "error",
          code: "INVALID_L2_ACTION",
          path: `actions.${act.action_name}`,
          message: `L2_APPROVAL action ${JSON.stringify(act.action_name)} must set requires_hitl_approval=true.`,
        });
      }
      if (act.permission_level === "L3_FORBIDDEN") {
        if (!act.requires_hitl_approval) {
          errors.push({
            severity: "error",
            code: "INVALID_L3_ACTION",
            path: `actions.${act.action_name}`,
            message: `L3_FORBIDDEN action ${JSON.stringify(act.action_name)} must set requires_hitl_approval=true.`,
          });
        }
        if (act.required_roles.includes("public")) {
          errors.push({
            severity: "error",
            code: "INVALID_L3_PUBLIC_ROLE",
            path: `actions.${act.action_name}.required_roles`,
            message: `L3_FORBIDDEN action ${JSON.stringify(act.action_name)} cannot allow 'public' role.`,
          });
        }
        if (act.bound_tool_name !== null) {
          warnings.push({
            severity: "warning",
            code: "L3_BOUND_TOOL",
            path: `actions.${act.action_name}.bound_tool_name`,
            message: `L3_FORBIDDEN action ${JSON.stringify(act.action_name)} should not bind an executable tool.`,
          });
        }
      }
    }

    return {
      valid: errors.length === 0,
      ontology_version: pack.manifest.ontology_version,
      ontology_sha256: pack.manifest.ontology_sha256,
      errors,
      warnings,
    };
  }

  public emitJsonSchema(pack: OntologyPack): Record<string, unknown> {
    const defs: Record<string, unknown> = {};
    for (const ot of pack.object_types) {
      const properties: Record<string, unknown> = {};
      for (const [propName, propType] of Object.entries(ot.properties_schema)) {
        properties[propName] = {
          ...mapTypeToJsonSchema(propType),
          ...(ot.pii_fields.includes(propName) ? { "x-pii": true } : {}),
        };
      }
      defs[ot.type_name] = {
        type: "object",
        title: ot.type_name,
        description: ot.description,
        additionalProperties: false,
        properties,
        "x-primary-key": ot.primary_key,
        "x-hidden-from-llm": ot.hidden_from_llm,
        "x-pii-fields": ot.pii_fields,
        "x-taxonomy-node": ot.taxonomy_node,
      };
    }

    return {
      $schema: "https://json-schema.org/draft/2020-12/schema",
      $id: `urn:meowontology:${pack.manifest.pack_id}:${pack.manifest.ontology_version}`,
      title: pack.manifest.name,
      "x-ontology-version": pack.manifest.ontology_version,
      "x-ontology-sha256": pack.manifest.ontology_sha256,
      $defs: defs,
    };
  }

  public emitPgDdl(pack: OntologyPack): string {
    const chunks: string[] = [
      `-- Compiled PostgreSQL 16 DDL for Ontology Pack ${pack.manifest.pack_id}@${pack.manifest.ontology_version}`,
      `-- SHA-256: ${pack.manifest.ontology_sha256 || "unhashed"}`,
      "",
    ];

    for (const ot of pack.object_types) {
      const tableName = sanitizeIdent(ot.mapped_sql_table ?? `onto_${ot.type_name.toLowerCase()}`);
      const pkCol = sanitizeIdent(ot.primary_key);
      const colDefs: string[] = [
        `  tenant_id TEXT NOT NULL`,
        `  ${pkCol} TEXT NOT NULL`,
      ];
      for (const [propKey, propType] of Object.entries(ot.properties_schema)) {
        const colName = sanitizeIdent(ot.mapped_columns[propKey] ?? propKey);
        if (colName === "tenant_id" || colName === pkCol) continue;
        colDefs.push(`  ${colName} ${mapTypeToPg(propType)}`);
      }
      colDefs.push(
        `  acl_roles TEXT[] NOT NULL DEFAULT ARRAY['admin']::TEXT[]`,
        `  version INTEGER NOT NULL DEFAULT 1`,
        `  valid_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`,
        `  invalid_at TIMESTAMPTZ`,
        `  expired_at TIMESTAMPTZ`,
        `  git_commit_sha TEXT`,
        `  PRIMARY KEY (tenant_id, ${pkCol})`,
      );

      chunks.push(
        `CREATE TABLE IF NOT EXISTS ${tableName} (\n${colDefs.join(",\n")}\n);`,
        `ALTER TABLE ${tableName} ENABLE ROW LEVEL SECURITY;`,
        `ALTER TABLE ${tableName} FORCE ROW LEVEL SECURITY;`,
        `DROP POLICY IF EXISTS ${tableName}_tenant_isolation ON ${tableName};`,
        `CREATE POLICY ${tableName}_tenant_isolation ON ${tableName}`,
        `  USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))`,
        `  WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''));`,
        "",
      );
    }

    return chunks.join("\n");
  }

  public emitCypherConstraints(pack: OntologyPack): string {
    const lines: string[] = [
      `// Compiled Neo4j Cypher Constraints for ${pack.manifest.pack_id}@${pack.manifest.ontology_version}`,
    ];
    for (const ot of pack.object_types) {
      const label = sanitizeIdent(ot.type_name);
      lines.push(
        `CREATE CONSTRAINT uniq_${label.toLowerCase()}_tenant_id IF NOT EXISTS FOR (n:${label}) REQUIRE (n.tenant_id, n.object_id) IS UNIQUE;`,
      );
    }
    for (const lt of pack.link_types) {
      const rel = sanitizeIdent(lt.link_name).toUpperCase();
      lines.push(
        `CREATE INDEX idx_rel_${rel.toLowerCase()}_temporal IF NOT EXISTS FOR ()-[r:${rel}]-() ON (r.tenant_id, r.valid_at, r.invalid_at);`,
      );
    }
    return `${lines.join("\n")}\n`;
  }

  public emitPromptBundle(pack: OntologyPack): PromptBundle {
    const visibleTypes = pack.object_types.filter((ot) => !ot.hidden_from_llm);
    const visibleTypeSet = new Set(visibleTypes.map((ot) => ot.type_name));

    const objectTypesSummary = visibleTypes.map((ot) => {
      const safeProps: Record<string, string> = {};
      for (const [k, v] of Object.entries(ot.properties_schema)) {
        if (!ot.pii_fields.includes(k)) {
          safeProps[k] = v;
        }
      }
      return {
        type_name: ot.type_name,
        description: ot.description,
        aliases: [...ot.aliases],
        taxonomy_node: ot.taxonomy_node,
        properties: safeProps,
        redacted_pii_fields: [...ot.pii_fields],
      };
    });

    const linkTypesSummary = pack.link_types
      .filter((lt) => visibleTypeSet.has(lt.source_type) && visibleTypeSet.has(lt.target_type))
      .map((lt) => ({
        link_name: lt.link_name,
        source_type: lt.source_type,
        target_type: lt.target_type,
        cardinality: lt.cardinality,
        temporality: lt.temporality,
        description: lt.description,
      }));

    const glossaryTerms = pack.glossary.terms.map((t) => ({
      canonical_name: t.canonical_name,
      aliases: [...t.aliases],
      definition: t.definition,
    }));

    const metricFormulas = pack.glossary.formulas.map((f) => ({
      name: f.name,
      expression: f.expression,
      unit: f.unit,
      description: f.description,
    }));

    const allowedActions = pack.actions
      .filter(
        (a) =>
          a.permission_level !== "L3_FORBIDDEN" &&
          visibleTypeSet.has(a.target_type),
      )
      .map((a) => ({
        action_name: a.action_name,
        target_type: a.target_type,
        permission_level: a.permission_level,
        description: a.description,
        required_params: [...a.required_params],
        requires_hitl_approval: a.requires_hitl_approval,
      }));

    const promptLines = [
      `# Ontology Pack: ${pack.manifest.name} (v${pack.manifest.ontology_version})`,
      `## Visible Object Types (${objectTypesSummary.length})`,
      ...objectTypesSummary.map(
        (t) =>
          `- ${t.type_name}: ${t.description} [fields: ${Object.keys(t.properties).join(", ") || "none"}]`,
      ),
      `## Relations (${linkTypesSummary.length})`,
      ...linkTypesSummary.map(
        (l) => `- ${l.source_type} -[${l.link_name} (${l.cardinality}, ${l.temporality})]-> ${l.target_type}`,
      ),
      `## Metric Formulas (${metricFormulas.length})`,
      ...metricFormulas.map((f) => `- ${f.name} = ${f.expression} (${f.unit})`),
      `## Permitted Actions (${allowedActions.length})`,
      ...allowedActions.map(
        (a) => `- ${a.action_name} (${a.permission_level}) on ${a.target_type}: ${a.description}`,
      ),
    ];

    return {
      ontology_version: pack.manifest.ontology_version,
      ontology_sha256: pack.manifest.ontology_sha256,
      object_types: objectTypesSummary,
      link_types: linkTypesSummary,
      glossary_terms: glossaryTerms,
      metric_formulas: metricFormulas,
      allowed_actions: allowedActions,
      system_prompt_text: promptLines.join("\n"),
    };
  }
}
