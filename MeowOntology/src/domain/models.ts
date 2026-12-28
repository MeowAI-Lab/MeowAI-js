/**
 * Core Enterprise Ontology 4-Tuple Models (Objects, Links, Causal Rules, Action Bindings)
 * with Wave 5 extensions (PII/hidden_from_llm, temporality, L0/L3 action levels, bi-temporal metadata).
 */

import { z } from "zod";

function hasControlChars(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) return true;
  }
  return false;
}
const SQL_IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)?$/;
const FORBIDDEN_PROTO_KEYS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
  "toString",
  "valueOf",
  "hasOwnProperty",
]);

export function safeId(maxLen = 128) {
  return z
    .string()
    .trim()
    .min(1)
    .max(maxLen)
    .refine((v) => !hasControlChars(v), "Identifier must not contain control characters.");
}

export const SafeRoleSchema = safeId(64);
export const SafeRolesArraySchema = z.array(SafeRoleSchema).max(64);

const SqlIdentSchema = z
  .string()
  .trim()
  .min(1)
  .max(128)
  .regex(SQL_IDENT_RE, "Invalid SQL identifier.");

const SafePropKeySchema = safeId(128).refine(
  (v) => !FORBIDDEN_PROTO_KEYS.has(v),
  "Reserved prototype property key is not allowed.",
);

export const ActionPermissionLevelSchema = z.enum([
  "L0_READ",
  "L1_READONLY",
  "L2_APPROVAL",
  "L3_FORBIDDEN",
]);
export type ActionPermissionLevel = z.infer<typeof ActionPermissionLevelSchema>;

export const LinkTemporalitySchema = z.enum(["atemporal", "static", "dynamic"]);
export type LinkTemporality = z.infer<typeof LinkTemporalitySchema>;

export const ObjectTypeSchema = z
  .object({
    type_name: safeId(128),
    description: z.string().max(1024).default(""),
    primary_key: SqlIdentSchema.default("id"),
    properties_schema: z.record(SqlIdentSchema, z.string().max(128)).default({}),
    mapped_sql_table: SqlIdentSchema.nullable().default(null),
    mapped_columns: z.record(SqlIdentSchema, SqlIdentSchema).default({}),
    acl_roles: SafeRolesArraySchema.default(["public"]),
    pii_fields: z.array(SafePropKeySchema).max(64).default([]),
    hidden_from_llm: z.boolean().default(false),
    authoritative_source: z.string().trim().max(128).nullable().default(null),
    taxonomy_node: safeId(128).nullable().default(null),
    aliases: z.array(safeId(128)).max(64).default([]),
  })
  .strict();
export type ObjectType = z.infer<typeof ObjectTypeSchema>;

export const ObjectInstanceSchema = z
  .object({
    object_id: safeId(128),
    tenant_id: safeId(128),
    type_name: safeId(128),
    display_name: safeId(256),
    properties: z.record(z.string().max(128), z.unknown()).default({}),
    acl_roles: SafeRolesArraySchema.default(["admin"]),
    version: z.number().int().min(1).default(1),
    updated_at: z.string().max(64).default(() => new Date().toISOString()),
    metadata: z.record(z.string().max(128), z.unknown()).default({}),
    valid_at: z.string().max(64).nullable().optional(),
    invalid_at: z.string().max(64).nullable().optional(),
    expired_at: z.string().max(64).nullable().optional(),
    git_commit_sha: z.string().max(64).nullable().optional(),
    canonical_id: safeId(128).nullable().optional(),
    source_system: z.string().max(128).nullable().optional(),
  })
  .strict();
export type ObjectInstance = z.infer<typeof ObjectInstanceSchema>;

export const LinkTypeSchema = z
  .object({
    link_name: safeId(128),
    source_type: safeId(128),
    target_type: safeId(128),
    description: z.string().max(1024).default(""),
    directed: z.boolean().default(true),
    cardinality: z.enum(["1:1", "1:N", "N:1", "N:M"]).default("N:M"),
    temporality: LinkTemporalitySchema.default("atemporal"),
    acl_roles: SafeRolesArraySchema.default(["public"]),
  })
  .strict();
export type LinkType = z.infer<typeof LinkTypeSchema>;

export const ObjectLinkSchema = z
  .object({
    link_id: safeId(128),
    tenant_id: safeId(128),
    link_name: safeId(128),
    source_id: safeId(128),
    target_id: safeId(128),
    properties: z.record(z.string().max(128), z.unknown()).default({}),
    acl_roles: SafeRolesArraySchema.default(["admin"]),
    weight: z.number().finite().min(0).default(1.0),
    valid_at: z.string().max(64).nullable().optional(),
    invalid_at: z.string().max(64).nullable().optional(),
    expired_at: z.string().max(64).nullable().optional(),
    git_commit_sha: z.string().max(64).nullable().optional(),
  })
  .strict();
export type ObjectLink = z.infer<typeof ObjectLinkSchema>;

export const RuleOpSchema = z.enum(["eq", "neq", "gt", "gte", "lt", "lte", "in", "contains"]);
export type RuleOp = z.infer<typeof RuleOpSchema>;

export const RuleConditionSchema = z
  .object({
    field: SafePropKeySchema,
    op: RuleOpSchema,
    value: z.unknown().refine((v) => v !== undefined, "RuleCondition value is required."),
  })
  .strict();
export type RuleCondition = z.infer<typeof RuleConditionSchema>;

export const CausalRuleSchema = z
  .object({
    rule_id: safeId(128),
    tenant_id: safeId(128),
    name: safeId(256),
    target_type: safeId(128),
    conditions: z.array(RuleConditionSchema).min(1).max(64),
    consequence: z.string().min(1).max(2048),
    severity: z.enum(["INFO", "WARNING", "CRITICAL"]).default("WARNING"),
    recommended_action: safeId(128).nullable().default(null),
    acl_roles: SafeRolesArraySchema.default(["admin"]),
  })
  .strict();
export type CausalRule = z.infer<typeof CausalRuleSchema>;

export const ActionBindingSchema = z
  .object({
    action_name: safeId(128),
    tenant_id: safeId(128),
    target_type: safeId(128),
    permission_level: ActionPermissionLevelSchema.default("L2_APPROVAL"),
    description: z.string().max(1024).default(""),
    required_params: z.array(SafePropKeySchema).max(64).default([]),
    required_roles: SafeRolesArraySchema.default(["admin"]),
    requires_hitl_approval: z.boolean().default(true),
    idempotent: z.boolean().default(true),
    precondition_rule_ids: z.array(safeId(128)).max(64).default([]),
    blocking_rule_ids: z.array(safeId(128)).max(64).default([]),
    requires_optimistic_lock: z.boolean().default(false),
    bound_tool_name: safeId(128).nullable().default(null),
  })
  .strict();
export type ActionBinding = z.infer<typeof ActionBindingSchema>;

export type RuleEvaluationStatus =
  | "TRIGGERED"
  | "NOT_TRIGGERED"
  | "MISSING_REQUIRED_FIELD";

export interface RuleEvaluationResult {
  rule_id: string;
  rule_name: string;
  object_id: string;
  triggered: boolean;
  status?: RuleEvaluationStatus;
  needs_human_review?: boolean;
  missing_fields?: string[];
  severity: "INFO" | "WARNING" | "CRITICAL";
  consequence: string;
  recommended_action: string | null;
  explanation: string;
}

export interface GraphTraversalResult {
  start_object_id: string;
  visited_objects: ObjectInstance[];
  traversed_links: ObjectLink[];
}

export interface ActionValidationResult {
  allowed: boolean;
  action_name: string;
  target_object_id: string;
  requires_hitl_approval: boolean;
  permission_level: ActionPermissionLevel;
  reason: string;
}

export interface OntologySearchHit {
  object_id: string;
  type_name: string;
  display_name: string;
  score: number;
  summary: string;
  properties: Record<string, unknown>;
  related_links: Array<{
    link_name: string;
    source_id: string;
    target_id: string;
    properties: Record<string, unknown>;
  }>;
  triggered_rules: RuleEvaluationResult[];
  available_actions: string[];
}

export interface SqlSchemaHints {
  ontology_version: string;
  ontology_sha256: string;
  tables: Array<{
    type_name: string;
    table_name: string;
    description: string;
    primary_key: string;
    columns: Record<string, string>;
    aliases?: string[];
    taxonomy_node?: string | null;
  }>;
  er_links: Array<{
    link_name: string;
    source_type: string;
    target_type: string;
    cardinality: string;
    temporality: LinkTemporality;
    description: string;
  }>;
  formulas: Array<{
    formula_id: string;
    name: string;
    expression: string;
    unit: string;
    description: string;
    source_types: string[];
  }>;
  glossary_aliases: Record<string, string[]>;
  taxonomy: Array<{
    node_id: string;
    name: string;
    parent_id: string | null;
    description: string;
  }>;
}
