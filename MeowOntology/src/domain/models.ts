/**
 * Core Enterprise Ontology 4-Tuple Models (Objects, Links, Causal Rules, Action Bindings).
 */

import { z } from "zod";

export const ActionPermissionLevelSchema = z.enum(["L1_READONLY", "L2_APPROVAL"]);
export type ActionPermissionLevel = z.infer<typeof ActionPermissionLevelSchema>;

export const ObjectTypeSchema = z
  .object({
    type_name: z.string().min(1).max(128),
    description: z.string().default(""),
    primary_key: z.string().min(1).default("id"),
    properties_schema: z.record(z.string(), z.string()).default({}),
    mapped_sql_table: z.string().nullable().default(null),
    mapped_columns: z.record(z.string(), z.string()).default({}),
  })
  .strict();
export type ObjectType = z.infer<typeof ObjectTypeSchema>;

export const ObjectInstanceSchema = z
  .object({
    object_id: z.string().min(1).max(128),
    tenant_id: z.string().min(1).max(128),
    type_name: z.string().min(1).max(128),
    display_name: z.string().min(1).max(256),
    properties: z.record(z.string(), z.unknown()).default({}),
    acl_roles: z.array(z.string()).default(["public"]),
    version: z.number().int().min(1).default(1),
    updated_at: z.string().default(() => new Date().toISOString()),
    metadata: z.record(z.string(), z.unknown()).default({}),
  })
  .strict();
export type ObjectInstance = z.infer<typeof ObjectInstanceSchema>;

export const LinkTypeSchema = z
  .object({
    link_name: z.string().min(1).max(128),
    source_type: z.string().min(1).max(128),
    target_type: z.string().min(1).max(128),
    description: z.string().default(""),
    directed: z.boolean().default(true),
    cardinality: z.enum(["1:1", "1:N", "N:1", "N:M"]).default("N:M"),
  })
  .strict();
export type LinkType = z.infer<typeof LinkTypeSchema>;

export const ObjectLinkSchema = z
  .object({
    link_id: z.string().min(1).max(128),
    tenant_id: z.string().min(1).max(128),
    link_name: z.string().min(1).max(128),
    source_id: z.string().min(1).max(128),
    target_id: z.string().min(1).max(128),
    properties: z.record(z.string(), z.unknown()).default({}),
    acl_roles: z.array(z.string()).default(["public"]),
    weight: z.number().min(0).default(1.0),
  })
  .strict();
export type ObjectLink = z.infer<typeof ObjectLinkSchema>;

export const RuleOpSchema = z.enum(["eq", "neq", "gt", "gte", "lt", "lte", "in", "contains"]);
export type RuleOp = z.infer<typeof RuleOpSchema>;

export const RuleConditionSchema = z
  .object({
    field: z.string().min(1),
    op: RuleOpSchema,
    value: z.unknown(),
  })
  .strict();
export type RuleCondition = z.infer<typeof RuleConditionSchema>;

export const CausalRuleSchema = z
  .object({
    rule_id: z.string().min(1).max(128),
    tenant_id: z.string().min(1).max(128),
    name: z.string().min(1).max(256),
    target_type: z.string().min(1).max(128),
    conditions: z.array(RuleConditionSchema).min(1),
    consequence: z.string().min(1),
    severity: z.enum(["INFO", "WARNING", "CRITICAL"]).default("WARNING"),
    recommended_action: z.string().nullable().default(null),
    acl_roles: z.array(z.string()).default(["public"]),
  })
  .strict();
export type CausalRule = z.infer<typeof CausalRuleSchema>;

export const ActionBindingSchema = z
  .object({
    action_name: z.string().min(1).max(128),
    tenant_id: z.string().min(1).max(128),
    target_type: z.string().min(1).max(128),
    permission_level: ActionPermissionLevelSchema.default("L2_APPROVAL"),
    description: z.string().default(""),
    required_params: z.array(z.string()).default([]),
    required_roles: z.array(z.string()).default(["admin"]),
    requires_hitl_approval: z.boolean().default(true),
    idempotent: z.boolean().default(true),
  })
  .strict();
export type ActionBinding = z.infer<typeof ActionBindingSchema>;

export interface RuleEvaluationResult {
  rule_id: string;
  rule_name: string;
  object_id: string;
  triggered: boolean;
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
  tables: Array<{
    type_name: string;
    table_name: string;
    description: string;
    primary_key: string;
    columns: Record<string, string>;
  }>;
  er_links: Array<{
    link_name: string;
    source_type: string;
    target_type: string;
    cardinality: string;
    description: string;
  }>;
}
