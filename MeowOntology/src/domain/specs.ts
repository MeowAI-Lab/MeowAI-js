/**
 * Ontology-as-Code 5-File Pack Specifications:
 * OntologyManifest, GlossaryTerm, MetricFormula, TaxonomyNode, OntologyPack.
 */

import { z } from "zod";

import {
  ActionBindingSchema,
  CausalRuleSchema,
  LinkTypeSchema,
  ObjectTypeSchema,
  safeId,
  SafeRolesArraySchema,
} from "./models.js";
import { loadRawOntologyPackDir } from "./yaml-loader.js";

export const OntologyManifestSchema = z
  .object({
    pack_id: safeId(128).default("default-pack"),
    ontology_version: safeId(64).default("1.0.0"),
    ontology_sha256: z.string().max(128).default(""),
    name: safeId(256).default("Default Enterprise Ontology Pack"),
    description: z.string().max(2048).default(""),
    owner: safeId(128).default("platform-governance"),
    created_at: z.string().max(64).default(() => new Date().toISOString()),
    metadata: z.record(z.string().max(128), z.unknown()).default({}),
  })
  .strict();
export type OntologyManifest = z.infer<typeof OntologyManifestSchema>;

export const GlossaryTermSchema = z
  .object({
    term_id: safeId(128),
    canonical_name: safeId(256),
    aliases: z.array(safeId(128)).max(64).default([]),
    definition: z.string().min(1).max(2048),
    domain_scope: safeId(128).default("global"),
    linked_object_types: z.array(safeId(128)).max(64).default([]),
    acl_roles: SafeRolesArraySchema.default(["public"]),
  })
  .strict();
export type GlossaryTerm = z.infer<typeof GlossaryTermSchema>;

export const MetricFormulaSchema = z
  .object({
    formula_id: safeId(128),
    name: safeId(256),
    expression: z.string().min(1).max(1024),
    unit: z.string().max(64).default("count"),
    description: z.string().max(2048).default(""),
    source_types: z.array(safeId(128)).max(64).default([]),
    required_fields: z.array(safeId(128)).max(64).default([]),
    acl_roles: SafeRolesArraySchema.default(["public"]),
  })
  .strict();
export type MetricFormula = z.infer<typeof MetricFormulaSchema>;

export const TaxonomyNodeSchema = z
  .object({
    node_id: safeId(128),
    name: safeId(256),
    parent_id: safeId(128).nullable().default(null),
    description: z.string().max(2048).default(""),
    synonyms: z.array(safeId(128)).max(64).default([]),
    acl_roles: SafeRolesArraySchema.default(["public"]),
  })
  .strict();
export type TaxonomyNode = z.infer<typeof TaxonomyNodeSchema>;

export const OntologyPackSchema = z
  .object({
    manifest: OntologyManifestSchema,
    glossary: z
      .object({
        terms: z.array(GlossaryTermSchema).max(2000).default([]),
        formulas: z.array(MetricFormulaSchema).max(1000).default([]),
      })
      .strict()
      .default({ terms: [], formulas: [] }),
    taxonomy: z
      .object({
        nodes: z.array(TaxonomyNodeSchema).max(2000).default([]),
      })
      .strict()
      .default({ nodes: [] }),
    object_types: z.array(ObjectTypeSchema).max(1000).default([]),
    link_types: z.array(LinkTypeSchema).max(2000).default([]),
    rules: z.array(CausalRuleSchema).max(2000).default([]),
    actions: z.array(ActionBindingSchema).max(2000).default([]),
  })
  .strict();
export type OntologyPack = z.infer<typeof OntologyPackSchema>;

export function loadOntologyPackFromDir(
  packDir: string,
  opts?: { tenantId?: string },
): OntologyPack {
  const raw = loadRawOntologyPackDir(packDir);
  const tenantId = opts?.tenantId ?? "tenant_default";

  const rawRules = Array.isArray(raw.rules_actions["rules"])
    ? (raw.rules_actions["rules"] as Array<Record<string, unknown>>).map((r) => ({
        tenant_id: tenantId,
        ...r,
      }))
    : [];

  const rawActions = Array.isArray(raw.rules_actions["actions"])
    ? (raw.rules_actions["actions"] as Array<Record<string, unknown>>).map((a) => ({
        tenant_id: tenantId,
        ...a,
      }))
    : [];

  return OntologyPackSchema.parse({
    manifest: {
      ...raw.manifest,
      ontology_sha256: raw.ontology_sha256,
    },
    glossary: {
      terms: Array.isArray(raw.glossary["terms"]) ? raw.glossary["terms"] : [],
      formulas: Array.isArray(raw.glossary["formulas"]) ? raw.glossary["formulas"] : [],
    },
    taxonomy: {
      nodes: Array.isArray(raw.taxonomy["nodes"]) ? raw.taxonomy["nodes"] : [],
    },
    object_types: Array.isArray(raw.schema["object_types"]) ? raw.schema["object_types"] : [],
    link_types: Array.isArray(raw.schema["link_types"]) ? raw.schema["link_types"] : [],
    rules: rawRules,
    actions: rawActions,
  });
}
