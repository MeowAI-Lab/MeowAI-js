/**
 * Core Enterprise Ontology Engine with Dual Persistence (In-Memory / node:sqlite WAL),
 * Strict Tenant + ACL Pre-Filtering, Bi-Temporal `as_of` & Dynamic Edge Invalidation,
 * PII / `hidden_from_llm` Sanitization, Pack Loading, and Hub-Damping Path Pruning.
 */

import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { DatabaseSync, type StatementSync } from "node:sqlite";

import type { z } from "zod";

import { evaluateRuleDeterministic, type ActionRuntimeHost } from "./actions-runtime.js";
import type { OntologyContext } from "./domain/context.js";
import {
  ActionBindingSchema,
  CausalRuleSchema,
  LinkTypeSchema,
  ObjectInstanceSchema,
  ObjectLinkSchema,
  ObjectTypeSchema,
  type ActionBinding,
  type ActionValidationResult,
  type CausalRule,
  type GraphTraversalResult,
  type LinkType,
  type ObjectInstance,
  type ObjectLink,
  type ObjectType,
  type OntologySearchHit,
  type RuleEvaluationResult,
  type SqlSchemaHints,
} from "./domain/models.js";
import {
  GlossaryTermSchema,
  MetricFormulaSchema,
  OntologyManifestSchema,
  OntologyPackSchema,
  TaxonomyNodeSchema,
  type GlossaryTerm,
  type MetricFormula,
  type OntologyManifest,
  type OntologyPack,
  type TaxonomyNode,
} from "./domain/specs.js";
import type { OntologyPathPruner, PruneCandidate } from "./resolution.js";
import { InvalidationAgent, isActiveAt } from "./temporal.js";

export class OntologyPermissionError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "OntologyPermissionError";
  }
}

export class OntologyValidationError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "OntologyValidationError";
  }
}

const MAX_OBJECTS_PER_TENANT = 50_000;
const MAX_LINKS_PER_TENANT = 100_000;
const MAX_TRAVERSE_VISITED = 500;
const PII_REDACTION_MARKER = "[REDACTED_PII]";

function normalizedRolesKey(roles: readonly string[]): string {
  return [...new Set(roles.map((r) => r.trim()).filter(Boolean))].sort().join("\u001f");
}

function tokenizeSearch(text: string): Set<string> {
  const norm = text.normalize("NFKC").toLowerCase();
  const out = new Set<string>();
  for (const m of norm.matchAll(/[a-z0-9]+(?:[-_][a-z0-9]+)*/g)) {
    out.add(m[0]);
  }
  for (const m of norm.matchAll(/[\u4e00-\u9fff]+/g)) {
    const run = m[0];
    if (run.length === 1) {
      out.add(run);
    } else {
      for (let i = 0; i < run.length - 1; i++) {
        out.add(run.slice(i, i + 2));
      }
    }
  }
  return out;
}

function getOrCreateTenantMap<T>(store: Map<string, Map<string, T>>, tenantId: string): Map<string, T> {
  let inner = store.get(tenantId);
  if (!inner) {
    inner = new Map<string, T>();
    store.set(tenantId, inner);
  }
  return inner;
}

export interface GetObjectOptions {
  forLlm?: boolean;
  asOf?: string | Date | null;
}

export interface ListObjectsOptions {
  typeName?: string;
  forLlm?: boolean;
  asOf?: string | Date | null;
}

export interface TraverseOptions {
  maxHops?: number;
  linkNames?: readonly string[] | null;
  maxVisited?: number;
  forLlm?: boolean;
  asOf?: string | Date | null;
  pathPruner?: OntologyPathPruner;
}

export interface SearchOptions {
  topK?: number;
  forLlm?: boolean;
  asOf?: string | Date | null;
  pathPruner?: OntologyPathPruner;
}

export class OntologyEngine implements ActionRuntimeHost {
  private readonly objectTypes = new Map<string, Map<string, ObjectType>>();
  private readonly linkTypes = new Map<string, Map<string, LinkType>>();
  private readonly objects = new Map<string, Map<string, ObjectInstance>>();
  private readonly links = new Map<string, Map<string, ObjectLink>>();
  private readonly rules = new Map<string, Map<string, CausalRule>>();
  private readonly actions = new Map<string, Map<string, ActionBinding>>();
  private readonly glossaryTerms = new Map<string, Map<string, GlossaryTerm>>();
  private readonly metricFormulas = new Map<string, Map<string, MetricFormula>>();
  private readonly taxonomyNodes = new Map<string, Map<string, TaxonomyNode>>();
  private readonly manifests = new Map<string, OntologyManifest>();
  private readonly invalidationAgent = new InvalidationAgent();
  private db: DatabaseSync | null = null;
  private upsertStmt: StatementSync | null = null;
  private deleteStmt: StatementSync | null = null;

  public constructor(sqlitePath?: string | null) {
    if (sqlitePath && sqlitePath !== ":memory:") {
      mkdirSync(dirname(sqlitePath), { recursive: true });
      const db = new DatabaseSync(sqlitePath);
      this.db = db;
      try {
        db.exec("PRAGMA journal_mode = WAL;");
        db.exec("PRAGMA busy_timeout = 5000;");
        db.exec("PRAGMA synchronous = NORMAL;");
        db.exec(`
          CREATE TABLE IF NOT EXISTS ontology_kv (
            kind       TEXT NOT NULL,
            tenant_id  TEXT NOT NULL,
            item_id    TEXT NOT NULL,
            payload    TEXT NOT NULL,
            PRIMARY KEY (kind, tenant_id, item_id)
          )
        `);
        this.upsertStmt = db.prepare(
          `INSERT INTO ontology_kv (kind, tenant_id, item_id, payload)
           VALUES (?, ?, ?, ?)
           ON CONFLICT (kind, tenant_id, item_id) DO UPDATE SET payload = excluded.payload`,
        );
        this.deleteStmt = db.prepare(
          "DELETE FROM ontology_kv WHERE kind = ? AND tenant_id = ? AND item_id = ?",
        );
        this.hydrateFromSqlite();
      } catch (err) {
        this.close();
        throw err;
      }
    }
  }

  private hydrateFromSqlite(): void {
    if (!this.db) return;
    const rows = this.db
      .prepare("SELECT kind, tenant_id, item_id, payload FROM ontology_kv")
      .all() as Array<{ kind: string; tenant_id: string; item_id: string; payload: string }>;
    for (const row of rows) {
      const parsed: unknown = JSON.parse(row.payload);
      if (row.kind === "object_type") {
        const ot = ObjectTypeSchema.parse(parsed);
        getOrCreateTenantMap(this.objectTypes, row.tenant_id).set(ot.type_name, ot);
      } else if (row.kind === "link_type") {
        const lt = LinkTypeSchema.parse(parsed);
        getOrCreateTenantMap(this.linkTypes, row.tenant_id).set(lt.link_name, lt);
      } else if (row.kind === "object") {
        const obj = ObjectInstanceSchema.parse(parsed);
        getOrCreateTenantMap(this.objects, obj.tenant_id).set(obj.object_id, obj);
      } else if (row.kind === "link") {
        const lnk = ObjectLinkSchema.parse(parsed);
        getOrCreateTenantMap(this.links, lnk.tenant_id).set(lnk.link_id, lnk);
      } else if (row.kind === "rule") {
        const rule = CausalRuleSchema.parse(parsed);
        getOrCreateTenantMap(this.rules, rule.tenant_id).set(rule.rule_id, rule);
      } else if (row.kind === "action") {
        const act = ActionBindingSchema.parse(parsed);
        getOrCreateTenantMap(this.actions, act.tenant_id).set(act.action_name, act);
      } else if (row.kind === "glossary_term") {
        const term = GlossaryTermSchema.parse(parsed);
        getOrCreateTenantMap(this.glossaryTerms, row.tenant_id).set(term.term_id, term);
      } else if (row.kind === "metric_formula") {
        const formula = MetricFormulaSchema.parse(parsed);
        getOrCreateTenantMap(this.metricFormulas, row.tenant_id).set(formula.formula_id, formula);
      } else if (row.kind === "taxonomy_node") {
        const node = TaxonomyNodeSchema.parse(parsed);
        getOrCreateTenantMap(this.taxonomyNodes, row.tenant_id).set(node.node_id, node);
      } else if (row.kind === "manifest") {
        const manifest = OntologyManifestSchema.parse(parsed);
        this.manifests.set(row.tenant_id, manifest);
      }
    }
  }

  private persist(kind: string, tenantId: string, itemId: string, value: unknown): void {
    if (!this.upsertStmt) return;
    this.upsertStmt.run(kind, tenantId, itemId, JSON.stringify(value));
  }

  private deletePersisted(kind: string, tenantId: string, itemId: string): void {
    if (!this.deleteStmt) return;
    this.deleteStmt.run(kind, tenantId, itemId);
  }

  public close(): void {
    this.upsertStmt = null;
    this.deleteStmt = null;
    if (this.db) {
      this.db.close();
      this.db = null;
    }
  }

  public [Symbol.dispose](): void {
    this.close();
  }

  public async [Symbol.asyncDispose](): Promise<void> {
    this.close();
  }

  private sanitizeObjectForLlm(tenantId: string, obj: ObjectInstance): ObjectInstance | null {
    const ot = this.objectTypes.get(tenantId)?.get(obj.type_name);
    if (ot?.hidden_from_llm) {
      return null;
    }
    if (!ot || ot.pii_fields.length === 0) {
      return obj;
    }
    const sanitizedProps: Record<string, unknown> = { ...obj.properties };
    for (const piiKey of ot.pii_fields) {
      if (Object.hasOwn(sanitizedProps, piiKey) && sanitizedProps[piiKey] !== null && sanitizedProps[piiKey] !== undefined) {
        sanitizedProps[piiKey] = PII_REDACTION_MARKER;
      }
    }
    return {
      ...obj,
      properties: sanitizedProps,
    };
  }

  // ------------------------------------------------------------------
  // 0. Pack Loading, Manifest, Glossary, Taxonomy
  // ------------------------------------------------------------------
  public loadPack(ctx: OntologyContext, rawPack: z.input<typeof OntologyPackSchema>): OntologyPack {
    if (!ctx.isAdmin()) {
      throw new OntologyPermissionError("Admin role required to load an ontology pack.");
    }
    const pack = OntologyPackSchema.parse(rawPack);
    this.persist("manifest", ctx.tenantId, "active", pack.manifest);
    this.manifests.set(ctx.tenantId, pack.manifest);

    for (const node of pack.taxonomy.nodes) {
      this.persist("taxonomy_node", ctx.tenantId, node.node_id, node);
      getOrCreateTenantMap(this.taxonomyNodes, ctx.tenantId).set(node.node_id, node);
    }
    for (const term of pack.glossary.terms) {
      this.persist("glossary_term", ctx.tenantId, term.term_id, term);
      getOrCreateTenantMap(this.glossaryTerms, ctx.tenantId).set(term.term_id, term);
    }
    for (const formula of pack.glossary.formulas) {
      this.persist("metric_formula", ctx.tenantId, formula.formula_id, formula);
      getOrCreateTenantMap(this.metricFormulas, ctx.tenantId).set(formula.formula_id, formula);
    }
    for (const ot of pack.object_types) {
      this.registerObjectType(ctx, ot);
    }
    for (const lt of pack.link_types) {
      this.registerLinkType(ctx, lt);
    }
    for (const rule of pack.rules) {
      this.registerCausalRule(ctx, { ...rule, tenant_id: ctx.tenantId });
    }
    for (const act of pack.actions) {
      this.registerActionBinding(ctx, { ...act, tenant_id: ctx.tenantId });
    }
    return pack;
  }

  public getOntologyVersion(ctx: OntologyContext): {
    pack_id: string;
    ontology_version: string;
    ontology_sha256: string;
    name: string;
  } {
    const manifest = this.manifests.get(ctx.tenantId);
    return {
      pack_id: manifest?.pack_id ?? "default-pack",
      ontology_version: manifest?.ontology_version ?? "0.1.0",
      ontology_sha256: manifest?.ontology_sha256 ?? "",
      name: manifest?.name ?? "MeowOntology Runtime",
    };
  }

  public listGlossary(ctx: OntologyContext): {
    terms: GlossaryTerm[];
    formulas: MetricFormula[];
  } {
    const tMap = this.glossaryTerms.get(ctx.tenantId);
    const fMap = this.metricFormulas.get(ctx.tenantId);
    const terms = tMap
      ? [...tMap.values()]
          .filter((t) => ctx.canAccessRoles(t.acl_roles))
          .sort((a, b) => a.term_id.localeCompare(b.term_id))
      : [];
    const formulas = fMap
      ? [...fMap.values()]
          .filter((f) => ctx.canAccessRoles(f.acl_roles))
          .sort((a, b) => a.formula_id.localeCompare(b.formula_id))
      : [];
    return { terms, formulas };
  }

  public listTaxonomy(ctx: OntologyContext): TaxonomyNode[] {
    const nMap = this.taxonomyNodes.get(ctx.tenantId);
    if (!nMap) return [];
    return [...nMap.values()]
      .filter((n) => ctx.canAccessRoles(n.acl_roles))
      .sort((a, b) => a.node_id.localeCompare(b.node_id));
  }

  // ------------------------------------------------------------------
  // 1. Object Types & Object Instances (Tenant-Partitioned)
  // ------------------------------------------------------------------
  public registerObjectType(
    ctx: OntologyContext,
    raw: z.input<typeof ObjectTypeSchema>,
  ): ObjectType {
    if (!ctx.isAdmin()) {
      throw new OntologyPermissionError("Admin role required to register ObjectType.");
    }
    const ot = ObjectTypeSchema.parse(raw);
    this.persist("object_type", ctx.tenantId, ot.type_name, ot);
    getOrCreateTenantMap(this.objectTypes, ctx.tenantId).set(ot.type_name, ot);
    return ot;
  }

  public getObjectType(ctx: OntologyContext, typeName: string): ObjectType | null {
    const ot = this.objectTypes.get(ctx.tenantId)?.get(typeName);
    if (!ot || !ctx.canAccessRoles(ot.acl_roles)) return null;
    return ot;
  }

  public listObjectTypes(ctx: OntologyContext, opts?: { forLlm?: boolean }): ObjectType[] {
    const tenantTypes = this.objectTypes.get(ctx.tenantId);
    if (!tenantTypes) return [];
    return [...tenantTypes.values()]
      .filter((ot) => ctx.canAccessRoles(ot.acl_roles) && (!opts?.forLlm || !ot.hidden_from_llm))
      .sort((a, b) => a.type_name.localeCompare(b.type_name));
  }

  public upsertObject(
    ctx: OntologyContext,
    raw: z.input<typeof ObjectInstanceSchema>,
  ): ObjectInstance {
    const obj = ObjectInstanceSchema.parse(raw);
    if (obj.tenant_id !== ctx.tenantId) {
      throw new OntologyPermissionError("Cannot write ontology object outside caller tenant.");
    }
    if (!ctx.canWrite()) {
      throw new OntologyPermissionError("Write role required to upsert ontology object.");
    }
    const tenantTypes = this.objectTypes.get(ctx.tenantId);
    if (tenantTypes && tenantTypes.size > 0 && !tenantTypes.has(obj.type_name)) {
      throw new OntologyValidationError(
        `Unknown ObjectType ${JSON.stringify(obj.type_name)}; register type first.`,
      );
    }

    const tenantObjects = getOrCreateTenantMap(this.objects, ctx.tenantId);
    const existing = tenantObjects.get(obj.object_id);
    if (existing) {
      if (!ctx.canAccessRoles(existing.acl_roles)) {
        throw new OntologyPermissionError("Access denied: cannot overwrite restricted object.");
      }
      if (!ctx.isAdmin() && normalizedRolesKey(existing.acl_roles) !== normalizedRolesKey(obj.acl_roles)) {
        throw new OntologyPermissionError("Admin role required to modify acl_roles of existing object.");
      }
    } else {
      if (tenantObjects.size >= MAX_OBJECTS_PER_TENANT) {
        throw new OntologyValidationError("Tenant object quota exceeded.");
      }
      if (!ctx.isAdmin() && !ctx.canAccessRoles(obj.acl_roles)) {
        throw new OntologyPermissionError("Cannot create object with inaccessible acl_roles.");
      }
    }

    this.persist("object", obj.tenant_id, obj.object_id, obj);
    tenantObjects.set(obj.object_id, obj);
    return obj;
  }

  public getObject(
    ctx: OntologyContext,
    objectId: string,
    opts?: GetObjectOptions,
  ): ObjectInstance | null {
    const tenantObjects = this.objects.get(ctx.tenantId);
    if (!tenantObjects) return null;
    const obj = tenantObjects.get(objectId);
    if (!obj || obj.tenant_id !== ctx.tenantId || !ctx.canAccessRoles(obj.acl_roles)) {
      return null;
    }
    if (!isActiveAt(obj, opts?.asOf)) {
      return null;
    }
    if (opts?.forLlm) {
      return this.sanitizeObjectForLlm(ctx.tenantId, obj);
    }
    return obj;
  }

  public listObjects(ctx: OntologyContext, opts?: ListObjectsOptions): ObjectInstance[] {
    const tenantObjects = this.objects.get(ctx.tenantId);
    if (!tenantObjects) return [];
    const out: ObjectInstance[] = [];
    for (const obj of tenantObjects.values()) {
      if (obj.tenant_id !== ctx.tenantId) continue;
      if (!ctx.canAccessRoles(obj.acl_roles)) continue;
      if (opts?.typeName && obj.type_name !== opts.typeName) continue;
      if (!isActiveAt(obj, opts?.asOf)) continue;
      if (opts?.forLlm) {
        const sanitized = this.sanitizeObjectForLlm(ctx.tenantId, obj);
        if (sanitized) out.push(sanitized);
      } else {
        out.push(obj);
      }
    }
    out.sort((a, b) => a.object_id.localeCompare(b.object_id));
    return out;
  }

  public deleteObject(ctx: OntologyContext, objectId: string): boolean {
    if (!ctx.canWrite()) {
      throw new OntologyPermissionError("Write role required to delete ontology object.");
    }
    const obj = this.getObject(ctx, objectId);
    if (!obj) return false;

    const tenantLinks = this.links.get(ctx.tenantId);
    const attachedLinks: ObjectLink[] = [];
    if (tenantLinks) {
      for (const lnk of tenantLinks.values()) {
        if (lnk.source_id === objectId || lnk.target_id === objectId) {
          if (!ctx.canAccessRoles(lnk.acl_roles)) {
            throw new OntologyPermissionError(
              "Cannot delete object with restricted links caller cannot access.",
            );
          }
          attachedLinks.push(lnk);
        }
      }
    }

    if (this.db) {
      this.db.exec("BEGIN IMMEDIATE");
      try {
        this.deletePersisted("object", ctx.tenantId, objectId);
        for (const lnk of attachedLinks) {
          this.deletePersisted("link", lnk.tenant_id, lnk.link_id);
        }
        this.db.exec("COMMIT");
      } catch (err) {
        this.db.exec("ROLLBACK");
        throw err;
      }
    }

    this.objects.get(ctx.tenantId)?.delete(objectId);
    if (tenantLinks) {
      for (const lnk of attachedLinks) {
        tenantLinks.delete(lnk.link_id);
      }
    }
    return true;
  }

  // ------------------------------------------------------------------
  // 2. Link Types & Directed Graph Traversal (Tenant-Partitioned + ACL Pre-Filtered + Temporal + Pruning)
  // ------------------------------------------------------------------
  public registerLinkType(
    ctx: OntologyContext,
    raw: z.input<typeof LinkTypeSchema>,
  ): LinkType {
    if (!ctx.isAdmin()) {
      throw new OntologyPermissionError("Admin role required to register LinkType.");
    }
    const lt = LinkTypeSchema.parse(raw);
    this.persist("link_type", ctx.tenantId, lt.link_name, lt);
    getOrCreateTenantMap(this.linkTypes, ctx.tenantId).set(lt.link_name, lt);
    return lt;
  }

  public listLinkTypes(ctx: OntologyContext): LinkType[] {
    const tenantLinkTypes = this.linkTypes.get(ctx.tenantId);
    if (!tenantLinkTypes) return [];
    return [...tenantLinkTypes.values()]
      .filter((lt) => ctx.canAccessRoles(lt.acl_roles))
      .sort((a, b) => a.link_name.localeCompare(b.link_name));
  }

  public upsertLink(ctx: OntologyContext, raw: z.input<typeof ObjectLinkSchema>): ObjectLink {
    const link = ObjectLinkSchema.parse(raw);
    if (link.tenant_id !== ctx.tenantId) {
      throw new OntologyPermissionError("Cannot write ontology link outside caller tenant.");
    }
    if (!ctx.canWrite()) {
      throw new OntologyPermissionError("Write role required to upsert ontology link.");
    }

    // Use ACL-checked getObject to eliminate existence oracle & unauthorized linking
    const sourceObj = this.getObject(ctx, link.source_id);
    const targetObj = this.getObject(ctx, link.target_id);
    if (!sourceObj || !targetObj) {
      throw new OntologyValidationError("Both source_id and target_id must exist and be accessible in tenant ontology.");
    }

    const tenantLinkTypes = this.linkTypes.get(ctx.tenantId);
    const lt = tenantLinkTypes?.get(link.link_name);
    if (tenantLinkTypes && tenantLinkTypes.size > 0 && !lt) {
      throw new OntologyValidationError(
        `Unknown LinkType ${JSON.stringify(link.link_name)}; register link type first.`,
      );
    }
    if (lt) {
      if (sourceObj.type_name !== lt.source_type || targetObj.type_name !== lt.target_type) {
        throw new OntologyValidationError(
          `LinkType ${JSON.stringify(lt.link_name)} requires ${lt.source_type} -> ${lt.target_type}, got ${sourceObj.type_name} -> ${targetObj.type_name}.`,
        );
      }
    }

    const tenantLinks = getOrCreateTenantMap(this.links, ctx.tenantId);
    const existing = tenantLinks.get(link.link_id);
    if (existing) {
      if (!ctx.canAccessRoles(existing.acl_roles)) {
        throw new OntologyPermissionError("Access denied: cannot overwrite restricted link.");
      }
      if (!ctx.isAdmin() && normalizedRolesKey(existing.acl_roles) !== normalizedRolesKey(link.acl_roles)) {
        throw new OntologyPermissionError("Admin role required to modify acl_roles of existing link.");
      }
    } else {
      if (tenantLinks.size >= MAX_LINKS_PER_TENANT) {
        throw new OntologyValidationError("Tenant link quota exceeded.");
      }
      if (!ctx.isAdmin() && !ctx.canAccessRoles(link.acl_roles)) {
        throw new OntologyPermissionError("Cannot create link with inaccessible acl_roles.");
      }
    }

    // Dynamic single-valued edges auto-invalidate conflicting active edges via InvalidationAgent
    let invalidatedDynamicLinks: ObjectLink[] = [];
    if (lt && lt.temporality === "dynamic") {
      const inv = this.invalidationAgent.resolveDynamicConflicts(
        lt,
        link,
        tenantLinks.values(),
      );
      invalidatedDynamicLinks = inv.invalidatedLinks;
    } else {
      if (lt && (lt.cardinality === "1:1" || lt.cardinality === "N:1")) {
        for (const other of tenantLinks.values()) {
          if (
            other.link_id !== link.link_id &&
            other.link_name === link.link_name &&
            other.source_id === link.source_id &&
            isActiveAt(other, null)
          ) {
            throw new OntologyValidationError(
              `Cardinality ${lt.cardinality} violated for ${lt.link_name} on source ${link.source_id}.`,
            );
          }
        }
      }
      if (lt && (lt.cardinality === "1:1" || lt.cardinality === "1:N")) {
        for (const other of tenantLinks.values()) {
          if (
            other.link_id !== link.link_id &&
            other.link_name === link.link_name &&
            other.target_id === link.target_id &&
            isActiveAt(other, null)
          ) {
            throw new OntologyValidationError(
              `Cardinality ${lt.cardinality} violated for ${lt.link_name} on target ${link.target_id}.`,
            );
          }
        }
      }
    }

    for (const invLink of invalidatedDynamicLinks) {
      this.persist("link", invLink.tenant_id, invLink.link_id, invLink);
      tenantLinks.set(invLink.link_id, invLink);
    }

    this.persist("link", link.tenant_id, link.link_id, link);
    tenantLinks.set(link.link_id, link);
    return link;
  }

  public traverse(
    ctx: OntologyContext,
    startObjectId: string,
    opts?: TraverseOptions,
  ): GraphTraversalResult {
    const start = this.getObject(ctx, startObjectId, {
      forLlm: opts?.forLlm,
      asOf: opts?.asOf,
    });
    if (!start) {
      return { start_object_id: startObjectId, visited_objects: [], traversed_links: [] };
    }
    const rawHops = opts?.maxHops ?? 2;
    const maxHops = Number.isFinite(rawHops) ? Math.max(0, Math.min(10, Math.floor(rawHops))) : 2;
    const rawMaxVisited = opts?.maxVisited ?? MAX_TRAVERSE_VISITED;
    const maxVisited = Number.isFinite(rawMaxVisited)
      ? Math.max(1, Math.min(MAX_TRAVERSE_VISITED, Math.floor(rawMaxVisited)))
      : MAX_TRAVERSE_VISITED;

    const allowedLinks = opts?.linkNames ? new Set(opts.linkNames) : null;
    const visited = new Map<string, ObjectInstance>([[start.object_id, start]]);
    const traversed: ObjectLink[] = [];
    const seenLinks = new Set<string>();
    const queue: Array<[string, number]> = [[start.object_id, 0]];

    const tenantLinkTypes = this.linkTypes.get(ctx.tenantId);
    const tenantLinksMap = this.links.get(ctx.tenantId);

    // Build per-query adjacency + degree counts for accessible & temporally active links
    const outgoing = new Map<string, ObjectLink[]>();
    const nodeDegree = new Map<string, number>();
    if (tenantLinksMap) {
      for (const lnk of tenantLinksMap.values()) {
        if (lnk.tenant_id !== ctx.tenantId) continue;
        if (!ctx.canAccessRoles(lnk.acl_roles)) continue;
        if (allowedLinks !== null && !allowedLinks.has(lnk.link_name)) continue;
        if (!isActiveAt(lnk, opts?.asOf)) continue;

        let srcList = outgoing.get(lnk.source_id);
        if (!srcList) {
          srcList = [];
          outgoing.set(lnk.source_id, srcList);
        }
        srcList.push(lnk);
        nodeDegree.set(lnk.source_id, (nodeDegree.get(lnk.source_id) ?? 0) + 1);
        nodeDegree.set(lnk.target_id, (nodeDegree.get(lnk.target_id) ?? 0) + 1);

        const lt = tenantLinkTypes?.get(lnk.link_name);
        const directed = lt ? lt.directed : true;
        if (!directed) {
          let dstList = outgoing.get(lnk.target_id);
          if (!dstList) {
            dstList = [];
            outgoing.set(lnk.target_id, dstList);
          }
          dstList.push(lnk);
        }
      }
    }

    let head = 0;
    while (head < queue.length && visited.size < maxVisited) {
      const current = queue[head++];
      if (!current) break;
      const [curId, depth] = current;
      if (depth >= maxHops) continue;

      const incident = outgoing.get(curId);
      if (!incident) continue;

      const candidates: PruneCandidate[] = [];
      for (const lnk of incident) {
        const lt = tenantLinkTypes?.get(lnk.link_name);
        const directed = lt ? lt.directed : true;
        let nextId: string | null = null;
        if (lnk.source_id === curId) nextId = lnk.target_id;
        else if (!directed && lnk.target_id === curId) nextId = lnk.source_id;
        if (!nextId) continue;

        candidates.push({
          link: lnk,
          targetId: nextId,
          targetDegree: nodeDegree.get(nextId) ?? 1,
          depth: depth + 1,
        });
      }

      const selected = opts?.pathPruner ? opts.pathPruner.rankAndPrune(candidates) : candidates;

      for (const cand of selected) {
        if (visited.size >= maxVisited) break;
        const nxtObj = this.getObject(ctx, cand.targetId, {
          forLlm: opts?.forLlm,
          asOf: opts?.asOf,
        });
        if (!nxtObj) continue;

        if (!seenLinks.has(cand.link.link_id)) {
          seenLinks.add(cand.link.link_id);
          traversed.push(cand.link);
        }
        if (!visited.has(cand.targetId)) {
          visited.set(cand.targetId, nxtObj);
          queue.push([cand.targetId, depth + 1]);
        }
      }
    }

    return {
      start_object_id: startObjectId,
      visited_objects: [...visited.values()],
      traversed_links: traversed,
    };
  }

  // ------------------------------------------------------------------
  // 3. Deterministic Causal & Compliance Rules
  // ------------------------------------------------------------------
  public registerCausalRule(
    ctx: OntologyContext,
    raw: z.input<typeof CausalRuleSchema>,
  ): CausalRule {
    if (!ctx.isAdmin()) {
      throw new OntologyPermissionError("Admin role required to register causal rule.");
    }
    const rule = CausalRuleSchema.parse(raw);
    if (rule.tenant_id !== ctx.tenantId) {
      throw new OntologyPermissionError("Cannot register causal rule outside caller tenant.");
    }
    this.persist("rule", rule.tenant_id, rule.rule_id, rule);
    getOrCreateTenantMap(this.rules, rule.tenant_id).set(rule.rule_id, rule);
    return rule;
  }

  public evaluateRules(ctx: OntologyContext, objectId: string): RuleEvaluationResult[] {
    const obj = this.getObject(ctx, objectId);
    if (!obj) return [];

    const tenantRules = this.rules.get(ctx.tenantId);
    if (!tenantRules) return [];

    const candidates = [...tenantRules.values()]
      .filter(
        (r) =>
          r.tenant_id === ctx.tenantId &&
          r.target_type === obj.type_name &&
          ctx.canAccessRoles(r.acl_roles),
      )
      .sort((a, b) => a.rule_id.localeCompare(b.rule_id));

    return candidates.map((rule) => evaluateRuleDeterministic(obj, rule));
  }

  // ------------------------------------------------------------------
  // 4. Controlled Action Bindings (L0/L1/L2/L3 Gate)
  // ------------------------------------------------------------------
  public registerActionBinding(
    ctx: OntologyContext,
    raw: z.input<typeof ActionBindingSchema>,
  ): ActionBinding {
    if (!ctx.isAdmin()) {
      throw new OntologyPermissionError("Admin role required to register action binding.");
    }
    const action = ActionBindingSchema.parse(raw);
    if (action.tenant_id !== ctx.tenantId) {
      throw new OntologyPermissionError("Cannot register action binding outside caller tenant.");
    }
    this.persist("action", action.tenant_id, action.action_name, action);
    getOrCreateTenantMap(this.actions, action.tenant_id).set(action.action_name, action);
    return action;
  }

  public getActionBinding(ctx: OntologyContext, actionName: string): ActionBinding | null {
    const action = this.actions.get(ctx.tenantId)?.get(actionName);
    if (!action || action.tenant_id !== ctx.tenantId) return null;
    return action;
  }

  public validateAction(
    ctx: OntologyContext,
    input: { actionName: string; targetObjectId: string; params?: Record<string, unknown> },
  ): ActionValidationResult {
    const action = this.actions.get(ctx.tenantId)?.get(input.actionName);
    if (!action || action.tenant_id !== ctx.tenantId) {
      return {
        allowed: false,
        action_name: input.actionName,
        target_object_id: input.targetObjectId,
        requires_hitl_approval: true,
        permission_level: "L2_APPROVAL",
        reason: `Action ${JSON.stringify(input.actionName)} is not registered in tenant ontology.`,
      };
    }
    const requiresHitl =
      action.requires_hitl_approval ||
      action.permission_level === "L2_APPROVAL" ||
      action.permission_level === "L3_FORBIDDEN";

    if (action.permission_level === "L3_FORBIDDEN") {
      return {
        allowed: false,
        action_name: input.actionName,
        target_object_id: input.targetObjectId,
        requires_hitl_approval: true,
        permission_level: "L3_FORBIDDEN",
        reason: `Action ${JSON.stringify(action.action_name)} is L3_FORBIDDEN.`,
      };
    }

    const obj = this.getObject(ctx, input.targetObjectId);
    if (!obj) {
      return {
        allowed: false,
        action_name: input.actionName,
        target_object_id: input.targetObjectId,
        requires_hitl_approval: requiresHitl,
        permission_level: action.permission_level,
        reason: `Target object ${JSON.stringify(input.targetObjectId)} not found or access denied.`,
      };
    }
    if (obj.type_name !== action.target_type) {
      return {
        allowed: false,
        action_name: input.actionName,
        target_object_id: input.targetObjectId,
        requires_hitl_approval: requiresHitl,
        permission_level: action.permission_level,
        reason: `Type mismatch: action requires ${JSON.stringify(action.target_type)}, got ${JSON.stringify(obj.type_name)}.`,
      };
    }
    if (!ctx.canAccessRoles(action.required_roles)) {
      return {
        allowed: false,
        action_name: input.actionName,
        target_object_id: input.targetObjectId,
        requires_hitl_approval: requiresHitl,
        permission_level: action.permission_level,
        reason: "Caller lacks required ACL roles for this ontology action.",
      };
    }
    const supplied = input.params ?? {};
    const missing = action.required_params.filter((p) => {
      if (!Object.hasOwn(supplied, p)) return true;
      const val = supplied[p];
      if (val === undefined || val === null) return true;
      if (typeof val === "number" && !Number.isFinite(val)) return true;
      return false;
    });
    if (missing.length > 0) {
      return {
        allowed: false,
        action_name: input.actionName,
        target_object_id: input.targetObjectId,
        requires_hitl_approval: requiresHitl,
        permission_level: action.permission_level,
        reason: `Missing required action parameters: ${missing.join(", ")}.`,
      };
    }

    // Evaluate blocking & precondition rules if configured
    if (action.blocking_rule_ids.length > 0 || action.precondition_rule_ids.length > 0) {
      const evals = this.evaluateRules(ctx, obj.object_id);
      const byId = new Map(evals.map((e) => [e.rule_id, e]));
      for (const blkId of action.blocking_rule_ids) {
        const res = byId.get(blkId);
        if (res?.triggered || res?.needs_human_review) {
          return {
            allowed: false,
            action_name: input.actionName,
            target_object_id: input.targetObjectId,
            requires_hitl_approval: requiresHitl,
            permission_level: action.permission_level,
            reason: `Action blocked by rule ${JSON.stringify(blkId)}.`,
          };
        }
      }
      for (const preId of action.precondition_rule_ids) {
        const res = byId.get(preId);
        if (!res || !res.triggered) {
          return {
            allowed: false,
            action_name: input.actionName,
            target_object_id: input.targetObjectId,
            requires_hitl_approval: requiresHitl,
            permission_level: action.permission_level,
            reason: `Precondition rule ${JSON.stringify(preId)} not satisfied.`,
          };
        }
      }
    }

    return {
      allowed: true,
      action_name: input.actionName,
      target_object_id: input.targetObjectId,
      requires_hitl_approval: requiresHitl,
      permission_level: action.permission_level,
      reason: "validated",
    };
  }

  // ------------------------------------------------------------------
  // 5. Structured Ontology Search & Text2SQL Schema Hints Export
  // ------------------------------------------------------------------
  public search(ctx: OntologyContext, query: string, opts?: SearchOptions): OntologySearchHit[] {
    const rawTopK = opts?.topK ?? 6;
    const topK = Number.isFinite(rawTopK) ? Math.max(1, Math.min(50, Math.floor(rawTopK))) : 6;
    const qNorm = query.normalize("NFKC").toLowerCase();
    const qToks = tokenizeSearch(query);
    const objects = this.listObjects(ctx, { forLlm: opts?.forLlm, asOf: opts?.asOf });
    const scored: Array<[number, ObjectInstance]> = [];

    for (const obj of objects) {
      const searchable = `${obj.object_id} ${obj.type_name} ${obj.display_name} ${JSON.stringify(obj.properties)}`;
      const oToks = tokenizeSearch(searchable);
      let hits = 0;
      for (const tok of qToks) {
        if (oToks.has(tok)) hits++;
      }
      const overlap = qToks.size > 0 ? hits / qToks.size : 0;
      const idNorm = obj.object_id.normalize("NFKC").toLowerCase();
      const nameNorm = obj.display_name.normalize("NFKC").toLowerCase();
      const exactBoost =
        (idNorm.length >= 2 && qNorm.includes(idNorm)) ||
        (nameNorm.length >= 2 && qNorm.includes(nameNorm)) ||
        qToks.has(idNorm) ||
        qToks.has(nameNorm)
          ? 0.45
          : 0;
      const score = Math.min(1, overlap + exactBoost);
      if (score > 0) {
        scored.push([Number(score.toFixed(6)), obj]);
      }
    }

    scored.sort((a, b) => b[0] - a[0]);
    const results: OntologySearchHit[] = [];
    const tenantActions = this.actions.get(ctx.tenantId);

    for (const [score, obj] of scored.slice(0, topK)) {
      const trav = this.traverse(ctx, obj.object_id, {
        maxHops: 1,
        forLlm: opts?.forLlm,
        asOf: opts?.asOf,
        pathPruner: opts?.pathPruner,
      });
      const relLinks = trav.traversed_links.map((lnk) => ({
        link_name: lnk.link_name,
        source_id: lnk.source_id,
        target_id: lnk.target_id,
        properties: lnk.properties,
      }));
      const triggered = this.evaluateRules(ctx, obj.object_id).filter((r) => r.triggered);
      const availActions = tenantActions
        ? [...tenantActions.values()]
            .filter(
              (a) =>
                a.tenant_id === ctx.tenantId &&
                a.target_type === obj.type_name &&
                a.permission_level !== "L3_FORBIDDEN" &&
                ctx.canAccessRoles(a.required_roles),
            )
            .map((a) => a.action_name)
            .sort()
        : [];

      const propStr = Object.entries(obj.properties)
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([k, v]) => `${k}=${typeof v === "object" && v !== null ? JSON.stringify(v) : String(v)}`)
        .join(", ");
      const linkStr = relLinks.map((lnk) => `${lnk.source_id} -[${lnk.link_name}]-> ${lnk.target_id}`).join("; ");
      const ruleStr = triggered.map((r) => `[${r.severity}] ${r.rule_name}: ${r.consequence}`).join("; ");

      const parts = [`${obj.type_name}(${obj.object_id} / ${obj.display_name}): ${propStr}`];
      if (linkStr) parts.push(`Relations: ${linkStr}`);
      if (ruleStr) parts.push(`TriggeredRules: ${ruleStr}`);
      if (availActions.length > 0) parts.push(`BoundActions: ${availActions.join(", ")}`);

      results.push({
        object_id: obj.object_id,
        type_name: obj.type_name,
        display_name: obj.display_name,
        score,
        summary: parts.join(" | "),
        properties: obj.properties,
        related_links: relLinks,
        triggered_rules: triggered,
        available_actions: availActions,
      });
    }
    return results;
  }

  public exportSqlSchemaHints(ctx: OntologyContext): SqlSchemaHints {
    const tenantObjectTypes = this.objectTypes.get(ctx.tenantId);
    const tenantLinkTypes = this.linkTypes.get(ctx.tenantId);
    const versionInfo = this.getOntologyVersion(ctx);
    const { terms, formulas } = this.listGlossary(ctx);
    const taxonomyNodes = this.listTaxonomy(ctx);

    const hiddenTypeNames = new Set<string>();
    if (tenantObjectTypes) {
      for (const ot of tenantObjectTypes.values()) {
        if (ot.hidden_from_llm) {
          hiddenTypeNames.add(ot.type_name);
        }
      }
    }

    const tables = tenantObjectTypes
      ? [...tenantObjectTypes.values()]
          .filter(
            (ot): ot is ObjectType & { mapped_sql_table: string } =>
              Boolean(ot.mapped_sql_table) &&
              !ot.hidden_from_llm &&
              ctx.canAccessRoles(ot.acl_roles),
          )
          .sort((a, b) => a.type_name.localeCompare(b.type_name))
          .map((ot) => {
            const rawCols =
              Object.keys(ot.mapped_columns).length > 0 ? ot.mapped_columns : ot.properties_schema;
            const filteredCols: Record<string, string> = {};
            for (const [k, v] of Object.entries(rawCols)) {
              if (!ot.pii_fields.includes(k)) {
                filteredCols[k] = v;
              }
            }
            return {
              type_name: ot.type_name,
              table_name: ot.mapped_sql_table,
              description: ot.description,
              primary_key: ot.primary_key,
              columns: filteredCols,
              aliases: [...ot.aliases],
              taxonomy_node: ot.taxonomy_node,
            };
          })
      : [];

    const er_links = tenantLinkTypes
      ? [...tenantLinkTypes.values()]
          .filter(
            (lt) =>
              ctx.canAccessRoles(lt.acl_roles) &&
              !hiddenTypeNames.has(lt.source_type) &&
              !hiddenTypeNames.has(lt.target_type),
          )
          .sort((a, b) => a.link_name.localeCompare(b.link_name))
          .map((lt) => ({
            link_name: lt.link_name,
            source_type: lt.source_type,
            target_type: lt.target_type,
            cardinality: lt.cardinality,
            temporality: lt.temporality,
            description: lt.description,
          }))
      : [];

    const glossary_aliases: Record<string, string[]> = {};
    for (const term of terms) {
      glossary_aliases[term.canonical_name] = [...term.aliases];
    }

    return {
      ontology_version: versionInfo.ontology_version,
      ontology_sha256: versionInfo.ontology_sha256,
      tables,
      er_links,
      formulas: formulas.map((f) => ({
        formula_id: f.formula_id,
        name: f.name,
        expression: f.expression,
        unit: f.unit,
        description: f.description,
        source_types: [...f.source_types],
      })),
      glossary_aliases,
      taxonomy: taxonomyNodes.map((n) => ({
        node_id: n.node_id,
        name: n.name,
        parent_id: n.parent_id,
        description: n.description,
      })),
    };
  }
}
