/**
 * Core Enterprise Ontology Engine with Dual Persistence (In-Memory / node:sqlite WAL)
 * and Strict Tenant + ACL Pre-Filtering.
 */

import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { DatabaseSync } from "node:sqlite";

import type { z } from "zod";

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
  type RuleCondition,
  type RuleEvaluationResult,
  type SqlSchemaHints,
} from "./domain/models.js";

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

function evaluateCondition(props: Record<string, unknown>, cond: RuleCondition): [boolean, string] {
  const actual = props[cond.field];
  if (actual === undefined || actual === null) {
    return [false, `${cond.field}=null`];
  }
  let ok = false;
  if (cond.op === "eq") {
    ok = actual === cond.value;
  } else if (cond.op === "neq") {
    ok = actual !== cond.value;
  } else if (cond.op === "gt" || cond.op === "gte" || cond.op === "lt" || cond.op === "lte") {
    const lhs = Number(actual);
    const rhs = Number(cond.value);
    if (Number.isNaN(lhs) || Number.isNaN(rhs)) {
      return [false, `${cond.field}=${JSON.stringify(actual)} non-numeric`];
    }
    if (cond.op === "gt") ok = lhs > rhs;
    else if (cond.op === "gte") ok = lhs >= rhs;
    else if (cond.op === "lt") ok = lhs < rhs;
    else ok = lhs <= rhs;
  } else if (cond.op === "in") {
    const allowed = Array.isArray(cond.value) ? cond.value : [cond.value];
    ok = allowed.includes(actual);
  } else if (cond.op === "contains") {
    ok = String(actual).toLowerCase().includes(String(cond.value).toLowerCase());
  }
  return [ok, `${cond.field}(${JSON.stringify(actual)}) ${cond.op} ${JSON.stringify(cond.value)} -> ${ok}`];
}

function keyOf(tenantId: string, itemId: string): string {
  return `${tenantId}\u0000${itemId}`;
}

export class OntologyEngine {
  private readonly objectTypes = new Map<string, ObjectType>();
  private readonly linkTypes = new Map<string, LinkType>();
  private readonly objects = new Map<string, ObjectInstance>();
  private readonly links = new Map<string, ObjectLink>();
  private readonly rules = new Map<string, CausalRule>();
  private readonly actions = new Map<string, ActionBinding>();
  private db: DatabaseSync | null = null;

  public constructor(sqlitePath?: string | null) {
    if (sqlitePath && sqlitePath !== ":memory:") {
      mkdirSync(dirname(sqlitePath), { recursive: true });
      this.db = new DatabaseSync(sqlitePath);
      this.db.exec("PRAGMA journal_mode = WAL;");
      this.db.exec(`
        CREATE TABLE IF NOT EXISTS ontology_kv (
          kind       TEXT NOT NULL,
          tenant_id  TEXT NOT NULL,
          item_id    TEXT NOT NULL,
          payload    TEXT NOT NULL,
          PRIMARY KEY (kind, tenant_id, item_id)
        )
      `);
      this.hydrateFromSqlite();
    }
  }

  private hydrateFromSqlite(): void {
    if (!this.db) return;
    const rows = this.db
      .prepare("SELECT kind, tenant_id, item_id, payload FROM ontology_kv")
      .all() as Array<{ kind: string; payload: string }>;
    for (const row of rows) {
      const parsed: unknown = JSON.parse(row.payload);
      if (row.kind === "object_type") {
        const ot = ObjectTypeSchema.parse(parsed);
        this.objectTypes.set(ot.type_name, ot);
      } else if (row.kind === "link_type") {
        const lt = LinkTypeSchema.parse(parsed);
        this.linkTypes.set(lt.link_name, lt);
      } else if (row.kind === "object") {
        const obj = ObjectInstanceSchema.parse(parsed);
        this.objects.set(keyOf(obj.tenant_id, obj.object_id), obj);
      } else if (row.kind === "link") {
        const lnk = ObjectLinkSchema.parse(parsed);
        this.links.set(keyOf(lnk.tenant_id, lnk.link_id), lnk);
      } else if (row.kind === "rule") {
        const rule = CausalRuleSchema.parse(parsed);
        this.rules.set(keyOf(rule.tenant_id, rule.rule_id), rule);
      } else if (row.kind === "action") {
        const act = ActionBindingSchema.parse(parsed);
        this.actions.set(keyOf(act.tenant_id, act.action_name), act);
      }
    }
  }

  private persist(kind: string, tenantId: string, itemId: string, value: unknown): void {
    if (!this.db) return;
    this.db
      .prepare(
        `INSERT INTO ontology_kv (kind, tenant_id, item_id, payload)
         VALUES (?, ?, ?, ?)
         ON CONFLICT (kind, tenant_id, item_id) DO UPDATE SET payload = excluded.payload`,
      )
      .run(kind, tenantId, itemId, JSON.stringify(value));
  }

  private deletePersisted(kind: string, tenantId: string, itemId: string): void {
    if (!this.db) return;
    this.db
      .prepare("DELETE FROM ontology_kv WHERE kind = ? AND tenant_id = ? AND item_id = ?")
      .run(kind, tenantId, itemId);
  }

  public close(): void {
    if (this.db) {
      this.db.close();
      this.db = null;
    }
  }

  // ------------------------------------------------------------------
  // 1. Object Types & Object Instances
  // ------------------------------------------------------------------
  public registerObjectType(raw: z.input<typeof ObjectTypeSchema>): ObjectType {
    const ot = ObjectTypeSchema.parse(raw);
    this.objectTypes.set(ot.type_name, ot);
    this.persist("object_type", "_global", ot.type_name, ot);
    return ot;
  }

  public listObjectTypes(): ObjectType[] {
    return [...this.objectTypes.values()].sort((a, b) => a.type_name.localeCompare(b.type_name));
  }

  public upsertObject(ctx: OntologyContext, raw: z.input<typeof ObjectInstanceSchema>): ObjectInstance {
    const obj = ObjectInstanceSchema.parse(raw);
    if (obj.tenant_id !== ctx.tenantId) {
      throw new OntologyPermissionError("Cannot write ontology object outside caller tenant.");
    }
    if (this.objectTypes.size > 0 && !this.objectTypes.has(obj.type_name)) {
      throw new OntologyValidationError(`Unknown ObjectType ${JSON.stringify(obj.type_name)}; register type first.`);
    }
    this.objects.set(keyOf(obj.tenant_id, obj.object_id), obj);
    this.persist("object", obj.tenant_id, obj.object_id, obj);
    return obj;
  }

  public getObject(ctx: OntologyContext, objectId: string): ObjectInstance | null {
    const obj = this.objects.get(keyOf(ctx.tenantId, objectId));
    if (!obj || !ctx.canAccessRoles(obj.acl_roles)) {
      return null;
    }
    return obj;
  }

  public listObjects(ctx: OntologyContext, opts?: { typeName?: string }): ObjectInstance[] {
    const out: ObjectInstance[] = [];
    for (const obj of this.objects.values()) {
      if (obj.tenant_id !== ctx.tenantId) continue;
      if (!ctx.canAccessRoles(obj.acl_roles)) continue;
      if (opts?.typeName && obj.type_name !== opts.typeName) continue;
      out.push(obj);
    }
    out.sort((a, b) => a.object_id.localeCompare(b.object_id));
    return out;
  }

  public deleteObject(ctx: OntologyContext, objectId: string): boolean {
    const obj = this.getObject(ctx, objectId);
    if (!obj) return false;
    this.objects.delete(keyOf(ctx.tenantId, objectId));
    this.deletePersisted("object", ctx.tenantId, objectId);
    for (const [k, lnk] of [...this.links.entries()]) {
      if (lnk.tenant_id === ctx.tenantId && (lnk.source_id === objectId || lnk.target_id === objectId)) {
        this.links.delete(k);
        this.deletePersisted("link", lnk.tenant_id, lnk.link_id);
      }
    }
    return true;
  }

  // ------------------------------------------------------------------
  // 2. Link Types & Directed Graph Traversal (ACL Pre-Filtered)
  // ------------------------------------------------------------------
  public registerLinkType(raw: z.input<typeof LinkTypeSchema>): LinkType {
    const lt = LinkTypeSchema.parse(raw);
    this.linkTypes.set(lt.link_name, lt);
    this.persist("link_type", "_global", lt.link_name, lt);
    return lt;
  }

  public upsertLink(ctx: OntologyContext, raw: z.input<typeof ObjectLinkSchema>): ObjectLink {
    const link = ObjectLinkSchema.parse(raw);
    if (link.tenant_id !== ctx.tenantId) {
      throw new OntologyPermissionError("Cannot write ontology link outside caller tenant.");
    }
    if (!this.objects.has(keyOf(ctx.tenantId, link.source_id)) || !this.objects.has(keyOf(ctx.tenantId, link.target_id))) {
      throw new OntologyValidationError("Both source_id and target_id must exist in tenant ontology.");
    }
    this.links.set(keyOf(link.tenant_id, link.link_id), link);
    this.persist("link", link.tenant_id, link.link_id, link);
    return link;
  }

  public traverse(
    ctx: OntologyContext,
    startObjectId: string,
    opts?: { maxHops?: number; linkNames?: readonly string[] | null },
  ): GraphTraversalResult {
    const start = this.getObject(ctx, startObjectId);
    if (!start) {
      return { start_object_id: startObjectId, visited_objects: [], traversed_links: [] };
    }
    const maxHops = Math.max(0, Math.floor(opts?.maxHops ?? 2));
    const allowedLinks = opts?.linkNames ? new Set(opts.linkNames) : null;
    const visited = new Map<string, ObjectInstance>([[start.object_id, start]]);
    const traversed: ObjectLink[] = [];
    const seenLinks = new Set<string>();
    const queue: Array<[string, number]> = [[start.object_id, 0]];

    const tenantLinks = [...this.links.values()].filter(
      (lnk) =>
        lnk.tenant_id === ctx.tenantId &&
        ctx.canAccessRoles(lnk.acl_roles) &&
        (allowedLinks === null || allowedLinks.has(lnk.link_name)),
    );

    while (queue.length > 0) {
      const current = queue.shift();
      if (!current) break;
      const [curId, depth] = current;
      if (depth >= maxHops) continue;

      for (const lnk of tenantLinks) {
        const lt = this.linkTypes.get(lnk.link_name);
        const directed = lt ? lt.directed : true;
        let nextId: string | null = null;
        if (lnk.source_id === curId) nextId = lnk.target_id;
        else if (!directed && lnk.target_id === curId) nextId = lnk.source_id;
        if (!nextId) continue;

        const nxtObj = this.objects.get(keyOf(ctx.tenantId, nextId));
        if (!nxtObj || !ctx.canAccessRoles(nxtObj.acl_roles)) continue;

        if (!seenLinks.has(lnk.link_id)) {
          seenLinks.add(lnk.link_id);
          traversed.push(lnk);
        }
        if (!visited.has(nextId)) {
          visited.set(nextId, nxtObj);
          queue.push([nextId, depth + 1]);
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
  public registerCausalRule(ctx: OntologyContext, raw: z.input<typeof CausalRuleSchema>): CausalRule {
    const rule = CausalRuleSchema.parse(raw);
    if (rule.tenant_id !== ctx.tenantId) {
      throw new OntologyPermissionError("Cannot register causal rule outside caller tenant.");
    }
    this.rules.set(keyOf(rule.tenant_id, rule.rule_id), rule);
    this.persist("rule", rule.tenant_id, rule.rule_id, rule);
    return rule;
  }

  public evaluateRules(ctx: OntologyContext, objectId: string): RuleEvaluationResult[] {
    const obj = this.getObject(ctx, objectId);
    if (!obj) return [];

    const candidates = [...this.rules.values()]
      .filter(
        (r) =>
          r.tenant_id === ctx.tenantId &&
          r.target_type === obj.type_name &&
          ctx.canAccessRoles(r.acl_roles),
      )
      .sort((a, b) => a.rule_id.localeCompare(b.rule_id));

    return candidates.map((rule) => {
      const checks = rule.conditions.map((c) => evaluateCondition(obj.properties, c));
      const triggered = checks.every(([ok]) => ok);
      const explanation = checks.map(([, msg]) => msg).join("; ");
      return {
        rule_id: rule.rule_id,
        rule_name: rule.name,
        object_id: obj.object_id,
        triggered,
        severity: rule.severity,
        consequence: rule.consequence,
        recommended_action: triggered ? rule.recommended_action : null,
        explanation,
      };
    });
  }

  // ------------------------------------------------------------------
  // 4. Controlled Action Bindings (L1 Read / L2 HITL Approval Gate)
  // ------------------------------------------------------------------
  public registerActionBinding(ctx: OntologyContext, raw: z.input<typeof ActionBindingSchema>): ActionBinding {
    const action = ActionBindingSchema.parse(raw);
    if (action.tenant_id !== ctx.tenantId) {
      throw new OntologyPermissionError("Cannot register action binding outside caller tenant.");
    }
    this.actions.set(keyOf(action.tenant_id, action.action_name), action);
    this.persist("action", action.tenant_id, action.action_name, action);
    return action;
  }

  public validateAction(
    ctx: OntologyContext,
    input: { actionName: string; targetObjectId: string; params?: Record<string, unknown> },
  ): ActionValidationResult {
    const action = this.actions.get(keyOf(ctx.tenantId, input.actionName));
    if (!action) {
      return {
        allowed: false,
        action_name: input.actionName,
        target_object_id: input.targetObjectId,
        requires_hitl_approval: true,
        permission_level: "L2_APPROVAL",
        reason: `Action ${JSON.stringify(input.actionName)} is not registered in tenant ontology.`,
      };
    }
    const obj = this.getObject(ctx, input.targetObjectId);
    if (!obj) {
      return {
        allowed: false,
        action_name: input.actionName,
        target_object_id: input.targetObjectId,
        requires_hitl_approval: action.requires_hitl_approval,
        permission_level: action.permission_level,
        reason: `Target object ${JSON.stringify(input.targetObjectId)} not found or access denied.`,
      };
    }
    if (obj.type_name !== action.target_type) {
      return {
        allowed: false,
        action_name: input.actionName,
        target_object_id: input.targetObjectId,
        requires_hitl_approval: action.requires_hitl_approval,
        permission_level: action.permission_level,
        reason: `Type mismatch: action requires ${JSON.stringify(action.target_type)}, got ${JSON.stringify(obj.type_name)}.`,
      };
    }
    if (!ctx.canAccessRoles(action.required_roles)) {
      return {
        allowed: false,
        action_name: input.actionName,
        target_object_id: input.targetObjectId,
        requires_hitl_approval: action.requires_hitl_approval,
        permission_level: action.permission_level,
        reason: "Caller lacks required ACL roles for this ontology action.",
      };
    }
    const supplied = input.params ?? {};
    const missing = action.required_params.filter(
      (p) => !(p in supplied) || supplied[p] === undefined || supplied[p] === null,
    );
    if (missing.length > 0) {
      return {
        allowed: false,
        action_name: input.actionName,
        target_object_id: input.targetObjectId,
        requires_hitl_approval: action.requires_hitl_approval,
        permission_level: action.permission_level,
        reason: `Missing required action parameters: ${missing.join(", ")}.`,
      };
    }
    return {
      allowed: true,
      action_name: input.actionName,
      target_object_id: input.targetObjectId,
      requires_hitl_approval: action.requires_hitl_approval || action.permission_level === "L2_APPROVAL",
      permission_level: action.permission_level,
      reason: "validated",
    };
  }

  // ------------------------------------------------------------------
  // 5. Structured Ontology Search & Text2SQL Schema Hints Export
  // ------------------------------------------------------------------
  public search(ctx: OntologyContext, query: string, opts?: { topK?: number }): OntologySearchHit[] {
    const topK = Math.max(1, Math.floor(opts?.topK ?? 6));
    const qToks = tokenizeSearch(query);
    const qLower = query.toLowerCase();
    const objects = this.listObjects(ctx);
    const scored: Array<[number, ObjectInstance]> = [];

    for (const obj of objects) {
      const searchable = `${obj.object_id} ${obj.type_name} ${obj.display_name} ${JSON.stringify(obj.properties)}`;
      const oToks = tokenizeSearch(searchable);
      let hits = 0;
      for (const tok of qToks) {
        if (oToks.has(tok)) hits++;
      }
      const overlap = qToks.size > 0 ? hits / qToks.size : 0;
      const exactBoost =
        qLower.includes(obj.object_id.toLowerCase()) || qLower.includes(obj.display_name.toLowerCase())
          ? 0.45
          : 0;
      const score = Math.min(1, overlap + exactBoost);
      if (score > 0) {
        scored.push([Number(score.toFixed(6)), obj]);
      }
    }

    scored.sort((a, b) => b[0] - a[0]);
    const results: OntologySearchHit[] = [];

    for (const [score, obj] of scored.slice(0, topK)) {
      const trav = this.traverse(ctx, obj.object_id, { maxHops: 1 });
      const relLinks = trav.traversed_links.map((lnk) => ({
        link_name: lnk.link_name,
        source_id: lnk.source_id,
        target_id: lnk.target_id,
        properties: lnk.properties,
      }));
      const triggered = this.evaluateRules(ctx, obj.object_id).filter((r) => r.triggered);
      const availActions = [...this.actions.values()]
        .filter(
          (a) =>
            a.tenant_id === ctx.tenantId &&
            a.target_type === obj.type_name &&
            ctx.canAccessRoles(a.required_roles),
        )
        .map((a) => a.action_name)
        .sort();

      const propStr = Object.entries(obj.properties)
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([k, v]) => `${k}=${String(v)}`)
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

  public exportSqlSchemaHints(): SqlSchemaHints {
    const tables = [...this.objectTypes.values()]
      .filter((ot): ot is ObjectType & { mapped_sql_table: string } => Boolean(ot.mapped_sql_table))
      .sort((a, b) => a.type_name.localeCompare(b.type_name))
      .map((ot) => ({
        type_name: ot.type_name,
        table_name: ot.mapped_sql_table,
        description: ot.description,
        primary_key: ot.primary_key,
        columns: Object.keys(ot.mapped_columns).length > 0 ? ot.mapped_columns : ot.properties_schema,
      }));
    const er_links = [...this.linkTypes.values()]
      .sort((a, b) => a.link_name.localeCompare(b.link_name))
      .map((lt) => ({
        link_name: lt.link_name,
        source_type: lt.source_type,
        target_type: lt.target_type,
        cardinality: lt.cardinality,
        description: lt.description,
      }));
    return { tables, er_links };
  }
}
