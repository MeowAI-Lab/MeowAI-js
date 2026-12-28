import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, it } from "vitest";

import {
  OntologyContext,
  OntologyEngine,
} from "../src/index.js";
import {
  createApp,
  issueOntologyJwt,
} from "../src/server-entry.js";

function seedEngine(engine: OntologyEngine): void {
  const admin = new OntologyContext({
    tenantId: "tenant_default",
    userId: "admin_1",
    aclRoles: ["admin", "ops", "public"],
  });
  engine.registerObjectType(admin, {
    type_name: "Controller",
    description: "核心工业控制器",
    primary_key: "controller_id",
    properties_schema: { status: "str", voltage_v: "float", line: "str" },
    mapped_sql_table: "controllers",
    mapped_columns: { status: "status", voltage_v: "voltage_v" },
  });
  engine.registerObjectType(admin, {
    type_name: "ProductionLine",
    description: "产线实体",
    primary_key: "line_id",
    mapped_sql_table: "production_lines",
  });
  engine.registerLinkType(admin, {
    link_name: "CONTROLS",
    source_type: "Controller",
    target_type: "ProductionLine",
    cardinality: "1:N",
  });

  engine.upsertObject(admin, {
    object_id: "CTL-02",
    tenant_id: "tenant_default",
    type_name: "Controller",
    display_name: "二号总线控制器",
    properties: { status: "fault", voltage_v: 18.2, line: "LINE-A" },
    acl_roles: ["ops", "public"],
  });
  engine.upsertObject(admin, {
    object_id: "LINE-A",
    tenant_id: "tenant_default",
    type_name: "ProductionLine",
    display_name: "A号总装产线",
    properties: { tier: "critical" },
    acl_roles: ["ops", "public"],
  });
  engine.upsertObject(admin, {
    object_id: "SECRET-01",
    tenant_id: "tenant_default",
    type_name: "ProductionLine",
    display_name: "机密受控产线",
    properties: { status: "ok", voltage_v: 24.0 },
    acl_roles: ["security_only"],
  });
  engine.upsertLink(admin, {
    link_id: "lnk_1",
    tenant_id: "tenant_default",
    link_name: "CONTROLS",
    source_id: "CTL-02",
    target_id: "LINE-A",
    acl_roles: ["ops", "public"],
  });
  engine.upsertLink(admin, {
    link_id: "lnk_secret",
    tenant_id: "tenant_default",
    link_name: "CONTROLS",
    source_id: "CTL-02",
    target_id: "SECRET-01",
    acl_roles: ["security_only"],
  });

  engine.registerCausalRule(admin, {
    rule_id: "rule_undervoltage",
    tenant_id: "tenant_default",
    name: "总线欠压停机规则",
    target_type: "Controller",
    conditions: [
      { field: "voltage_v", op: "lt", value: 21.0 },
      { field: "status", op: "eq", value: "fault" },
    ],
    consequence: "必须切换备用电源并冻结产线派工",
    severity: "CRITICAL",
    recommended_action: "switch_backup_power",
    acl_roles: ["ops", "public"],
  });

  engine.registerActionBinding(admin, {
    action_name: "switch_backup_power",
    tenant_id: "tenant_default",
    target_type: "Controller",
    permission_level: "L2_APPROVAL",
    description: "切换至备用 24V 电源总线",
    required_params: ["reason", "operator_ticket"],
    required_roles: ["ops"],
    requires_hitl_approval: true,
  });
}

describe("MeowOntology Standalone Engine & REST API", () => {
  it("enforces ACL pre-filtering, traversal, causal rules, action gate, SQLite WAL persistence & tenant-scoped SQL schema hints", () => {
    const dir = mkdtempSync(join(tmpdir(), "meowonto-"));
    const dbPath = join(dir, "onto.db");
    try {
      const engine = new OntologyEngine(dbPath);
      seedEngine(engine);

      const opsCtx = new OntologyContext({
        tenantId: "tenant_default",
        userId: "ops_1",
        aclRoles: ["ops", "public"],
      });
      const publicCtx = new OntologyContext({
        tenantId: "tenant_default",
        userId: "guest",
        aclRoles: ["public"],
      });
      const otherTenant = new OntologyContext({
        tenantId: "tenant_other",
        userId: "u_other",
        aclRoles: ["admin"],
      });

      // Traversal stops at ACL boundary
      const trav = engine.traverse(opsCtx, "CTL-02", { maxHops: 2 });
      const visitedIds = new Set(trav.visited_objects.map((o) => o.object_id));
      expect(visitedIds).toEqual(new Set(["CTL-02", "LINE-A"]));
      expect(visitedIds.has("SECRET-01")).toBe(false);

      // Cross-tenant isolation (objects, search, AND SQL schema hints)
      expect(engine.getObject(otherTenant, "CTL-02")).toBeNull();
      expect(engine.search(otherTenant, "CTL-02")).toEqual([]);
      const otherHints = engine.exportSqlSchemaHints(otherTenant);
      expect(otherHints.tables).toEqual([]);
      expect(otherHints.er_links).toEqual([]);

      // Deterministic causal rule evaluation
      const evals = engine.evaluateRules(opsCtx, "CTL-02");
      expect(evals).toHaveLength(1);
      expect(evals[0]?.triggered).toBe(true);
      expect(evals[0]?.recommended_action).toBe("switch_backup_power");

      // Fail-closed Action validation
      const deniedRole = engine.validateAction(publicCtx, {
        actionName: "switch_backup_power",
        targetObjectId: "CTL-02",
        params: { reason: "undervoltage", operator_ticket: "TK-9" },
      });
      expect(deniedRole.allowed).toBe(false);

      const deniedParams = engine.validateAction(opsCtx, {
        actionName: "switch_backup_power",
        targetObjectId: "CTL-02",
        params: { reason: "undervoltage" },
      });
      expect(deniedParams.allowed).toBe(false);

      const okAct = engine.validateAction(opsCtx, {
        actionName: "switch_backup_power",
        targetObjectId: "CTL-02",
        params: { reason: "undervoltage", operator_ticket: "TK-9" },
      });
      expect(okAct.allowed).toBe(true);
      expect(okAct.requires_hitl_approval).toBe(true);
      expect(okAct.permission_level).toBe("L2_APPROVAL");

      // Search returns enriched hit & SQLite WAL persists across reopen
      const hits = engine.search(opsCtx, "CTL-02 欠压");
      expect(hits.length).toBeGreaterThanOrEqual(1);
      expect(hits[0]?.object_id).toBe("CTL-02");
      expect(hits[0]?.triggered_rules).toHaveLength(1);

      const hints = engine.exportSqlSchemaHints(opsCtx);
      expect(hints.tables.map((t) => t.table_name)).toContain("controllers");
      expect(hints.er_links.map((e) => e.link_name)).toContain("CONTROLS");

      engine[Symbol.dispose]();
      const reloaded = new OntologyEngine(dbPath);
      expect(reloaded.getObject(opsCtx, "CTL-02")?.display_name).toBe("二号总线控制器");
      expect(reloaded.exportSqlSchemaHints(opsCtx).tables.map((t) => t.table_name)).toContain("controllers");
      expect(reloaded.exportSqlSchemaHints(otherTenant).tables).toEqual([]);
      reloaded.close();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("exposes authenticated REST endpoints & ops governance via Fastify app.inject()", async () => {
    const engine = new OntologyEngine();
    seedEngine(engine);
    const secret = "test_onto_secret_32_bytes_minimum!";
    const app = createApp(engine, { jwtSecret: secret });
    const tok = issueOntologyJwt({
      tenantId: "tenant_default",
      userId: "ops_1",
      aclRoles: ["ops", "public"],
      secret,
    });

    const h = await app.inject({ method: "GET", url: "/healthz" });
    expect(h.statusCode).toBe(200);
    expect(h.json()["service"]).toBe("MeowOntology");

    const r = await app.inject({ method: "GET", url: "/readyz" });
    expect(r.statusCode).toBe(200);
    expect(r.json()["ready"]).toBe(true);

    const wk = await app.inject({ method: "GET", url: "/.well-known/oauth-protected-resource" });
    expect(wk.statusCode).toBe(200);
    expect(wk.json()["resource"]).toBe("https://meowontology.local/api");

    const s = await app.inject({
      method: "POST",
      url: "/v1/ontology/search",
      headers: { authorization: `Bearer ${tok}` },
      payload: { query: "CTL-02", top_k: 3 },
    });
    expect(s.statusCode).toBe(200);
    expect(s.json()["hits"].length).toBeGreaterThanOrEqual(1);

    const t = await app.inject({
      method: "POST",
      url: "/v1/ontology/traverse",
      headers: { authorization: `Bearer ${tok}` },
      payload: { start_object_id: "CTL-02", max_hops: 2 },
    });
    expect(t.statusCode).toBe(200);
    const ids = (t.json()["visited_objects"] as Array<{ object_id: string }>).map((o) => o.object_id);
    expect(ids).toContain("LINE-A");
    expect(ids).not.toContain("SECRET-01");

    const v = await app.inject({
      method: "POST",
      url: "/v1/ontology/actions/validate",
      headers: { authorization: `Bearer ${tok}` },
      payload: {
        action_name: "switch_backup_power",
        target_object_id: "CTL-02",
        params: { reason: "bus drop", operator_ticket: "TK-42" },
      },
    });
    expect(v.statusCode).toBe(200);
    expect(v.json()["allowed"]).toBe(true);
    expect(v.json()["requires_hitl_approval"]).toBe(true);

    const unauth = await app.inject({
      method: "POST",
      url: "/v1/ontology/search",
      payload: { query: "CTL-02" },
    });
    expect(unauth.statusCode).toBe(401);

    await app.close();
  });
});
