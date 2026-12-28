/**
 * Comprehensive Wave 4 + Wave 5 (Waves A-C) + Wave 6 (HTTP /mcp, mcp-stdio, CLI, ESM Lazy-Load SDK) Tests.
 */

import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { PassThrough } from "node:stream";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { runCli } from "../src/cli.js";
import {
  computeEffectiveOboRoles,
  DefaultOntologyPathPruner,
  EntityResolver,
  loadOntologyPackFromDir,
  loadPgSchemaSql,
  mergeEntitiesMedoid,
  OntologyCdcSyncEngine,
  OntologyCompiler,
  OntologyContext,
  OntologyEngine,
  OntologyPermissionError,
  OntologyValidationError,
  OntologyVersionManager,
  parseStrictYaml,
  PostgresOntologyStore,
  runOntologyEvalGate,
  SchemaConstrainedExtractor,
  YamlSecurityError,
  type PgClientLike,
  type PgPoolLike,
} from "../src/index.js";
import { loadMcpServer, loadServer } from "../src/index.js";
import { runMcpStdioServer } from "../src/mcp-entry.js";
import { createApp, issueOntologyJwt } from "../src/server-entry.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const PACK_DIR = join(REPO_ROOT, "ontology");

describe("Wave 4: P1 Engine Hardening", () => {
  it("enforces upsertLink endpoint types & ACL, deleteObject write-permission without cascading restricted links, NUL rejection, and Symbol.dispose", () => {
    const engine = new OntologyEngine();
    const admin = new OntologyContext({ tenantId: "t1", userId: "admin_1", aclRoles: ["admin"] });
    const writer = new OntologyContext({ tenantId: "t1", userId: "writer_1", aclRoles: ["writer", "public"] });
    const reader = new OntologyContext({ tenantId: "t1", userId: "reader_1", aclRoles: ["public"] });

    engine.registerObjectType(admin, { type_name: "GenericEntity" });
    engine.registerObjectType(admin, { type_name: "GenericRecord" });
    engine.registerLinkType(admin, {
      link_name: "HAS_RECORD",
      source_type: "GenericEntity",
      target_type: "GenericRecord",
      cardinality: "1:N",
    });

    engine.upsertObject(admin, {
      object_id: "ent_1",
      tenant_id: "t1",
      type_name: "GenericEntity",
      display_name: "Entity 1",
      acl_roles: ["writer", "public"],
    });
    engine.upsertObject(admin, {
      object_id: "rec_1",
      tenant_id: "t1",
      type_name: "GenericRecord",
      display_name: "Record 1",
      acl_roles: ["writer", "public"],
    });
    engine.upsertObject(admin, {
      object_id: "rec_secret",
      tenant_id: "t1",
      type_name: "GenericRecord",
      display_name: "Secret Record",
      acl_roles: ["admin"],
    });

    // Endpoint type mismatch rejected
    expect(() =>
      engine.upsertLink(admin, {
        link_id: "lnk_bad_type",
        tenant_id: "t1",
        link_name: "HAS_RECORD",
        source_id: "rec_1",
        target_id: "ent_1",
        acl_roles: ["public"],
      }),
    ).toThrow(OntologyValidationError);

    // Writer cannot link to inaccessible secret endpoint (ACL existence oracle eliminated)
    expect(() =>
      engine.upsertLink(writer, {
        link_id: "lnk_oracle",
        tenant_id: "t1",
        link_name: "HAS_RECORD",
        source_id: "ent_1",
        target_id: "rec_secret",
        acl_roles: ["writer"],
      }),
    ).toThrow(OntologyValidationError);

    // Admin attaches restricted link to ent_1
    engine.upsertLink(admin, {
      link_id: "lnk_restricted",
      tenant_id: "t1",
      link_name: "HAS_RECORD",
      source_id: "ent_1",
      target_id: "rec_secret",
      acl_roles: ["admin"],
    });

    // Reader cannot delete
    expect(() => engine.deleteObject(reader, "ent_1")).toThrow(OntologyPermissionError);

    // Writer cannot delete ent_1 because it has an attached restricted link
    expect(() => engine.deleteObject(writer, "ent_1")).toThrow(OntologyPermissionError);
    expect(engine.getObject(admin, "ent_1")).not.toBeNull();

    // NUL byte rejected in OntologyContext & ObjectInstance
    expect(
      () => new OntologyContext({ tenantId: "t1\u0000evil", userId: "u1", aclRoles: ["public"] }),
    ).toThrow();
    expect(() =>
      engine.upsertObject(admin, {
        object_id: "bad\u0000id",
        tenant_id: "t1",
        type_name: "GenericEntity",
        display_name: "Bad",
      }),
    ).toThrow();

    // Symbol.dispose works cleanly
    engine[Symbol.dispose]();
  });
});

describe("Wave 5: Ontology-as-Code YAML Loader, Compiler, Temporal, Resolution, Actions, PG16, CDC, Versioning & Evals", () => {
  it("loads 5-file generic ontology pack with strict YAML loader and blocks YAML Alias Bombs", () => {
    // Alias bomb (& / *) blocked
    expect(() =>
      parseStrictYaml("a: &bomb [1, 2, 3]\nb: *bomb\n"),
    ).toThrow(YamlSecurityError);

    // Merge key blocked
    expect(() => parseStrictYaml("base:\n  x: 1\nchild:\n  <<: *base\n")).toThrow(
      YamlSecurityError,
    );

    // Prototype pollution key blocked
    expect(() => parseStrictYaml("__proto__:\n  polluted: true\n")).toThrow(YamlSecurityError);

    // Loads domain-agnostic 5-file ontology/ meta-template cleanly
    const pack = loadOntologyPackFromDir(PACK_DIR, { tenantId: "t1" });
    expect(pack.manifest.pack_id).toBe("core-enterprise-template");
    expect(pack.manifest.ontology_sha256).toMatch(/^[a-f0-9]{64}$/);
    expect(pack.object_types.map((o) => o.type_name)).toContain("GenericEntity");
    expect(pack.object_types.map((o) => o.type_name)).toContain("GenericRecord");
    expect(pack.glossary.terms.length).toBeGreaterThanOrEqual(2);
    expect(pack.glossary.formulas.length).toBeGreaterThanOrEqual(2);
    expect(pack.taxonomy.nodes.length).toBeGreaterThanOrEqual(3);
  });

  it("compiles pack into JSON Schema, PG16 FORCE RLS DDL, Cypher constraints, and LLM-safe PromptBundle, and catches cycles/contradictions/invalid L2-L3", () => {
    const pack = loadOntologyPackFromDir(PACK_DIR, { tenantId: "t1" });
    const compiler = new OntologyCompiler();

    const validReport = compiler.validatePack(pack);
    expect(validReport.valid).toBe(true);
    expect(validReport.errors).toEqual([]);

    const jsonSchema = compiler.emitJsonSchema(pack);
    expect(jsonSchema["$schema"]).toBe("https://json-schema.org/draft/2020-12/schema");
    expect((jsonSchema["$defs"] as Record<string, unknown>)["GenericEntity"]).toBeDefined();

    const pgDdl = compiler.emitPgDdl(pack);
    expect(pgDdl).toContain("FORCE ROW LEVEL SECURITY");
    expect(pgDdl).toContain("NULLIF(current_setting('app.current_tenant_id', true), '')");

    const cypher = compiler.emitCypherConstraints(pack);
    expect(cypher).toContain("CREATE CONSTRAINT uniq_genericentity_tenant_id");

    const promptBundle = compiler.emitPromptBundle(pack);
    // hidden_from_llm stripped, L3_FORBIDDEN excluded
    expect(promptBundle.object_types.map((t) => t.type_name)).not.toContain("GenericInternalSecret");
    expect(promptBundle.allowed_actions.map((a) => a.action_name)).not.toContain("purge_entity_permanently");
    const entitySummary = promptBundle.object_types.find((t) => t.type_name === "GenericEntity");
    expect(entitySummary?.redacted_pii_fields).toContain("owner_email");
    expect(Object.hasOwn(entitySummary?.properties ?? {}, "owner_email")).toBe(false);

    // Negative compiler checks: taxonomy cycle, rule contradiction, invalid L2/L3
    const brokenPack = structuredClone(pack);
    brokenPack.taxonomy.nodes.push(
      { node_id: "cyc_a", name: "CycA", parent_id: "cyc_b", description: "", synonyms: [], acl_roles: ["public"] },
      { node_id: "cyc_b", name: "CycB", parent_id: "cyc_a", description: "", synonyms: [], acl_roles: ["public"] },
    );
    brokenPack.rules.push({
      rule_id: "rule_contradict",
      tenant_id: "t1",
      name: "Contradictory",
      target_type: "GenericEntity",
      conditions: [
        { field: "priority_score", op: "gt", value: 100 },
        { field: "priority_score", op: "lt", value: 10 },
      ],
      consequence: "impossible",
      severity: "WARNING",
      recommended_action: null,
      acl_roles: ["public"],
    });
    brokenPack.actions.push({
      action_name: "bad_l2",
      tenant_id: "t1",
      target_type: "GenericEntity",
      permission_level: "L2_APPROVAL",
      description: "missing hitl",
      required_params: [],
      required_roles: ["admin"],
      requires_hitl_approval: false,
      idempotent: true,
      precondition_rule_ids: [],
      blocking_rule_ids: [],
      requires_optimistic_lock: false,
      bound_tool_name: null,
    });
    const brokenReport = compiler.validatePack(brokenPack);
    expect(brokenReport.valid).toBe(false);
    const codes = new Set(brokenReport.errors.map((e) => e.code));
    expect(codes.has("TAXONOMY_CYCLE")).toBe(true);
    expect(codes.has("RULE_CONTRADICTION")).toBe(true);
    expect(codes.has("INVALID_L2_ACTION")).toBe(true);
  });

  it("supports bi-temporal as_of time-travel, InvalidationAgent dynamic link invalidation, PII/hidden_from_llm redaction, and Hub-Damping pruning", () => {
    const engine = new OntologyEngine();
    const admin = new OntologyContext({ tenantId: "t1", userId: "admin_1", aclRoles: ["admin"] });
    const pub = new OntologyContext({ tenantId: "t1", userId: "pub_1", aclRoles: ["public"] });
    const pack = loadOntologyPackFromDir(PACK_DIR, { tenantId: "t1" });
    engine.loadPack(admin, pack);

    engine.upsertObject(admin, {
      object_id: "ent_a",
      tenant_id: "t1",
      type_name: "GenericEntity",
      display_name: "Primary Entity A",
      properties: { status: "active", priority_score: 50, owner_email: "alice@example.org" },
      acl_roles: ["public"],
      valid_at: "2026-01-01T00:00:00.000Z",
    });
    engine.upsertObject(admin, {
      object_id: "ent_b",
      tenant_id: "t1",
      type_name: "GenericEntity",
      display_name: "Secondary Entity B",
      properties: { status: "active", priority_score: 40, owner_email: "bob@example.org" },
      acl_roles: ["public"],
      valid_at: "2026-01-01T00:00:00.000Z",
    });
    engine.upsertObject(admin, {
      object_id: "rec_1",
      tenant_id: "t1",
      type_name: "GenericRecord",
      display_name: "Record One",
      properties: { category: "ops", metric_value: 10, reviewed: true },
      acl_roles: ["public"],
      valid_at: "2026-01-01T00:00:00.000Z",
    });
    engine.upsertObject(admin, {
      object_id: "sec_1",
      tenant_id: "t1",
      type_name: "GenericInternalSecret",
      display_name: "Hidden Secret",
      properties: { token_hash: "abc123" },
      acl_roles: ["admin"],
    });

    // Dynamic N:1 link assignment: first assigned to ent_a, then reassigned to ent_b
    engine.upsertLink(admin, {
      link_id: "dyn_1",
      tenant_id: "t1",
      link_name: "ASSIGNED_OWNER_ENTITY",
      source_id: "rec_1",
      target_id: "ent_a",
      acl_roles: ["public"],
      valid_at: "2026-01-05T00:00:00.000Z",
    });
    engine.upsertLink(admin, {
      link_id: "dyn_2",
      tenant_id: "t1",
      link_name: "ASSIGNED_OWNER_ENTITY",
      source_id: "rec_1",
      target_id: "ent_b",
      acl_roles: ["public"],
      valid_at: "2026-02-01T00:00:00.000Z",
    });

    // Current traversal sees ent_b (dyn_1 was auto-invalidated by InvalidationAgent)
    const nowTrav = engine.traverse(pub, "rec_1", { maxHops: 1 });
    expect(nowTrav.visited_objects.map((o) => o.object_id).sort()).toEqual(["ent_b", "rec_1"]);

    // Historical as_of traversal sees ent_a
    const pastTrav = engine.traverse(pub, "rec_1", {
      maxHops: 1,
      asOf: "2026-01-15T00:00:00.000Z",
    });
    expect(pastTrav.visited_objects.map((o) => o.object_id).sort()).toEqual(["ent_a", "rec_1"]);

    // forLlm strips hidden_from_llm and redacts pii_fields
    expect(engine.getObject(admin, "sec_1", { forLlm: true })).toBeNull();
    const redactedEnt = engine.getObject(pub, "ent_a", { forLlm: true });
    expect(redactedEnt?.properties["owner_email"]).toBe("[REDACTED_PII]");

    // exportSqlSchemaHints includes version/sha256/formulas/glossary_aliases/taxonomy & strips hidden_from_llm
    const hints = engine.exportSqlSchemaHints(pub);
    expect(hints.ontology_version).toBe("1.0.0");
    expect(hints.ontology_sha256).toMatch(/^[a-f0-9]{64}$/);
    expect(hints.tables.map((t) => t.type_name)).not.toContain("GenericInternalSecret");
    expect(hints.formulas.length).toBeGreaterThanOrEqual(2);
    expect(hints.glossary_aliases["GenericEntity"]).toContain("Entity");
    expect(hints.taxonomy.length).toBeGreaterThanOrEqual(3);

    // Hub-damping path pruner prefers low-degree leaf over super-node hub
    const pruner = new DefaultOntologyPathPruner({ maxFanoutPerNode: 1 });
    const pruned = pruner.rankAndPrune([
      {
        link: {
          link_id: "l1",
          tenant_id: "t1",
          link_name: "HAS_RECORD",
          source_id: "ent_a",
          target_id: "hub_node",
          properties: {},
          acl_roles: ["public"],
          weight: 1,
        },
        targetId: "hub_node",
        targetDegree: 500,
        depth: 1,
      },
      {
        link: {
          link_id: "l2",
          tenant_id: "t1",
          link_name: "HAS_RECORD",
          source_id: "ent_a",
          target_id: "leaf_node",
          properties: {},
          acl_roles: ["public"],
          weight: 1,
        },
        targetId: "leaf_node",
        targetDegree: 1,
        depth: 1,
      },
    ]);
    expect(pruned[0]?.targetId).toBe("leaf_node");

    engine.close();
  });

  it("performs cross-source EntityResolver + mergeEntitiesMedoid, CDC sync (idempotency/fencing_token/DLQ), PG16 RLS store, Versioning & 4-dim Eval Gate", async () => {
    // 1. Entity resolution + Medoid election
    const baseEntities = [
      {
        object_id: "src_a_1",
        tenant_id: "t1",
        type_name: "GenericEntity",
        display_name: "Global Core Cluster Alpha",
        properties: { external_code: "EXT-01", status: "active" },
        acl_roles: ["public"],
        version: 1,
        updated_at: "2026-01-01T00:00:00.000Z",
        metadata: {},
      },
      {
        object_id: "src_b_1",
        tenant_id: "t1",
        type_name: "GenericEntity",
        display_name: "Core Cluster Alpha",
        properties: { external_code: "EXT-01", status: "active", region: "west" },
        acl_roles: ["public"],
        version: 1,
        updated_at: "2026-01-01T00:00:00.000Z",
        metadata: {},
      },
      {
        object_id: "src_c_9",
        tenant_id: "t1",
        type_name: "GenericEntity",
        display_name: "Completely Separate Node",
        properties: { external_code: "EXT-99", status: "inactive" },
        acl_roles: ["public"],
        version: 1,
        updated_at: "2026-01-01T00:00:00.000Z",
        metadata: {},
      },
    ];
    const resolver = new EntityResolver({ threshold: 0.65, matchKeys: ["external_code"] });
    const clusters = resolver.resolve(baseEntities);
    expect(clusters).toHaveLength(2);
    const merged = mergeEntitiesMedoid(baseEntities.slice(0, 2), { matchKeys: ["external_code"] });
    expect(merged.redirected_ids).toHaveLength(1);
    expect(merged.redirected_entities[0]?.canonical_id).toBe(merged.canonical_id);
    expect(merged.merged_properties["region"]).toBe("west");

    // 2. CDC Sync + SchemaConstrainedExtractor + Tenant-Isolated DLQ
    const engine = new OntologyEngine();
    const admin = new OntologyContext({ tenantId: "t1", userId: "admin_1", aclRoles: ["admin"] });
    const pack = loadOntologyPackFromDir(PACK_DIR, { tenantId: "t1" });
    engine.loadPack(admin, pack);

    const extractor = new SchemaConstrainedExtractor();
    const ot = engine.getObjectType(admin, "GenericEntity")!;
    const extRes = extractor.extract(ot, { status: "active", priority_score: "85", unknown_field: "drop_me" });
    expect(extRes.valid).toBe(true);
    expect(extRes.extracted["priority_score"]).toBe(85);
    expect(extRes.dropped_fields).toEqual(["unknown_field"]);

    const cdc = new OntologyCdcSyncEngine();
    const ev1 = cdc.applyEvent(admin, engine, {
      event_id: "ev_1",
      tenant_id: "t1",
      source_system: "erp",
      entity_id: "ent_cdc_1",
      type_name: "GenericEntity",
      display_name: "CDC Entity",
      operation: "UPSERT",
      fencing_token: 10,
      payload: { status: "active", priority_score: 50 },
      acl_roles: ["public"],
    });
    expect(ev1.status).toBe("APPLIED");

    // Idempotent replay skipped
    const ev1Dup = cdc.applyEvent(admin, engine, {
      event_id: "ev_1_dup",
      tenant_id: "t1",
      source_system: "erp",
      entity_id: "ent_cdc_1",
      type_name: "GenericEntity",
      display_name: "CDC Entity",
      operation: "UPSERT",
      fencing_token: 10,
      payload: { status: "active", priority_score: 50 },
      acl_roles: ["public"],
    });
    expect(ev1Dup.status).toBe("SKIPPED_IDEMPOTENT");

    // Stale fencing token rejected
    const evStale = cdc.applyEvent(admin, engine, {
      event_id: "ev_stale",
      tenant_id: "t1",
      source_system: "erp",
      entity_id: "ent_cdc_1",
      type_name: "GenericEntity",
      display_name: "CDC Entity",
      operation: "UPSERT",
      fencing_token: 5,
      payload: { status: "degraded", priority_score: 90 },
    });
    expect(evStale.status).toBe("REJECTED_STALE_TOKEN");

    // Invalid payload routed to tenant-isolated DLQ
    const evBad = cdc.applyEvent(admin, engine, {
      event_id: "ev_bad",
      tenant_id: "t1",
      source_system: "erp",
      entity_id: "ent_cdc_2",
      type_name: "GenericEntity",
      operation: "UPSERT",
      fencing_token: 11,
      payload: { status: "active", priority_score: "not-a-number" },
    });
    expect(evBad.status).toBe("DLQ");
    expect(cdc.getTenantDlq("t1")).toHaveLength(1);
    expect(cdc.getTenantDlq("t2")).toHaveLength(0);

    // 3. PG16 Schema RLS check + Offline PostgresOntologyStore
    const pgSchema = loadPgSchemaSql();
    expect(pgSchema).toContain("FORCE ROW LEVEL SECURITY");
    expect(pgSchema).toContain("WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))");

    const executedQueries: Array<{ text: string; values?: readonly unknown[] }> = [];
    const fakeClient: PgClientLike = {
      async query(text, values) {
        executedQueries.push({ text, values });
        return { rows: [] };
      },
      release() {},
    };
    const fakePool: PgPoolLike = {
      async connect() {
        return fakeClient;
      },
    };
    const pgStore = new PostgresOntologyStore(fakePool);
    await pgStore.upsertObject(admin, {
      object_id: "pg_1",
      tenant_id: "t1",
      type_name: "GenericEntity",
      display_name: "PG Object",
      properties: {},
      acl_roles: ["admin"],
      version: 1,
      updated_at: "2026-01-01T00:00:00.000Z",
      metadata: {},
    });
    expect(
      executedQueries.some(
        (q) => q.text.includes("set_config('app.current_tenant_id'") && q.values?.[0] === "t1",
      ),
    ).toBe(true);

    // 4. Versioning (snapshot, diff, canary, rollback)
    const vm = new OntologyVersionManager();
    const s1 = vm.commitSnapshot(pack, { version: "1.0.0", note: "baseline" });
    const packV2 = structuredClone(pack);
    packV2.object_types.push({
      type_name: "GenericAuditLog",
      description: "Audit log entry",
      primary_key: "audit_id",
      properties_schema: { action: "string" },
      mapped_sql_table: "generic_audit_logs",
      mapped_columns: { action: "action" },
      acl_roles: ["admin"],
      pii_fields: [],
      hidden_from_llm: false,
      authoritative_source: "audit",
      taxonomy_node: "tax_record",
      aliases: [],
    });
    const s2 = vm.commitSnapshot(packV2, { version: "1.1.0", note: "add audit log" });
    expect(s1.sha256).not.toBe(s2.sha256);

    const diff = vm.diffSnapshots("1.0.0", "1.1.0");
    expect(diff.object_types.added).toEqual(["GenericAuditLog"]);
    expect(diff.has_breaking_changes).toBe(false);

    const canary = vm.compareCanary(
      "1.0.0",
      "1.1.0",
      [{ id: "c1", input: "GenericEntity" }],
      (p, typeName) => p.object_types.some((o) => o.type_name === typeName),
    );
    expect(canary.agreement_rate).toBe(1);
    expect(canary.safe_to_promote).toBe(true);

    vm.rollback("1.0.0", "revert canary");
    expect(vm.getActiveSnapshot()?.version).toBe("1.0.0");
    expect(vm.getRollbackHistory()).toHaveLength(1);

    // 5. 4-Dimensional Ontology Eval Gate
    const evalReport = runOntologyEvalGate(pack);
    expect(evalReport.passed).toBe(true);
    expect(evalReport.dimensions).toHaveLength(4);
    expect(evalReport.overall_score).toBe(1);

    engine.close();
  });

  it("supports OBO intersection, MISSING_REQUIRED_FIELD human review, Ed25519 dual-authority action propose/resume, and new REST endpoints", async () => {
    expect([...computeEffectiveOboRoles(["admin", "ops", "public"], ["ops", "public"])].sort()).toEqual([
      "ops",
      "public",
    ]);

    const engine = new OntologyEngine();
    const admin = new OntologyContext({ tenantId: "t1", userId: "admin_1", aclRoles: ["admin"] });
    const pack = loadOntologyPackFromDir(PACK_DIR, { tenantId: "t1" });
    engine.loadPack(admin, pack);

    engine.upsertObject(admin, {
      object_id: "ent_1",
      tenant_id: "t1",
      type_name: "GenericEntity",
      display_name: "Managed Entity 1",
      properties: { status: "degraded", priority_score: 90, owner_email: "ops@example.org" },
      acl_roles: ["ops", "public"],
      version: 2,
    });
    engine.upsertObject(admin, {
      object_id: "ent_incomplete",
      tenant_id: "t1",
      type_name: "GenericEntity",
      display_name: "Incomplete Entity",
      properties: {},
      acl_roles: ["ops", "public"],
      version: 1,
    });

    // Missing required field triggers needs_human_review while triggered remains false
    const missingEvals = engine.evaluateRules(admin, "ent_incomplete");
    const highPrio = missingEvals.find((r) => r.rule_id === "rule_high_priority_review");
    expect(highPrio?.triggered).toBe(false);
    expect(highPrio?.status).toBe("MISSING_REQUIRED_FIELD");
    expect(highPrio?.needs_human_review).toBe(true);
    expect(highPrio?.missing_fields).toContain("priority_score");

    const secret = "test_wave56_secret_at_least_32_bytes_long!";
    const app = createApp(engine, { jwtSecret: secret });
    const adminJwt = issueOntologyJwt({ tenantId: "t1", userId: "admin_1", aclRoles: ["admin", "ops"], secret });
    const opsJwt = issueOntologyJwt({ tenantId: "t1", userId: "ops_1", aclRoles: ["ops", "public"], secret });

    try {
      // Version, Glossary, Taxonomy, Compile, Resolve routes
      const verRes = await app.inject({
        method: "GET",
        url: "/v1/ontology/version",
        headers: { authorization: `Bearer ${opsJwt}` },
      });
      expect(verRes.statusCode).toBe(200);
      expect(verRes.json()["ontology_version"]).toBe("1.0.0");

      const glosRes = await app.inject({
        method: "GET",
        url: "/v1/ontology/glossary",
        headers: { authorization: `Bearer ${opsJwt}` },
      });
      expect(glosRes.statusCode).toBe(200);
      expect((glosRes.json()["terms"] as unknown[]).length).toBeGreaterThanOrEqual(2);

      const taxRes = await app.inject({
        method: "GET",
        url: "/v1/ontology/taxonomy",
        headers: { authorization: `Bearer ${opsJwt}` },
      });
      expect(taxRes.statusCode).toBe(200);
      expect((taxRes.json()["nodes"] as unknown[]).length).toBeGreaterThanOrEqual(3);

      const compRes = await app.inject({
        method: "POST",
        url: "/v1/ontology/packs/compile",
        headers: { authorization: `Bearer ${adminJwt}` },
        payload: { pack, apply: false },
      });
      expect(compRes.statusCode).toBe(200);
      expect(compRes.json()["compiled"]).toBe(true);
      expect(compRes.json()["pg_ddl"]).toContain("FORCE ROW LEVEL SECURITY");

      const resEnt = await app.inject({
        method: "POST",
        url: "/v1/ontology/entities/resolve",
        headers: { authorization: `Bearer ${opsJwt}` },
        payload: { type_name: "GenericEntity", threshold: 0.7 },
      });
      expect(resEnt.statusCode).toBe(200);
      expect(resEnt.json()["total_entities"]).toBe(2);

      // OBO blocked when agent_roles does not include ops
      const oboBlocked = await app.inject({
        method: "POST",
        url: "/v1/ontology/actions/propose",
        headers: { authorization: `Bearer ${opsJwt}` },
        payload: {
          action_name: "update_entity_status",
          target_object_id: "ent_1",
          params: { new_status: "active", reason: "recovered" },
          agent_roles: ["public"],
          expected_version: 2,
        },
      });
      expect(oboBlocked.statusCode).toBe(200);
      expect(oboBlocked.json()["status"]).toBe("BLOCKED");

      // Valid L2 proposal -> PENDING_APPROVAL -> resumeApproval with dual Ed25519 receipts
      const proposed = await app.inject({
        method: "POST",
        url: "/v1/ontology/actions/propose",
        headers: { authorization: `Bearer ${opsJwt}` },
        payload: {
          action_name: "update_entity_status",
          target_object_id: "ent_1",
          params: { new_status: "active", reason: "recovered" },
          agent_roles: ["ops", "public"],
          expected_version: 2,
        },
      });
      expect(proposed.statusCode).toBe(200);
      const ticket = proposed.json() as Record<string, unknown>;
      expect(ticket["status"]).toBe("PENDING_APPROVAL");
      const ticketId = String(ticket["ticket_id"]);

      const resumed = await app.inject({
        method: "POST",
        url: `/v1/ontology/actions/approvals/${ticketId}/resume`,
        headers: { authorization: `Bearer ${adminJwt}` },
        payload: { approved: true, comment: "LGTM" },
      });
      expect(resumed.statusCode).toBe(200);
      const done = resumed.json() as Record<string, unknown>;
      expect(done["status"]).toBe("APPROVED_AND_EXECUTED");
      expect(done["human_approval_receipt"]).not.toBeNull();
      expect(done["agent_execution_receipt"]).not.toBeNull();
    } finally {
      await app.close();
    }
  });
});

describe("Wave 6: HTTP POST /mcp, Pure Node mcp-stdio, CLI & ESM Lazy-Load SDK", () => {
  it("exposes authenticated Stateless JSON-RPC 2.0 POST /mcp", async () => {
    const engine = new OntologyEngine();
    const admin = new OntologyContext({ tenantId: "t1", userId: "admin_1", aclRoles: ["admin"] });
    engine.loadPack(admin, loadOntologyPackFromDir(PACK_DIR, { tenantId: "t1" }));
    engine.upsertObject(admin, {
      object_id: "ent_mcp_1",
      tenant_id: "t1",
      type_name: "GenericEntity",
      display_name: "MCP Test Entity",
      properties: { status: "active", priority_score: 70, owner_email: "hidden@example.org" },
      acl_roles: ["public"],
    });

    const secret = "mcp_http_test_secret_at_least_32_bytes!";
    const app = createApp(engine, { jwtSecret: secret });
    const jwt = issueOntologyJwt({ tenantId: "t1", userId: "u1", aclRoles: ["public"], secret });

    try {
      // Unauthenticated POST /mcp rejected with 401
      const unauth = await app.inject({
        method: "POST",
        url: "/mcp",
        payload: { jsonrpc: "2.0", id: 1, method: "tools/list" },
      });
      expect(unauth.statusCode).toBe(401);

      // initialize
      const initRes = await app.inject({
        method: "POST",
        url: "/mcp",
        headers: { authorization: `Bearer ${jwt}` },
        payload: { jsonrpc: "2.0", id: 1, method: "initialize" },
      });
      expect(initRes.statusCode).toBe(200);
      expect(initRes.json()["result"]["serverInfo"]["name"]).toBe("MeowOntology");

      // tools/list
      const listRes = await app.inject({
        method: "POST",
        url: "/mcp",
        headers: { authorization: `Bearer ${jwt}` },
        payload: { jsonrpc: "2.0", id: 2, method: "tools/list" },
      });
      expect(listRes.statusCode).toBe(200);
      const toolNames = (listRes.json()["result"]["tools"] as Array<{ name: string }>).map((t) => t.name);
      expect(toolNames).toContain("ontology_search");
      expect(toolNames).toContain("ontology_schema_hints");
      expect(toolNames).toContain("ontology_version");

      // tools/call -> ontology_get_object (for_llm default true -> PII redacted)
      const callRes = await app.inject({
        method: "POST",
        url: "/mcp",
        headers: { authorization: `Bearer ${jwt}` },
        payload: {
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: { name: "ontology_get_object", arguments: { object_id: "ent_mcp_1" } },
        },
      });
      expect(callRes.statusCode).toBe(200);
      const sc = callRes.json()["result"]["structuredContent"] as { object: { properties: Record<string, unknown> } };
      expect(sc.object.properties["owner_email"]).toBe("[REDACTED_PII]");
    } finally {
      await app.close();
    }
  });

  it("runs pure Node mcp-stdio with logs strictly on stderr and JSON-RPC frames on stdout", async () => {
    const input = new PassThrough();
    const output = new PassThrough();
    const stderr = new PassThrough();

    const outChunks: string[] = [];
    const errChunks: string[] = [];
    output.on("data", (c) => outChunks.push(String(c)));
    stderr.on("data", (c) => errChunks.push(String(c)));

    const serverPromise = runMcpStdioServer({
      packDir: PACK_DIR,
      env: {
        MEOWONTOLOGY_STDIO_TENANT_ID: "stdio_t1",
        MEOWONTOLOGY_STDIO_USER_ID: "stdio_u1",
        MEOWONTOLOGY_STDIO_ROLES: "ops,public",
      },
      input,
      output,
      stderr,
    });

    input.write(`${JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" })}\n`);
    input.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "ontology_version", arguments: {} },
      })}\n`,
    );
    input.end();

    await serverPromise;

    const stderrText = errChunks.join("");
    expect(stderrText).toContain("[MeowOntology mcp-stdio] ready");

    const frames = outChunks
      .join("")
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line) as Record<string, unknown>);
    expect(frames).toHaveLength(2);
    expect((frames[0]?.["result"] as Record<string, unknown>)["serverInfo"]).toBeDefined();
    const verSc = (frames[1]?.["result"] as Record<string, unknown>)["structuredContent"] as Record<string, unknown>;
    expect(verSc["ontology_version"]).toBe("1.0.0");
  });

  it("supports CLI subcommands info, validate-pack, compile-pack, and eval", async () => {
    const outDir = mkdtempSync(join(tmpdir(), "meowonto-compile-"));
    try {
      expect(await runCli(["info"])).toBe(0);
      expect(await runCli(["validate-pack", "--pack-dir", PACK_DIR])).toBe(0);
      expect(await runCli(["compile-pack", "--pack-dir", PACK_DIR, "--out-dir", outDir])).toBe(0);
      expect(await runCli(["eval", "--pack-dir", PACK_DIR])).toBe(0);

      const ddl = readFileSync(join(outDir, "schema.pg.sql"), "utf8");
      expect(ddl).toContain("FORCE ROW LEVEL SECURITY");
    } finally {
      rmSync(outDir, { recursive: true, force: true });
    }
  });

  it("enforces ESM subpath lazy-loading: index.ts & sdk.ts transitive static import graph has ZERO fastify or @modelcontextprotocol/sdk", async () => {
    const collectStaticImports = (entryFile: string): Set<string> => {
      const visited = new Set<string>();
      const externalImports = new Set<string>();
      const staticImportRe = /(?:import|export)\s+(?:type\s+)?[\s\S]*?\s+from\s+["']([^"']+)["']/g;

      const walk = (filePath: string): void => {
        if (visited.has(filePath)) return;
        visited.add(filePath);
        const text = readFileSync(filePath, "utf8");
        staticImportRe.lastIndex = 0;
        let match: RegExpExecArray | null;
        while ((match = staticImportRe.exec(text)) !== null) {
          const spec = match[1];
          if (!spec) continue;
          if (spec.startsWith(".")) {
            const resolved = resolve(dirname(filePath), spec.replace(/\.js$/, ".ts"));
            walk(resolved);
          } else {
            externalImports.add(spec);
          }
        }
      };

      walk(entryFile);
      return externalImports;
    };

    for (const entry of [join(REPO_ROOT, "src", "index.ts"), join(REPO_ROOT, "src", "sdk.ts")]) {
      const externals = collectStaticImports(entry);
      expect([...externals].some((e) => e === "fastify" || e.startsWith("fastify/"))).toBe(false);
      expect([...externals].some((e) => e.startsWith("@modelcontextprotocol/sdk"))).toBe(false);
    }

    // Lazy loaders resolve properly on demand
    const serverMod = await loadServer();
    expect(typeof serverMod.createApp).toBe("function");
    const mcpMod = await loadMcpServer();
    expect(typeof mcpMod.runMcpStdioServer).toBe("function");
  });
});
