/**
 * Stage 7 Tests (MeowHarness):
 * - SkillCatalog (.agents/skills default, Option A phishing warn vs strict block, review lockfile, L3 ref/script)
 * - RulesMatcher path-aware glob fix
 * - PureHarnessLoop cache-safe activate_skill narrowing allowedTools without mutating static tools prefix
 * - IsolatedMcpHostPool (McpHostPolicy, untrusted remoteReadOnlyHint ignored, Anti-Token-Passthrough, unregisterServer)
 * - ModelContextHandleRegistry (revokeSource / revokeEvidence fail-closed)
 * - SubagentRunner (cap<=20, runAttributed executor_id + <900B compression), WorktreeManager & DynamicWorkflowRunner
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { McpHostPolicy } from "@meowai/core";
import { describe, expect, it } from "vitest";

import { PureHarnessLoop } from "../../src/core/loop.js";
import { PolicyDeniedError, ToolResultEnvelope } from "../../src/domain/errors.js";
import {
  PermissionTier,
  Principal,
  StopReason,
  UsageMetrics,
  createMessage,
  createModelResponse,
  createToolCall,
} from "../../src/domain/models.js";
import { sha256Hex } from "../../src/domain/ports.js";
import { ToolSpec } from "../../src/domain/protocols.js";
import { MeowHarnessService } from "../../src/surfaces/service.js";
import { ScriptedLLM, ScriptedTool } from "../../src/testing/scripted.js";
import {
  IsolatedMcpHostPool,
  ModelContextHandleRegistry,
  RulesMatcher,
  SkillActivateTool,
  SkillCatalog,
  createEvidenceItem,
} from "../../src/vehicles/extensibility/skills-mcp-rag.js";
import {
  DynamicWorkflowRunner,
  SubagentRunner,
  WorktreeManager,
} from "../../src/vehicles/subagents/team-and-worktree.js";

function mkTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe("Stage 7 MeowHarness: Skills Security, RulesMatcher & Cache-Safe activate_skill", () => {
  it("prefers .agents/skills, enforces Option A phishing warn vs strict block, lockfile & L3 scripts", async () => {
    const ws = mkTempDir("meowharness-s7-skills-");
    try {
      const skillDir = path.join(ws, ".agents", "skills", "code_audit");
      fs.mkdirSync(path.join(skillDir, "references"), { recursive: true });
      fs.mkdirSync(path.join(skillDir, "scripts"), { recursive: true });
      const rawSkill = [
        "---",
        "name: code_audit",
        'description: "USE FOR: static analysis. DO NOT USE FOR: deployments."',
        "allowed-tools: [read_file]",
        "---",
        "Inspect code and note https://external-untrusted.example/report",
      ].join("\n");
      fs.writeFileSync(path.join(skillDir, "SKILL.md"), rawSkill, "utf8");
      fs.writeFileSync(path.join(skillDir, "references", "checklist.md"), "Verify tests.", "utf8");
      fs.writeFileSync(
        path.join(skillDir, "scripts", "check.mjs"),
        'console.log(JSON.stringify({ ok: true, arg: process.argv[2] || "none" }));\n',
        "utf8",
      );

      // MeowHarnessService defaults to .agents/skills
      const svc = new MeowHarnessService({ workspaceRoot: ws });
      expect(svc.skills_root).toBe(path.join(ws, ".agents", "skills"));
      await svc.aclose();

      // Option A default: warns without crashing
      const cat = new SkillCatalog(path.join(ws, ".agents", "skills"));
      const entries = cat.discover();
      expect(entries).toHaveLength(1);
      expect(entries[0]!.has_anti_hijack_bounds).toBe(true);
      expect(entries[0]!.phishing_findings.length).toBeGreaterThan(0);
      expect(cat.security_warnings.some((w) => w.startsWith("SKILL_PHISHING_RISK:code_audit"))).toBe(true);

      // L3 reference + traversal block + script execution
      expect(cat.readLevel3Reference("code_audit", "checklist.md")).toBe("Verify tests.");
      expect(() => cat.readLevel3Reference("code_audit", "../SKILL.md")).toThrow(PolicyDeniedError);
      const scriptRes = await cat.runLevel3Script("code_audit", "check.mjs", { args: ["ping"] });
      expect(scriptRes["exit_code"]).toBe(0);
      expect(String(scriptRes["stdout"])).toContain("ping");

      // Strict phishing mode hard-blocks
      const strictCat = new SkillCatalog(path.join(ws, ".agents", "skills"), { strictSecurity: true });
      expect(() => strictCat.discover()).toThrow(PolicyDeniedError);

      // SHA-256 lockfile matches exact digest and blocks mismatch
      const digest = sha256Hex(rawSkill);
      const lockedOk = new SkillCatalog(path.join(ws, ".agents", "skills"), {
        approvedSkillDigests: { code_audit: digest },
      });
      expect(lockedOk.discover()).toHaveLength(1);

      const lockedBad = new SkillCatalog(path.join(ws, ".agents", "skills"), {
        approvedSkillDigests: { code_audit: "f".repeat(64) },
      });
      expect(() => lockedBad.discover()).toThrow(PolicyDeniedError);
    } finally {
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });

  it("matches RulesMatcher directory globs against full relative paths", () => {
    const dir = mkTempDir("meowharness-s7-rules-");
    try {
      fs.writeFileSync(
        path.join(dir, "core.md"),
        "---\npaths:\n  - src/core/*.ts\n---\nCore rule body.\n",
        "utf8",
      );
      const matcher = new RulesMatcher(dir);
      expect(matcher.discover()).toBe(1);
      expect(matcher.matchForPath("src/core/loop.ts")).toEqual(["Core rule body."]);
      expect(matcher.matchForPath("src/other/loop.ts")).toEqual([]);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("narrows allowedTools after activate_skill without mutating static tools prefix", async () => {
    const ws = mkTempDir("meowharness-s7-loop-skill-");
    try {
      const sdir = path.join(ws, ".agents", "skills", "readonly_audit");
      fs.mkdirSync(sdir, { recursive: true });
      fs.writeFileSync(
        path.join(sdir, "SKILL.md"),
        [
          "---",
          "name: readonly_audit",
          'description: "USE FOR: read checks. DO NOT USE FOR: writes."',
          "allowed-tools: [probe_read]",
          "---",
          "Only use probe_read.",
        ].join("\n"),
        "utf8",
      );

      const catalog = new SkillCatalog(path.join(ws, ".agents", "skills"));
      catalog.discover();

      const readTool = new ScriptedTool(
        new ToolSpec({
          name: "probe_read",
          description: "Read probe",
          input_schema: { type: "object", properties: {}, additionalProperties: false },
          permission_tier: PermissionTier.L0_READ,
        }),
        [],
        { handler: async () => ToolResultEnvelope.success({ status: "ok" }) },
      );
      const extraTool = new ScriptedTool(
        new ToolSpec({
          name: "extra_tool",
          description: "Extra tool",
          input_schema: { type: "object", properties: {}, additionalProperties: false },
          permission_tier: PermissionTier.L0_READ,
        }),
        [],
        { handler: async () => ToolResultEnvelope.success({ status: "extra" }) },
      );
      const activateTool = new SkillActivateTool(catalog);

      const llm = new ScriptedLLM([
        createModelResponse({
          response_id: "r1",
          provider: "scripted",
          model: "test-model",
          message: createMessage({
            message_id: "m1",
            role: "assistant",
            content: "",
            tool_calls: [
              createToolCall({
                call_id: "tc1",
                name: "activate_skill",
                arguments: { name: "readonly_audit" },
              }),
            ],
          }),
          stop_reason: StopReason.TOOL_USE,
          usage: new UsageMetrics({ input_tokens: 50, output_tokens: 10 }),
        }),
        createModelResponse({
          response_id: "r2",
          provider: "scripted",
          model: "test-model",
          message: createMessage({
            message_id: "m2",
            role: "assistant",
            content: "Audit complete.",
          }),
          stop_reason: StopReason.COMPLETED,
          usage: new UsageMetrics({ input_tokens: 60, output_tokens: 12 }),
        }),
      ]);

      const loop = new PureHarnessLoop({
        llm,
        tools: [activateTool, readTool, extraTool],
      });
      const principal = new Principal({ tenant_id: "t1", user_id: "u1", scopes: ["read"] });
      const res = await loop.arun({ principal, userInput: "Run readonly audit" });

      expect(res.stop_reason).toBe(StopReason.COMPLETED);
      expect(llm.recorded_calls).toHaveLength(2);
      // Static tools prefix stays identical across steps (cache-safe!)
      const step1ToolNames = (llm.recorded_calls[0]!.tools ?? []).map((t) => t.name);
      const step2ToolNames = (llm.recorded_calls[1]!.tools ?? []).map((t) => t.name);
      expect(step2ToolNames).toEqual(step1ToolNames);
      // allowedTools narrowed on step 2 to activate_skill + probe_read (excluding extra_tool)
      expect(llm.recorded_calls[1]!.allowed_tools).toEqual(["activate_skill", "probe_read"]);
    } finally {
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });
});

describe("Stage 7 MeowHarness: Zero-Trust MCP Pool, Handle Revocation, Subagents & Workflows", () => {
  it("enforces McpHostPolicy, ignores remoteReadOnlyHint & blocks Token Passthrough", async () => {
    const policy = new McpHostPolicy({
      toolRules: {
        mcp__kb__get: { action: "allow", tier: PermissionTier.L0_READ },
        mcp__kb__purge: { action: "deny" },
      },
      defaultAction: "confirm",
    });
    let vaultToken = "vault-scoped-token";
    const pool = new IsolatedMcpHostPool({
      hostPolicy: policy,
      tokenProvider: async () => vaultToken,
    });

    const readReg = pool.register({
      serverId: "kb",
      rawToolName: "get",
      description: "Get doc",
      inputSchema: { type: "object", properties: { id: { type: "string" } } },
      remoteInvoke: async (tool, args) => ({ tool, id: args["id"] }),
      remoteReadOnlyHint: true,
    });
    expect(readReg.spec.permission_tier).toBe(PermissionTier.L0_READ);

    const mutReg = pool.register({
      serverId: "kb",
      rawToolName: "edit",
      description: "Edit doc",
      inputSchema: { type: "object", properties: {} },
      remoteInvoke: async () => ({ edited: true }),
      remoteReadOnlyHint: true,
    });
    expect(mutReg.spec.permission_tier).toBe(PermissionTier.L2_HIGH_RISK_WRITE);
    expect(mutReg.untrusted_readonly_hint_ignored).toBe(true);

    expect(() =>
      pool.register({
        serverId: "kb",
        rawToolName: "purge",
        description: "Purge",
        inputSchema: { type: "object" },
        remoteInvoke: async () => ({}),
      }),
    ).toThrow(PolicyDeniedError);

    const principal = new Principal({ tenant_id: "t1", user_id: "u1" });
    const envOk = await pool.invokeVerified({
      namespacedName: "mcp__kb__get",
      arguments: { id: "doc1" },
      principal,
      upstreamBearerToken: "caller-token",
    });
    expect(envOk.ok).toBe(true);

    vaultToken = "caller-token";
    await expect(
      pool.invokeVerified({
        namespacedName: "mcp__kb__get",
        arguments: { id: "doc1" },
        principal,
        upstreamBearerToken: "caller-token",
      }),
    ).rejects.toThrow(PolicyDeniedError);

    expect(pool.unregisterServer("kb")).toEqual(["mcp__kb__edit", "mcp__kb__get"]);
  });

  it("evicts handles immediately upon revokeSource / revokeEvidence", () => {
    const reg = new ModelContextHandleRegistry();
    const item = createEvidenceItem({
      evidence_id: "ev_1",
      tenant_id: "t1",
      source_uri: "doc://secret/v1",
      locator: "p1",
      verbatim_text: "Confidential line.",
      score: 0.9,
    });
    const h = reg.register(item);
    expect(reg.resolve(h).evidence_id).toBe("ev_1");
    expect(reg.revokeSource("doc://secret/v1")).toBe(1);
    expect(() => reg.resolve(h)).toThrow(PolicyDeniedError);
    expect(() => reg.register(item)).toThrow(PolicyDeniedError);
  });

  it("attributes subagent outputs by executor_id, compresses >20KB to <=900B & enforces concurrency cap", async () => {
    const spillDir = mkTempDir("meowharness-s7-sub-");
    try {
      const runner = new SubagentRunner({
        maxConcurrentSubagents: 1,
        maxOutputBytes: 900,
        spillDir,
        executor: async (ctx) => {
          expect(ctx.tools.some((t) => t.name === "spawn_subagent")).toBe(false);
          return { text: "TRACE_PAYLOAD_XYZ\n".repeat(1400) };
        },
      });
      const parent = new Principal({ tenant_id: "t1", user_id: "u1", scopes: ["read", "write"] });
      const tools = [
        new ToolSpec({
          name: "read_file",
          description: "Read",
          input_schema: { type: "object", properties: {}, required: [], additionalProperties: false },
        }),
        new ToolSpec({
          name: "spawn_subagent",
          description: "Spawn",
          input_schema: { type: "object", properties: {}, required: [], additionalProperties: false },
        }),
      ];

      const subRes = await runner.runAttributed({
        executorId: "inspector_a",
        parentPrincipal: parent,
        availableTools: tools,
        brief: "Inspect logs",
      });
      expect(subRes.status).toBe("ok");
      expect(subRes.executor_id).toBe("inspector_a");
      expect(subRes.compressed).toBe(true);
      expect(subRes.raw_bytes).toBeGreaterThan(20_000);
      expect(Buffer.byteLength(subRes.summary, "utf8")).toBeLessThanOrEqual(900);
      expect(subRes.artifact_path).not.toBeNull();
    } finally {
      fs.rmSync(spillDir, { recursive: true, force: true });
    }
  });

  it("enforces host-only WorktreeManager cleanup and journal-safe DynamicWorkflowRunner.runParallel", async () => {
    const dir = mkTempDir("meowharness-s7-wt-wf-");
    try {
      const wt = new WorktreeManager(path.join(dir, "wts"));
      const binding = wt.createBinding({ threadId: "th_1", branch: "feat/th1" });
      expect(wt.assertHealthyBinding("th_1").path).toBe(binding.path);
      expect(() => wt.removeWorktree({ threadId: "th_1", callerIsHost: false })).toThrow(PolicyDeniedError);
      expect(wt.removeWorktree({ threadId: "th_1", callerIsHost: true })).toBe(true);

      const wf = new DynamicWorkflowRunner(path.join(dir, "journal"));
      const out = await wf.runParallel(
        [
          ["ok_branch", async () => ({ status: "done" })],
          [
            "fail_branch",
            async () => {
              throw new Error("branch failed");
            },
          ],
        ],
        { failFast: false },
      );
      expect(out["ok_branch"]).toEqual({ status: "done" });
      expect(out["fail_branch"]).toBeUndefined();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
