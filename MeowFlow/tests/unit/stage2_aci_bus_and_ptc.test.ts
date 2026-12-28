/**
 * Stage 2 tests for MeowFlow ACI tools, idempotency retry ban, precise breaker, YAML scan & PTC CodeAct.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { CacheSafeToolCatalog, createToolSpecMetadata } from "@meowai/core";
import { describe, expect, it } from "vitest";

import {
  CapabilityBus,
  ContextCompactionCapability,
  CropImageTool,
  DeterministicEnv,
  EditFileTool,
  GlobTool,
  InProcessPTCSandbox,
  LocalRulePolicyEngine,
  LocalWorkspaceFilesystem,
  LsTool,
  PermissionTier,
  PolicyAction,
  PolicyAuthzCapability,
  PolicyDeniedError,
  Principal,
  ReadFileTool,
  ReadSpilledOutputTool,
  ResilienceAndGatewayCapability,
  RunContext,
  ShellAstGuard,
  SkillCatalog,
  SpillStore,
  ToolCircuitBreaker,
  type ToolProtocol,
  ToolResultEnvelope,
  ToolSearchTool,
  ToolSpec,
  TransientInfraError,
  WriteFileTool,
  buildBuiltinAciTools,
  createToolCall,
  createToolExecutionRequest,
  createToolResult,
} from "../../src/index.js";

function makeCtx(): RunContext<Record<string, unknown>> {
  return new RunContext({
    runId: "run_s2",
    threadId: "th_s2",
    principal: new Principal({
      tenant_id: "t1",
      user_id: "u1",
      roles: ["engineer"],
      scopes: ["read", "write"],
    }),
    deps: {},
    env: DeterministicEnv.deterministic({ namespace: "s2" }),
  });
}

describe("Stage 2 MeowFlow ACI tools, CapabilityBus hardening & PTC CodeAct", () => {
  it("enforces pagination, size optimistic lock, dry_run, YAML AST scan & full ACI suite", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mf_s2_aci_"));
    try {
      const ws = path.join(tmpDir, "ws");
      fs.mkdirSync(ws, { recursive: true });
      for (let i = 0; i < 210; i += 1) {
        fs.writeFileSync(path.join(ws, `doc_${String(i).padStart(3, "0")}.txt`), `row ${i}\n`, "utf8");
      }

      const workspaceFs = new LocalWorkspaceFilesystem(ws);
      const p = makeCtx().principal;

      const g1 = await new GlobTool(workspaceFs).execute({
        arguments: { pattern: "*.txt" },
        principal: p,
      });
      expect(g1.ok).toBe(true);
      expect(g1.has_more).toBe(true);
      expect((g1.data as { matches: string[] }).matches).toHaveLength(200);
      expect(g1.next_cursor).not.toBeNull();

      const g2 = await new GlobTool(workspaceFs).execute({
        arguments: { pattern: "*.txt", cursor: g1.next_cursor },
        principal: p,
      });
      expect(g2.ok).toBe(true);
      expect(g2.has_more).toBe(false);
      expect((g2.data as { matches: string[] }).matches).toHaveLength(10);

      // Dry-run write + same-mtime size-drift optimistic lock check
      const wt = new WriteFileTool(workspaceFs);
      const rt = new ReadFileTool(workspaceFs);
      const et = new EditFileTool(workspaceFs);

      const dry = await wt.execute({
        arguments: { path: "cfg.py", content: "A = 1\n", dry_run: true },
        principal: p,
      });
      expect(dry.ok).toBe(true);
      expect(dry.dry_run).toBe(true);
      expect(fs.existsSync(path.join(ws, "cfg.py"))).toBe(false);

      await wt.execute({ arguments: { path: "cfg.py", content: "A = 1\n" }, principal: p });
      await rt.execute({ arguments: { path: "cfg.py" }, principal: p });
      const st = fs.statSync(path.join(ws, "cfg.py"));
      fs.writeFileSync(path.join(ws, "cfg.py"), "A = 123456789\n", "utf8");
      fs.utimesSync(path.join(ws, "cfg.py"), st.atime, st.mtime);

      const conflict = await et.execute({
        arguments: { path: "cfg.py", old_text: "A = 1", new_text: "A = 2" },
        principal: p,
      });
      expect(conflict.ok).toBe(false);
      expect(conflict.error_code).toBe("FILE_MTIME_CONFLICT");

      // YAML frontmatter with `*` globs & `&` MUST NOT false-positive, while real YAML anchors ARE blocked
      const skillsDir = path.join(tmpDir, "skills");
      const okSkillDir = path.join(skillsDir, "code_review");
      fs.mkdirSync(okSkillDir, { recursive: true });
      fs.writeFileSync(
        path.join(okSkillDir, "SKILL.md"),
        '---\nname: code_review\ndescription: "USE FOR: R&D *.py review. DO NOT USE FOR: deploy."\n---\nBody.\n',
        "utf8",
      );
      const cat = new SkillCatalog(skillsDir);
      const discovered = cat.discover();
      expect(discovered).toHaveLength(1);
      expect(discovered[0]!.name).toBe("code_review");

      const badSkillDir = path.join(skillsDir, "bomb");
      fs.mkdirSync(badSkillDir, { recursive: true });
      fs.writeFileSync(
        path.join(badSkillDir, "SKILL.md"),
        "---\na: &a [1, 2]\nb: *a\n---\nBoom\n",
        "utf8",
      );
      expect(() => cat.discover()).toThrow(/YAML alias\/anchor/i);

      // Built-in ACI suite exposes LsTool, WriteFileTool, CropImageTool, ToolSearchTool, ReadSpilledOutputTool
      const toolCat = new CacheSafeToolCatalog([
        createToolSpecMetadata({
          name: "deferred_x",
          description: "Deferred helper",
          defer_loading: true,
        }),
      ]);
      const spill = new SpillStore({ spillDir: path.join(tmpDir, "spills") });
      const suite = buildBuiltinAciTools({
        fs: workspaceFs,
        modelName: "claude-sonnet-4",
        includeVisionCrop: true,
        spillStore: spill,
        toolCatalog: toolCat,
      });
      const names = new Set(suite.map((t) => t.spec.name));
      for (const expectedName of [
        "read_file",
        "ls_dir",
        "write_file",
        "glob_files",
        "grep_search",
        "crop_image",
        "tool_search",
        "read_spilled_output",
      ]) {
        expect(names.has(expectedName)).toBe(true);
      }
      expect(new CropImageTool().spec.name).toBe("crop_image");
      expect(new LsTool(workspaceFs).spec.name).toBe("ls_dir");
      expect(new ToolSearchTool(toolCat).spec.name).toBe("tool_search");
      expect(new ReadSpilledOutputTool(spill).spec.name).toBe("read_spilled_output");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("enforces Option A idempotency retry ban, precise breaker, batch spill & PTC CodeAct", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mf_s2_bus_"));
    try {
      const ctx = makeCtx();
      const resilience = new ResilienceAndGatewayCapability({
        baseBackoffSeconds: 0.0,
        circuitBreaker: new ToolCircuitBreaker({ failureThreshold: 3, cooldownSeconds: 300.0 }),
      });
      const compaction = new ContextCompactionCapability({
        maxSingleToolChars: 5_000,
        maxBatchToolChars: 6_000,
        spillStore: new SpillStore({ spillDir: path.join(tmpDir, "spills") }),
      });
      const bus = new CapabilityBus([compaction, resilience]);

      // 1. Missing idempotency_key on requires_idempotency_key=true tool -> IDEMPOTENCY_KEY_REQUIRED
      const draftSpec = new ToolSpec({
        name: "draft_entry",
        description: "Draft write",
        permission_tier: PermissionTier.L1_REVERSIBLE_WRITE,
        requires_idempotency_key: true,
      });
      const resNoIdem = await bus.executeToolCall(
        ctx,
        createToolExecutionRequest({
          call: createToolCall({ call_id: "c1", name: "draft_entry", arguments: {} }),
          spec: draftSpec,
        }),
        async () =>
          createToolResult({
            call_id: "c1",
            tool_name: "draft_entry",
            envelope: ToolResultEnvelope.success({}),
          }),
      );
      expect(resNoIdem.is_error).toBe(true);
      expect(resNoIdem.envelope.error_code).toBe("IDEMPOTENCY_KEY_REQUIRED");

      // 2. Non-L0 write tool WITHOUT idempotency_key MUST NOT auto-retry on TransientInfraError!
      const writeSpec = new ToolSpec({
        name: "write_entry",
        description: "Write",
        permission_tier: PermissionTier.L1_REVERSIBLE_WRITE,
      });
      let writeAttempts = 0;
      await expect(
        bus.executeToolCall(
          ctx,
          createToolExecutionRequest({
            call: createToolCall({ call_id: "c2", name: "write_entry", arguments: {} }),
            spec: writeSpec,
          }),
          async () => {
            writeAttempts += 1;
            throw new TransientInfraError("503", { statusCode: 503 });
          },
        ),
      ).rejects.toThrow(TransientInfraError);
      expect(writeAttempts).toBe(1);

      // 3. Business/param errors do NOT trip ToolCircuitBreaker
      const roSpec = new ToolSpec({
        name: "lookup_ro",
        description: "Read",
        permission_tier: PermissionTier.L0_READ,
      });
      for (let i = 0; i < 5; i += 1) {
        const out = await bus.executeToolCall(
          ctx,
          createToolExecutionRequest({
            call: createToolCall({ call_id: `biz_${i}`, name: "lookup_ro", arguments: {} }),
            spec: roSpec,
          }),
          async (_c, r) =>
            createToolResult({
              call_id: r.call.call_id,
              tool_name: "lookup_ro",
              envelope: ToolResultEnvelope.failure({
                errorCode: "NOT_FOUND",
                hint: "Try another key.",
              }),
              is_error: true,
            }),
        );
        expect(out.is_error).toBe(true);
      }
      expect(() => resilience.circuit_breaker.assertClosed("lookup_ro")).not.toThrow();

      // 4. Batch tool output cap (max_batch_tool_chars) triggers spill + head/tail preview
      const bigChunk = `HEAD_MARK_${"a".repeat(3500)}_TAIL_MARK`;
      const rA = await bus.executeToolCall(
        ctx,
        createToolExecutionRequest({
          call: createToolCall({ call_id: "sp1", name: "lookup_ro", arguments: {} }),
          spec: roSpec,
        }),
        async (_c, r) =>
          createToolResult({
            call_id: r.call.call_id,
            tool_name: "lookup_ro",
            envelope: ToolResultEnvelope.success({ txt: bigChunk }),
          }),
      );
      expect(rA.envelope.truncated).toBe(false);

      const rB = await bus.executeToolCall(
        ctx,
        createToolExecutionRequest({
          call: createToolCall({ call_id: "sp2", name: "lookup_ro", arguments: {} }),
          spec: roSpec,
        }),
        async (_c, r) =>
          createToolResult({
            call_id: r.call.call_id,
            tool_name: "lookup_ro",
            envelope: ToolResultEnvelope.success({ txt: bigChunk }),
          }),
      );
      expect(rB.envelope.truncated).toBe(true);
      const preview = String((rB.envelope.data as Record<string, unknown>)["preview"] ?? "");
      expect(preview).toContain("HEAD_MARK_");
      expect(preview).toContain("_TAIL_MARK");

      // 5. ShellAstGuard blocks interactive TTY and strictAci blocks readonly bypass
      expect(new ShellAstGuard().inspectCommand("less app.py").action).toBe(PolicyAction.DENY);
      expect(ShellAstGuard.strictAci().inspectCommand("grep foo bar.py").action).toBe(
        PolicyAction.DENY,
      );

      // 6. PTC auto-loop hard-denies L2 approval write AND runs async CodeAct host-tool loop
      const l0Tool: ToolProtocol = {
        spec: new ToolSpec({
          name: "get_metrics",
          description: "Read metrics",
          permission_tier: PermissionTier.L0_READ,
          input_schema: {
            type: "object",
            properties: { idx: { type: "integer" } },
            required: ["idx"],
            additionalProperties: false,
          },
        }),
        async execute(options) {
          const idx = Number(options.arguments["idx"] ?? 0);
          return ToolResultEnvelope.success({
            rows: Array.from({ length: 10 }, (_, j) => ({
              v: idx * 10 + j,
              blob: "z".repeat(180),
            })),
          });
        },
      };
      const l2Tool: ToolProtocol = {
        spec: new ToolSpec({
          name: "approve_write",
          description: "L2 write",
          permission_tier: PermissionTier.L2_HIGH_RISK_WRITE,
        }),
        async execute() {
          return ToolResultEnvelope.success({ done: true });
        },
      };

      const ptcBus = new CapabilityBus([
        new PolicyAuthzCapability({
          localEngine: new LocalRulePolicyEngine({ interactive: true }),
        }),
      ]);
      const ptc = new InProcessPTCSandbox({ bus: ptcBus, tools: [l0Tool, l2Tool] });

      await expect(
        ptc.runBatchProgram({
          ctx,
          steps: [["approve_write", {}]],
          reducer: (rs) => ({ n: rs.length }),
        }),
      ).rejects.toThrow(PolicyDeniedError);

      await expect(
        ptc.runCodeactProgram({
          ctx,
          code: "await call_tool('approve_write', {});",
        }),
      ).rejects.toThrow(/PTC auto-loop forbids/);

      const resProg = await ptc.runCodeactProgram({
        ctx,
        code: `
          let acc = 0;
          for (let i = 0; i < 3; i += 1) {
            const data = await call_tool("get_metrics", { idx: i });
            for (const r of data.rows) acc += r.v;
          }
          print("sum=" + acc);
          result = { sum: acc };
        `,
      });
      expect(resProg["response_inclusion"]).toBe("excluded");
      expect(resProg["steps_executed"]).toBe(3);
      expect(resProg["stdout_summary"]).toBe("sum=435");
      expect(Number(resProg["estimated_token_savings_pct"])).toBeGreaterThan(80.0);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
