/**
 * Stage 2 tests for MeowHarness ACI toolbox, (mtime+size) lock, circuit breaker triage, cache-safe loading & PTC.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { CacheSafeToolCatalog, SideEffectTier, createToolSpecMetadata } from "@meowai/core";
import { describe, expect, it } from "vitest";

import {
  CacheHealthMonitor,
  CropImageTool,
  DualCdpDomainGuard,
  EditFileTool,
  GlobTool,
  GovernancePolicyEngine,
  HookEngine,
  HookEvent,
  InProcessPTCSandbox,
  LocalWorkspaceFS,
  LsTool,
  PermissionMode,
  PermissionTier,
  PlanModeController,
  PolicyAction,
  PolicyDeniedError,
  Principal,
  PureHarnessLoop,
  ReadFileTool,
  ReadSpilledOutputTool,
  RepoMapBuilder,
  ScriptedLLM,
  ScriptedTool,
  ShellAstGuard,
  SpillStore,
  ToolResultEnvelope,
  ToolSearchTool,
  ToolSpec,
  WriteFileTool,
  buildBuiltinAciTools,
  createHookOutcome,
  createToolCall,
  cropAbsolutePixelBox,
  cropWithServerPrescale,
} from "../../src/index.js";

function makePrincipal(): Principal {
  return new Principal({
    tenant_id: "t_s2",
    user_id: "u_s2",
    roles: ["engineer"],
    scopes: ["read", "write"],
  });
}

describe("Stage 2 MeowHarness ACI, optimistic lock, breaker triage, cache-safe loading & PTC", () => {
  it("enforces 200-cap pagination, symlink containment, dry_run, (mtime+size) lock & 150-line write guard", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mh_s2_aci_"));
    try {
      const ws = path.join(tmpDir, "ws");
      const sub = path.join(ws, "items");
      fs.mkdirSync(sub, { recursive: true });
      for (let i = 0; i < 215; i += 1) {
        fs.writeFileSync(path.join(sub, `f_${String(i).padStart(3, "0")}.txt`), `line ${i}\n`, "utf8");
      }

      // Outside symlink MUST be excluded by per-item containment check
      const outside = path.join(tmpDir, "secret.txt");
      fs.writeFileSync(outside, "TOP_SECRET", "utf8");
      fs.symlinkSync(outside, path.join(sub, "escape_link.txt"));

      const workspaceFs = new LocalWorkspaceFS(ws);
      const globTool = new GlobTool(workspaceFs);
      const lsTool = new LsTool(workspaceFs);
      const p = makePrincipal();

      const g1 = await globTool.execute({ arguments: { pattern: "items/*.txt" }, principal: p });
      expect(g1.ok).toBe(true);
      expect(g1.status).toBe("partial");
      expect(g1.has_more).toBe(true);
      expect(g1.next_cursor).not.toBeNull();
      const g1Data = g1.data as { matches: string[] };
      expect(g1Data.matches).toHaveLength(200);
      expect(g1Data.matches).not.toContain("items/escape_link.txt");

      const g2 = await globTool.execute({
        arguments: { pattern: "items/*.txt", cursor: g1.next_cursor, response_format: "detailed" },
        principal: p,
      });
      const g2Data = g2.data as { matches: string[]; total: number };
      expect(g2.ok).toBe(true);
      expect(g2.has_more).toBe(false);
      expect(g2Data.matches).toHaveLength(15);
      expect(g2Data.total).toBe(215);

      const l1 = await lsTool.execute({ arguments: { path: "items", limit: 50 }, principal: p });
      expect(l1.ok).toBe(true);
      expect(l1.has_more).toBe(true);
      expect((l1.data as { entries: string[] }).entries).toHaveLength(50);

      // WriteFileTool: <=150 lines guard + dry_run=true preview
      const writeTool = new WriteFileTool(workspaceFs, { maxFullOverwriteLines: 150 });
      const readTool = new ReadFileTool(workspaceFs);
      const editTool = new EditFileTool(workspaceFs);

      const dry = await writeTool.execute({
        arguments: { path: "note.py", content: "x = 1\ny = 2\n", dry_run: true },
        principal: p,
      });
      expect(dry.ok).toBe(true);
      expect(dry.dry_run).toBe(true);
      expect(fs.existsSync(path.join(ws, "note.py"))).toBe(false);

      const created = await writeTool.execute({
        arguments: { path: "note.py", content: "x = 1\ny = 2\n" },
        principal: p,
      });
      expect(created.ok).toBe(true);
      expect(fs.existsSync(path.join(ws, "note.py"))).toBe(true);

      // Large existing file (>150 lines) refuses full overwrite unless force_full_rewrite=true
      const bigPath = path.join(ws, "big.py");
      fs.writeFileSync(
        bigPath,
        `${Array.from({ length: 160 }, (_, i) => `line_${i} = ${i}`).join("\n")}\n`,
        "utf8",
      );
      await readTool.execute({ arguments: { path: "big.py" }, principal: p });
      const tooBig = await writeTool.execute({
        arguments: { path: "big.py", content: "short = 1\n" },
        principal: p,
      });
      expect(tooBig.ok).toBe(false);
      expect(tooBig.error_code).toBe("FULL_OVERWRITE_TOO_LARGE");

      // (mtime_ms + size) optimistic lock detects SAME-mtime size drift!
      const sample = path.join(ws, "same_mtime.py");
      fs.writeFileSync(sample, "val = 1\n", "utf8");
      await readTool.execute({ arguments: { path: "same_mtime.py" }, principal: p });
      const stBefore = fs.statSync(sample);
      fs.writeFileSync(sample, "val = 1234567890\n", "utf8");
      fs.utimesSync(sample, stBefore.atime, stBefore.mtime);

      const dryEdit = await editTool.execute({
        arguments: {
          path: "same_mtime.py",
          old_text: "val = 1",
          new_text: "val = 2",
          dry_run: true,
        },
        principal: p,
      });
      expect(dryEdit.ok).toBe(false);
      expect(dryEdit.error_code).toBe("FILE_MTIME_CONFLICT");
      expect((dryEdit.hint ?? "").toLowerCase()).toContain("size");

      // RepoMap excludes node_modules and parses TypeScript symbols
      fs.mkdirSync(path.join(ws, "node_modules"), { recursive: true });
      fs.writeFileSync(
        path.join(ws, "node_modules", "ignored.ts"),
        "export function ignoreMe() {}\n",
        "utf8",
      );
      fs.writeFileSync(
        path.join(ws, "app.ts"),
        "export function computeMetric() { return 1; }\n",
        "utf8",
      );
      const rmap = new RepoMapBuilder(ws).buildMap();
      expect(rmap).toContain("computeMetric");
      expect(rmap).not.toContain("ignoreMe");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("ignores param/business errors in breaker, enforces idempotency key, ConSecA & disk spill fallback", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mh_s2_gov_"));
    try {
      const p = makePrincipal();

      const tWork = new ScriptedTool(
        new ToolSpec({
          name: "work_tool",
          description: "Test tool",
          permission_tier: PermissionTier.L0_READ,
          input_schema: {
            type: "object",
            properties: { mode: { type: "string" } },
            required: ["mode"],
            additionalProperties: false,
          },
        }),
        [],
        {
          handler: (args) => {
            if (args["mode"] === "biz_err") {
              return ToolResultEnvelope.failure({
                errorCode: "EDIT_MATCH_NOT_UNIQUE",
                hint: "Add context.",
              });
            }
            return ToolResultEnvelope.success({ ok: true });
          },
        },
      );
      const tDraft = new ScriptedTool(
        new ToolSpec({
          name: "draft_write",
          description: "Draft write requiring idempotency key",
          permission_tier: PermissionTier.L1_REVERSIBLE_WRITE,
          requires_idempotency_key: true,
        }),
        [],
        {
          handler: (_a, _p, k) =>
            ToolResultEnvelope.success({ saved: true }, { idempotencyKey: k }),
        },
      );

      let postOkCount = 0;
      let postFailCount = 0;
      const hooks = new HookEngine();
      hooks.register({
        hookId: "ok_h",
        event: HookEvent.POST_TOOL_USE,
        handler: () => {
          postOkCount += 1;
          return createHookOutcome({ exit_code: 0 });
        },
      });
      hooks.register({
        hookId: "fail_h",
        event: HookEvent.POST_TOOL_USE_FAILURE,
        handler: () => {
          postFailCount += 1;
          return createHookOutcome({ exit_code: 0 });
        },
      });

      const loop = new PureHarnessLoop({
        llm: new ScriptedLLM([]),
        tools: [tWork, tDraft],
        hooks,
        planMode: new PlanModeController({ mode: PermissionMode.DEFAULT }),
        policy: new GovernancePolicyEngine(),
      });

      // 4 business/param errors MUST NOT trip breaker & must only fire POST_TOOL_USE_FAILURE
      for (let i = 0; i < 4; i += 1) {
        const res = await loop.executeGovernedTool(
          createToolCall({ call_id: `c_biz_${i}`, name: "work_tool", arguments: { mode: "biz_err" } }),
          tWork,
          p,
        );
        expect(res.is_error).toBe(true);
        expect(res.envelope.error_code).toBe("EDIT_MATCH_NOT_UNIQUE");
      }
      expect(postFailCount).toBe(4);
      expect(postOkCount).toBe(0);

      const okAfter = await loop.executeGovernedTool(
        createToolCall({ call_id: "c_ok", name: "work_tool", arguments: { mode: "ok" } }),
        tWork,
        p,
      );
      expect(okAfter.is_error).toBe(false);
      expect(postOkCount).toBe(1);

      // Missing idempotency_key -> IDEMPOTENCY_KEY_REQUIRED
      const noIdem = await loop.executeGovernedTool(
        createToolCall({ call_id: "c_noidem", name: "draft_write", arguments: {} }),
        tDraft,
        p,
      );
      expect(noIdem.is_error).toBe(true);
      expect(noIdem.envelope.error_code).toBe("IDEMPOTENCY_KEY_REQUIRED");

      const withIdem = await loop.executeGovernedTool(
        createToolCall({ call_id: "c_idem", name: "draft_write", arguments: {} }),
        tDraft,
        p,
        "tool",
        "idem-abc",
      );
      expect(withIdem.is_error).toBe(false);
      expect(withIdem.envelope.idempotency_key).toBe("idem-abc");

      // ConSecA intent allowlist wired through executeGovernedTool
      await expect(
        loop.executeGovernedTool(
          createToolCall({ call_id: "c_cons", name: "work_tool", arguments: { mode: "ok" } }),
          tWork,
          p,
          "tool",
          null,
          { consecaAllowed: new Set(["other_tool"]) },
        ),
      ).rejects.toThrow(/ConSecA/i);

      // SpillStore head+tail preview & disk fallback across fresh instance
      const spillDir = path.join(tmpDir, "spills");
      const store = new SpillStore({ spillDir });
      const bigText = `HEADER_LINE\n${Array.from({ length: 500 }, (_, i) => `mid_${i}`).join("\n")}\nTAIL_TRACEBACK_ERROR`;
      const meta = store.spill(bigText, { previewChars: 300 });
      expect(String(meta["preview"])).toContain("HEADER_LINE");
      expect(String(meta["preview"])).toContain("TAIL_TRACEBACK_ERROR");

      const restartedStore = new SpillStore({ spillDir });
      const reader = new ReadSpilledOutputTool(restartedStore);
      const readOut = await reader.execute({
        arguments: { sha256: String(meta["sha256"]), start_line: 500, limit_lines: 10 },
        principal: p,
      });
      expect(readOut.ok).toBe(true);
      expect(String((readOut.data as { content: string }).content)).toContain(
        "TAIL_TRACEBACK_ERROR",
      );

      // CacheHealthMonitor logical vs byte prefix checks do not cross-contaminate
      const mon = new CacheHealthMonitor();
      expect(mon.checkPrefix({ systemText: "sys", sortedToolNames: ["a", "b"] })).toBe(false);
      expect(mon.checkPrefixBytes("sys|a,b")).toBe(false);
      expect(mon.checkPrefix({ systemText: "sys", sortedToolNames: ["a", "b"] })).toBe(false);
      expect(mon.prefix_breaks).toBe(0);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("enforces vision crop alignment, ShellAstGuard strictAci, ToolSearch & PTC CodeAct savings", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mh_s2_ptc_"));
    try {
      const p = makePrincipal();

      // 1. Vision crop rejects 0-1 normalized floats & aligns server pre-resize
      expect(() =>
        cropAbsolutePixelBox({
          imageWidth: 1000,
          imageHeight: 1000,
          x1: 0.1,
          y1: 0.2,
          x2: 0.8,
          y2: 0.9,
        }),
      ).toThrow(/normalized/i);
      const mapped = cropWithServerPrescale({
        originalWidth: 4000,
        originalHeight: 3000,
        x1: 10,
        y1: 20,
        x2: 210,
        y2: 220,
      });
      expect(mapped.resized_dims[0]).toBeLessThanOrEqual(1568);
      expect(mapped.original_crop_box[2]).toBeGreaterThan(210);

      const cropTool = new CropImageTool();
      const badCrop = await cropTool.execute({
        arguments: {
          original_width: 2000,
          original_height: 1500,
          x1: 0.1,
          y1: 0.2,
          x2: 0.9,
          y2: 0.8,
        },
        principal: p,
      });
      expect(badCrop.ok).toBe(false);
      expect(badCrop.error_code).toBe("NORMALIZED_COORDS_FORBIDDEN");

      const okCrop = await cropTool.execute({
        arguments: {
          original_width: 2000,
          original_height: 1500,
          x1: 10,
          y1: 20,
          x2: 200,
          y2: 300,
        },
        principal: p,
      });
      expect(okCrop.ok).toBe(true);
      expect((okCrop.data as { resized_dims: number[] }).resized_dims[0]).toBeLessThanOrEqual(1568);

      // DualCdpDomainGuard wildcard subdomains & trailing dot normalization
      const cdp = new DualCdpDomainGuard(["*.example.com", "docs.local"]);
      cdp.assertNavigationAllowed("API.Example.COM.");
      cdp.assertNavigationAllowed("docs.local");
      expect(() => cdp.assertNavigationAllowed("evil-example.com")).toThrow(PolicyDeniedError);

      // 2. ShellAstGuard: interactive commands globally denied, strictAci blocks readonly bypass
      const gDef = new ShellAstGuard();
      expect(gDef.inspectCommand("vim app.py").action).toBe(PolicyAction.DENY);
      const gAci = ShellAstGuard.strictAci();
      const dec = gAci.inspectCommand("cat README.md");
      expect(dec.action).toBe(PolicyAction.DENY);
      expect(dec.reason).toContain("read_file");

      // 3. ToolSearchTool + buildBuiltinAciTools
      const catalog = new CacheSafeToolCatalog([
        createToolSpecMetadata({
          name: "read_file",
          description: "Read file",
          tier: SideEffectTier.L0_READ,
        }),
        createToolSpecMetadata({
          name: "telemetry_export",
          description: "Export trace spans",
          tier: SideEffectTier.L0_READ,
          defer_loading: true,
          tags: ["otel", "spans"],
        }),
      ]);
      const searchTool = new ToolSearchTool(catalog);
      const sr = await searchTool.execute({ arguments: { query: "trace spans" }, principal: p });
      expect(sr.ok).toBe(true);
      expect(sr.tool_references).toEqual(["telemetry_export"]);

      const suite = buildBuiltinAciTools({
        fs: new LocalWorkspaceFS(path.join(tmpDir, "aci")),
        modelName: "claude-sonnet-4",
        includeVisionCrop: true,
        toolCatalog: catalog,
      });
      const suiteNames = new Set(suite.map((t) => t.spec.name));
      for (const reqName of ["read_file", "ls_dir", "write_file", "crop_image", "tool_search"]) {
        expect(suiteNames.has(reqName)).toBe(true);
      }

      // 4. PTC auto-loop blocks L2 approval write AND runs zero-secret async CodeAct loop saving tokens
      const bigItems = Array.from({ length: 20 }, (_, i) => ({
        id: i,
        score: i * 3,
        payload: "x".repeat(200),
      }));
      const l0List = new ScriptedTool(
        new ToolSpec({
          name: "fetch_chunk",
          description: "Fetch chunk",
          permission_tier: PermissionTier.L0_READ,
          input_schema: {
            type: "object",
            properties: { page: { type: "integer" } },
            required: ["page"],
            additionalProperties: false,
          },
        }),
        [],
        {
          handler: (args) => {
            const pg = Number(args["page"]);
            return ToolResultEnvelope.success({
              rows: bigItems.slice(pg * 10, (pg + 1) * 10),
            });
          },
        },
      );
      const l2Write = new ScriptedTool(
        new ToolSpec({
          name: "approve_release",
          description: "L2 write",
          permission_tier: PermissionTier.L2_HIGH_RISK_WRITE,
        }),
      );
      const loop = new PureHarnessLoop({ llm: new ScriptedLLM([]), tools: [l0List, l2Write] });
      const ptc = new InProcessPTCSandbox({
        tools: [l0List, l2Write],
        governedExecutor: (call, tool, principal, surface, idem) =>
          loop.executeGovernedTool(call, tool, principal, surface, idem),
      });

      await expect(
        ptc.runBatch({
          principal: p,
          steps: [["approve_release", {}]],
          reducer: (rs) => ({ n: rs.length }),
        }),
      ).rejects.toThrow(/PTC auto-loop forbids/);

      await expect(
        ptc.runCodeactProgram({
          principal: p,
          code: "await call_tool('approve_release', {});",
        }),
      ).rejects.toThrow(/PTC auto-loop forbids/);

      const progOut = await ptc.runCodeactProgram({
        principal: p,
        code: `
          let total = 0;
          for (let pg = 0; pg < 2; pg += 1) {
            const chunk = await call_tool("fetch_chunk", { page: pg });
            for (const r of chunk.rows) total += r.score;
          }
          print("total_score=" + total);
          result = { total_score: total };
        `,
      });
      expect(progOut["response_inclusion"]).toBe("excluded");
      expect(progOut["steps_executed"]).toBe(2);
      expect(progOut["stdout_summary"]).toBe("total_score=570");
      expect(Number(progOut["estimated_token_savings_pct"])).toBeGreaterThan(80.0);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
