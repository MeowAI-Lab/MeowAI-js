/**
 * Stage 9 Tests (MeowGate JS): Judge Infra-Fault Stop Cap Guard, Crystallizer Circuit Breaker & ReleaseBundle.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { describe, expect, it } from "vitest";

import type { JudgeVerdict } from "../../src/domain/models.js";
import { CalibratedCheapJudge } from "../../src/engines/sidecar/cheap-judge.js";
import { ExplorationCrystallizer } from "../../src/evals/flywheel.js";
import { TailBasedSampler } from "../../src/observability/telemetry.js";
import { buildDefaultSidecar } from "../../src/surfaces/sidecar-sdk.js";

describe("Stage 9 MeowGate JS: Judge Stop Cap, Crystallizer Circuit Breaker & ReleaseBundle", () => {
  it("does not charge reward_valid=false infra errors against stop_hook_block_cap", async () => {
    const sidecar = buildDefaultSidecar();
    try {
      const judge = new CalibratedCheapJudge({
        gateway: sidecar.gateway,
        stopHookBlockCap: 2,
      });
      judge.judge = async (): Promise<JudgeVerdict> => ({
        passed: false,
        score: 0.0,
        path_used: "isolated_low_effort",
        criteria: [],
        gotchas: ["infra_timeout"],
        prompt_injection_detected: false,
        contested: true,
        stop_block_cap_reached: false,
        reward_valid: false,
      });
      const v = await judge.evaluateStopGate({
        rubric: "r",
        candidateOutput: "x",
        tenantId: "t1",
        runId: "r1",
      });
      expect(v.reward_valid).toBe(false);
      expect(v.stop_block_cap_reached).toBe(false);
      expect(judge.stopBlocksUsedFor("t1:r1")).toBe(0);
    } finally {
      await sidecar.aclose();
    }
  });

  it("auto-opens crystallizer circuit after consecutive failures, supports force_agent_fallback & saves manifest", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "meowgate-s9-"));
    try {
      const cryst = new ExplorationCrystallizer({ maxConsecutiveFailures: 2 });
      let calls = 0;
      cryst.crystallize({
        ruleId: "rule_check",
        version: "v1.0",
        triggerRegex: "check\\s+status",
        requiredInputKeys: ["id"],
        handler: (payload) => {
          calls += 1;
          if (payload["boom"]) throw new Error("schema drift");
          return { ok: true };
        },
        sourceTraceIds: ["tr_1"],
      });

      const ok = cryst.executeOrFallback({ text: "check status", payload: { id: "1" } });
      expect(ok["mode"]).toBe("crystallized_zero_token");
      expect(cryst.ruleStats("rule_check")["hits"]).toBe(1);

      cryst.force_agent_fallback = true;
      expect(cryst.executeOrFallback({ text: "check status", payload: { id: "1" } })["mode"]).toBe(
        "fallback_to_meowharness",
      );
      cryst.force_agent_fallback = false;

      cryst.executeOrFallback({ text: "check status", payload: { id: "1", boom: true } });
      cryst.executeOrFallback({ text: "check status", payload: { id: "1", boom: true } });
      expect(cryst.ruleStats("rule_check")["disabled"]).toBe(true);

      const prevCalls = calls;
      const disabledRes = cryst.executeOrFallback({ text: "check status", payload: { id: "1" } });
      expect(disabledRes["mode"]).toBe("fallback_to_meowharness");
      expect(calls).toBe(prevCalls);

      const manifestPath = path.join(dir, "crystallized.json");
      cryst.saveManifest(manifestPath);
      const saved = JSON.parse(fs.readFileSync(manifestPath, "utf8")) as {
        rules: Array<{ disabled: boolean }>;
      };
      expect(saved.rules[0]!.disabled).toBe(true);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("populates ReleaseBundle digests and samples plural finish_reasons / negative feedback", async () => {
    const sidecar = buildDefaultSidecar();
    try {
      const bundle = sidecar.releaseBundle();
      expect(bundle.prompt_sha256.length).toBeGreaterThan(0);
      expect(bundle.hooks_sha256.length).toBeGreaterThan(0);
      expect(bundle.bundle_digest).toHaveLength(64);
    } finally {
      await sidecar.aclose();
    }

    const sampler = new TailBasedSampler({ baseSampleRate: 0.0, slowMsThreshold: 5000.0 });
    expect(
      sampler.shouldKeep(
        {
          trace_id: "t1",
          span_id: "s1",
          parent_span_id: null,
          span_kind: "SERVER",
          operation_name: "chat",
          status: "UNSET",
          duration_ms: 10,
          cost_usd: "0",
          attributes: { "gen_ai.response.finish_reasons": ["max_tokens"] },
          content_mode: "metadata_only",
        },
        { rngUnit: 0.99 },
      ),
    ).toBe(true);
    expect(
      sampler.shouldKeep(
        {
          trace_id: "t2",
          span_id: "s2",
          parent_span_id: null,
          span_kind: "SERVER",
          operation_name: "chat",
          status: "OK",
          duration_ms: 10,
          cost_usd: "0",
          attributes: {},
          content_mode: "metadata_only",
        },
        { rngUnit: 0.99, negativeFeedback: true },
      ),
    ).toBe(true);
  });
});
