/**
 * Wave 4 P5 unit tests: OTLP/HTTP Span Exporter, SQLite WAL FinOps Store, Golden Eval Runner.
 * 1:1 port of `MeowAI-python/MeowCore/tests/test_wave4_p5_otel_billing_eval.py`.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { describe, expect, it } from "vitest";

import {
  BudgetExceededError,
  GoldenEvalRunner,
  MeowTelemetryCollector,
  OtlpHttpSpanExporter,
  Rational,
  SqliteTeamFinOpsStore,
  createBillingAttribution,
  createTeamBudgetPolicy,
  loadGoldenCasesJsonl,
  type EvalTrialOutcome,
  type GoldenEvalCase,
} from "../src/index.js";

describe("Wave 4 P5 OTel, SQLite WAL FinOps Store & GoldenEvalRunner", () => {
  it("OtlpHttpSpanExporter redacts secrets and posts to /v1/traces", async () => {
    const captured: Array<[string, Record<string, string>, Record<string, unknown>]> = [];

    const mockFetch = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
      const headers = (init?.headers ?? {}) as Record<string, string>;
      const loweredHeaders: Record<string, string> = {};
      for (const [k, v] of Object.entries(headers)) {
        loweredHeaders[k.toLowerCase()] = String(v);
      }
      captured.push([
        String(input),
        loweredHeaders,
        JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>,
      ]);
      return Response.json({ partialSuccess: {} }, { status: 200 });
    };

    const collector = new MeowTelemetryCollector("metadata_only");
    const trace = collector.startTrace({ workflowName: "wf_export" });
    collector.recordSpan({
      name: "meow.llm.call",
      traceId: trace.trace_id,
      kind: "SERVER",
      status: "OK",
      attributes: {
        api_key: "sk-secret-must-not-leak",
        model: "gpt-4o-mini",
        tokens: 120,
      },
    });

    const exporter = new OtlpHttpSpanExporter({
      endpoint: "http://otel-collector:4318",
      serviceName: "meow-test",
      headers: { "X-API-Key": "ingest-token" },
      fetchImpl: mockFetch,
    });
    const res = await exporter.exportSpans(collector.spans);
    expect(res["exported"]).toBe(1);
    expect(captured).toHaveLength(1);
    const [url, headers, body] = captured[0]!;
    expect(url).toBe("http://otel-collector:4318/v1/traces");
    expect(headers["x-api-key"]).toBe("ingest-token");
    expect(JSON.stringify(body)).not.toContain("sk-secret-must-not-leak");
  });

  it("SqliteTeamFinOpsStore persists exact Rationals across restarts and enforces budget", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowcore-finops-"));
    const dbFile = path.join(tmpDir, "finops.db");
    const attr = createBillingAttribution({
      org_id: "org-a",
      team_id: "team-1",
      model_id: "claude-sonnet-4-6",
    });

    try {
      const store1 = new SqliteTeamFinOpsStore(dbFile);
      try {
        store1.setTeamBudget(
          createTeamBudgetPolicy({
            org_id: "org-a",
            team_id: "team-1",
            monthly_hard_cap_usd: Rational.of(1n, 10n),
            soft_warn_ratio: Rational.of(1n, 2n),
          }),
        );
        const [entry, warn, downgrade] = store1.recordLlmUsage({
          attribution: attr,
          inputUncachedTokens: 10_000,
          outputTokens: 2_000,
          dedupToken: "dedup-1",
        });
        expect(entry).not.toBeNull();
        expect(entry!.cost_usd.equals(Rational.of(6n, 100n))).toBe(true);
        expect(warn).toBe(true);
        expect(downgrade).toBe("gemini-2.5-pro");

        // Idempotent dedup retry does not double-charge
        const [dupEntry] = store1.recordLlmUsage({
          attribution: attr,
          inputUncachedTokens: 10_000,
          outputTokens: 2_000,
          dedupToken: "dedup-1",
        });
        expect(dupEntry).not.toBeNull();
        expect(store1.getTeamSpend("org-a", "team-1").equals(Rational.of(6n, 100n))).toBe(true);
      } finally {
        store1.close();
      }

      const store2 = new SqliteTeamFinOpsStore(dbFile);
      try {
        expect(store2.getTeamSpend("org-a", "team-1").equals(Rational.of(6n, 100n))).toBe(true);
        expect(() =>
          store2.recordLlmUsage({
            attribution: attr,
            inputUncachedTokens: 10_000,
            outputTokens: 2_000,
            dedupToken: "dedup-2",
          }),
        ).toThrow(BudgetExceededError);
        const report = store2.chargebackReport({ orgId: "org-a" });
        expect(report["total_usd_fraction"]).toBe("3/50");
        expect(report["entries_count"]).toBe(1);
      } finally {
        store2.close();
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("GoldenEvalRunner computes exact pass metrics and gates", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowcore-eval-"));
    const dsFile = path.join(tmpDir, "golden.jsonl");
    try {
      fs.writeFileSync(
        dsFile,
        [
          JSON.stringify({
            case_id: "c1",
            prompt: "Return OK token",
            expected_substrings: ["ok"],
            forbidden_substrings: ["error"],
          }),
          JSON.stringify({
            case_id: "c2",
            prompt: "Return exact code",
            expected_substrings: ["200"],
          }),
        ].join("\n") + "\n",
        "utf8",
      );
      const cases = loadGoldenCasesJsonl(dsFile);
      expect(cases).toHaveLength(2);

      const exec = async (c: GoldenEvalCase, trialIdx: number): Promise<EvalTrialOutcome> => {
        if (c.case_id === "c1") {
          return {
            output_text: "Status: OK",
            prompt_tokens: 1000,
            cached_tokens: 800,
            completion_tokens: 100,
            model_id: "scripted-offline-v1",
            latency_ms: 12.5,
          };
        }
        return {
          output_text: trialIdx < 2 ? "HTTP 200" : "HTTP 500",
          prompt_tokens: 1000,
          cached_tokens: 500,
          completion_tokens: 100,
          model_id: "scripted-offline-v1",
          latency_ms: 15.0,
        };
      };

      const runner = new GoldenEvalRunner({ executor: exec });
      const report = await runner.run(cases, {
        trialsPerCase: 3,
        minPassAt1: 0.8,
        minPassHatK: 0.5,
      });
      expect(report.total_cases).toBe(2);
      expect(report.mean_pass_at_1).toBeCloseTo(0.8334, 3);
      expect(report.mean_pass_hat_k).toBe(0.5);
      expect(report.prompt_cache_hit_ratio).toBe(0.65);
      expect(report.gate_passed).toBe(true);
      expect(Rational.fromString(report.total_cost_usd_fraction).gt(Rational.ZERO)).toBe(true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
