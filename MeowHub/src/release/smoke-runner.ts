/**
 * Stage 7 Gate 3: Declarative JSON Multi-Turn Smoke Test Runner (`contains_any/all/none` + `save_response_id_as`).
 */

import fs from "node:fs";

export interface SmokeStepResponse {
  readonly status_code: number;
  readonly text: string;
  readonly response_id?: string | null;
  readonly raw_json?: Record<string, unknown> | null;
}

export type SmokeInvokeFn = (step: Record<string, unknown>) => Promise<SmokeStepResponse>;

function interpolateVars(value: unknown, savedVars: Record<string, string>): unknown {
  if (typeof value === "string") {
    let out = value;
    for (const [k, v] of Object.entries(savedVars)) {
      out = out.replaceAll(`{{${k}}}`, v);
    }
    return out;
  }
  if (Array.isArray(value)) return value.map((item) => interpolateVars(item, savedVars));
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = interpolateVars(v, savedVars);
    }
    return out;
  }
  return value;
}

export class DeclarativeSmokeTestRunner {
  public async runSuiteDict(
    suite: Record<string, unknown>,
    invokeFn: SmokeInvokeFn,
  ): Promise<Record<string, unknown>> {
    const suiteName = String(suite["suite_name"] ?? "gateway_smoke");
    const cases = Array.isArray(suite["cases"])
      ? (suite["cases"] as Array<Record<string, unknown>>)
      : [];
    const savedVars: Record<string, string> = {};
    const caseResults: Array<Record<string, unknown>> = [];
    let allPassed = true;

    for (const c of cases) {
      const caseId = String(c["id"] ?? `case_${caseResults.length + 1}`);
      const steps = Array.isArray(c["steps"])
        ? (c["steps"] as Array<Record<string, unknown>>)
        : [];
      const stepResults: Array<Record<string, unknown>> = [];
      let caseOk = true;

      for (let idx = 0; idx < steps.length; idx += 1) {
        const step = interpolateVars(steps[idx], savedVars) as Record<string, unknown>;
        const t0 = performance.now();
        const resp = await invokeFn(step);
        const elapsedMs = Number((performance.now() - t0).toFixed(2));

        const failures: string[] = [];
        const expectedStatus = Number(step["expected_status"] ?? 200);
        if (resp.status_code !== expectedStatus) {
          failures.push(`status_expected=${expectedStatus}_got=${resp.status_code}`);
        }
        if (step["max_latency_ms"] !== undefined && elapsedMs > Number(step["max_latency_ms"])) {
          failures.push(`latency_ms=${elapsedMs}_exceeded_max=${String(step["max_latency_ms"])}`);
        }

        const hay = resp.text.toLowerCase();
        const containsAny = Array.isArray(step["contains_any"])
          ? (step["contains_any"] as unknown[]).map(String)
          : [];
        if (containsAny.length > 0 && !containsAny.some((s) => hay.includes(s.toLowerCase()))) {
          failures.push(`contains_any_failed:${JSON.stringify(containsAny)}`);
        }

        const containsAll = Array.isArray(step["contains_all"])
          ? (step["contains_all"] as unknown[]).map(String)
          : [];
        const missingAll = containsAll.filter((s) => !hay.includes(s.toLowerCase()));
        if (missingAll.length > 0) {
          failures.push(`contains_all_missing:${JSON.stringify(missingAll)}`);
        }

        const containsNone = Array.isArray(step["contains_none"])
          ? (step["contains_none"] as unknown[]).map(String)
          : [];
        const hitForbidden = containsNone.filter((s) => hay.includes(s.toLowerCase()));
        if (hitForbidden.length > 0) {
          failures.push(`contains_none_triggered:${JSON.stringify(hitForbidden)}`);
        }

        const saveVar = step["save_response_id_as"];
        if (typeof saveVar === "string" && saveVar) {
          if (resp.response_id) savedVars[saveVar] = resp.response_id;
          else failures.push(`missing_response_id_for_save:${saveVar}`);
        }

        const stepOk = failures.length === 0;
        if (!stepOk) caseOk = false;
        stepResults.push({
          step_index: idx,
          passed: stepOk,
          status_code: resp.status_code,
          elapsed_ms: elapsedMs,
          response_id: resp.response_id ?? null,
          failures,
        });
      }

      if (!caseOk) allPassed = false;
      caseResults.push({ id: caseId, passed: caseOk, steps: stepResults });
    }

    return {
      suite_name: suiteName,
      passed: allPassed,
      cases_total: caseResults.length,
      cases_passed: caseResults.filter((r) => Boolean(r["passed"])).length,
      saved_vars: { ...savedVars },
      cases: caseResults,
    };
  }

  public async runSuiteFile(
    suitePath: string,
    invokeFn: SmokeInvokeFn,
  ): Promise<Record<string, unknown>> {
    const raw = JSON.parse(fs.readFileSync(suitePath, "utf8")) as Record<string, unknown>;
    return await this.runSuiteDict(raw, invokeFn);
  }
}
