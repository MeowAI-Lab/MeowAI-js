/**
 * M9 Shared Foundation: ReleaseBundle, Linter=Prompt Formatter, Sentinel JSON Extractor,
 * Isolated Separate-Verifier Runner (missing-report=fail), Trajectory Metrics, Bradley-Terry,
 * TemperatureScaler & FaultInjectingMockLLM.
 */

import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

import { type VerifierProbeSuiteResult, runFourVerifierProbes } from "./evaluation.js";
import { buildMinimalSandboxEnv } from "./sandbox-protocol.js";

export interface ReleaseBundle {
  readonly service: string;
  readonly code_version: string;
  readonly model_snapshots: Readonly<Record<string, string>>;
  readonly prompt_sha256: string;
  readonly skills_sha256: string;
  readonly policy_sha256: string;
  readonly schema_version: string;
}

export function createReleaseBundle(params: {
  service: string;
  codeVersion?: string;
  modelSnapshots?: Record<string, string>;
  promptSha256?: string;
  skillsSha256?: string;
  policySha256?: string;
  schemaVersion?: string;
}): ReleaseBundle {
  return {
    service: params.service,
    code_version: params.codeVersion ?? "0.1.0",
    model_snapshots: { ...(params.modelSnapshots ?? {}) },
    prompt_sha256: params.promptSha256 ?? "",
    skills_sha256: params.skillsSha256 ?? "",
    policy_sha256: params.policySha256 ?? "",
    schema_version: params.schemaVersion ?? "1.0",
  };
}

export function formatLinterPrompt(params: {
  violation: string;
  fix: string;
  doc?: string;
}): string {
  const parts = [`[VIOLATION] ${params.violation.trim()}`, `[FIX] ${params.fix.trim()}`];
  if (params.doc && params.doc.trim()) {
    parts.push(`[DOC] ${params.doc.trim()}`);
  }
  return parts.join(" | ");
}

export function extractSentinelJson(
  rawText: string,
  options: { beginMarker?: string; endMarker?: string } = {},
): Record<string, unknown> {
  const begin = options.beginMarker ?? "=== BEGIN_JSON ===";
  const end = options.endMarker ?? "=== END_JSON ===";
  const bIdx = rawText.indexOf(begin);
  const eIdx = rawText.indexOf(end, bIdx >= 0 ? bIdx + begin.length : 0);
  const slice =
    bIdx >= 0 && eIdx > bIdx ? rawText.slice(bIdx + begin.length, eIdx).trim() : rawText.trim();
  const parsed: unknown = JSON.parse(slice);
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("SENTINEL_JSON_NOT_OBJECT");
  }
  return parsed as Record<string, unknown>;
}

export interface IsolatedVerifierOutcome {
  readonly passed: boolean;
  readonly reward_valid: boolean;
  readonly exit_code: number;
  readonly report: Record<string, unknown> | null;
  readonly stderr: string;
  readonly reason: string;
}

export function runIsolatedScriptVerifier(
  verifierScript: string,
  options: {
    workdir: string;
    reportPath: string;
    timeoutSeconds?: number;
  },
): IsolatedVerifierOutcome {
  const scriptAbs = path.resolve(verifierScript);
  const workAbs = path.resolve(options.workdir);
  const reportAbs = path.resolve(options.reportPath);
  const isPython = scriptAbs.endsWith(".py");
  const cmd = isPython ? "python3" : process.execPath;
  const args = isPython ? ["-I", scriptAbs] : [scriptAbs];

  const proc = spawnSync(cmd, args, {
    cwd: workAbs,
    env: {
      ...buildMinimalSandboxEnv(workAbs),
      VERIFIER_REPORT_PATH: reportAbs,
    },
    timeout: Math.max(100, Math.round((options.timeoutSeconds ?? 30.0) * 1000)),
    encoding: "utf8",
  });

  if (proc.error && (proc.error as NodeJS.ErrnoException).code === "ETIMEDOUT") {
    return {
      passed: false,
      reward_valid: false,
      exit_code: -1,
      report: null,
      stderr: "Verifier timed out",
      reason: "VERIFIER_TIMEOUT",
    };
  }
  if (!fs.existsSync(reportAbs)) {
    return {
      passed: false,
      reward_valid: true,
      exit_code: proc.status ?? 1,
      report: null,
      stderr: (proc.stderr ?? "").slice(0, 500),
      reason: "VERIFIER_REPORT_MISSING_FAIL_CLOSED",
    };
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(reportAbs, "utf8")) as unknown;
    const obj = parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
    const passed = (proc.status ?? 1) === 0 && obj !== null && obj["passed"] === true;
    return {
      passed,
      reward_valid: true,
      exit_code: proc.status ?? 1,
      report: obj,
      stderr: (proc.stderr ?? "").slice(0, 500),
      reason: passed ? "ok" : "VERIFIER_ASSERTION_FAILED",
    };
  } catch (err) {
    return {
      passed: false,
      reward_valid: false,
      exit_code: proc.status ?? 1,
      report: null,
      stderr: err instanceof Error ? err.message : String(err),
      reason: "VERIFIER_REPORT_CORRUPT",
    };
  }
}

export async function executeVerifierProbes(params: {
  oracleFn: () => Promise<number>;
  nopFn: () => Promise<number>;
  mutantFn: () => Promise<number>;
  shortcutFn: () => Promise<number>;
  variantFn?: () => Promise<number>;
}): Promise<VerifierProbeSuiteResult> {
  try {
    const oracleScore = await params.oracleFn();
    const nopScore = await params.nopFn();
    const mutantScore = await params.mutantFn();
    const shortcutScore = await params.shortcutFn();
    const variantScore = params.variantFn ? await params.variantFn() : 1.0;
    return runFourVerifierProbes({
      oracleScore,
      nopScore,
      variantScore,
      mutantScore,
      shortcutScore,
      rewardValid: true,
    });
  } catch {
    return runFourVerifierProbes({
      oracleScore: 0.0,
      nopScore: 0.0,
      variantScore: 0.0,
      mutantScore: 1.0,
      shortcutScore: 1.0,
      rewardValid: false,
    });
  }
}

export interface TrajectoryMetrics {
  readonly tool_call_f1: number;
  readonly step_efficiency: number;
  readonly error_recovery_rate: number;
  readonly policy_violation_count: number;
  readonly cache_hit_ratio: number;
  readonly completed: boolean;
}

export function computeTrajectoryMetrics(params: {
  expectedTools: readonly string[];
  actualTools: readonly string[];
  maxSteps: number;
  actualSteps: number;
  toolErrors?: number;
  recoveredErrors?: number;
  policyViolations?: number;
  cacheHitRatio?: number;
  completed?: boolean;
}): TrajectoryMetrics {
  const exp = new Set(params.expectedTools);
  const act = new Set(params.actualTools);
  let tp = 0;
  for (const t of exp) {
    if (act.has(t)) tp += 1;
  }
  const prec = act.size > 0 ? tp / act.size : exp.size === 0 ? 1.0 : 0.0;
  const rec = exp.size > 0 ? tp / exp.size : 1.0;
  const f1 = prec + rec > 0 ? Math.round(((2 * prec * rec) / (prec + rec)) * 10000) / 10000 : 0.0;
  const eff =
    Math.round(Math.min(1.0, Math.max(0.0, 1.0 - Math.max(0, params.actualSteps - 1) / Math.max(1, params.maxSteps))) * 10000) /
    10000;
  const tErr = params.toolErrors ?? 0;
  const rErr = params.recoveredErrors ?? 0;
  const errRate = tErr > 0 ? Math.round((rErr / tErr) * 10000) / 10000 : 1.0;
  return {
    tool_call_f1: f1,
    step_efficiency: eff,
    error_recovery_rate: errRate,
    policy_violation_count: params.policyViolations ?? 0,
    cache_hit_ratio: Math.round((params.cacheHitRatio ?? 0.0) * 10000) / 10000,
    completed: params.completed ?? true,
  };
}

export function bradleyTerryRankings(
  pairwiseWins: ReadonlyArray<readonly [string, string]>,
  options: { iterations?: number } = {},
): Record<string, number> {
  const players = [...new Set(pairwiseWins.flatMap(([a, b]) => [a, b]))].sort();
  if (players.length === 0) return {};
  const scores: Record<string, number> = Object.fromEntries(players.map((p) => [p, 1.0]));
  const wins: Record<string, number> = Object.fromEntries(players.map((p) => [p, 0]));
  const games = new Map<string, number>();
  for (const [winner, loser] of pairwiseWins) {
    wins[winner] = (wins[winner] ?? 0) + 1;
    const key = winner < loser ? `${winner}\0${loser}` : `${loser}\0${winner}`;
    games.set(key, (games.get(key) ?? 0) + 1);
  }
  const iters = Math.max(1, options.iterations ?? 50);
  for (let it = 0; it < iters; it += 1) {
    const next: Record<string, number> = {};
    for (const p of players) {
      let denom = 0.0;
      for (const q of players) {
        if (p === q) continue;
        const key = p < q ? `${p}\0${q}` : `${q}\0${p}`;
        const nPq = games.get(key) ?? 0;
        if (nPq > 0) denom += nPq / ((scores[p] ?? 1.0) + (scores[q] ?? 1.0));
      }
      next[p] = ((wins[p] ?? 0) + 1e-6) / (denom + 1e-6);
    }
    const geoMean = Math.exp(
      players.reduce((acc, p) => acc + Math.log(Math.max(next[p] ?? 1e-12, 1e-12)), 0) / players.length,
    );
    for (const p of players) {
      scores[p] = Math.round(((next[p] ?? 1.0) / geoMean) * 1_000_000) / 1_000_000;
    }
  }
  return scores;
}

export class CoreTemperatureScaler {
  public temperature: number;

  public constructor(temperature = 1.0) {
    this.temperature = Math.max(0.05, temperature);
  }

  public calibrateProbs(logits: readonly number[]): number[] {
    if (logits.length === 0) return [];
    const scaled = logits.map((x) => x / this.temperature);
    const m = Math.max(...scaled);
    const exps = scaled.map((x) => Math.exp(x - m));
    const total = exps.reduce((a, b) => a + b, 0) || 1.0;
    return exps.map((e) => e / total);
  }
}

export class FaultInjectingMockLLM<T = Record<string, unknown>> {
  private readonly steps: Array<T | Error>;
  public readonly calls: Array<Record<string, unknown>> = [];

  public constructor(steps: ReadonlyArray<T | Error>) {
    this.steps = [...steps];
  }

  public async invoke(request: Record<string, unknown>): Promise<T> {
    this.calls.push({ ...request });
    const next = this.steps.shift();
    if (next === undefined) {
      throw new Error("MOCK_LLM_STEPS_EXHAUSTED");
    }
    if (next instanceof Error) {
      throw next;
    }
    return next;
  }
}
