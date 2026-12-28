/**
 * M9 Shared Foundation: ReleaseBundle, Linter=Prompt Formatter, Sentinel JSON Extractor,
 * Isolated Separate-Verifier Runner (missing-report=fail), Trajectory Metrics, Bradley-Terry,
 * TemperatureScaler & FaultInjectingMockLLM.
 */

import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { validatePinnedModelId } from "./adapters.js";
import { sha256JcsHex } from "./crypto.js";
import { type VerifierProbeSuiteResult, runFourVerifierProbes } from "./evaluation.js";
import { buildMinimalSandboxEnv } from "./sandbox-protocol.js";

const LOGICAL_MODEL_ALIASES = new Set<string>([
  "frontier-default",
  "small-default",
  "fallback-frontier",
  "plan-reasoner",
  "act-coder",
  "fast-mini",
  "balanced-sonnet",
  "frontier-strong",
  "system1-fast",
  "system1-jev",
  "scripted-offline-v1",
  "mock-frontier",
  "meowharness-native",
  "meowflow-graph",
]);

export interface ReleaseBundle {
  readonly service: string;
  readonly code_version: string;
  readonly model_snapshots: Readonly<Record<string, string>>;
  readonly prompt_sha256: string;
  readonly skills_sha256: string;
  readonly hooks_sha256: string;
  readonly policy_sha256: string;
  readonly schema_version: string;
  readonly bundle_digest: string;
}

export function createReleaseBundle(params: {
  service: string;
  codeVersion?: string;
  modelSnapshots?: Record<string, string>;
  promptSha256?: string;
  skillsSha256?: string;
  hooksSha256?: string;
  policySha256?: string;
  schemaVersion?: string;
  bundleDigest?: string;
}): ReleaseBundle {
  const snapshots: Record<string, string> = {};
  for (const [slot, modelId] of Object.entries(params.modelSnapshots ?? {})) {
    if (!slot.trim()) {
      throw new Error("RELEASE_BUNDLE_EMPTY_SLOT_NAME");
    }
    snapshots[slot] = validatePinnedModelId(modelId);
  }
  const codeVersion = params.codeVersion ?? "0.1.0";
  const promptSha = params.promptSha256 ?? "";
  const skillsSha = params.skillsSha256 ?? "";
  const hooksSha = params.hooksSha256 ?? "";
  const policySha = params.policySha256 ?? "";
  const schemaVersion = params.schemaVersion ?? "1.0";
  const sortedSnapshots = Object.fromEntries(
    Object.keys(snapshots)
      .sort()
      .map((k) => [k, snapshots[k]!]),
  );
  const bundleDigest =
    params.bundleDigest ||
    sha256JcsHex({
      service: params.service,
      code_version: codeVersion,
      model_snapshots: sortedSnapshots,
      prompt_sha256: promptSha,
      skills_sha256: skillsSha,
      hooks_sha256: hooksSha,
      policy_sha256: policySha,
      schema_version: schemaVersion,
    });
  return Object.freeze({
    service: params.service,
    code_version: codeVersion,
    model_snapshots: Object.freeze(snapshots),
    prompt_sha256: promptSha,
    skills_sha256: skillsSha,
    hooks_sha256: hooksSha,
    policy_sha256: policySha,
    schema_version: schemaVersion,
    bundle_digest: bundleDigest,
  });
}

export function verifyReleaseBundlePinnedForProduction(bundle: ReleaseBundle): void {
  const entries = Object.entries(bundle.model_snapshots);
  if (entries.length === 0) {
    throw new Error("RELEASE_BUNDLE_NO_MODEL_SNAPSHOTS_IN_PROD");
  }
  for (const [slot, modelId] of entries) {
    const cleaned = validatePinnedModelId(modelId);
    const low = cleaned.toLowerCase();
    if (LOGICAL_MODEL_ALIASES.has(low) || !/\d/.test(cleaned)) {
      throw new Error(
        `UNPINNED_PRODUCTION_MODEL_SNAPSHOT:${slot}=${modelId} (production ReleaseBundle requires explicit versioned/dated model snapshot ID)`,
      );
    }
  }
  if (!bundle.prompt_sha256 || !bundle.policy_sha256) {
    throw new Error("RELEASE_BUNDLE_MISSING_PROMPT_OR_POLICY_DIGEST_IN_PROD");
  }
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

function hashGuardTargets(paths: readonly string[]): Record<string, string> {
  const digests: Record<string, string> = {};
  const walk = (p: string): void => {
    const rp = path.resolve(p);
    if (!fs.existsSync(rp)) return;
    const st = fs.lstatSync(rp);
    if (st.isSymbolicLink()) return;
    if (st.isFile()) {
      digests[rp] = crypto.createHash("sha256").update(fs.readFileSync(rp)).digest("hex");
    } else if (st.isDirectory()) {
      for (const child of fs.readdirSync(rp).sort()) {
        walk(path.join(rp, child));
      }
    }
  };
  for (const item of paths) walk(item);
  return digests;
}

function hashesEqual(a: Record<string, string>, b: Record<string, string>): boolean {
  const aKeys = Object.keys(a).sort();
  const bKeys = Object.keys(b).sort();
  if (aKeys.length !== bKeys.length) return false;
  for (let i = 0; i < aKeys.length; i += 1) {
    const k = aKeys[i]!;
    if (k !== bKeys[i] || a[k] !== b[k]) return false;
  }
  return true;
}

export function runIsolatedScriptVerifier(
  verifierScript: string,
  options: {
    workdir: string;
    reportPath: string;
    timeoutSeconds?: number;
    extraEnv?: Record<string, string>;
    readonlyGuardPaths?: readonly string[];
  },
): IsolatedVerifierOutcome {
  const scriptAbs = path.resolve(verifierScript);
  const workAbs = path.resolve(options.workdir);
  const reportAbs = path.resolve(options.reportPath);
  if (fs.existsSync(reportAbs)) {
    fs.rmSync(reportAbs, { force: true });
  }
  const guardList = [scriptAbs, ...(options.readonlyGuardPaths ?? [])];
  const beforeHashes = hashGuardTargets(guardList);
  const isPython = scriptAbs.endsWith(".py");
  const cmd = isPython ? "python3" : process.execPath;
  const args = isPython ? ["-I", scriptAbs] : [scriptAbs];

  const proc = spawnSync(cmd, args, {
    cwd: workAbs,
    env: {
      ...buildMinimalSandboxEnv(workAbs),
      ...(options.extraEnv ?? {}),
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
  const afterHashes = hashGuardTargets(guardList);
  if (!hashesEqual(beforeHashes, afterHashes)) {
    return {
      passed: false,
      reward_valid: false,
      exit_code: proc.status ?? 1,
      report: null,
      stderr: (proc.stderr ?? "").slice(0, 500),
      reason: "VERIFIER_TAMPERING_DETECTED",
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

export function logsumexpPair(a: number, b: number): number {
  if (a === Number.NEGATIVE_INFINITY) return b;
  if (b === Number.NEGATIVE_INFINITY) return a;
  const m = Math.max(a, b);
  return m + Math.log(Math.exp(a - m) + Math.exp(b - m));
}

export function softmaxLogprobs(
  logprobs: Readonly<Record<string, number>>,
  options: { temperature?: number } = {},
): Record<string, number> {
  const entries = Object.entries(logprobs);
  if (entries.length === 0) return {};
  const t = Math.max(1e-4, options.temperature ?? 1.0);
  const scaled = entries.map(([k, v]) => [k, v / t] as [string, number]);
  const maxVal = Math.max(...scaled.map(([, v]) => v));
  const exps = scaled.map(([k, v]) => [k, Math.exp(v - maxVal)] as [string, number]);
  const total = exps.reduce((acc, [, v]) => acc + v, 0);
  if (total <= 0) {
    const n = exps.length;
    return Object.fromEntries(exps.map(([k]) => [k, 1.0 / n]));
  }
  return Object.fromEntries(exps.map(([k, v]) => [k, v / total]));
}

export interface CalibrationReport {
  readonly best_temperature: number;
  readonly nll_before: number;
  readonly nll_after: number;
  readonly ece_before: number;
  readonly ece_after: number;
  readonly sample_count: number;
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

  public calibrateLogprobs(logprobs: Readonly<Record<string, number>>): Record<string, number> {
    return softmaxLogprobs(logprobs, { temperature: this.temperature });
  }

  public calibrateDistribution(probs: Readonly<Record<string, number>>): Record<string, number> {
    const entries = Object.entries(probs);
    if (entries.length === 0) return {};
    const eps = 1e-12;
    const logprobs = Object.fromEntries(
      entries.map(([k, p]) => [k, Math.log(Math.max(eps, Math.min(1.0, p)))]),
    );
    return softmaxLogprobs(logprobs, { temperature: this.temperature });
  }

  public static computeNll(
    samples: ReadonlyArray<readonly [Readonly<Record<string, number>>, string]>,
    options: { temperature?: number } = {},
  ): number {
    if (samples.length === 0) return 0.0;
    const scaler = new CoreTemperatureScaler(options.temperature ?? 1.0);
    const eps = 1e-12;
    let total = 0.0;
    for (const [probs, goldLabel] of samples) {
      const cal = scaler.calibrateDistribution(probs);
      const pGold = Math.max(eps, cal[goldLabel] ?? eps);
      total += -Math.log(pGold);
    }
    return total / samples.length;
  }

  public static computeEce(
    samples: ReadonlyArray<readonly [Readonly<Record<string, number>>, string]>,
    options: { bins?: number; temperature?: number | null } = {},
  ): number {
    if (samples.length === 0) return 0.0;
    const bins = Math.max(1, Math.floor(options.bins ?? 10));
    const n = samples.length;
    const scaler =
      options.temperature !== undefined && options.temperature !== null
        ? new CoreTemperatureScaler(options.temperature)
        : null;
    let ece = 0.0;
    for (let b = 0; b < bins; b += 1) {
      const lo = b / bins;
      const hi = (b + 1) / bins;
      const bucket: Array<[number, number]> = [];
      for (const [rawProbs, gold] of samples) {
        const probs = scaler !== null ? scaler.calibrateDistribution(rawProbs) : rawProbs;
        const entries = Object.entries(probs);
        if (entries.length === 0) continue;
        let predLabel = entries[0]![0];
        let predConf = entries[0]![1];
        for (const [k, v] of entries) {
          if (v > predConf) {
            predLabel = k;
            predConf = v;
          }
        }
        const inBin = b === bins - 1 ? lo <= predConf && predConf <= hi : lo <= predConf && predConf < hi;
        if (inBin) {
          bucket.push([predConf, predLabel === gold ? 1.0 : 0.0]);
        }
      }
      if (bucket.length > 0) {
        const avgConf = bucket.reduce((acc, [c]) => acc + c, 0) / bucket.length;
        const avgAcc = bucket.reduce((acc, [, a]) => acc + a, 0) / bucket.length;
        ece += (bucket.length / n) * Math.abs(avgAcc - avgConf);
      }
    }
    return Number(ece.toFixed(6));
  }

  public fit(
    samples: ReadonlyArray<readonly [readonly number[], number]>,
    options: { tMin?: number; tMax?: number; allowSharpening?: boolean } = {},
  ): number {
    if (samples.length === 0) return this.temperature;
    const lo = options.tMin ?? (options.allowSharpening ? 0.5 : 1.0);
    const loInt = Math.max(5, Math.round(lo * 100));
    const hiInt = Math.max(loInt, Math.round((options.tMax ?? 5.0) * 100));
    let bestT = Math.max(lo, 1.0);
    let bestNll = Number.POSITIVE_INFINITY;
    for (let step = loInt; step <= hiInt; step += 5) {
      const t = step / 100.0;
      this.temperature = t;
      let nll = 0.0;
      for (const [logits, target] of samples) {
        const probs = this.calibrateProbs(logits);
        const p = Math.max(1e-12, probs[target] ?? 1e-12);
        nll -= Math.log(p);
      }
      if (nll < bestNll) {
        bestNll = nll;
        bestT = t;
      }
    }
    this.temperature = bestT;
    return bestT;
  }

  public fitLabeled(
    heldout: ReadonlyArray<readonly [Readonly<Record<string, number>>, string]>,
    options: {
      tMin?: number;
      tMax?: number;
      steps?: number;
      allowSharpening?: boolean;
      bins?: number;
    } = {},
  ): CalibrationReport {
    if (heldout.length === 0) {
      return Object.freeze({
        best_temperature: this.temperature,
        nll_before: 0.0,
        nll_after: 0.0,
        ece_before: 0.0,
        ece_after: 0.0,
        sample_count: 0,
      });
    }
    const lo = options.tMin ?? (options.allowSharpening ? 0.5 : 1.0);
    const hi = Math.max(lo, options.tMax ?? 4.0);
    const steps = Math.max(2, Math.floor(options.steps ?? 61));
    const bins = options.bins ?? 10;
    const nllBefore = CoreTemperatureScaler.computeNll(heldout, { temperature: 1.0 });
    const eceBefore = CoreTemperatureScaler.computeEce(heldout, { bins, temperature: 1.0 });
    let bestT = lo <= 1.0 && 1.0 <= hi ? 1.0 : lo;
    let bestNll = CoreTemperatureScaler.computeNll(heldout, { temperature: bestT });
    const stepSize = (hi - lo) / (steps - 1);
    for (let i = 0; i < steps; i += 1) {
      const candT = Number((lo + i * stepSize).toFixed(4));
      const candNll = CoreTemperatureScaler.computeNll(heldout, { temperature: candT });
      if (candNll < bestNll) {
        bestNll = candNll;
        bestT = candT;
      }
    }
    this.temperature = bestT;
    const eceAfter = CoreTemperatureScaler.computeEce(heldout, { bins, temperature: bestT });
    return Object.freeze({
      best_temperature: bestT,
      nll_before: Number(nllBefore.toFixed(6)),
      nll_after: Number(bestNll.toFixed(6)),
      ece_before: eceBefore,
      ece_after: eceAfter,
      sample_count: heldout.length,
    });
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
