/**
 * Stage 7 Gate 4 & Gate 5: Read-Only Shadow Traffic Mirror (Write-Tool Mock) & Sticky Canary Controller.
 */

import { isStickyCanaryTenant } from "@meowai/core";
import { utcNowIso } from "../models.js";

export const CANARY_STAGES: readonly number[] = Object.freeze([0, 1, 5, 20, 100]);
export const READ_ONLY_L0_TOOLS = new Set<string>([
  "read",
  "read_file",
  "grep",
  "grep_search",
  "glob",
  "glob_files",
  "ls",
  "ls_dir",
  "search",
  "web_search",
]);

export class ShadowReadOnlyToolInterceptor {
  public readonly readonly_tools: Set<string>;
  public readonly mocked_writes: Array<Record<string, unknown>> = [];
  public readonly allowed_reads: string[] = [];

  public constructor(readonlyTools: Iterable<string> = READ_ONLY_L0_TOOLS) {
    this.readonly_tools = new Set([...readonlyTools].map((t) => t.trim().toLowerCase()));
  }

  public invoke(
    toolName: string,
    args: Record<string, unknown>,
    realExecutor?: ((name: string, a: Record<string, unknown>) => unknown) | null,
  ): Record<string, unknown> {
    const norm = toolName.trim().toLowerCase();
    if (this.readonly_tools.has(norm)) {
      this.allowed_reads.push(toolName);
      const res = realExecutor ? realExecutor(toolName, args) : { ok: true, readonly: true };
      return { mocked: false, tool_name: toolName, result: res };
    }
    this.mocked_writes.push({
      tool_name: toolName,
      args_keys: Object.keys(args).sort(),
      intercepted_at: utcNowIso(),
      reason: "SHADOW_TRAFFIC_WRITE_MOCKED",
    });
    return {
      mocked: true,
      tool_name: toolName,
      result: { status: "shadow_mock_ok", side_effects_executed: false },
    };
  }
}

export interface ShadowComparisonRecord {
  readonly request_id: string;
  readonly primary_version: string;
  readonly candidate_version: string;
  readonly primary_latency_ms: number;
  readonly candidate_latency_ms: number;
  readonly output_match: boolean;
  readonly mocked_write_count: number;
  readonly real_write_side_effects_in_shadow: boolean;
  readonly recorded_at: string;
}

export class ShadowTrafficMirror {
  private readonly _comparisons: ShadowComparisonRecord[] = [];

  public async mirrorRequest(input: {
    request_id: string;
    primary_version: string;
    candidate_version: string;
    run_primary: () => Promise<Record<string, unknown>>;
    run_candidate_with_interceptor: (
      interceptor: ShadowReadOnlyToolInterceptor,
    ) => Promise<Record<string, unknown>>;
  }): Promise<Record<string, unknown>> {
    const t0 = performance.now();
    const primaryRes = await input.run_primary();
    const primaryMs = Number((performance.now() - t0).toFixed(2));

    const interceptor = new ShadowReadOnlyToolInterceptor();
    const t1 = performance.now();
    const candidateRes = await input.run_candidate_with_interceptor(interceptor);
    const candidateMs = Number((performance.now() - t1).toFixed(2));

    const comp: ShadowComparisonRecord = Object.freeze({
      request_id: input.request_id,
      primary_version: input.primary_version,
      candidate_version: input.candidate_version,
      primary_latency_ms: primaryMs,
      candidate_latency_ms: candidateMs,
      output_match: primaryRes["output"] === candidateRes["output"],
      mocked_write_count: interceptor.mocked_writes.length,
      real_write_side_effects_in_shadow: false,
      recorded_at: utcNowIso(),
    });
    this._comparisons.push(comp);
    return {
      primary_result: primaryRes,
      shadow_comparison: {
        ...comp,
        mocked_writes: [...interceptor.mocked_writes],
      },
    };
  }

  public summary(): Record<string, unknown> {
    const total = this._comparisons.length;
    const matches = this._comparisons.filter((c) => c.output_match).length;
    const mocked = this._comparisons.reduce((acc, c) => acc + c.mocked_write_count, 0);
    return {
      total_mirrored: total,
      output_match_rate: total > 0 ? Number((matches / total).toFixed(4)) : 1.0,
      total_mocked_writes: mocked,
      zero_shadow_write_side_effects: this._comparisons.every(
        (c) => !c.real_write_side_effects_in_shadow,
      ),
    };
  }
}

export class StickyCanaryController {
  public stable_version: string;
  public canary_version: string;
  public readonly salt: string;
  private _rolloutPct = 0;

  public constructor(options: {
    stable_version?: string;
    canary_version?: string;
    salt?: string;
  } = {}) {
    this.stable_version = options.stable_version ?? "meowhub@0.1.0";
    this.canary_version = options.canary_version ?? "meowhub@0.1.0";
    this.salt = options.salt ?? "meowhub-canary-v1";
  }

  public get rollout_pct(): number {
    return this._rolloutPct;
  }

  public setRolloutStage(
    pct: number,
    options: { canary_version?: string | null; allow_custom_pct?: boolean; reason?: string } = {},
  ): Record<string, unknown> {
    if (!options.allow_custom_pct && !CANARY_STAGES.includes(pct)) {
      throw new Error(`INVALID_CANARY_STAGE:${pct} (allowed discrete stages: ${CANARY_STAGES.join(",")})`);
    }
    if (pct < 0 || pct > 100) throw new Error(`CANARY_PCT_OUT_OF_RANGE:${pct}`);
    if (options.canary_version) this.canary_version = options.canary_version;
    const prev = this._rolloutPct;
    this._rolloutPct = pct;
    return {
      from_pct: prev,
      to_pct: pct,
      stable_version: this.stable_version,
      canary_version: this.canary_version,
      reason: options.reason ?? "progressive_rollout",
      updated_at: utcNowIso(),
    };
  }

  public route(stickyKey: string): Record<string, unknown> {
    const inCanary = isStickyCanaryTenant(stickyKey, {
      rolloutPct: this._rolloutPct,
      salt: this.salt,
    });
    return {
      sticky_key: stickyKey,
      lane: inCanary ? "canary" : "stable",
      version: inCanary ? this.canary_version : this.stable_version,
      rollout_pct: this._rolloutPct,
    };
  }

  public evaluateAutoRollback(input: {
    canary_error_rate: number;
    canary_p95_ms: number;
    max_error_rate?: number;
    max_p95_ms?: number;
  }): Record<string, unknown> {
    const maxErr = input.max_error_rate ?? 0.05;
    const maxP95 = input.max_p95_ms ?? 5000;
    if (this._rolloutPct > 0 && (input.canary_error_rate > maxErr || input.canary_p95_ms > maxP95)) {
      const ev = this.setRolloutStage(0, {
        reason: `auto_rollback:err=${input.canary_error_rate.toFixed(4)},p95=${input.canary_p95_ms.toFixed(1)}`,
      });
      return { rolled_back: true, event: ev };
    }
    return { rolled_back: false, rollout_pct: this._rolloutPct };
  }
}
