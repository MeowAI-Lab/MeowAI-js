/**
 * Vehicle 3A: 10 Lifecycle Deterministic Hooks & 6-Mode PlanMode <-> ActMode Controller.
 */

import fs from "node:fs";

import {
  type BlindApprovalDecision,
  BlindToolApprovalClassifier,
  SqliteTombstoneRecordStore,
  classifyActionRisk,
  createBlindApprovalRequest,
  runInIsolatedProcessGroup,
} from "@meowai/core";

import { HookBlockedError, PolicyDeniedError } from "../../domain/errors.js";
import { PermissionMode, PermissionTier } from "../../domain/models.js";
import { sha256Hex } from "../../domain/ports.js";
import type { ToolSpec } from "../../domain/protocols.js";

/**
 * All 12 deterministic Claude-Code / Codex lifecycle hooks.
 */
export enum HookEvent {
  SESSION_START = "SessionStart",
  USER_PROMPT_SUBMIT = "UserPromptSubmit",
  PRE_TOOL_USE = "PreToolUse",
  POST_TOOL_USE = "PostToolUse",
  POST_TOOL_USE_FAILURE = "PostToolUseFailure",
  PERMISSION_REQUEST = "PermissionRequest",
  PRE_COMPACT = "PreCompact",
  SUBAGENT_START = "SubagentStart",
  SUBAGENT_STOP = "SubagentStop",
  NOTIFICATION = "Notification",
  STOP = "Stop",
  SESSION_END = "SessionEnd",
}

/**
 * Dual exit-code contract: exit 0 (+hookSpecificOutput) vs exit 2 (hard block w/ stderr feedback).
 */
export interface HookOutcome {
  readonly exit_code: 0 | 2;
  readonly stderr: string;
  readonly additional_context: string;
  readonly updated_input: Record<string, unknown> | null;
  readonly defer: boolean;
}

export function createHookOutcome(input: Partial<HookOutcome> = {}): HookOutcome {
  return Object.freeze({
    exit_code: input.exit_code ?? 0,
    stderr: input.stderr ?? "",
    additional_context: input.additional_context ?? "",
    updated_input: input.updated_input ? { ...input.updated_input } : null,
    defer: input.defer ?? false,
  });
}

export type HookHandlerFn = (
  payload: Record<string, unknown>,
) => Promise<HookOutcome> | HookOutcome;

/**
 * Bijectively escape <hook_context> tags to neutralize tag spoofing.
 */
export function escapeHookContext(rawText: string): string {
  return rawText
    .replace(/&/g, "&amp;")
    .replace(/<hook_context>/gi, "&lt;hook_context&gt;")
    .replace(/<\/hook_context>/gi, "&lt;/hook_context&gt;");
}

export interface DeclarativeHookSpec {
  readonly id?: string;
  readonly event: HookEvent | string;
  readonly type: "command" | "prompt";
  readonly argv?: readonly string[];
  readonly command?: readonly string[] | string;
  readonly prompt?: string;
  readonly timeout_seconds?: number;
  readonly on_failure?: "block" | "warn";
  readonly role?: "guardrail" | "observer";
  readonly once?: boolean;
  readonly matcher?: string | null;
}

export type PromptHookEvaluatorFn = (
  prompt: string,
  payload: Record<string, unknown>,
) => Promise<{ allow: boolean; reason?: string; additional_context?: string }> | {
  allow: boolean;
  reason?: string;
  additional_context?: string;
};

const VALID_HOOK_EVENTS = new Set<string>(Object.values(HookEvent));
export interface RegisteredHook {
  readonly hook_id: string;
  readonly event: HookEvent;
  readonly handler: HookHandlerFn;
  readonly timeout_seconds: number;
  readonly on_failure: "block" | "warn";
  readonly role: "guardrail" | "observer";
  readonly once: boolean;
  readonly matcher: string | null;
  fired: boolean;
}

function hookMatchesPayload(matcher: string | null, payload: Record<string, unknown>): boolean {
  if (!matcher) return true;
  const toolName = typeof payload["tool_name"] === "string" ? payload["tool_name"].trim() : "";
  if (!toolName) return true;
  return new RegExp(matcher).test(toolName);
}

function parseHookStdoutJson(parsed: Record<string, unknown>): HookOutcome {
  const specific =
    parsed["hookSpecificOutput"] && typeof parsed["hookSpecificOutput"] === "object"
      ? (parsed["hookSpecificOutput"] as Record<string, unknown>)
      : null;
  const src = specific ?? parsed;
  const rawUpdated =
    src["updatedInput"] ??
    src["updated_input"] ??
    (specific ? parsed["updatedInput"] ?? parsed["updated_input"] : undefined);
  const updatedInput =
    rawUpdated && typeof rawUpdated === "object" && !Array.isArray(rawUpdated)
      ? (rawUpdated as Record<string, unknown>)
      : null;
  const rawCtx =
    src["additionalContext"] ??
    src["additional_context"] ??
    (specific ? parsed["additionalContext"] ?? parsed["additional_context"] : "");
  // Invariant: hooks can NEVER bypass policy `deny`/`ask` via `permissionDecision: "allow"` or `bypassPolicy`
  const deferVal = Boolean(parsed["defer"] || src["defer"]);
  return createHookOutcome({
    exit_code: 0,
    additional_context: typeof rawCtx === "string" ? rawCtx : "",
    updated_input: updatedInput,
    defer: deferVal,
  });
}

export function buildFastPostToolHook(options: {
  hookId: string;
  handler: HookHandlerFn;
  matcher?: string;
  timeoutSeconds?: number;
}): RegisteredHook {
  return {
    hook_id: options.hookId,
    event: HookEvent.POST_TOOL_USE,
    handler: options.handler,
    timeout_seconds: Math.min(3.0, Math.max(0.1, options.timeoutSeconds ?? 3.0)),
    on_failure: "block",
    role: "guardrail",
    once: false,
    matcher: options.matcher ?? "^(edit_file|write_file|apply_patch)$",
    fired: false,
  };
}

export function buildSlowStopHook(options: {
  hookId: string;
  handler: HookHandlerFn;
  timeoutSeconds?: number;
}): RegisteredHook {
  return {
    hook_id: options.hookId,
    event: HookEvent.STOP,
    handler: options.handler,
    timeout_seconds: Math.max(5.0, options.timeoutSeconds ?? 60.0),
    on_failure: "block",
    role: "guardrail",
    once: false,
    matcher: null,
    fired: false,
  };
}

function withTimeout<T>(promise: Promise<T>, timeoutSeconds: number): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error("HOOK_TIMEOUT"));
    }, Math.max(1, Math.round(timeoutSeconds * 1000)));
    promise.then(
      (val) => {
        clearTimeout(timer);
        resolve(val);
      },
      (err) => {
        clearTimeout(timer);
        reject(err);
      },
    );
  });
}

/**
 * Deterministic 10-event Hook runtime with exit-2 hard block, fail-closed timeout & durable tombstones.
 */
export class HookEngine {
  private readonly hooks: RegisteredHook[] = [];
  public readonly stop_hook_block_cap: number;
  private readonly postToolTombstones = new Set<string>();
  private readonly ownsStore: boolean;
  private readonly store: SqliteTombstoneRecordStore | null;
  public stop_blocks_count = 0;

  public constructor(
    options: {
      stopHookBlockCap?: number;
      sqlitePath?: string | null;
      backingStore?: SqliteTombstoneRecordStore | null;
    } = {},
  ) {
    this.stop_hook_block_cap = options.stopHookBlockCap ?? 3;
    this.ownsStore = !options.backingStore && Boolean(options.sqlitePath);
    this.store =
      options.backingStore ??
      (options.sqlitePath ? new SqliteTombstoneRecordStore(options.sqlitePath) : null);
  }

  public resetRunState(): void {
    this.stop_blocks_count = 0;
  }

  public close(): void {
    if (this.ownsStore && this.store !== null) {
      this.store.close();
    }
  }

  public [Symbol.dispose](): void {
    this.close();
  }

  public register(options: {
    hookId: string;
    event: HookEvent;
    handler: HookHandlerFn;
    timeoutSeconds?: number;
    onFailure?: "block" | "warn";
    role?: "guardrail" | "observer";
    once?: boolean;
    matcher?: string | null;
  }): void {
    const role = options.role ?? "guardrail";
    const effOnFailure = options.onFailure ?? (role === "observer" ? "warn" : "block");
    this.hooks.push({
      hook_id: options.hookId,
      event: options.event,
      handler: options.handler,
      timeout_seconds: options.timeoutSeconds ?? 5.0,
      on_failure: effOnFailure,
      role,
      once: options.once ?? false,
      matcher: options.matcher ?? null,
      fired: false,
    });
  }

  public registerHook(hook: RegisteredHook): void {
    this.hooks.push({ ...hook, fired: false });
  }

  public spawnForRun(): HookEngine {
    const clone = new HookEngine({
      stopHookBlockCap: this.stop_hook_block_cap,
      backingStore: this.store,
    });
    for (const tid of this.postToolTombstones) {
      clone.postToolTombstones.add(tid);
    }
    for (const h of this.hooks) {
      clone.hooks.push({
        hook_id: h.hook_id,
        event: h.event,
        handler: h.handler,
        timeout_seconds: h.timeout_seconds,
        on_failure: h.on_failure,
        role: h.role,
        once: h.once,
        matcher: h.matcher,
        fired: false,
      });
    }
    return clone;
  }

  /**
   * Load declarative hooks from a JSON file path or config object supporting BOTH:
   * - `type: "command"` (isolated subprocess receiving JSON payload on stdin; exit 0 stdout JSON / exit 2 stderr block)
   * - `type: "prompt"` (evaluated via pluggable `promptEvaluator` callback; fail-closed if omitted)
   */
  public loadFromJson(
    configOrPath: string | { hooks: readonly DeclarativeHookSpec[] },
    options: { promptEvaluator?: PromptHookEvaluatorFn | null; cwd?: string } = {},
  ): number {
    const raw =
      typeof configOrPath === "string"
        ? (JSON.parse(fs.readFileSync(configOrPath, "utf8")) as {
            hooks?: readonly DeclarativeHookSpec[];
          })
        : configOrPath;
    const specs = Array.isArray(raw.hooks) ? raw.hooks : [];
    let loaded = 0;
    for (let i = 0; i < specs.length; i += 1) {
      const spec = specs[i]!;
      if (!VALID_HOOK_EVENTS.has(String(spec.event))) {
        throw new Error(`Unsupported hook event '${String(spec.event)}'`);
      }
      const event = spec.event as HookEvent;
      const hookId = spec.id ?? `json_hook_${i + 1}`;
      const timeoutSeconds = spec.timeout_seconds ?? 5.0;
      const roleVal: "guardrail" | "observer" =
        spec.role === "observer" ? "observer" : "guardrail";
      const matcherVal =
        typeof spec.matcher === "string" && spec.matcher.trim() ? spec.matcher.trim() : null;

      if (spec.type === "command") {
        const argv =
          spec.argv && spec.argv.length > 0
            ? [...spec.argv]
            : Array.isArray(spec.command)
              ? spec.command.map(String)
              : typeof spec.command === "string" && spec.command.trim()
                ? spec.command.trim().split(/\s+/)
                : [];
        if (argv.length === 0) {
          throw new Error(`Command hook '${hookId}' missing non-empty argv`);
        }
        this.register({
          hookId,
          event,
          timeoutSeconds,
          onFailure: spec.on_failure ?? (roleVal === "observer" ? "warn" : "block"),
          role: roleVal,
          once: spec.once ?? false,
          matcher: matcherVal,
          handler: async (payload) => {
            const res = await runInIsolatedProcessGroup(argv, {
              cwd: options.cwd,
              timeoutSeconds,
              stdinData: JSON.stringify(payload),
            });
            if (res.timed_out) {
              throw new Error("HOOK_TIMEOUT");
            }
            if (res.exit_code === 2) {
              return createHookOutcome({
                exit_code: 2,
                stderr: res.stderr.trim() || "Command hook blocked execution (exit 2).",
              });
            }
            if (res.exit_code !== 0) {
              throw new HookBlockedError(
                hookId,
                `Command hook exited with code ${res.exit_code}: ${res.stderr.trim()}`,
              );
            }
            const stdout = res.stdout.trim();
            if (!stdout) return createHookOutcome({ exit_code: 0 });
            try {
              const parsed = JSON.parse(stdout) as Record<string, unknown>;
              return parseHookStdoutJson(parsed);
            } catch {
              return createHookOutcome({ exit_code: 0, additional_context: stdout });
            }
          },
        });
        loaded += 1;
      } else if (spec.type === "prompt") {
        const promptTpl = spec.prompt ?? "";
        const evaluator = options.promptEvaluator ?? null;
        this.register({
          hookId,
          event,
          timeoutSeconds,
          onFailure: spec.on_failure ?? (roleVal === "observer" ? "warn" : "block"),
          role: roleVal,
          once: spec.once ?? false,
          matcher: matcherVal,
          handler: async (payload) => {
            if (!evaluator) {
              return createHookOutcome({
                exit_code: 2,
                stderr: `Prompt hook '${hookId}' requires a promptEvaluator (fail-closed).`,
              });
            }
            const decision = await evaluator(promptTpl, payload);
            if (!decision.allow) {
              return createHookOutcome({
                exit_code: 2,
                stderr: decision.reason ?? `Prompt hook '${hookId}' denied action.`,
              });
            }
            return createHookOutcome({
              exit_code: 0,
              additional_context: decision.additional_context ?? "",
            });
          },
        });
        loaded += 1;
      } else {
        throw new Error(`Unsupported hook type '${String((spec as { type?: unknown }).type)}'`);
      }
    }
    return loaded;
  }

  public async dispatch(
    event: HookEvent,
    payload: Record<string, unknown>,
    options: { dedupCallId?: string | null } = {},
  ): Promise<HookOutcome[]> {
    const dedupCallId = options.dedupCallId ?? null;
    if (event === HookEvent.POST_TOOL_USE && dedupCallId) {
      if (this.postToolTombstones.has(dedupCallId)) {
        return [];
      }
      if (
        this.store !== null &&
        this.store.hasDedupMarker({ namespace: "post_tool_use", markerId: dedupCallId })
      ) {
        this.postToolTombstones.add(dedupCallId);
        return [];
      }
    }

    const outcomes: HookOutcome[] = [];
    for (const hook of this.hooks) {
      if (hook.event !== event) continue;
      if (!hookMatchesPayload(hook.matcher, payload)) continue;
      if (hook.once && hook.fired) continue;
      let outcome: HookOutcome;
      try {
        const raw = hook.handler({ ...payload });
        outcome =
          raw instanceof Promise
            ? await withTimeout(raw, hook.timeout_seconds)
            : raw;
      } catch (err) {
        if (hook.role === "observer") {
          continue;
        }
        if (err instanceof Error && err.message === "HOOK_TIMEOUT") {
          if (hook.on_failure === "block") {
            throw new HookBlockedError(
              hook.hook_id,
              `Hook timed out after ${hook.timeout_seconds}s (fail-closed).`,
            );
          }
          continue;
        }
        if (hook.on_failure === "warn") {
          continue;
        }
        throw err;
      }
      hook.fired = true;
      if (hook.role === "observer") {
        // Strict read-only observer invariant: NEVER block, defer, or mutate inputs!
        outcomes.push(
          createHookOutcome({
            exit_code: 0,
            additional_context: outcome.additional_context,
          }),
        );
        continue;
      }
      if (outcome.exit_code === 2) {
        if (event === HookEvent.STOP) {
          this.stop_blocks_count += 1;
        }
        throw new HookBlockedError(hook.hook_id, outcome.stderr);
      }
      outcomes.push(outcome);
    }

    if (event === HookEvent.POST_TOOL_USE && dedupCallId) {
      if (this.store !== null) {
        this.store.markDedupOnce({
          namespace: "post_tool_use",
          markerId: dedupCallId,
        });
      }
      this.postToolTombstones.add(dedupCallId);
    }
    return outcomes;
  }
}

export interface ApprovedPlanRecord {
  plan_text: string;
  plan_hash: string;
  revision: number;
  approved_by: string | null;
}

/**
 * 6-mode permission & PlanMode <-> ActMode state machine with physical write removal & plan_hash lock.
 */
export class PlanModeController {
  private _mode: PermissionMode;
  private allowPlanExitViaApproval = false;
  public readonly plan_model: string;
  public readonly act_model: string;
  public readonly in_isolated_sandbox: boolean;
  public readonly preserve_static_tool_prefix: boolean;
  public readonly unattended_readonly: boolean;
  public readonly blind_classifier: BlindToolApprovalClassifier;
  public current_plan: ApprovedPlanRecord | null = null;
  private revision = 0;
  public auto_consecutive_blocks = 0;
  public auto_total_blocks = 0;
  public readonly history: string[];

  public constructor(
    options: {
      mode?: PermissionMode;
      planModel?: string;
      actModel?: string;
      inIsolatedSandbox?: boolean;
      preserveStaticToolPrefix?: boolean;
      unattendedReadonly?: boolean;
      blindClassifier?: BlindToolApprovalClassifier | null;
    } = {},
  ) {
    const mode = options.mode ?? PermissionMode.DEFAULT;
    const inIsolatedSandbox = options.inIsolatedSandbox ?? false;
    this.in_isolated_sandbox = inIsolatedSandbox;
    this.preserve_static_tool_prefix = options.preserveStaticToolPrefix ?? true;
    this.unattended_readonly = options.unattendedReadonly ?? false;
    this.blind_classifier = options.blindClassifier ?? new BlindToolApprovalClassifier();
    this.plan_model = options.planModel ?? "plan-reasoner";
    this.act_model = options.actModel ?? "act-coder";
    if (mode === PermissionMode.BYPASS_PERMISSIONS && !inIsolatedSandbox) {
      throw new PolicyDeniedError(
        "bypassPermissions mode is ONLY permitted inside an L2/L3 isolated sandbox.",
        { ruleId: "BYPASS_OUTSIDE_SANDBOX_DENY" },
      );
    }
    this._mode = mode;
    this.history = [mode];
  }

  public forkForRun(): PlanModeController {
    const forked = new PlanModeController({
      mode: this._mode,
      planModel: this.plan_model,
      actModel: this.act_model,
      inIsolatedSandbox: this.in_isolated_sandbox,
      preserveStaticToolPrefix: this.preserve_static_tool_prefix,
      unattendedReadonly: this.unattended_readonly,
      blindClassifier: this.blind_classifier,
    });
    forked.current_plan = this.current_plan;
    forked.revision = this.revision;
    return forked;
  }

  public get mode(): PermissionMode {
    return this._mode;
  }

  public set mode(next: PermissionMode) {
    if (next === PermissionMode.BYPASS_PERMISSIONS && !this.in_isolated_sandbox) {
      throw new PolicyDeniedError(
        "bypassPermissions mode is ONLY permitted inside an L2/L3 isolated sandbox.",
        { ruleId: "BYPASS_OUTSIDE_SANDBOX_DENY" },
      );
    }
    if (
      this._mode === PermissionMode.PLAN &&
      next !== PermissionMode.PLAN &&
      (!this.allowPlanExitViaApproval ||
        this.current_plan === null ||
        this.current_plan.approved_by === null)
    ) {
      throw new PolicyDeniedError(
        "Cannot transition from PLAN mode to an ACT mode without an approved plan; use approvePlanAndEnterAct().",
        { ruleId: "PLAN_APPROVAL_REQUIRED" },
      );
    }
    this._mode = next;
  }

  public activeModel(): string {
    return this.mode === PermissionMode.PLAN ? this.plan_model : this.act_model;
  }

  /**
   * Dual-mode tool prefix control:
   * - Default (`preserve_static_tool_prefix=false`): physically strip ALL mutating/write tools in PlanMode.
   * - KV-Cache stability mode (`preserve_static_tool_prefix=true`): keep full static tool list intact
   *   so prompt prefix hashes remain 100% stable across PLAN <-> ACT transitions while GovernancePolicyEngine
   *   enforces PLAN_MODE_DENY at execution time.
   */
  public filterToolsForMode(
    tools: readonly ToolSpec[],
    options: { unattendedReadonly?: boolean } = {},
  ): readonly ToolSpec[] {
    const forcePhysicalRo =
      options.unattendedReadonly !== undefined
        ? options.unattendedReadonly
        : this.unattended_readonly;
    if (forcePhysicalRo || (this.mode === PermissionMode.PLAN && !this.preserve_static_tool_prefix)) {
      return tools.filter(
        (t) => t.permission_tier === PermissionTier.L0_READ && !t.mutates_workspace,
      );
    }
    return [...tools];
  }

  public allowedToolNamesForMode(tools: readonly ToolSpec[]): readonly string[] | null {
    if (this.mode === PermissionMode.PLAN && this.preserve_static_tool_prefix) {
      return tools
        .filter((t) => t.permission_tier === PermissionTier.L0_READ && !t.mutates_workspace)
        .map((t) => t.name);
    }
    return null;
  }

  public submitPlanDraft(planText: string): ApprovedPlanRecord {
    this.revision += 1;
    const rec: ApprovedPlanRecord = {
      plan_text: planText,
      plan_hash: sha256Hex(planText),
      revision: this.revision,
      approved_by: null,
    };
    this.current_plan = rec;
    return rec;
  }

  public approvePlanAndEnterAct(options: {
    expectedPlanHash: string;
    approverId: string;
    targetMode?: PermissionMode;
  }): ApprovedPlanRecord {
    if (this.current_plan === null) {
      throw new PolicyDeniedError("No plan draft submitted to approve.", {
        ruleId: "PLAN_MISSING",
      });
    }
    if (this.current_plan.plan_hash !== options.expectedPlanHash) {
      throw new PolicyDeniedError(
        "Plan text mutated since review (plan_hash mismatch); approval revoked.",
        { ruleId: "PLAN_HASH_MISMATCH" },
      );
    }
    const targetMode = options.targetMode ?? PermissionMode.ACCEPT_EDITS;
    if (targetMode === PermissionMode.BYPASS_PERMISSIONS && !this.in_isolated_sandbox) {
      throw new PolicyDeniedError("Cannot enter bypassPermissions outside an isolated sandbox.", {
        ruleId: "BYPASS_OUTSIDE_SANDBOX_DENY",
      });
    }
    this.current_plan.approved_by = options.approverId;
    this.allowPlanExitViaApproval = true;
    try {
      this.mode = targetMode;
    } finally {
      this.allowPlanExitViaApproval = false;
    }
    this.history.push(targetMode);
    return this.current_plan;
  }

  /**
   * AgendaTaskManager intent-hash check: any edit bumps revision and revokes prior approval!
   */
  public assertPlanUnchanged(currentPlanText: string): void {
    if (this.current_plan === null || this.current_plan.approved_by === null) {
      throw new PolicyDeniedError("No approved plan active.", { ruleId: "PLAN_UNAPPROVED" });
    }
    if (sha256Hex(currentPlanText) !== this.current_plan.plan_hash) {
      this.current_plan.approved_by = null;
      this.mode = PermissionMode.PLAN;
      throw new PolicyDeniedError(
        "Approved plan was modified on disk; approval revoked and mode reverted to PLAN.",
        { ruleId: "PLAN_TAMPERED_REVOKED" },
      );
    }
  }

  /**
   * Auto-mode circuit breaker: 3 consecutive or 20 total blocks revert safely to DEFAULT.
   */
  public recordAutoModeBlock(): boolean {
    this.auto_consecutive_blocks += 1;
    this.auto_total_blocks += 1;
    if (this.auto_consecutive_blocks >= 3 || this.auto_total_blocks >= 20) {
      this.mode = PermissionMode.DEFAULT;
      this.history.push("default(auto_breaker)");
      return true;
    }
    return false;
  }

  public recordAutoModeAllow(): void {
    this.auto_consecutive_blocks = 0;
  }

  public evaluateAutoModeAction(options: {
    userIntent: string;
    toolName: string;
    arguments: Record<string, unknown>;
    permissionTier: PermissionTier;
    mutatesWorkspace?: boolean;
    isEgress?: boolean;
  }): BlindApprovalDecision {
    const risk = classifyActionRisk({
      toolName: options.toolName,
      permissionTier: options.permissionTier,
      mutatesWorkspace: options.mutatesWorkspace ?? false,
      isEgress: options.isEgress ?? false,
    });
    const req = createBlindApprovalRequest({
      userIntent: options.userIntent,
      toolName: options.toolName,
      arguments: options.arguments,
      riskLevel: risk,
    });
    const verdict = this.blind_classifier.evaluate(req);
    if (verdict.approved) {
      this.recordAutoModeAllow();
      return verdict;
    }
    const tripped = this.recordAutoModeBlock();
    if (tripped && !verdict.tripped_to_default) {
      return Object.freeze({
        approved: false,
        reason: verdict.reason,
        risk_level: verdict.risk_level,
        tripped_to_default: true,
      });
    }
    return verdict;
  }
}
