/**
 * Stage 3: Explicit 5-State Micro-FSM, 3-Way Error Triage, Tool Fallback Chain & Skip-and-Report Batch.
 *
 * Layer 0 zero-dependency primitives shared across MeowHarness, MeowFlow, MeowGate, and MeowVoice.
 */

import { isCircuitBreakerFault } from "./tool-registry.js";

export enum TurnPhase {
  PLANNING = "PLANNING",
  ACTING = "ACTING",
  WAITING_APPROVAL = "WAITING_APPROVAL",
  DONE = "DONE",
  FAILED = "FAILED",
}

const ALLOWED_TRANSITIONS: Readonly<Record<TurnPhase, ReadonlySet<TurnPhase>>> = {
  [TurnPhase.PLANNING]: new Set([
    TurnPhase.ACTING,
    TurnPhase.WAITING_APPROVAL,
    TurnPhase.DONE,
    TurnPhase.FAILED,
  ]),
  [TurnPhase.ACTING]: new Set([
    TurnPhase.PLANNING,
    TurnPhase.WAITING_APPROVAL,
    TurnPhase.DONE,
    TurnPhase.FAILED,
  ]),
  [TurnPhase.WAITING_APPROVAL]: new Set([
    TurnPhase.ACTING,
    TurnPhase.PLANNING,
    TurnPhase.DONE,
    TurnPhase.FAILED,
  ]),
  [TurnPhase.DONE]: new Set(),
  [TurnPhase.FAILED]: new Set(),
};

export class InvalidTurnTransitionError extends Error {
  public readonly error_code: string;

  public constructor(message: string, code = "INVALID_TURN_TRANSITION") {
    super(message);
    this.name = "InvalidTurnTransitionError";
    this.error_code = code;
  }
}

export interface TurnTransitionRecord {
  readonly from_phase: TurnPhase;
  readonly to_phase: TurnPhase;
  readonly reason: string;
  readonly revision: number;
  readonly approval_granted: boolean;
}

export class AgentTurnStateMachine {
  private _phase: TurnPhase;
  private _planModeLocked: boolean;
  private _revision: number;
  private readonly _transitions: TurnTransitionRecord[] = [];
  private readonly _phasesVisited: TurnPhase[];

  public constructor(
    options: {
      initialPhase?: TurnPhase;
      planModeLocked?: boolean;
      initialRevision?: number;
    } = {},
  ) {
    const initRev = options.initialRevision ?? 1;
    if (initRev < 1) throw new Error("initialRevision must be >= 1");
    this._phase = options.initialPhase ?? TurnPhase.PLANNING;
    this._planModeLocked = options.planModeLocked ?? false;
    this._revision = initRev;
    this._phasesVisited = [this._phase];
  }

  public get phase(): TurnPhase {
    return this._phase;
  }

  public get revision(): number {
    return this._revision;
  }

  public get plan_mode_locked(): boolean {
    return this._planModeLocked;
  }

  public get is_terminal(): boolean {
    return this._phase === TurnPhase.DONE || this._phase === TurnPhase.FAILED;
  }

  public get transitions(): readonly TurnTransitionRecord[] {
    return [...this._transitions];
  }

  public get phase_history(): readonly string[] {
    return this._phasesVisited.map((p) => String(p));
  }

  public setPlanModeLocked(locked: boolean): void {
    this._planModeLocked = locked;
  }

  public bumpRevision(): number {
    this._revision += 1;
    return this._revision;
  }

  public isStale(observedRevision: number): boolean {
    return observedRevision < this._revision;
  }

  public transition(
    target: TurnPhase,
    options: {
      reason?: string;
      approvalGranted?: boolean;
      isWriteAction?: boolean;
    } = {},
  ): TurnTransitionRecord {
    const reason = options.reason ?? "";
    const approvalGranted = options.approvalGranted ?? false;
    const isWriteAction = options.isWriteAction ?? false;

    if (this._phase === target && !this.is_terminal) {
      if (target === TurnPhase.ACTING && isWriteAction && this._planModeLocked) {
        throw new InvalidTurnTransitionError(
          "Plan Mode forbids write execution in ACTING phase.",
          "PLAN_MODE_FORBIDS_WRITE_ACTING",
        );
      }
      const rec: TurnTransitionRecord = Object.freeze({
        from_phase: this._phase,
        to_phase: target,
        reason: reason || "self_step",
        revision: this._revision,
        approval_granted: approvalGranted,
      });
      this._transitions.push(rec);
      return rec;
    }

    const allowed = ALLOWED_TRANSITIONS[this._phase];
    if (!allowed.has(target)) {
      throw new InvalidTurnTransitionError(
        `Illegal micro-FSM transition ${this._phase} -> ${target} (${reason}).`,
        this.is_terminal ? "TERMINAL_PHASE_LOCKED" : "INVALID_TURN_TRANSITION",
      );
    }
    if (
      this._phase === TurnPhase.WAITING_APPROVAL &&
      target === TurnPhase.ACTING &&
      !approvalGranted
    ) {
      throw new InvalidTurnTransitionError(
        "Cannot transition WAITING_APPROVAL -> ACTING without explicit approvalGranted=true.",
        "APPROVAL_REQUIRED_BEFORE_ACTING",
      );
    }
    if (target === TurnPhase.ACTING && isWriteAction && this._planModeLocked) {
      throw new InvalidTurnTransitionError(
        "Plan Mode physically forbids transitioning into write ACTING phase.",
        "PLAN_MODE_FORBIDS_WRITE_ACTING",
      );
    }

    const rec: TurnTransitionRecord = Object.freeze({
      from_phase: this._phase,
      to_phase: target,
      reason,
      revision: this._revision,
      approval_granted: approvalGranted,
    });
    this._phase = target;
    this._transitions.push(rec);
    this._phasesVisited.push(target);
    return rec;
  }
}

export enum ErrorTriageKind {
  TRANSIENT_INFRA = "transient_infra",
  TOOL_PARAM_RETRYABLE = "tool_param_retryable",
  TERMINAL_BUSINESS_NO_RETRY = "terminal_business_no_retry",
  FATAL_ABORT = "fatal_abort",
}

export const TERMINAL_BUSINESS_ERROR_CODES: ReadonlySet<string> = new Set([
  "TERMINAL_BUSINESS",
  "INSUFFICIENT_BALANCE",
  "OUT_OF_STOCK",
  "ORDER_CANCELLED",
  "ALREADY_CANCELLED",
  "ACCOUNT_FROZEN",
  "DUPLICATE_FINALIZED",
  "RESOURCE_DELETED",
  "FILE_TOO_LARGE",
  "FULL_OVERWRITE_TOO_LARGE",
  "ERR_FORGOTTEN",
  "MEMORY_SECRET_FORBIDDEN",
  "MEMORY_IDOR",
]);

export const FATAL_ABORT_ERROR_CODES: ReadonlySet<string> = new Set([
  "BUDGET_EXCEEDED",
  "BUDGET_RUN_EXCEEDED",
  "BUDGET_SESSION_EXCEEDED",
  "BUDGET_DAY_EXCEEDED",
  "BUDGET_MONTH_EXCEEDED",
  "BUDGET_TOTAL_EXCEEDED",
  "MAX_STEPS",
  "MAX_STEPS_EXCEEDED",
  "MAX_TOKENS",
  "MAX_TOKENS_EXCEEDED",
  "MAX_WALL",
  "MAX_WALL_SECONDS_EXCEEDED",
  "MAX_COST_USD_EXCEEDED",
  "UNPRICED_MODEL",
  "POLICY_DENY",
  "POLICY_DENIED",
  "PERMISSION_DENIED",
  "UNAUTHORIZED",
  "AUTHENTICATION_ERROR",
  "APPROVAL_REJECTED",
  "APPROVAL_REQUIRED",
  "APPROVAL_INDETERMINATE",
  "KILL_SWITCH",
  "LOOP_DETECTED",
  "FATAL_SECURITY",
  "WORKFLOW_BLOCKED",
  "RECEIPT_INVALID",
]);

export function classifyErrorTriage(options: {
  errorCode?: string | null;
  statusCode?: number | null;
  errorClass?: string | null;
  retryable?: boolean | null;
}): ErrorTriageKind {
  const normClass = (options.errorClass ?? "").trim().toLowerCase();
  const normCode = (options.errorCode ?? "").trim().toUpperCase();
  const statusCode = options.statusCode ?? null;

  if (
    statusCode === 401 ||
    statusCode === 403 ||
    normClass === "fatal_security" ||
    FATAL_ABORT_ERROR_CODES.has(normCode) ||
    normCode.startsWith("BUDGET_") ||
    normCode.startsWith("KILL_SWITCH")
  ) {
    return ErrorTriageKind.FATAL_ABORT;
  }

  if (
    normClass === "transient_infra" ||
    statusCode === 408 ||
    statusCode === 429 ||
    (statusCode !== null && statusCode >= 500) ||
    normCode === "CIRCUIT_OPEN" ||
    isCircuitBreakerFault(normCode, { isError: true })
  ) {
    return ErrorTriageKind.TRANSIENT_INFRA;
  }

  if (
    normClass === "terminal_business" ||
    TERMINAL_BUSINESS_ERROR_CODES.has(normCode) ||
    options.retryable === false
  ) {
    return ErrorTriageKind.TERMINAL_BUSINESS_NO_RETRY;
  }

  return ErrorTriageKind.TOOL_PARAM_RETRYABLE;
}

export interface FallbackAttemptRecord {
  readonly tool_name: string;
  readonly ok: boolean;
  readonly error_code: string | null;
  readonly fallback_triggered: boolean;
  readonly reason: string;
}

export interface ToolFallbackResult<OutT> {
  readonly tool_name: string;
  readonly used_fallback: boolean;
  readonly attempts: readonly FallbackAttemptRecord[];
  readonly result: OutT;
}

export class ToolFallbackChain {
  private readonly chains = new Map<string, readonly string[]>();

  public constructor(chains?: Record<string, readonly string[]> | null) {
    for (const [primary, backups] of Object.entries(chains ?? {})) {
      const deduped: string[] = [];
      for (const b of backups) {
        if (b && b !== primary && !deduped.includes(b)) {
          deduped.push(b);
        }
      }
      if (deduped.length > 0) {
        this.chains.set(primary, Object.freeze(deduped));
      }
    }
  }

  public candidatesFor(primaryTool: string): readonly string[] {
    return [primaryTool, ...(this.chains.get(primaryTool) ?? [])];
  }

  public hasFallback(primaryTool: string): boolean {
    return this.chains.has(primaryTool);
  }

  private static shouldFallbackOnException(exc: unknown): readonly [boolean, string] {
    const rec = exc as Record<string, unknown> | null;
    const errName = exc instanceof Error ? exc.name : "Error";
    const errCode = typeof rec?.["error_code"] === "string" ? rec["error_code"].toUpperCase() : "";
    const errClass = typeof rec?.["error_class"] === "string" ? rec["error_class"].toLowerCase() : "";
    const statusCode = typeof rec?.["status_code"] === "number" ? rec["status_code"] : null;
    const retryable = typeof rec?.["retryable"] === "boolean" ? rec["retryable"] : null;
    if (errName === "TimeoutError" || errName === "CircuitOpenError") {
      return [true, errCode || (errName === "CircuitOpenError" ? "CIRCUIT_OPEN" : "TOOL_TIMEOUT")];
    }
    const triage = classifyErrorTriage({
      errorCode: errCode || null,
      statusCode,
      errorClass: errClass || null,
      retryable,
    });
    if (triage === ErrorTriageKind.TRANSIENT_INFRA) {
      return [true, errCode || errName.toUpperCase()];
    }
    return [false, errCode || errName.toUpperCase()];
  }

  private static shouldFallbackOnErrorCode(
    errorCode: string | null | undefined,
    retryable?: boolean | null,
  ): boolean {
    if (!errorCode) return false;
    return (
      classifyErrorTriage({ errorCode, retryable: retryable ?? null }) ===
      ErrorTriageKind.TRANSIENT_INFRA
    );
  }

  public async execute<OutT>(
    primaryTool: string,
    invokeFn: (toolName: string) => Promise<OutT>,
    options: {
      isResultOk: (res: OutT) => boolean;
      getErrorCode: (res: OutT) => string | null | undefined;
      getRetryable?: (res: OutT) => boolean | null | undefined;
    },
  ): Promise<ToolFallbackResult<OutT>> {
    const candidates = this.candidatesFor(primaryTool);
    const attempts: FallbackAttemptRecord[] = [];
    let lastExc: unknown = null;
    let lastResult: { value: OutT } | null = null;

    for (let idx = 0; idx < candidates.length; idx += 1) {
      const toolName = candidates[idx]!;
      const hasNext = idx < candidates.length - 1;
      let res: OutT;
      try {
        res = await invokeFn(toolName);
      } catch (err) {
        const [canFb, code] = ToolFallbackChain.shouldFallbackOnException(err);
        attempts.push({
          tool_name: toolName,
          ok: false,
          error_code: code,
          fallback_triggered: canFb && hasNext,
          reason: err instanceof Error ? err.message : String(err),
        });
        if (canFb && hasNext) {
          lastExc = err;
          continue;
        }
        throw err;
      }

      if (options.isResultOk(res)) {
        attempts.push({
          tool_name: toolName,
          ok: true,
          error_code: null,
          fallback_triggered: false,
          reason: "",
        });
        return {
          tool_name: toolName,
          used_fallback: idx > 0,
          attempts: Object.freeze(attempts),
          result: res,
        };
      }

      const errCode = options.getErrorCode(res) ?? null;
      const retryFlag = options.getRetryable ? options.getRetryable(res) : null;
      const canFb = ToolFallbackChain.shouldFallbackOnErrorCode(errCode, retryFlag);
      attempts.push({
        tool_name: toolName,
        ok: false,
        error_code: errCode,
        fallback_triggered: canFb && hasNext,
        reason: `tool_returned_${errCode ?? "error"}`,
      });
      lastResult = { value: res };
      if (canFb && hasNext) {
        continue;
      }
      return {
        tool_name: toolName,
        used_fallback: idx > 0,
        attempts: Object.freeze(attempts),
        result: res,
      };
    }

    if (lastResult !== null) {
      return {
        tool_name: candidates[candidates.length - 1]!,
        used_fallback: candidates.length > 1,
        attempts: Object.freeze(attempts),
        result: lastResult.value,
      };
    }
    throw lastExc;
  }
}

export interface BatchSkipItemResult<OutT = unknown> {
  readonly index: number;
  readonly item_id: string;
  readonly ok: boolean;
  readonly value: OutT | null;
  readonly error_code: string | null;
  readonly error_message: string;
  readonly triage: ErrorTriageKind | null;
  readonly attempts: number;
}

export interface BatchSkipReport<OutT = unknown> {
  readonly total: number;
  readonly succeeded: number;
  readonly skipped_failed: number;
  readonly aborted_on_fatal: boolean;
  readonly fatal_error: string | null;
  readonly results: readonly BatchSkipItemResult<OutT>[];
  readonly skipped_failures: readonly BatchSkipItemResult<OutT>[];
}

export async function runBatchSkipAndReport<ItemT, OutT>(
  items: readonly ItemT[],
  workerFn: (item: ItemT) => Promise<OutT>,
  options: {
    itemIdFn?: (index: number, item: ItemT) => string;
    maxConcurrency?: number;
    maxTransientRetries?: number;
    abortOnFatal?: boolean;
  } = {},
): Promise<BatchSkipReport<OutT>> {
  const maxConcurrency = Math.max(1, options.maxConcurrency ?? 8);
  const maxTransientRetries = Math.max(0, options.maxTransientRetries ?? 1);
  const abortOnFatal = options.abortOnFatal ?? true;
  const ordered: Array<BatchSkipItemResult<OutT> | undefined> = Array.from(
    { length: items.length },
    () => undefined,
  );
  let abortedOnFatal = false;
  let fatalError: string | null = null;
  let nextIdx = 0;

  const runWorker = async (): Promise<void> => {
    for (;;) {
      const idx = nextIdx;
      nextIdx += 1;
      if (idx >= items.length) return;
      const item = items[idx]!;
      const itemId = options.itemIdFn ? options.itemIdFn(idx, item) : `item_${idx}`;
      if (abortedOnFatal) {
        ordered[idx] = {
          index: idx,
          item_id: itemId,
          ok: false,
          value: null,
          error_code: "BATCH_ABORTED_ON_FATAL",
          error_message: "Skipped because an earlier fatal error aborted remaining batch items.",
          triage: ErrorTriageKind.FATAL_ABORT,
          attempts: 0,
        };
        continue;
      }

      let attempts = 0;
      for (;;) {
        if (abortedOnFatal) {
          ordered[idx] = {
            index: idx,
            item_id: itemId,
            ok: false,
            value: null,
            error_code: "BATCH_ABORTED_ON_FATAL",
            error_message: "Skipped after fatal abort.",
            triage: ErrorTriageKind.FATAL_ABORT,
            attempts,
          };
          break;
        }
        attempts += 1;
        try {
          const val = await workerFn(item);
          ordered[idx] = {
            index: idx,
            item_id: itemId,
            ok: true,
            value: val,
            error_code: null,
            error_message: "",
            triage: null,
            attempts,
          };
          break;
        } catch (err) {
          const rec = err as Record<string, unknown> | null;
          const errCode = typeof rec?.["error_code"] === "string" ? rec["error_code"] : null;
          const errClass = typeof rec?.["error_class"] === "string" ? rec["error_class"] : null;
          const statusCode = typeof rec?.["status_code"] === "number" ? rec["status_code"] : null;
          const retryable = typeof rec?.["retryable"] === "boolean" ? rec["retryable"] : null;
          const triage = classifyErrorTriage({
            errorCode: errCode,
            statusCode,
            errorClass: errClass,
            retryable,
          });
          if (triage === ErrorTriageKind.TRANSIENT_INFRA && attempts <= maxTransientRetries) {
            continue;
          }
          const msg = err instanceof Error ? err.message : String(err);
          const codeOut = errCode ?? (err instanceof Error ? err.name.toUpperCase() : "ERROR");
          if (triage === ErrorTriageKind.FATAL_ABORT && abortOnFatal) {
            abortedOnFatal = true;
            if (fatalError === null) {
              fatalError = `${codeOut}: ${msg}`;
            }
          }
          ordered[idx] = {
            index: idx,
            item_id: itemId,
            ok: false,
            value: null,
            error_code: codeOut,
            error_message: msg,
            triage,
            attempts,
          };
          break;
        }
      }
    }
  };

  const workerCount = Math.min(maxConcurrency, Math.max(1, items.length));
  await Promise.all(Array.from({ length: workerCount }, () => runWorker()));
  const finalResults = ordered.filter((r): r is BatchSkipItemResult<OutT> => r !== undefined);
  const skipped = finalResults.filter((r) => !r.ok);
  return {
    total: items.length,
    succeeded: finalResults.length - skipped.length,
    skipped_failed: skipped.length,
    aborted_on_fatal: abortedOnFatal,
    fatal_error: fatalError,
    results: Object.freeze(finalResults),
    skipped_failures: Object.freeze(skipped),
  };
}
