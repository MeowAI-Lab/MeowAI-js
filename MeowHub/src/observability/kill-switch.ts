/**
 * 3-Level Ops Kill Switch & Pydantic AI Crash-Safe Side-Effect Ledger (`ToolEffectRecord`).
 */

import { KillSwitchLevel, type ToolEffectRecord, utcNowIso } from "../models.js";

export class HubKillSwitchState {
  public readonly level: KillSwitchLevel;
  public readonly reason: string;
  public readonly updated_by: string;

  public constructor(input: {
    level?: KillSwitchLevel;
    reason?: string;
    updated_by?: string;
  } = {}) {
    this.level = input.level ?? KillSwitchLevel.NORMAL;
    this.reason = input.reason ?? "normal_operation";
    this.updated_by = input.updated_by ?? "system";
  }

  public allowHighRiskWrites(): boolean {
    return this.level === KillSwitchLevel.NORMAL;
  }

  public allowNewSandboxes(): boolean {
    return (
      this.level === KillSwitchLevel.NORMAL ||
      this.level === KillSwitchLevel.DEGRADED_READ_ONLY
    );
  }

  public allowAnyExecution(): boolean {
    return this.level !== KillSwitchLevel.GLOBAL_KILL;
  }
}

export class HubKillSwitchController {
  private _state: HubKillSwitchState = new HubKillSwitchState();

  public setLevel(
    level: KillSwitchLevel,
    reason: string,
    updatedBy = "ops",
  ): HubKillSwitchState {
    this._state = new HubKillSwitchState({ level, reason, updated_by: updatedBy });
    return this._state;
  }

  public get state(): HubKillSwitchState {
    return this._state;
  }
}

/**
 * Tracks external side-effects so interrupted `started` calls become `unknown_after_crash`.
 */
export class CrashSafeToolEffectLedger {
  private readonly _records = new Map<string, ToolEffectRecord>();

  public recordStarted(input: {
    tool_call_id: string;
    session_id: string;
    tool_name: string;
    idempotency_key: string;
  }): ToolEffectRecord {
    const rec: ToolEffectRecord = {
      tool_call_id: input.tool_call_id,
      session_id: input.session_id,
      tool_name: input.tool_name,
      idempotency_key: input.idempotency_key,
      state: "started",
      recorded_at: utcNowIso(),
    };
    this._records.set(input.tool_call_id, rec);
    return rec;
  }

  public recordCompleted(toolCallId: string): void {
    const rec = this._records.get(toolCallId);
    if (rec) rec.state = "completed";
  }

  public recordFailed(toolCallId: string): void {
    const rec = this._records.get(toolCallId);
    if (rec) rec.state = "failed";
  }

  /** Flag every in-flight `started` side-effect as `unknown_after_crash` to gate replay. */
  public reconcileAfterCrash(sessionId: string): ToolEffectRecord[] {
    const unresolved: ToolEffectRecord[] = [];
    for (const rec of this._records.values()) {
      if (rec.session_id === sessionId && rec.state === "started") {
        rec.state = "unknown_after_crash";
        unresolved.push(rec);
      }
    }
    return unresolved;
  }

  public listUnresolved(sessionId: string): ToolEffectRecord[] {
    return Array.from(this._records.values()).filter(
      (r) =>
        r.session_id === sessionId &&
        (r.state === "started" || r.state === "unknown_after_crash"),
    );
  }
}
