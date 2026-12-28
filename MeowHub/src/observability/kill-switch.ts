/**
 * 3-Level Dynamic Hot Kill Switch (Per-Tool Shedding + Fallback Model + Human Handoff Queue) & Crash-Safe Effect Ledger.
 */

import crypto from "node:crypto";
import { KillSwitchLevel, type ToolEffectRecord, utcNowIso } from "../models.js";

const L0_READ_ONLY_TOOLS = new Set<string>([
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

export interface HumanHandoffTicket {
  readonly handoff_id: string;
  readonly session_id: string;
  readonly trace_id: string;
  readonly org_id: string;
  readonly reason: string;
  readonly conversation_summary: string;
  readonly readonly_tool_evidence: ReadonlyArray<Record<string, unknown>>;
  readonly created_at: string;
}

const VALID_KILL_SWITCH_LEVELS = new Set<string>(Object.values(KillSwitchLevel));

function assertValidKillSwitchLevel(level: unknown): KillSwitchLevel {
  if (typeof level !== "string" || !VALID_KILL_SWITCH_LEVELS.has(level)) {
    throw new Error(`INVALID_KILL_SWITCH_LEVEL:${String(level)}`);
  }
  return level as KillSwitchLevel;
}

export class HubKillSwitchState {
  public readonly level: KillSwitchLevel;
  public readonly reason: string;
  public readonly updated_by: string;
  public readonly shed_tools: Set<string>;
  public readonly shed_lanes: Set<string>;
  public readonly forced_fallback_model: string | null;
  public readonly escalate_to_human_queue: boolean;

  public constructor(input: {
    level?: KillSwitchLevel;
    reason?: string;
    updated_by?: string;
    shed_tools?: Iterable<string>;
    shed_lanes?: Iterable<string>;
    forced_fallback_model?: string | null;
    escalate_to_human_queue?: boolean;
  } = {}) {
    this.level =
      input.level !== undefined
        ? assertValidKillSwitchLevel(input.level)
        : KillSwitchLevel.NORMAL;
    this.reason = input.reason ?? "normal_operation";
    this.updated_by = input.updated_by ?? "system";
    this.shed_tools = new Set([...(input.shed_tools ?? [])].map((t) => t.trim()).filter(Boolean));
    this.shed_lanes = new Set([...(input.shed_lanes ?? [])].map((l) => l.trim()).filter(Boolean));
    this.forced_fallback_model = input.forced_fallback_model?.trim() || null;
    this.escalate_to_human_queue = Boolean(input.escalate_to_human_queue);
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
    return (
      this.level === KillSwitchLevel.NORMAL ||
      this.level === KillSwitchLevel.DEGRADED_READ_ONLY ||
      this.level === KillSwitchLevel.SHED_WRITES_AND_NEW_SANDBOX
    );
  }

  public isLaneAllowed(laneName: string): boolean {
    if (!this.allowAnyExecution()) return false;
    const norm = laneName.trim().toLowerCase();
    for (const l of this.shed_lanes) {
      if (l.toLowerCase() === norm) return false;
    }
    return true;
  }

  public isToolAllowed(toolName: string, isReadonlyL0?: boolean): boolean {
    if (!this.allowAnyExecution()) return false;
    const norm = toolName.trim().toLowerCase();
    const shedLower = new Set([...this.shed_tools].map((t) => t.toLowerCase()));
    const isL0 = isReadonlyL0 ?? L0_READ_ONLY_TOOLS.has(norm);
    if (isL0) return !shedLower.has(norm);
    if (this.level !== KillSwitchLevel.NORMAL) {
      return false;
    }
    return !shedLower.has(norm);
  }
}

export class HubKillSwitchController {
  private _state: HubKillSwitchState = new HubKillSwitchState();
  private readonly _handoffQueue: HumanHandoffTicket[] = [];

  public setLevel(
    level: KillSwitchLevel,
    reason: string,
    updatedBy = "ops",
    options: {
      shed_tools?: Iterable<string>;
      shed_lanes?: Iterable<string>;
      forced_fallback_model?: string | null;
      escalate_to_human_queue?: boolean;
    } = {},
  ): HubKillSwitchState {
    const validated = assertValidKillSwitchLevel(level);
    this._state = new HubKillSwitchState({
      level: validated,
      reason,
      updated_by: updatedBy,
      shed_tools: options.shed_tools,
      shed_lanes: options.shed_lanes,
      forced_fallback_model: options.forced_fallback_model,
      escalate_to_human_queue: options.escalate_to_human_queue,
    });
    return this._state;
  }

  public applyHotConfig(config: Record<string, unknown>): HubKillSwitchState {
    const rawLv =
      Object.hasOwn(config, "level") && config["level"] !== undefined
        ? String(config["level"]).trim().toLowerCase()
        : this._state.level;
    const validatedLv = assertValidKillSwitchLevel(rawLv);
    const reason =
      Object.hasOwn(config, "reason") && config["reason"] !== undefined
        ? String(config["reason"])
        : "hot_config_push";
    const updatedBy =
      Object.hasOwn(config, "updated_by") && config["updated_by"] !== undefined
        ? String(config["updated_by"])
        : "config_center";
    const shed = Object.hasOwn(config, "shed_tools") && Array.isArray(config["shed_tools"])
      ? (config["shed_tools"] as unknown[]).map(String)
      : [...this._state.shed_tools];
    const shedLanes = Object.hasOwn(config, "shed_lanes") && Array.isArray(config["shed_lanes"])
      ? (config["shed_lanes"] as unknown[]).map(String)
      : [...this._state.shed_lanes];
    const fallback = Object.hasOwn(config, "forced_fallback_model")
      ? typeof config["forced_fallback_model"] === "string" &&
        config["forced_fallback_model"].trim()
        ? config["forced_fallback_model"].trim()
        : null
      : this._state.forced_fallback_model;
    const escalate = Object.hasOwn(config, "escalate_to_human_queue")
      ? Boolean(config["escalate_to_human_queue"])
      : this._state.escalate_to_human_queue;
    return this.setLevel(validatedLv, reason, updatedBy, {
      shed_tools: shed,
      shed_lanes: shedLanes,
      forced_fallback_model: fallback,
      escalate_to_human_queue: escalate,
    });
  }

  public enqueueHumanHandoff(input: {
    session_id: string;
    trace_id: string;
    org_id: string;
    reason: string;
    conversation_summary: string;
    readonly_tool_evidence?: ReadonlyArray<Record<string, unknown>>;
  }): HumanHandoffTicket {
    const ticket: HumanHandoffTicket = Object.freeze({
      handoff_id: `ho_${crypto.randomBytes(5).toString("hex")}`,
      session_id: input.session_id,
      trace_id: input.trace_id,
      org_id: input.org_id,
      reason: input.reason,
      conversation_summary: input.conversation_summary,
      readonly_tool_evidence: [...(input.readonly_tool_evidence ?? [])],
      created_at: utcNowIso(),
    });
    this._handoffQueue.push(ticket);
    return ticket;
  }

  public listHumanHandoffQueue(): HumanHandoffTicket[] {
    return [...this._handoffQueue];
  }

  public get state(): HubKillSwitchState {
    return this._state;
  }
}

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
