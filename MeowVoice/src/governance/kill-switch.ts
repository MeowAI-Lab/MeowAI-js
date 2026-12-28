/**
 * 3-Level Ops Kill Switch (Ch20 §20.2) + compatibility re-export of `VoiceSlaGovernor`.
 */

import { KillSwitchLevel } from "../models.js";

export { type MessageEffort, VoiceSlaGovernor } from "./sla.js";

const VALID_KILL_SWITCH_LEVELS: ReadonlySet<string> = new Set(Object.values(KillSwitchLevel));

export class KillSwitchState {
  public readonly level: KillSwitchLevel;
  public readonly reason: string;
  public readonly updated_by: string;
  public readonly shed_tools: ReadonlySet<string>;
  public readonly shed_lanes: ReadonlySet<string>;

  public constructor(input: {
    level?: KillSwitchLevel;
    reason?: string;
    updated_by?: string;
    shed_tools?: Iterable<string> | null;
    shed_lanes?: Iterable<string> | null;
  } = {}) {
    const level = input.level ?? KillSwitchLevel.NORMAL;
    if (!VALID_KILL_SWITCH_LEVELS.has(level)) {
      throw new Error(`Invalid KillSwitchLevel: ${String(level)}`);
    }
    this.level = level;
    this.reason = input.reason ?? "normal_operation";
    this.updated_by = input.updated_by ?? "system";
    this.shed_tools = new Set(
      Array.from(input.shed_tools ?? [])
        .map((t) => String(t).trim())
        .filter((t) => t.length > 0),
    );
    this.shed_lanes = new Set(
      Array.from(input.shed_lanes ?? [])
        .map((l) => String(l).trim().toLowerCase())
        .filter((l) => l.length > 0),
    );
  }

  public allowVideoOrAvatar(): boolean {
    return this.level === KillSwitchLevel.NORMAL && !this.shed_lanes.has("video") && !this.shed_lanes.has("avatar");
  }

  public allowOutboundOrL2Writes(): boolean {
    if (this.shed_lanes.has("outbound") || this.shed_lanes.has("l2_writes")) {
      return false;
    }
    return (
      this.level === KillSwitchLevel.NORMAL ||
      this.level === KillSwitchLevel.DEGRADED_AUDIO_ONLY
    );
  }

  public allowInboundAiVoice(): boolean {
    if (this.shed_lanes.has("inbound_voice")) {
      return false;
    }
    return (
      this.level === KillSwitchLevel.NORMAL ||
      this.level === KillSwitchLevel.DEGRADED_AUDIO_ONLY ||
      this.level === KillSwitchLevel.READ_ONLY_INBOUND
    );
  }

  public isToolShed(toolName: string): boolean {
    return this.shed_tools.has("*") || this.shed_tools.has(toolName.trim());
  }

  public isLaneShed(lane: string): boolean {
    return this.shed_lanes.has("*") || this.shed_lanes.has(lane.trim().toLowerCase());
  }
}

/**
 * Manages 3-level runtime capability shedding synchronized with MeowConsole Ops Panel.
 */
export class OpsKillSwitchController {
  private _state: KillSwitchState = new KillSwitchState();

  public setLevel(
    level: KillSwitchLevel,
    reason: string,
    updatedBy = "ops",
    options: {
      shedTools?: readonly string[] | null;
      shedLanes?: readonly string[] | null;
    } = {},
  ): KillSwitchState {
    if (!VALID_KILL_SWITCH_LEVELS.has(level)) {
      throw new Error(`Invalid KillSwitchLevel: ${String(level)}`);
    }
    const nextShedTools =
      options.shedTools !== undefined && options.shedTools !== null
        ? options.shedTools
        : level === KillSwitchLevel.NORMAL
          ? []
          : this._state.shed_tools;
    const nextShedLanes =
      options.shedLanes !== undefined && options.shedLanes !== null
        ? options.shedLanes
        : level === KillSwitchLevel.NORMAL
          ? []
          : this._state.shed_lanes;
    this._state = new KillSwitchState({
      level,
      reason,
      updated_by: updatedBy,
      shed_tools: nextShedTools,
      shed_lanes: nextShedLanes,
    });
    return this._state;
  }

  public get state(): KillSwitchState {
    return this._state;
  }
}
