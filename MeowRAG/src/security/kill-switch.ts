/**
 * 3-Tier Zero-Deploy Dynamic Stop-Loss Control Plane (Ch 20 Runbook).
 */

import { StandardKillSwitchLevel } from "@meowai/core";

import { KillSwitchActiveError, ToolSheddedError } from "../domain/errors.js";

export class RuntimeControlPlane {
  public kill_switch_level: StandardKillSwitchLevel = StandardKillSwitchLevel.NORMAL;
  public kill_switch_reason = "";
  public readonly shedded_tools = new Set<string>();
  private readonly laneShedTools = new Set<string>();
  public forced_fallback_model: string | null = null;
  public force_human_escalation = false;

  public get kill_switch_active(): boolean {
    return this.kill_switch_level === StandardKillSwitchLevel.GLOBAL_KILL;
  }

  public set kill_switch_active(active: boolean) {
    if (active) {
      this.kill_switch_level = StandardKillSwitchLevel.GLOBAL_KILL;
    } else if (this.kill_switch_level === StandardKillSwitchLevel.GLOBAL_KILL) {
      this.setKillSwitchLevel(StandardKillSwitchLevel.NORMAL, "");
    }
  }

  public get is_read_only(): boolean {
    return (
      this.kill_switch_level === StandardKillSwitchLevel.DEGRADED_READ_ONLY ||
      this.kill_switch_level === StandardKillSwitchLevel.TOOL_SHEDDING
    );
  }

  public setKillSwitchLevel(
    level: StandardKillSwitchLevel,
    reason = "",
    options: { shedLanes?: readonly string[] | null } = {},
  ): void {
    this.kill_switch_level = level;
    this.kill_switch_reason =
      level === StandardKillSwitchLevel.NORMAL ? "" : reason || level;
    if (level === StandardKillSwitchLevel.NORMAL) {
      for (const tool of this.laneShedTools) {
        this.shedded_tools.delete(tool);
      }
      this.laneShedTools.clear();
    } else if (level === StandardKillSwitchLevel.TOOL_SHEDDING && options.shedLanes) {
      for (const tool of this.laneShedTools) {
        this.shedded_tools.delete(tool);
      }
      this.laneShedTools.clear();
      for (const rawLane of options.shedLanes) {
        const lane = rawLane.trim();
        if (lane) {
          this.shedTool(lane);
          this.laneShedTools.add(lane);
        }
      }
    }
  }

  public activateKillSwitch(reason: string): void {
    this.setKillSwitchLevel(StandardKillSwitchLevel.GLOBAL_KILL, reason);
  }

  public deactivateKillSwitch(): void {
    this.setKillSwitchLevel(StandardKillSwitchLevel.NORMAL, "");
  }

  public shedTool(toolName: string): void {
    this.shedded_tools.add(toolName);
  }

  public restoreTool(toolName: string): void {
    this.shedded_tools.delete(toolName);
  }

  public assertServiceAvailable(): void {
    if (this.kill_switch_level === StandardKillSwitchLevel.GLOBAL_KILL) {
      throw new KillSwitchActiveError(
        `Global kill switch active: ${this.kill_switch_reason || "maintenance"}`,
      );
    }
  }

  public assertWriteAllowed(): void {
    this.assertServiceAvailable();
    if (this.kill_switch_level !== StandardKillSwitchLevel.NORMAL) {
      throw new KillSwitchActiveError(
        `Write operations blocked (${this.kill_switch_level}): ${this.kill_switch_reason || "read_only_mode"}`,
      );
    }
  }

  public assertToolAvailable(toolName: string): void {
    this.assertServiceAvailable();
    if (this.shedded_tools.has(toolName)) {
      throw new ToolSheddedError(toolName);
    }
  }

  public filterAllowedTools(candidateTools: readonly string[]): string[] {
    return candidateTools.filter((t) => !this.shedded_tools.has(t));
  }
}
