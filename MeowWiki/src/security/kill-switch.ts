/**
 * 3-Tier Zero-Deploy Dynamic Stop-Loss Control Plane (Ch 20 Runbook).
 */

import { StandardKillSwitchController, StandardKillSwitchLevel } from "@meowai/core";

import { KillSwitchActiveError, ToolSheddedError } from "../domain/errors.js";

const WIKI_WRITE_TOOLS: ReadonlySet<string> = new Set([
  "wiki_propose_edit",
  "wiki_ingest_source",
  "wiki_retract_source",
  "wiki_autofix",
  "wiki_file_back",
  "wiki_rollback",
  "wiki_dream",
  "wiki_export_vault",
]);

export class RuntimeControlPlane {
  public readonly standard_controller = new StandardKillSwitchController();
  public kill_switch_active = false;
  public kill_switch_level: string = StandardKillSwitchLevel.NORMAL;
  public kill_switch_reason = "";
  public readonly shedded_tools: Set<string> = new Set();
  private readonly manualShedTools: Set<string> = new Set();
  private readonly levelShedTools: Set<string> = new Set();
  public forced_fallback_model: string | null = null;
  public force_human_escalation = false;

  private recomputeSheddedTools(): void {
    this.shedded_tools.clear();
    for (const t of this.manualShedTools) {
      this.shedded_tools.add(t);
    }
    for (const t of this.levelShedTools) {
      this.shedded_tools.add(t);
    }
  }

  public activateKillSwitch(reason: string, updatedBy = "ops"): void {
    this.standard_controller.update({
      level: StandardKillSwitchLevel.GLOBAL_KILL,
      reason: reason || "global_kill",
      updatedBy,
    });
    this.kill_switch_active = true;
    this.kill_switch_level = StandardKillSwitchLevel.GLOBAL_KILL;
    this.kill_switch_reason = reason;
  }

  public deactivateKillSwitch(updatedBy = "ops"): void {
    this.standard_controller.update({
      level: StandardKillSwitchLevel.NORMAL,
      reason: "",
      updatedBy,
    });
    this.kill_switch_active = false;
    this.kill_switch_level = StandardKillSwitchLevel.NORMAL;
    this.kill_switch_reason = "";
    this.force_human_escalation = false;
    this.levelShedTools.clear();
    this.recomputeSheddedTools();
  }

  public applyStandardLevel(
    level: StandardKillSwitchLevel,
    reason = "",
    options: {
      shedLanes?: readonly string[] | null;
      shedTools?: readonly string[] | null;
      updatedBy?: string;
    } = {},
  ): void {
    const updatedBy = options.updatedBy ?? "ops";
    if (level === StandardKillSwitchLevel.NORMAL) {
      this.deactivateKillSwitch(updatedBy);
      return;
    }
    if (level === StandardKillSwitchLevel.GLOBAL_KILL) {
      this.activateKillSwitch(reason || "global_kill", updatedBy);
      return;
    }
    if (
      level !== StandardKillSwitchLevel.DEGRADED_READ_ONLY &&
      level !== StandardKillSwitchLevel.TOOL_SHEDDING
    ) {
      throw new Error(`Unsupported kill-switch level: ${String(level)}`);
    }
    this.standard_controller.update({
      level,
      reason: reason || level,
      updatedBy,
    });
    this.kill_switch_active = false;
    this.kill_switch_level = level;
    this.kill_switch_reason = reason || level;
    this.levelShedTools.clear();
    for (const tool of WIKI_WRITE_TOOLS) {
      this.levelShedTools.add(tool);
    }
    for (const rawLane of options.shedLanes ?? []) {
      const lane = rawLane.trim();
      if (lane) {
        this.levelShedTools.add(lane);
      }
    }
    for (const rawTool of options.shedTools ?? []) {
      const tool = rawTool.trim();
      if (tool) {
        this.levelShedTools.add(tool);
      }
    }
    this.recomputeSheddedTools();
    this.force_human_escalation = level === StandardKillSwitchLevel.DEGRADED_READ_ONLY;
  }

  public shedTool(toolName: string): void {
    this.manualShedTools.add(toolName);
    this.shedded_tools.add(toolName);
  }

  public restoreTool(toolName: string): void {
    this.manualShedTools.delete(toolName);
    this.levelShedTools.delete(toolName);
    this.shedded_tools.delete(toolName);
  }

  public assertServiceAvailable(): void {
    if (this.kill_switch_active || this.kill_switch_level === StandardKillSwitchLevel.GLOBAL_KILL) {
      throw new KillSwitchActiveError(
        `Global kill switch active: ${this.kill_switch_reason || "maintenance"}`,
      );
    }
  }

  public assertToolAvailable(toolName: string): void {
    this.assertServiceAvailable();
    if (
      WIKI_WRITE_TOOLS.has(toolName) &&
      (this.kill_switch_level === StandardKillSwitchLevel.DEGRADED_READ_ONLY ||
        this.kill_switch_level === StandardKillSwitchLevel.TOOL_SHEDDING)
    ) {
      throw new ToolSheddedError(toolName);
    }
    if (this.shedded_tools.has(toolName)) {
      throw new ToolSheddedError(toolName);
    }
  }

  public assertWriteAllowed(action = "wiki_write"): void {
    this.assertServiceAvailable();
    if (
      this.kill_switch_level === StandardKillSwitchLevel.DEGRADED_READ_ONLY ||
      this.kill_switch_level === StandardKillSwitchLevel.TOOL_SHEDDING ||
      this.shedded_tools.has(action)
    ) {
      throw new ToolSheddedError(action);
    }
  }

  public filterAllowedTools(candidateTools: readonly string[]): string[] {
    if (this.kill_switch_active || this.kill_switch_level === StandardKillSwitchLevel.GLOBAL_KILL) {
      return [];
    }
    return candidateTools.filter((t) => !this.shedded_tools.has(t));
  }
}
