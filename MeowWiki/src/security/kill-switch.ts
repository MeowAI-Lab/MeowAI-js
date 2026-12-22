/**
 * 3-Tier Zero-Deploy Dynamic Stop-Loss Control Plane (Ch 20 Runbook).
 */

import { StandardKillSwitchLevel } from "@meowai/core";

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
  public kill_switch_active = false;
  public kill_switch_level: string = StandardKillSwitchLevel.NORMAL;
  public kill_switch_reason = "";
  public readonly shedded_tools: Set<string> = new Set();
  private readonly laneShedTools: Set<string> = new Set();
  public forced_fallback_model: string | null = null;
  public force_human_escalation = false;

  public activateKillSwitch(reason: string): void {
    this.kill_switch_active = true;
    this.kill_switch_level = StandardKillSwitchLevel.GLOBAL_KILL;
    this.kill_switch_reason = reason;
  }

  public deactivateKillSwitch(): void {
    this.kill_switch_active = false;
    this.kill_switch_level = StandardKillSwitchLevel.NORMAL;
    this.kill_switch_reason = "";
    this.force_human_escalation = false;
    for (const tool of WIKI_WRITE_TOOLS) {
      this.shedded_tools.delete(tool);
    }
    for (const tool of this.laneShedTools) {
      this.shedded_tools.delete(tool);
    }
    this.laneShedTools.clear();
  }

  public applyStandardLevel(
    level: StandardKillSwitchLevel,
    reason = "",
    options: { shedLanes?: readonly string[] | null } = {},
  ): void {
    if (level === StandardKillSwitchLevel.NORMAL) {
      this.deactivateKillSwitch();
      return;
    }
    if (level === StandardKillSwitchLevel.GLOBAL_KILL) {
      this.activateKillSwitch(reason || "global_kill");
      return;
    }
    this.kill_switch_active = false;
    this.kill_switch_level = level;
    this.kill_switch_reason = reason || level;
    for (const tool of WIKI_WRITE_TOOLS) {
      this.shedded_tools.add(tool);
    }
    if (level === StandardKillSwitchLevel.TOOL_SHEDDING && options.shedLanes) {
      for (const prev of this.laneShedTools) {
        if (!WIKI_WRITE_TOOLS.has(prev)) {
          this.shedded_tools.delete(prev);
        }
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
    this.force_human_escalation = level === StandardKillSwitchLevel.DEGRADED_READ_ONLY;
  }

  public shedTool(toolName: string): void {
    this.shedded_tools.add(toolName);
  }

  public restoreTool(toolName: string): void {
    this.shedded_tools.delete(toolName);
  }

  public assertServiceAvailable(): void {
    if (this.kill_switch_active) {
      throw new KillSwitchActiveError(
        `Global kill switch active: ${this.kill_switch_reason || "maintenance"}`,
      );
    }
  }

  public assertToolAvailable(toolName: string): void {
    this.assertServiceAvailable();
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
    return candidateTools.filter((t) => !this.shedded_tools.has(t));
  }
}
