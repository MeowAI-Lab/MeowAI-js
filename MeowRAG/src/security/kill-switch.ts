/**
 * 3-Tier Zero-Deploy Dynamic Stop-Loss Control Plane (Ch 20 Runbook).
 */

import { KillSwitchActiveError, ToolSheddedError } from "../domain/errors.js";

export class RuntimeControlPlane {
  public kill_switch_active = false;
  public kill_switch_reason = "";
  public readonly shedded_tools = new Set<string>();
  public forced_fallback_model: string | null = null;
  public force_human_escalation = false;

  public activateKillSwitch(reason: string): void {
    this.kill_switch_active = true;
    this.kill_switch_reason = reason;
  }

  public deactivateKillSwitch(): void {
    this.kill_switch_active = false;
    this.kill_switch_reason = "";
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

  public filterAllowedTools(candidateTools: readonly string[]): string[] {
    return candidateTools.filter((t) => !this.shedded_tools.has(t));
  }
}
