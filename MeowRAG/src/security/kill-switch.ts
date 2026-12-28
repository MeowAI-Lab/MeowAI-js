/**
 * 3-Tier Zero-Deploy Dynamic Stop-Loss Control Plane (Ch 20 Runbook).
 * Backed by `@meowai/core` `StandardKillSwitchController` for cross-service parity.
 */

import {
  StandardKillSwitchController,
  StandardKillSwitchLevel,
  type StandardKillSwitchState,
} from "@meowai/core";

import { KillSwitchActiveError, ToolSheddedError } from "../domain/errors.js";

export class RuntimeControlPlane {
  public readonly controller = new StandardKillSwitchController();
  public readonly shedded_tools = new Set<string>();
  private readonly laneShedTools = new Set<string>();
  public forced_fallback_model: string | null = null;
  public force_human_escalation = false;

  public get kill_switch_level(): StandardKillSwitchLevel {
    return this.controller.state.level;
  }

  public set kill_switch_level(level: StandardKillSwitchLevel) {
    this.controller.update({
      level,
      reason: level === StandardKillSwitchLevel.NORMAL ? "normal_operation" : this.kill_switch_reason || level,
    });
  }

  public get kill_switch_reason(): string {
    return this.controller.state.level === StandardKillSwitchLevel.NORMAL
      ? ""
      : this.controller.state.reason;
  }

  public set kill_switch_reason(reason: string) {
    this.controller.update({
      level: this.controller.state.level,
      reason: reason || (this.controller.state.level === StandardKillSwitchLevel.NORMAL ? "normal_operation" : this.controller.state.level),
    });
  }

  public get kill_switch_active(): boolean {
    return this.controller.state.level === StandardKillSwitchLevel.GLOBAL_KILL;
  }

  public set kill_switch_active(active: boolean) {
    if (active) {
      this.setKillSwitchLevel(StandardKillSwitchLevel.GLOBAL_KILL, "global_kill");
    } else if (this.controller.state.level === StandardKillSwitchLevel.GLOBAL_KILL) {
      this.setKillSwitchLevel(StandardKillSwitchLevel.NORMAL, "");
    }
  }

  public get is_read_only(): boolean {
    return (
      this.controller.state.level === StandardKillSwitchLevel.DEGRADED_READ_ONLY ||
      this.controller.state.level === StandardKillSwitchLevel.TOOL_SHEDDING
    );
  }

  public updateKillSwitch(params: {
    level?: string | StandardKillSwitchLevel | null;
    active?: boolean | null;
    reason?: string;
    updatedBy?: string;
    shedLanes?: readonly string[] | null;
    shedTools?: readonly string[] | null;
  }): StandardKillSwitchState {
    const state = this.controller.update({
      level: params.level,
      active: params.active,
      reason: params.reason || undefined,
      updatedBy: params.updatedBy,
    });
    this.applyShedLists(state.level, params.shedLanes, params.shedTools);
    return state;
  }

  public setKillSwitchLevel(
    level: StandardKillSwitchLevel,
    reason = "",
    options: {
      shedLanes?: readonly string[] | null;
      shedTools?: readonly string[] | null;
      updatedBy?: string;
    } = {},
  ): void {
    this.controller.update({
      level,
      reason: level === StandardKillSwitchLevel.NORMAL ? "normal_operation" : reason || level,
      updatedBy: options.updatedBy,
    });
    this.applyShedLists(level, options.shedLanes, options.shedTools);
  }

  private applyShedLists(
    level: StandardKillSwitchLevel,
    shedLanes?: readonly string[] | null,
    shedTools?: readonly string[] | null,
  ): void {
    if (level === StandardKillSwitchLevel.NORMAL) {
      for (const tool of this.laneShedTools) {
        this.shedded_tools.delete(tool);
      }
      this.laneShedTools.clear();
      return;
    }
    const combined: string[] = [];
    if (Array.isArray(shedLanes)) {
      combined.push(...shedLanes);
    }
    if (Array.isArray(shedTools)) {
      combined.push(...shedTools);
    }
    if (shedLanes != null || shedTools != null) {
      for (const tool of this.laneShedTools) {
        this.shedded_tools.delete(tool);
      }
      this.laneShedTools.clear();
      for (const rawName of combined) {
        const name = rawName.trim();
        if (name) {
          this.shedTool(name);
          this.laneShedTools.add(name);
        }
      }
    }
  }

  public setSheddedTools(tools: readonly string[]): void {
    this.shedded_tools.clear();
    this.laneShedTools.clear();
    for (const raw of tools) {
      const name = raw.trim();
      if (name) {
        this.shedded_tools.add(name);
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
    if (!this.controller.state.allowReadOnlyWork()) {
      throw new KillSwitchActiveError(
        `Global kill switch active: ${this.kill_switch_reason || "maintenance"}`,
      );
    }
  }

  public assertWriteAllowed(): void {
    this.assertServiceAvailable();
    if (!this.controller.state.allowHighRiskWrites()) {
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
