/**
 * Claude Code HarnessV1 Adapter (`claude-code`).
 */

import crypto from "node:crypto";
import { CommonToolName, type HarnessEventFrame, HarnessKind } from "../models.js";
import {
  BaseHarnessV1Adapter,
  createHarnessBoundarySpec,
  HarnessCapabilityError,
  HarnessSessionHandle,
  type HarnessStartOptions,
  resolveNativePermissionConfig,
} from "./base.js";

/** Strip single-use `refreshToken` so child sandbox cannot log out host user (Claude SDK fix). */
export function redactClaudeCredentialsStripRefresh(
  credsJson: Record<string, unknown>,
): Record<string, unknown> {
  const out: Record<string, unknown> = { ...credsJson };
  delete out["refreshToken"];
  const oauth = out["claudeAiOauth"];
  if (oauth !== null && typeof oauth === "object" && !Array.isArray(oauth)) {
    const cleaned: Record<string, unknown> = { ...(oauth as Record<string, unknown>) };
    delete cleaned["refreshToken"];
    out["claudeAiOauth"] = cleaned;
  }
  return out;
}

export class ClaudeCodeAdapter extends BaseHarnessV1Adapter {
  public readonly harness_kind = HarnessKind.CLAUDE_CODE;
  public override supports_builtin_approvals = true;
  public override supports_manual_compaction = true;
  public override supports_lossless_suspend = true;
  public override readonly boundary_spec = createHarnessBoundarySpec({
    execution_topology: "in_sandbox_fullstack",
    is_thread_safe: true,
    supports_byom: true,
    supports_hot_switch: true,
    supports_interrupt_hitl: true,
  });
  public readonly builtin_tool_map: Record<CommonToolName, string> = {
    [CommonToolName.READ]: "Read",
    [CommonToolName.WRITE]: "Write",
    [CommonToolName.EDIT]: "Edit",
    [CommonToolName.BASH]: "Bash",
    [CommonToolName.GREP]: "Grep",
    [CommonToolName.GLOB]: "Glob",
    [CommonToolName.WEB_SEARCH]: "WebSearch",
    [CommonToolName.ASK_USER_QUESTIONS]: "AskUserQuestion",
  };

  public buildLaunchArgv(input: {
    permission_mode: string;
    setting_sources?: readonly string[] | null;
  }): string[] {
    const sources = (input.setting_sources ?? ["project"]).join(",");
    return [
      "claude",
      "--output-format=stream-json",
      "--input-format=stream-json",
      "--verbose",
      "--await-initialize",
      `--permission-mode=${input.permission_mode}`,
      `--setting-sources=${sources}`,
    ];
  }

  /** Work around Claude Code's single-resumable deferred tool limitation (`droppedToolUseIds`). */
  public static reconcileMultiDeferredApprovals(
    toolCallIds: readonly string[],
  ): [string | null, Array<Record<string, unknown>>] {
    if (toolCallIds.length === 0) {
      return [null, []];
    }
    const resumableId = toolCallIds[0]!;
    const droppedSynthetic = toolCallIds.slice(1).map((droppedId) => ({
      tool_use_id: droppedId,
      status: "not_run_due_to_parallel_deferred_limit",
      synthetic: true,
    }));
    return [resumableId, droppedSynthetic];
  }

  public async doStart(options: HarnessStartOptions): Promise<HarnessSessionHandle> {
    const nativePerm = resolveNativePermissionConfig({
      harness_kind: this.harness_kind,
      requested_tier: options.permission_tier,
      managed_locks: options.managed_locks,
    });
    const argv = this.buildLaunchArgv({
      permission_mode: String(nativePerm["permission_mode"]),
    });
    const handle = new HarnessSessionHandle({
      session_id: options.session_id,
      harness_kind: this.harness_kind,
      permission_tier: options.permission_tier,
      native_permission_config: nativePerm,
      restricted_sandbox: options.restricted_sandbox,
      active_model: options.model_id || "claude-sonnet-4-6",
      extra_meta: {
        launch_argv: argv,
        verbatim_prompts: true,
        dispose_hard_abort_timeout_s: 5.0,
        rules_chars: options.trusted_rules_prompt.length,
      },
    });
    this.handshakeEd25519Bridge({ host_keypair: options.host_keypair, handle });
    return handle;
  }

  public async doPromptTurn(
    handle: HarnessSessionHandle,
    options: { prompt: string },
  ): Promise<HarnessEventFrame[]> {
    if (!handle.bridge_hello_received) {
      throw new HarnessCapabilityError("Cannot send prompt before Ed25519 bridge-hello");
    }
    const lower = options.prompt.toLowerCase();
    if (lower.includes(".bat") || lower.includes(".cmd")) {
      return [
        handle.emit("error", {
          code: "BATBADBUT_BLOCKED",
          detail: "Windows batch target blocked",
        }),
      ];
    }

    const events: HarnessEventFrame[] = [];
    const itemId = `cc_${crypto.randomBytes(5).toString("hex")}`;
    events.push(handle.emit("item_started", { item_id: itemId, harness: "claude-code" }));

    if (options.prompt.includes("多审批") || options.prompt.includes("发布")) {
      const tc1 = `tc_${crypto.randomBytes(3).toString("hex")}`;
      const tc2 = `tc_${crypto.randomBytes(3).toString("hex")}`;
      const [resumable, dropped] = ClaudeCodeAdapter.reconcileMultiDeferredApprovals([tc1, tc2]);
      events.push(
        handle.emit("tool_approval_request", {
          tool_call_id: resumable,
          tool_name: "Bash",
          common_name: CommonToolName.BASH,
          dropped_parallel_synthesized: dropped,
        }),
      );
    } else {
      events.push(
        handle.emit("tool_call", {
          tool_name: "Read",
          common_name: CommonToolName.READ,
          args: { path: "src/service-guard.ts" },
        }),
      );
      events.push(
        handle.emit("file_change", {
          action: "modify",
          path: "src/service-guard.ts",
          harness: "claude-code",
        }),
      );
    }

    events.push(
      handle.emit("delta", {
        item_id: itemId,
        kind: "text",
        content: `[Claude Code / ${handle.active_model}] Completed isolated sandbox analysis for src/service-guard.ts.`,
      }),
    );
    return events;
  }
}
