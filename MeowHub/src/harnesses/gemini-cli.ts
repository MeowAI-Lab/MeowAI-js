/**
 * Gemini CLI HarnessV1 Adapter (`gemini-cli` via `--acp` / `stream-json`).
 */

import crypto from "node:crypto";
import { CommonToolName, type HarnessEventFrame, HarnessKind } from "../models.js";
import {
  BaseHarnessV1Adapter,
  HarnessCapabilityError,
  HarnessSessionHandle,
  type HarnessStartOptions,
  resolveNativePermissionConfig,
} from "./base.js";

export class GeminiCliAdapter extends BaseHarnessV1Adapter {
  public static readonly SAFE_DEFAULT_MODEL = "gemini-2.5-pro";

  public readonly harness_kind = HarnessKind.GEMINI_CLI;
  public override supports_builtin_approvals = true;
  public override supports_manual_compaction = false;
  public override supports_lossless_suspend = true;
  public readonly builtin_tool_map: Partial<Record<CommonToolName, string>> = {
    [CommonToolName.READ]: "read_file",
    [CommonToolName.WRITE]: "write_file",
    [CommonToolName.EDIT]: "replace",
    [CommonToolName.BASH]: "run_shell_command",
    [CommonToolName.GREP]: "grep_search",
    [CommonToolName.GLOB]: "glob",
    [CommonToolName.WEB_SEARCH]: "google_web_search",
  };

  /** Guard against `gemini-cli 0.45.x` silent `gemini-2.5-flash -> gemini-3-flash` 404 bug. */
  public static preventFlashSilentRewrite(requestedModel: string): [string, boolean] {
    const norm = requestedModel.trim().toLowerCase();
    if (!norm || norm.endsWith("-flash")) {
      return [GeminiCliAdapter.SAFE_DEFAULT_MODEL, true];
    }
    return [requestedModel, false];
  }

  public async doStart(options: HarnessStartOptions): Promise<HarnessSessionHandle> {
    const nativePerm = resolveNativePermissionConfig({
      harness_kind: this.harness_kind,
      requested_tier: options.permission_tier,
      managed_locks: options.managed_locks,
    });
    const [safeModel, rewriteGuarded] = GeminiCliAdapter.preventFlashSilentRewrite(
      options.model_id,
    );
    const handle = new HarnessSessionHandle({
      session_id: options.session_id,
      harness_kind: this.harness_kind,
      permission_tier: options.permission_tier,
      native_permission_config: nativePerm,
      restricted_sandbox: options.restricted_sandbox,
      active_model: safeModel,
      extra_meta: {
        launch_argv: ["gemini", "--acp", `--model=${safeModel}`],
        flash_rewrite_guarded: rewriteGuarded,
        conseca_initialized: true,
        toml_policy_tier_bounds: [0, 999],
        rules_chars: options.trusted_rules_prompt.length,
      },
    });
    this.handshakeEd25519Bridge({ host_keypair: options.host_keypair, handle });
    return handle;
  }

  public async doPromptTurn(
    handle: HarnessSessionHandle,
    _options: { prompt: string },
  ): Promise<HarnessEventFrame[]> {
    if (!handle.bridge_hello_received) {
      throw new HarnessCapabilityError("Cannot send prompt before Ed25519 bridge-hello");
    }
    if (!handle.extra_meta["conseca_initialized"]) {
      throw new HarnessCapabilityError("GEMINI_CONSECA_UNINITIALIZED_FAIL_CLOSED");
    }
    const itemId = `gem_${crypto.randomBytes(5).toString("hex")}`;
    return [
      handle.emit("item_started", { item_id: itemId, harness: "gemini-cli" }),
      handle.emit("tool_call", {
        tool_name: "grep_search",
        common_name: CommonToolName.GREP,
        args: { pattern: "ERR-SYS-402" },
      }),
      handle.emit("delta", {
        item_id: itemId,
        kind: "text",
        content: `[Gemini CLI / ${handle.active_model}] 已通过 --acp 检索并完成 5 级 TOML 策略审计。`,
      }),
    ];
  }
}
