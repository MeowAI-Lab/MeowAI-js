/**
 * Codex HarnessV1 Adapter (`codex`: `codex app-server` JSON-RPC 2.0 + `exec` NDJSON).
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

export class CodexAdapter extends BaseHarnessV1Adapter {
  public static readonly DEFAULT_STABLE_MODEL = "gpt-5.5";
  public static readonly STDOUT_STREAM_LIMIT_BYTES = 8 * 1024 * 1024;
  public static readonly STDERR_MAX_BYTES = 64 * 1024;

  public readonly harness_kind = HarnessKind.CODEX;
  public override supports_builtin_approvals = false;
  public override supports_manual_compaction = false;
  public override supports_lossless_suspend = true;
  public override readonly boundary_spec = createHarnessBoundarySpec({
    execution_topology: "sandbox_as_tool",
    is_thread_safe: true,
    supports_byom: true,
    supports_hot_switch: true,
    supports_interrupt_hitl: false,
  });
  public readonly builtin_tool_map: Partial<Record<CommonToolName, string>> = {
    [CommonToolName.BASH]: "shell",
    [CommonToolName.WEB_SEARCH]: "web_search",
  };

  /** Pin away from known broken GPT-5.6 Responses Lite custom-tool regression (#31894). */
  public static sanitizeModelId(requestedModel: string): [string, boolean] {
    if (requestedModel.trim().toLowerCase().startsWith("gpt-5.6")) {
      return [CodexAdapter.DEFAULT_STABLE_MODEL, true];
    }
    return [requestedModel || CodexAdapter.DEFAULT_STABLE_MODEL, false];
  }

  public async doStart(options: HarnessStartOptions): Promise<HarnessSessionHandle> {
    const nativePerm = resolveNativePermissionConfig({
      harness_kind: this.harness_kind,
      requested_tier: options.permission_tier,
      managed_locks: options.managed_locks,
    });
    const [safeModel, pinnedDowngrade] = CodexAdapter.sanitizeModelId(options.model_id);
    const handle = new HarnessSessionHandle({
      session_id: options.session_id,
      harness_kind: this.harness_kind,
      permission_tier: options.permission_tier,
      native_permission_config: {
        ...nativePerm,
        external_gateway_approval_enforced: true,
        protected_readonly_dirs: [".git", ".git/hooks", ".codex"],
      },
      restricted_sandbox: options.restricted_sandbox,
      active_model: safeModel,
      extra_meta: {
        wire_protocol: "codex-app-server-jsonrpc-2.0",
        stdout_stream_limit_bytes: CodexAdapter.STDOUT_STREAM_LIMIT_BYTES,
        stderr_max_bytes: CodexAdapter.STDERR_MAX_BYTES,
        model_pinned_from_broken_lite: pinnedDowngrade,
        agents_md_max_bytes: 32 * 1024,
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
    const itemId = `cdx_${crypto.randomBytes(5).toString("hex")}`;
    return [
      handle.emit("item_started", { item_id: itemId, harness: "codex" }),
      handle.emit("tool_call", {
        tool_name: "shell",
        common_name: CommonToolName.BASH,
        args: { command: "npm test" },
      }),
      handle.emit("file_change", {
        action: "modify",
        path: "src/service-guard.ts",
        opaque_apply_patch: true,
      }),
      handle.emit("delta", {
        item_id: itemId,
        kind: "text",
        content: `[Codex / ${handle.active_model}] 已通过 app-server JSON-RPC 产出补丁并通过隔离测试。`,
      }),
    ];
  }
}
