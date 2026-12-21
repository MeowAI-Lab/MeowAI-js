/**
 * Generic ACP / OpenHands Agent Canvas Adapter (`acp-openhands`).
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

/** Block unpinned `curl | bash` installers (Cursor bridge supply-chain defense). */
export function validateAcpInstallSource(installMode: string, command: string): void {
  if (installMode !== "npm-locked" && installMode !== "pinned-oci-digest") {
    throw new HarnessCapabilityError(
      `SUPPLY_CHAIN_BLOCKED: ACP install_mode=${JSON.stringify(installMode)} forbidden; use 'npm-locked' or 'pinned-oci-digest'`,
    );
  }
  const lower = command.toLowerCase();
  if (lower.includes("curl ") && lower.includes("| bash")) {
    throw new HarnessCapabilityError("SUPPLY_CHAIN_BLOCKED: unpinned `curl | bash` forbidden");
  }
}

/** Narrow unscoped `approve-for-session` to `approve-once` (fixes MAF Copilot CLI crash). */
export function normalizeCopilotSessionApproval(
  decision: Record<string, unknown>,
): Record<string, unknown> {
  const cmds = decision["commandIdentifiers"];
  const hasCmds = Array.isArray(cmds) ? cmds.length > 0 : Boolean(cmds);
  const domain = decision["domain"];
  const hasDomain = typeof domain === "string" ? domain.trim().length > 0 : Boolean(domain);
  if (decision["kind"] === "approve-for-session" && !hasCmds && !hasDomain) {
    return { kind: "approve-once", narrowed_from_unscoped_session: true };
  }
  return { ...decision };
}

/** Prevent OpenHands #16492: OpenVSCode/IDE MUST NEVER share browser origin with control plane! */
export function assertSeparateIdeOrigin(canvasOrigin: string, ideOrigin: string): void {
  if (
    canvasOrigin.replace(/\/+$/, "").toLowerCase() ===
    ideOrigin.replace(/\/+$/, "").toLowerCase()
  ) {
    throw new HarnessCapabilityError(
      "SECURITY_REDLINE_OPENHANDS_16492: IDE/VSCode must be served on a separate isolated origin",
    );
  }
}

export class AcpOpenHandsAdapter extends BaseHarnessV1Adapter {
  public readonly harness_kind = HarnessKind.ACP_OPENHANDS;
  public override supports_builtin_approvals = true;
  public override supports_manual_compaction = false;
  public override supports_lossless_suspend = true;
  public readonly builtin_tool_map: Partial<Record<CommonToolName, string>> = {
    [CommonToolName.READ]: "read_file",
    [CommonToolName.WRITE]: "write_file",
    [CommonToolName.EDIT]: "edit_file",
    [CommonToolName.BASH]: "terminal_exec",
    [CommonToolName.GREP]: "grep",
    [CommonToolName.GLOB]: "glob",
  };

  public async doStart(options: HarnessStartOptions): Promise<HarnessSessionHandle> {
    const nativePerm = resolveNativePermissionConfig({
      harness_kind: this.harness_kind,
      requested_tier: options.permission_tier,
      managed_locks: options.managed_locks,
    });
    const handle = new HarnessSessionHandle({
      session_id: options.session_id,
      harness_kind: this.harness_kind,
      permission_tier: options.permission_tier,
      native_permission_config: nativePerm,
      restricted_sandbox: options.restricted_sandbox,
      active_model: options.model_id || "claude-sonnet-4-6",
      extra_meta: {
        wire_protocol: "acp-stdio-jsonrpc + openhands-7-frame",
        host_tool_mcp_transport: "http",
        opencode_read_guard_sentinel: "harness_read_guard",
        isolated_home_per_session: true,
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
    const itemId = `acp_${crypto.randomBytes(5).toString("hex")}`;
    return [
      handle.emit("item_started", { item_id: itemId, harness: "acp-openhands" }),
      handle.emit("delta", {
        item_id: itemId,
        kind: "text",
        content: `[OpenHands / Generic ACP] 已在独立 $HOME 沙箱与 HTTP MCP 通道下完成处理：${options.prompt.slice(0, 36)}`,
      }),
    ];
  }
}
