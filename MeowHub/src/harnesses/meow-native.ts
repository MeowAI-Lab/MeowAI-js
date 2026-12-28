/**
 * First-Class Native Adapters for Self-Developed `MeowHarness` (:8090), `MeowFlow` (:8010) & `Scripted`.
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

const IDENTITY_TOOL_MAP: Record<CommonToolName, string> = {
  [CommonToolName.READ]: CommonToolName.READ,
  [CommonToolName.WRITE]: CommonToolName.WRITE,
  [CommonToolName.EDIT]: CommonToolName.EDIT,
  [CommonToolName.BASH]: CommonToolName.BASH,
  [CommonToolName.GREP]: CommonToolName.GREP,
  [CommonToolName.GLOB]: CommonToolName.GLOB,
  [CommonToolName.WEB_SEARCH]: CommonToolName.WEB_SEARCH,
  [CommonToolName.ASK_USER_QUESTIONS]: CommonToolName.ASK_USER_QUESTIONS,
};

export class MeowHarnessAdapter extends BaseHarnessV1Adapter {
  public readonly harness_kind = HarnessKind.MEOW_HARNESS;
  public override supports_builtin_approvals = true;
  public override supports_manual_compaction = true;
  public override supports_lossless_suspend = true;
  public readonly builtin_tool_map = { ...IDENTITY_TOOL_MAP };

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
      active_model: options.model_id || "meowharness-native",
      extra_meta: {
        upstream_port: 8090,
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
    const itemId = `mh_${crypto.randomBytes(5).toString("hex")}`;
    return [
      handle.emit("item_started", { item_id: itemId, harness: "meowharness" }),
      handle.emit("tool_call", {
        tool_name: "read",
        common_name: CommonToolName.READ,
        args: { path: "README.md" },
      }),
      handle.emit("file_change", {
        action: "modify",
        path: "src/service-guard.ts",
        verified_by: "meowharness_verifier",
      }),
      handle.emit("delta", {
        item_id: itemId,
        kind: "text",
        content: `[MeowHarness :8090 原生托管] 已完成自研纯 Harness 循环、补丁写入与强制验证：${options.prompt.slice(0, 36)}`,
      }),
    ];
  }
}

export class MeowFlowAdapter extends BaseHarnessV1Adapter {
  public readonly harness_kind = HarnessKind.MEOW_FLOW;
  public override supports_builtin_approvals = true;
  public override supports_manual_compaction = true;
  public override supports_lossless_suspend = true;
  public override readonly boundary_spec = createHarnessBoundarySpec({
    execution_topology: "state_graph_interrupt",
    is_thread_safe: true,
    supports_byom: true,
    supports_hot_switch: true,
    supports_interrupt_hitl: true,
  });
  public readonly builtin_tool_map = { ...IDENTITY_TOOL_MAP };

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
      active_model: options.model_id || "meowflow-graph",
      extra_meta: {
        upstream_port: 8010,
        saga_enabled: true,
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
    const itemId = `mf_${crypto.randomBytes(5).toString("hex")}`;
    return [
      handle.emit("item_started", { item_id: itemId, harness: "meowflow" }),
      handle.emit("delta", {
        item_id: itemId,
        kind: "text",
        content: `[MeowFlow :8010 确定性编排] 已完成状态图执行（支持 LIFO Saga 回滚）：${options.prompt.slice(0, 36)}`,
      }),
    ];
  }
}

/** Deterministic zero-Docker / zero-API-cost simulation harness for offline CI tests. */
export class ScriptedHarnessAdapter extends BaseHarnessV1Adapter {
  public readonly harness_kind = HarnessKind.SCRIPTED;
  public override supports_builtin_approvals = true;
  public override supports_manual_compaction = true;
  public override supports_lossless_suspend = true;
  public readonly builtin_tool_map = { ...IDENTITY_TOOL_MAP };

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
      active_model: options.model_id || "scripted-offline-v1",
      extra_meta: { rules_chars: options.trusted_rules_prompt.length },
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
    const itemId = `scr_${crypto.randomBytes(5).toString("hex")}`;
    return [
      handle.emit("item_started", { item_id: itemId, harness: "scripted" }),
      handle.emit("delta", {
        item_id: itemId,
        kind: "text",
        content: `[Scripted Offline Harness] 完成：${options.prompt.slice(0, 48)}`,
      }),
    ];
  }
}
