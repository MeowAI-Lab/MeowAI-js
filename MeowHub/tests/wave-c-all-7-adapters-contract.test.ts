/**
 * Wave C (C-03): Parametrized HarnessV1 Contract Suite Across All 7 Adapters.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";

import { createManagedHardLocks } from "../src/config.js";
import { createBridgeAuthKeypair } from "../src/crypto/bridge-auth.js";
import {
  createHarnessBoundarySpec,
  enforceHarnessBoundaryConstraints,
  HarnessCapabilityError,
  mapInterruptToHitlRequest,
} from "../src/harnesses/base.js";
import { ScriptedHarnessAdapter } from "../src/harnesses/meow-native.js";
import { ADAPTER_REGISTRY } from "../src/harnesses/registry.js";
import { HarnessKind, UnifiedPermissionTier } from "../src/models.js";
import { createLocalIsolatedSandbox } from "../src/sandbox/local-and-os.js";

describe("Wave C: All 7 Adapters HarnessV1 Contract Suite", () => {
  it("adapter registry covers all 7 HarnessKind variants", () => {
    expect(Object.keys(ADAPTER_REGISTRY)).toHaveLength(7);
    expect(new Set(Object.keys(ADAPTER_REGISTRY))).toEqual(new Set(Object.values(HarnessKind)));
  });

  it("declares explicit heterogeneous boundary_spec topologies and enforces Preview/Hermes/Interrupt contracts", () => {
    // 1. Topology declarations across Claude Code, Codex, and MeowFlow
    expect(ADAPTER_REGISTRY[HarnessKind.CLAUDE_CODE].boundary_spec.execution_topology).toBe(
      "in_sandbox_fullstack",
    );
    expect(ADAPTER_REGISTRY[HarnessKind.CODEX].boundary_spec.execution_topology).toBe(
      "sandbox_as_tool",
    );
    expect(ADAPTER_REGISTRY[HarnessKind.MEOW_FLOW].boundary_spec.execution_topology).toBe(
      "state_graph_interrupt",
    );
    expect(ADAPTER_REGISTRY[HarnessKind.MEOW_FLOW].boundary_spec.supports_interrupt_hitl).toBe(
      true,
    );

    // 2. Preview harness constraints (e.g. MicrosoftCopilotHarness Preview: explicit conversation_id, no BYOM, no hot-switch)
    const previewSpec = createHarnessBoundarySpec({
      execution_topology: "embedded_in_process",
      preview_status: "preview",
      requires_explicit_conversation_id: true,
      supports_byom: false,
      supports_hot_switch: false,
      preview_constraints: [
        "explicit_conversation_id_only",
        "no_byom_in_preview",
        "no_hot_switch_existing_agent",
      ],
    });
    expect(() =>
      enforceHarnessBoundaryConstraints(previewSpec, { conversationId: null }),
    ).toThrow(/PREVIEW_BOUNDARY_CONVERSATION_ID_REQUIRED/);
    expect(() =>
      enforceHarnessBoundaryConstraints(previewSpec, {
        conversationId: "conv_001",
        customModelByom: true,
      }),
    ).toThrow(/PREVIEW_BOUNDARY_BYOM_UNSUPPORTED/);
    expect(() =>
      enforceHarnessBoundaryConstraints(previewSpec, {
        conversationId: "conv_001",
        hotSwitchFromHarness: HarnessKind.CLAUDE_CODE,
        targetHarness: HarnessKind.CODEX,
      }),
    ).toThrow(/PREVIEW_BOUNDARY_HOT_SWITCH_FORBIDDEN/);
    const okPreview = enforceHarnessBoundaryConstraints(previewSpec, {
      conversationId: "conv_001",
    });
    expect(okPreview["preview_status"]).toBe("preview");

    // 3. Non-thread-safe embedded harness (e.g. Hermes AIAgent): forces per-request instance + quiet_mode=true
    const nonThreadSafeSpec = createHarnessBoundarySpec({
      execution_topology: "embedded_in_process",
      is_thread_safe: false,
      requires_per_request_instance: true,
      force_quiet_mode: true,
    });
    const flags = enforceHarnessBoundaryConstraints(nonThreadSafeSpec);
    expect(flags["instantiate_per_request"]).toBe(true);
    expect(flags["quiet_mode"]).toBe(true);

    // Per-request instantiation helper returns a distinct instance when not thread-safe
    const baseAdapter = ADAPTER_REGISTRY[HarnessKind.SCRIPTED];
    expect(baseAdapter.resolveRequestAdapter()).toBe(baseAdapter);
    class NonThreadSafeAdapter extends ScriptedHarnessAdapter {
      public override readonly boundary_spec = nonThreadSafeSpec;
    }
    const inst = new NonThreadSafeAdapter();
    expect(inst.resolveRequestAdapter()).not.toBe(inst);

    // 4. LangGraph / MAF interrupt() normalization into standard HITL approval fields
    const norm = mapInterruptToHitlRequest(
      {
        interrupt_id: "int_deploy_42",
        action: "promote_canary",
        arguments: { region: "cn-shanghai", pct: 50 },
        reason: "human_gate_required",
      },
      { fallbackCallId: "tc_fallback" },
    );
    expect(norm.tool_call_id).toBe("int_deploy_42");
    expect(norm.tool_name).toBe("promote_canary");
    expect(norm.args).toEqual({ region: "cn-shanghai", pct: 50 });
    expect(norm.reason).toBe("human_gate_required");
  });

  it.each(Object.values(HarnessKind))(
    "adapter %s satisfies full HarnessV1 contract",
    async (harnessKind) => {
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), `mh-c03-${harnessKind}-`));
      try {
        const adapter = ADAPTER_REGISTRY[harnessKind];
        expect(adapter.specification_version).toBe("harness-v1");
        expect(adapter.harness_kind).toBe(harnessKind);

        const sessionId = `sess_ok_${harnessKind}`;
        const keypair = createBridgeAuthKeypair(sessionId);
        const [sbx] = createLocalIsolatedSandbox({
          session_id: sessionId,
          egress_proxy_url: "http://127.0.0.1:8041",
          bridge_public_key_env: keypair.sandboxEnvFragment(),
          placeholders: { OPENAI_API_KEY: "placeholder-key" },
          base_dir: path.join(tmpDir, `sbx_${harnessKind}`),
        });
        const restricted = sbx.restricted();
        const locks = createManagedHardLocks({ disable_bypass_permissions_mode: true });

        // 1. Managed Hard Lock MUST block SANDBOXED_AUTO on EVERY adapter
        await expect(
          adapter.doStart({
            session_id: `sess_blocked_${harnessKind}`,
            permission_tier: UnifiedPermissionTier.SANDBOXED_AUTO,
            managed_locks: locks,
            restricted_sandbox: restricted,
            host_keypair: createBridgeAuthKeypair(`sess_blocked_${harnessKind}`),
            model_id: "scripted-offline-v1",
            trusted_rules_prompt: "Respect strict enterprise sandbox policy.",
          }),
        ).rejects.toThrow(/MANAGED_HARD_LOCK/);

        // 2. Normal STRICT_ASK start completes Ed25519 bridge-hello handshake
        const handle = await adapter.doStart({
          session_id: sessionId,
          permission_tier: UnifiedPermissionTier.STRICT_ASK,
          managed_locks: locks,
          restricted_sandbox: restricted,
          host_keypair: keypair,
          model_id: "scripted-offline-v1",
          trusted_rules_prompt: "Respect strict enterprise sandbox policy.",
        });
        expect(handle.bridge_authenticated).toBe(true);
        expect(handle.bridge_hello_received).toBe(true);
        expect(handle.history.length).toBeGreaterThanOrEqual(1);
        expect(handle.history[0]?.payload["event"]).toBe("bridge-hello");

        // 3. Prompt turn emits monotonic frames & cursor-based doReadHistory works
        const beforeSeq = handle.history[handle.history.length - 1]!.seq;
        const frames = await adapter.doPromptTurn(handle, {
          prompt: "Inspect repository status safely.",
        });
        expect(frames.length).toBeGreaterThanOrEqual(1);
        const replayed = handle.doReadHistory({ since_seq: beforeSeq });
        expect(replayed).toHaveLength(frames.length);
        expect(replayed.map((f) => f.seq)).toEqual(frames.map((f) => f.seq));

        // 4. Lossless 750s Serverless suspend -> continue cursor preservation
        const cursor = handle.doSuspendTurn();
        expect(cursor).toBeGreaterThanOrEqual(frames[frames.length - 1]!.seq);
        expect(handle.suspended_at_seq).toBe(cursor);
        const resumed = handle.doContinueTurn();
        expect(handle.suspended_at_seq).toBeNull();
        expect(resumed).toEqual([]);

        // 5. Manual compaction obeys adapter capability flag cleanly
        if (adapter.supports_manual_compaction) {
          const cmpFrame = await adapter.doCompact(handle, {
            custom_instructions: "preserve exact IDs",
          });
          expect(cmpFrame.frame_type).toBe("compaction");
        } else {
          await expect(adapter.doCompact(handle)).rejects.toThrow(HarnessCapabilityError);
        }
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    },
  );
});
