/**
 * Wave C (C-03): Parametrized HarnessV1 Contract Suite Across All 7 Adapters.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";

import { createManagedHardLocks } from "../src/config.js";
import { createBridgeAuthKeypair } from "../src/crypto/bridge-auth.js";
import { HarnessCapabilityError } from "../src/harnesses/base.js";
import { ADAPTER_REGISTRY } from "../src/harnesses/registry.js";
import { HarnessKind, UnifiedPermissionTier } from "../src/models.js";
import { createLocalIsolatedSandbox } from "../src/sandbox/local-and-os.js";

describe("Wave C: All 7 Adapters HarnessV1 Contract Suite", () => {
  it("adapter registry covers all 7 HarnessKind variants", () => {
    expect(Object.keys(ADAPTER_REGISTRY)).toHaveLength(7);
    expect(new Set(Object.keys(ADAPTER_REGISTRY))).toEqual(new Set(Object.values(HarnessKind)));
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
