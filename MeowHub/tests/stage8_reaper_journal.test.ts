/**
 * Stage 8 Tests (MeowHub JS): OrphanSandboxReaper + Persistent PendingStartJournal crash recovery.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { PendingStartJournal } from "@meowai/core";
import { describe, expect, it } from "vitest";

import { SandboxBackendKind } from "../src/models.js";
import { NetworkSandboxSession } from "../src/sandbox/base.js";
import { OrphanSandboxReaper } from "../src/sandbox/reaper.js";

function makeSandbox(sandboxId: string, dir: string): NetworkSandboxSession {
  return new NetworkSandboxSession({
    sandbox_id: sandboxId,
    backend_kind: SandboxBackendKind.LOCAL_ISOLATED,
    workspace_dir: dir,
    isolated_home_dir: dir,
    owned_by_gateway: true,
  });
}

describe("Stage 8 MeowHub: OrphanSandboxReaper + PendingStartJournal", () => {
  it("persists tracked sandboxes and recovers orphans after gateway restart", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "meowhub-s8-reaper-"));
    try {
      const ledgerPath = path.join(dir, "pending_sandboxes.json");
      const j1 = new PendingStartJournal(ledgerPath);
      const reaper1 = new OrphanSandboxReaper({ journal: j1 });

      reaper1.track(makeSandbox("sbx_live_1", dir), {
        session_id: "sess_1",
        ttl_seconds: 60.0,
        now_ts: 100.0,
      });
      const reaped = reaper1.reapExpired({ now_ts: 200.0 });
      expect(reaped).toEqual(["sbx_live_1"]);
      expect(j1.listPending()).toEqual([]);

      reaper1.track(makeSandbox("sbx_orphan_2", dir), {
        session_id: "sess_2",
        ttl_seconds: 60.0,
        now_ts: 210.0,
      });

      // Simulate restart with fresh journal & reaper
      const j2 = new PendingStartJournal(ledgerPath);
      const reaper2 = new OrphanSandboxReaper({ journal: j2 });
      const orphans = reaper2.recoverOrphans();
      expect(orphans).toHaveLength(1);
      expect(orphans[0]!["sandbox_id"]).toBe("sbx_orphan_2");
      expect(orphans[0]!["session_id"]).toBe("sess_2");

      reaper2.markOrphanDestroyed("sbx_orphan_2");
      expect(reaper2.recoverOrphans()).toEqual([]);
      expect(reaper2.reaped_history).toContain("sbx_orphan_2");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
