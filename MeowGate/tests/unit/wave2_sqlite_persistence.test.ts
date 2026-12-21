/**
 * Wave 2 (W2-02): Disk SQLite WAL restart-survival tests for MeowGate.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { describe, expect, it } from "vitest";

import {
  ProviderName,
  buildDefaultSidecar,
  createBatchItemRequest,
} from "../../src/index.js";

describe("Wave 2 SQLite WAL persistence", () => {
  it("preserves submitted offline batch metadata & results across full sidecar restart", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowgate-w2-"));
    try {
      const dbFile = path.join(tmpDir, "gate_state", "meowgate.db");
      const sc1 = buildDefaultSidecar({
        journalRoot: path.join(tmpDir, "j1"),
        sqlitePath: dbFile,
      });
      try {
        const rec = await sc1.submitOfflineBatch({
          provider: ProviderName.OPENAI,
          batchId: "batch_persist_1",
          model: "gpt-4o-mini",
          items: [createBatchItemRequest({ item_id: "i1", payload: { text: "classify ticket" } })],
          systemPrompt: "Classify.",
        });
        expect(rec.batch_id).toBe("batch_persist_1");
      } finally {
        sc1.batch_engine.close();
      }

      // Reopen in a fresh sidecar instance (empty in-memory provider, backed by SQLite WAL)
      const sc2 = buildDefaultSidecar({
        journalRoot: path.join(tmpDir, "j2"),
        sqlitePath: dbFile,
      });
      try {
        const loadedStatus = await sc2.batch_engine.getOfflineBatchStatus({
          provider: ProviderName.OPENAI,
          batchId: "batch_persist_1",
        });
        expect(loadedStatus.batch_id).toBe("batch_persist_1");

        const loadedResults = await sc2.batch_engine.getOfflineBatchResults({
          provider: ProviderName.OPENAI,
          batchId: "batch_persist_1",
        });
        expect(loadedResults).toHaveLength(1);
        expect(loadedResults[0]?.item_id).toBe("i1");
      } finally {
        sc2.batch_engine.close();
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
