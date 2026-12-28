import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { describe, expect, it } from "vitest";

import {
  ArtifactOffloader,
  ObjectStoreArtifactBackend,
  type ObjectStoreClientProtocol,
  Rational,
  TeamFinOpsLedger,
  createBillingAttribution,
} from "../src/index.js";

class InMemoryObjectStoreClient implements ObjectStoreClientProtocol {
  public readonly objects = new Map<string, readonly [Uint8Array, number]>();
  public now = 1000.0;

  public putObject(key: string, data: Uint8Array): void {
    this.objects.set(key, [data, this.now]);
  }

  public getObject(key: string): Uint8Array | null {
    return this.objects.get(key)?.[0] ?? null;
  }

  public listObjects(prefix: string): ReadonlyArray<readonly [string, number]> {
    const out: Array<readonly [string, number]> = [];
    for (const [k, [, ts]] of this.objects.entries()) {
      if (k.startsWith(prefix)) out.push([k, ts]);
    }
    return out;
  }

  public deleteObject(key: string): void {
    this.objects.delete(key);
  }
}

describe("Stage 4 MeowCore ObjectStoreArtifactBackend & cache_write worst-case reservation", () => {
  it("writes, reads, and sweeps expired artifacts on ObjectStoreArtifactBackend", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowcore-stage4-"));
    try {
      const client = new InMemoryObjectStoreClient();
      const backend = new ObjectStoreArtifactBackend(client, {
        bucket: "shared-artifacts",
        prefix: "runs/spill",
        scheme: "oss",
      });
      const offloader = new ArtifactOffloader(tmpDir, {
        charThreshold: 100,
        byteThreshold: 128,
        ttlSeconds: 60.0,
        multiDay: true,
        storageBackend: backend,
      });
      const bigText = "line-data\n".repeat(40);
      const [preview, art] = offloader.offloadIfOversized(bigText, { prefix: "tool" });
      expect(art).not.toBeNull();
      expect(art!.storage_uri.startsWith("oss://shared-artifacts/runs/spill/tool_")).toBe(true);
      expect(preview).toContain("<persisted-output");
      expect(preview).toContain("oss://shared-artifacts/runs/spill/tool_");
      expect(backend.readText(path.basename(art!.path))).toBe(bigText);

      expect(offloader.sweepExpired({ nowEpochSeconds: 1050.0 })).toBe(0);
      expect(backend.readText(path.basename(art!.path))).toBe(bigText);

      expect(offloader.sweepExpired({ nowEpochSeconds: 1100.0 })).toBe(1);
      expect(backend.readText(path.basename(art!.path))).toBeNull();
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("accounts for cache_write premium in worst-case LLM budget reservation", () => {
    const ledger = new TeamFinOpsLedger({
      "claude-sonnet-4-6": {
        input_per_1m: Rational.of(3),
        cache_write_per_1m: Rational.of(15, 4), // $3.75/1M > $3.00/1M input
        cache_read_per_1m: Rational.of(3, 10),
        output_per_1m: Rational.of(15),
      },
    });
    const [res] = ledger.reserveLlmBudget({
      attribution: createBillingAttribution({ model_id: "claude-sonnet-4-6" }),
      estimatedInputTokens: 1_000_000,
      maxOutputTokens: 0,
    });
    expect(res.reserved_usd.equals(Rational.of(15, 4))).toBe(true);
  });
});
