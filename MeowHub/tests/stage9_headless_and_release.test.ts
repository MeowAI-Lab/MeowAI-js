/**
 * Stage 9 Tests (MeowHub JS): Headless CI Isolation (`CLAUDE_CONFIG_DIR`), ReleaseBundle & Shortcut Probe.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { describe, expect, it } from "vitest";

import { createControlApp } from "../src/api/control-app.js";
import { HubSettings } from "../src/config.js";
import { CrossHarnessBenchmarkRunner } from "../src/evaluation/benchmark.js";
import {
  SubprocessCliHarnessBridge,
  buildScrubbedCliEnv,
} from "../src/harnesses/subprocess-bridge.js";
import { MeowHubRuntime } from "../src/runtime.js";

describe("Stage 9 MeowHub JS: Headless CI, ReleaseBundle & Shortcut Probe", () => {
  it("isolates CLAUDE_CONFIG_DIR in scrubbed CLI env and audits Headless CI pitfalls", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "meowhub-s9-"));
    try {
      const env = buildScrubbedCliEnv({ isolated_home: dir });
      expect(env["CLAUDE_CONFIG_DIR"]).toBe(path.join(dir, ".claude"));

      const okAudit = SubprocessCliHarnessBridge.auditHeadlessSafety({
        isolatedHome: dir,
        jobHasContentsWrite: false,
      });
      expect(okAudit.ok).toBe(true);

      const badAudit = SubprocessCliHarnessBridge.auditHeadlessSafety({
        isolatedHome: dir,
        jobHasContentsWrite: true,
      });
      expect(badAudit.ok).toBe(false);
      expect(badAudit.violations).toContain("HEADLESS_CI_KEY_AND_CONTENTS_WRITE_CO_LOCATED");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("exposes immutable ReleaseBundle on /healthz and includes shortcut probe in benchmark", async () => {
    const rt = new MeowHubRuntime(new HubSettings({ environment: "dev" }), {
      sync_external_proxy: false,
    });
    const app = await createControlApp(rt);
    try {
      const r = await app.inject({ method: "GET", url: "/healthz" });
      expect(r.statusCode).toBe(200);
      const body = r.json() as Record<string, unknown>;
      const bundle = body["release_bundle"] as Record<string, string>;
      expect(bundle["service"]).toBe("meowhub");
      expect(bundle["bundle_digest"]).toHaveLength(64);
      expect(bundle["prompt_sha256"]!.length).toBeGreaterThan(0);

      const bench = await new CrossHarnessBenchmarkRunner(
        new HubSettings({ environment: "dev" }),
      ).runMatrix({ trials: 1 });
      expect(bench.verifier_probes.shortcut).toBe(0.0);
      expect(bench.verifier_probes.healthy).toBe(true);
    } finally {
      await app.close();
      rt.close();
    }
  });
});
