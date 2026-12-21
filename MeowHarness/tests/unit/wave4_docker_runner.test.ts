/**
 * Wave 4 P6 unit tests: real DockerCliSandboxRunner & env sandbox factory in MeowHarness.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { describe, expect, it } from "vitest";

import {
  DockerCliSandboxRunner,
  HardenedDockerSandboxBackend,
  LocalOSSandboxBackend,
  NoSandboxBackend,
  PolicyDeniedError,
  buildSandboxFromEnv,
} from "../../src/index.js";

describe("Wave 4 P6 DockerCliSandboxRunner & env sandbox factory", () => {
  it("fails closed when missing, runs real subprocess when present, and selects mode from env", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowharness-w4-"));
    try {
      const missing = new DockerCliSandboxRunner({
        dockerBin: "docker-missing",
        whichFn: () => null,
      });
      let missingErr: unknown;
      try {
        await missing.run(["docker", "run", "img", "echo"], { PATH: "/usr/bin" }, 5.0);
      } catch (err) {
        missingErr = err;
      }
      expect(missingErr).toBeInstanceOf(PolicyDeniedError);
      expect((missingErr as PolicyDeniedError).error_code).toBe("DOCKER_CLI_NOT_FOUND");

      const nodeRunner = new DockerCliSandboxRunner({
        dockerBin: process.execPath,
        whichFn: () => process.execPath,
      });
      const res = await nodeRunner.run(
        [process.execPath, "-e", "console.log('harness_sandbox_ok')"],
        { PATH: "/usr/bin" },
        5.0,
      );
      expect(res["exit_code"]).toBe(0);
      expect(String(res["stdout"])).toContain("harness_sandbox_ok");

      const dockerSbx = buildSandboxFromEnv({
        workspaceRoot: tmpDir,
        sandboxId: "h1",
        mode: "docker",
      });
      expect(dockerSbx).toBeInstanceOf(HardenedDockerSandboxBackend);
      const argv = (dockerSbx as HardenedDockerSandboxBackend).buildDockerArgv(["ls"]);
      expect(argv).toContain("--cap-drop");
      expect(argv).toContain("all");
      expect(argv).toContain(`${(dockerSbx as HardenedDockerSandboxBackend).workspace_mount}:/workspace:rw`);

      expect(buildSandboxFromEnv({ workspaceRoot: tmpDir, mode: "local_os" })).toBeInstanceOf(
        LocalOSSandboxBackend,
      );
      expect(buildSandboxFromEnv({ workspaceRoot: tmpDir, mode: "none" })).toBeInstanceOf(
        NoSandboxBackend,
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
