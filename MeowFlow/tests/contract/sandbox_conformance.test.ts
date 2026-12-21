/**
 * Cross-backend SandboxRuntimeProtocol conformance suite (OpenEnv 4 primitives + teardown).
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { describe, expect, it } from "vitest";

import {
  HardenedDockerSandboxBackend,
  LocalOSSandboxBackend,
  MicroVMSandboxBackend,
  NoSandboxBackend,
  PendingStartJournal,
  PolicyDeniedError,
  type SandboxExecRunner,
  type SandboxRuntimeProtocol,
} from "../../src/index.js";

const mockRunner: SandboxExecRunner = async (argv, env) => ({
  exit_code: 0,
  stdout: "ok",
  stderr: "",
  argv: [...argv],
  env: { ...env },
});

const SANDBOX_KINDS = [
  "no_sandbox",
  "local_os",
  "hardened_docker",
  "microvm_firecracker",
] as const;

describe.each(SANDBOX_KINDS)("SandboxRuntimeProtocol conformance (%s)", (kind) => {
  it("enforces OpenEnv lifecycle, zero-secret env, and closed guard", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowflow-sbx-"));
    try {
      const journal = new PendingStartJournal(path.join(tmpDir, "pending"));
      let backend: SandboxRuntimeProtocol;
      if (kind === "no_sandbox") {
        backend = new NoSandboxBackend();
      } else if (kind === "local_os") {
        backend = new LocalOSSandboxBackend({
          workspaceRoot: path.join(tmpDir, "ws"),
          probeFn: () => true,
          runner: mockRunner,
        });
      } else if (kind === "hardened_docker") {
        backend = new HardenedDockerSandboxBackend({
          sandboxId: "sb_contract_1",
          journal,
          runner: mockRunner,
        });
      } else {
        backend = new MicroVMSandboxBackend({
          provider: "firecracker",
          journal,
          runner: mockRunner,
        });
      }

      const resetInfo = await backend.reset();
      expect(resetInfo["status"]).toBe("ready");

      const stepOut = await backend.step({ type: "ping" });
      expect(stepOut["ok"]).toBe(true);

      const st = await backend.state();
      expect(st["closed"]).toBe(false);
      expect(st["steps"]).toBe(1);

      if (backend.backend_name === "no_sandbox") {
        await expect(backend.execShell(["node", "-e", "console.log(1)"])).rejects.toThrow(
          PolicyDeniedError,
        );
      } else {
        const execOut = await backend.execShell(["node", "-e", "console.log(1)"]);
        expect(execOut["exit_code"]).toBe(0);
        const env = execOut["env"] as Record<string, string>;
        expect(new Set(Object.keys(env))).toEqual(new Set(["PATH", "LANG", "LC_ALL", "HOME"]));
      }

      await backend.close();
      expect((await backend.state())["closed"]).toBe(true);
      await expect(backend.step({ type: "after_close" })).rejects.toThrow(/closed/i);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
