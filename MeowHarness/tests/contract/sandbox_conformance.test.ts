/**
 * Cross-backend SandboxRuntimeProtocol conformance suite (L0-L3 OpenEnv + zero-secret env).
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

describe("Cross-backend SandboxRuntimeProtocol conformance (L0-L3)", () => {
  it.each(["no_sandbox", "local_os", "hardened_docker", "microvm"] as const)(
    "conforms to OpenEnv lifecycle and zero-secret env for %s",
    async (kind) => {
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowharness-sbx-"));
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
            sandboxId: "c1",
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

        expect((await backend.reset())["status"]).toBe("ready");
        expect((await backend.step({ op: "noop" }))["ok"]).toBe(true);

        if (backend.backend_name === "no_sandbox") {
          await expect(backend.execShell(["echo", "hi"])).rejects.toThrow(PolicyDeniedError);
        } else {
          const out = await backend.execShell(["node", "-e", "console.log(1)"]);
          expect(out["exit_code"]).toBe(0);
          const envKeys = Object.keys(out["env"] as Record<string, string>).sort();
          expect(envKeys).toEqual(["HOME", "LANG", "LC_ALL", "PATH"]);
        }

        await backend.close();
        expect((await backend.state())["closed"]).toBe(true);
        await expect(backend.step({ op: "after_close" })).rejects.toThrow(/closed/);
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    },
  );
});
