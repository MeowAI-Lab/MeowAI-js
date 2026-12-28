import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";

import { extractSentinelJson } from "@meowai/core";
import { describe, expect, it } from "vitest";

import {
  MeowHarnessService,
  PermissionMode,
  PermissionTier,
  Principal,
} from "../../src/index.js";
import { runChatRepl, runCli } from "../../src/cli.js";
import { HARNESS_MCP_TOOL_NAMES } from "../../src/mcp-entry.js";
import { createApp } from "../../src/server-entry.js";

function createTestWorkspace(): { root: string; skillsDir: string } {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "mh-dual-"));
  const skillsDir = path.join(root, ".agents", "skills");
  fs.mkdirSync(path.join(skillsDir, "repo_review"), { recursive: true });
  fs.writeFileSync(
    path.join(skillsDir, "repo_review", "SKILL.md"),
    [
      "---",
      "name: repo_review",
      "description: 'USE FOR: inspecting code. DO NOT USE FOR: shell exec.'",
      "---",
      "Inspect files carefully.",
    ].join("\n"),
    "utf8",
  );
  fs.writeFileSync(path.join(root, "AGENTS.md"), "# Agents\nSee [GOALS.md](GOALS.md).\n", "utf8");
  fs.writeFileSync(path.join(root, "GOALS.md"), "# Goals\n1. Stay healthy.\n", "utf8");
  fs.writeFileSync(path.join(root, "PROMPTS.md"), "# Prompts\nStatic prefix.\n", "utf8");
  fs.writeFileSync(
    path.join(root, "sample.ts"),
    "export function computeDelta(a: number, b: number): number { return a - b; }\n",
    "utf8",
  );
  return { root, skillsDir };
}

async function captureCli(argv: readonly string[]): Promise<{
  code: number;
  stdout: string;
  stderr: string;
}> {
  let out = "";
  let err = "";
  const origOut = process.stdout.write.bind(process.stdout);
  const origErr = process.stderr.write.bind(process.stderr);
  process.stdout.write = ((chunk: string | Uint8Array) => {
    out += typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8");
    return true;
  }) as typeof process.stdout.write;
  process.stderr.write = ((chunk: string | Uint8Array) => {
    err += typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8");
    return true;
  }) as typeof process.stderr.write;
  try {
    const code = await runCli(argv);
    return { code, stdout: out, stderr: err };
  } finally {
    process.stdout.write = origOut;
    process.stderr.write = origErr;
  }
}

describe("Wave 4 MeowHarness Dual-Mode Surfaces (SDK / REST / 14-Tool MCP / CLI + chat REPL)", () => {
  it("supports full E2E and atomic component invocation via SDK, REST+SSE, 413 body cap & blocks /v1/components/codeact", async () => {
    const { root, skillsDir } = createTestWorkspace();
    const svc = new MeowHarnessService({ workspaceRoot: root, skillsRoot: skillsDir });
    const app = createApp(svc, { maxBodyBytes: 4096 });
    const headers = {
      host: "127.0.0.1",
      authorization: "Bearer dev-eng-token",
    };

    try {
      // 1. Healthz includes release_bundle & components (with codeact_http_exposed=false)
      const healthRes = await app.inject({ method: "GET", url: "/healthz", headers: { host: "127.0.0.1" } });
      expect(healthRes.statusCode).toBe(200);
      const healthBody = healthRes.json() as Record<string, unknown>;
      expect(healthBody["release_bundle"]).toBeDefined();
      expect((healthBody["components"] as Record<string, unknown>)["codeact_http_exposed"]).toBe(
        false,
      );

      // 2. End-to-end Run + GetRun + Stream SSE + Rewind Session
      const startRes = await app.inject({
        method: "POST",
        url: "/v1/runs",
        headers,
        payload: { prompt: "Summarize repository health", mode: PermissionMode.PLAN },
      });
      expect(startRes.statusCode).toBe(200);
      const runView = startRes.json() as Record<string, unknown>;
      expect(runView["status"]).toBe("completed");
      const runId = String(runView["run_id"]);
      const sessionId = String(runView["session_id"]);

      const getRes = await app.inject({ method: "GET", url: `/v1/runs/${runId}`, headers });
      expect(getRes.statusCode).toBe(200);
      expect((getRes.json() as Record<string, unknown>)["run_id"]).toBe(runId);

      const streamRes = await app.inject({
        method: "GET",
        url: `/v1/runs/${runId}/stream`,
        headers,
      });
      expect(streamRes.statusCode).toBe(200);
      expect(streamRes.body).toContain(": ping");

      const rewindRes = await app.inject({
        method: "POST",
        url: `/v1/sessions/${sessionId}/rewind`,
        headers,
        payload: { mode: "summarize_from" },
      });
      expect(rewindRes.statusCode).toBe(200);
      expect((rewindRes.json() as Record<string, unknown>)["session_id"]).toBe(sessionId);

      // 3. Atomic Component REST Endpoints
      const listComp = await app.inject({ method: "GET", url: "/v1/components", headers });
      expect(listComp.statusCode).toBe(200);

      const polDeny = await app.inject({
        method: "POST",
        url: "/v1/components/policy-check",
        headers,
        payload: {
          tool_name: "shell_exec",
          arguments: { command: "git reset --hard" },
          permission_tier: PermissionTier.L2_HIGH_RISK_WRITE,
        },
      });
      expect(polDeny.statusCode).toBe(200);
      expect((polDeny.json() as Record<string, unknown>)["allowed"]).toBe(false);

      const verifyRes = await app.inject({
        method: "POST",
        url: "/v1/components/verify",
        headers,
        payload: { workspace_mutated: true, check_doc_gardening: true },
      });
      expect(verifyRes.statusCode).toBe(200);
      expect((verifyRes.json() as Record<string, unknown>)["passed"]).toBe(true);

      const compactRes = await app.inject({
        method: "POST",
        url: "/v1/components/compact",
        headers,
        payload: {
          messages: [
            { role: "system", content: "rules", pinned: true },
            { role: "user", content: "task 1" },
            { role: "assistant", content: "step 1" },
            { role: "user", content: "task 2" },
          ],
        },
      });
      expect(compactRes.statusCode).toBe(200);
      expect((compactRes.json() as Record<string, unknown>)["before_count"]).toBe(4);

      const skillsRes = await app.inject({ method: "GET", url: "/v1/components/skills", headers });
      expect(skillsRes.statusCode).toBe(200);
      expect((skillsRes.json() as Record<string, unknown>)["count"]).toBe(1);

      const actRes = await app.inject({
        method: "POST",
        url: "/v1/components/skills/repo_review/activate",
        headers,
      });
      expect(actRes.statusCode).toBe(200);
      expect((actRes.json() as Record<string, unknown>)["name"]).toBe("repo_review");

      const mapRes = await app.inject({ method: "GET", url: "/v1/components/repomap", headers });
      expect(mapRes.statusCode).toBe(200);
      expect(String((mapRes.json() as Record<string, unknown>)["repo_map"])).toContain("computeDelta");

      const gardenRes = await app.inject({ method: "GET", url: "/v1/components/garden", headers });
      expect(gardenRes.statusCode).toBe(200);
      expect((gardenRes.json() as Record<string, unknown>)["healthy"]).toBe(true);

      // 4. Hard ban: HTTP NEVER exposes /v1/components/codeact!
      const codeActRes = await app.inject({
        method: "POST",
        url: "/v1/components/codeact",
        headers,
        payload: { code: "return 1;" },
      });
      expect(codeActRes.statusCode).toBe(404);

      // 5. Streaming Body Limit Hook returns 413 on oversized body
      const tooBig = await app.inject({
        method: "POST",
        url: "/v1/runs",
        headers,
        payload: { prompt: "x".repeat(8192) },
      });
      expect(tooBig.statusCode).toBe(413);
    } finally {
      await app.close();
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it("exposes exact 14 dual-mode MCP tools and statically forbids check_inbox, remove_worktree & codeact", async () => {
    const { root, skillsDir } = createTestWorkspace();
    const svc = new MeowHarnessService({ workspaceRoot: root, skillsRoot: skillsDir });
    const app = createApp(svc);
    const mcpHeaders = {
      host: "127.0.0.1",
      authorization: "Bearer dev-eng-token",
      accept: "application/json, text/event-stream",
      "content-type": "application/json",
    };

    try {
      const listRes = await app.inject({
        method: "POST",
        url: "/mcp",
        headers: mcpHeaders,
        payload: { jsonrpc: "2.0", id: 1, method: "tools/list", params: {} },
      });
      expect(listRes.statusCode).toBe(200);
      const listJson = listRes.json() as {
        result: { tools: Array<{ name: string }> };
      };
      const toolNames = listJson.result.tools.map((t) => t.name);
      expect(toolNames.length).toBe(HARNESS_MCP_TOOL_NAMES.length);
      expect([...toolNames].sort()).toEqual([...HARNESS_MCP_TOOL_NAMES].sort());
      // Static security assertion: never expose host-only or CodeAct tools via MCP
      for (const forbidden of ["check_inbox", "remove_worktree", "codeact", "harness_codeact"]) {
        expect(toolNames).not.toContain(forbidden);
      }

      // Call an atomic MCP tool (harness_policy_check)
      const polCall = await app.inject({
        method: "POST",
        url: "/mcp",
        headers: mcpHeaders,
        payload: {
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: {
            name: "harness_policy_check",
            arguments: {
              tool_name: "shell_exec",
              arguments: { command: "git reset --hard" },
            },
          },
        },
      });
      expect(polCall.statusCode).toBe(200);
      const polText = (polCall.json() as { result: { content: Array<{ text: string }> } }).result
        .content[0]!.text;
      expect((JSON.parse(polText) as Record<string, unknown>)["allowed"]).toBe(false);

      // Call E2E MCP tool (harness_start_run) then harness_get_run
      const runCall = await app.inject({
        method: "POST",
        url: "/mcp",
        headers: mcpHeaders,
        payload: {
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: {
            name: "harness_start_run",
            arguments: { prompt: "MCP dual-mode smoke" },
          },
        },
      });
      expect(runCall.statusCode).toBe(200);
      const runPayload = JSON.parse(
        (runCall.json() as { result: { content: Array<{ text: string }> } }).result.content[0]!
          .text,
      ) as Record<string, unknown>;
      expect(runPayload["status"]).toBe("completed");

      const getCall = await app.inject({
        method: "POST",
        url: "/mcp",
        headers: mcpHeaders,
        payload: {
          jsonrpc: "2.0",
          id: 4,
          method: "tools/call",
          params: {
            name: "harness_get_run",
            arguments: { run_id: String(runPayload["run_id"]) },
          },
        },
      });
      expect(getCall.statusCode).toBe(200);
      const fetched = JSON.parse(
        (getCall.json() as { result: { content: Array<{ text: string }> } }).result.content[0]!
          .text,
      ) as Record<string, unknown>;
      expect(fetched["run_id"]).toBe(runPayload["run_id"]);
    } finally {
      await app.close();
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it("supports CLI headless --json-sentinel, atomic subcommands, non-zero exit on deny & interactive chat REPL slash commands", async () => {
    const { root, skillsDir } = createTestWorkspace();
    const scaffoldDir = path.join(root, "scaffold_proj");
    try {
      const info = await captureCli(["info"]);
      expect(info.code).toBe(0);
      expect(info.stdout).toContain('"release_bundle"');

      const sentinelRun = await captureCli([
        "run",
        "-p",
        "Check status",
        "--workspace",
        root,
        "--skills-dir",
        skillsDir,
        "--json-sentinel",
      ]);
      expect(sentinelRun.code).toBe(0);
      const parsedRun = extractSentinelJson(sentinelRun.stdout);
      expect(parsedRun["status"]).toBe("completed");

      const denyPol = await captureCli([
        "policy-check",
        "--tool",
        "shell_exec",
        "--command",
        "git reset --hard",
      ]);
      expect(denyPol.code).toBe(1);
      expect(JSON.parse(denyPol.stdout)["allowed"]).toBe(false);

      const allowPol = await captureCli([
        "policy-check",
        "--tool",
        "read_file",
        "--tier",
        "L0_READ",
      ]);
      expect(allowPol.code).toBe(0);
      expect(JSON.parse(allowPol.stdout)["allowed"]).toBe(true);

      const verifyRes = await captureCli(["verify", "--workspace", root, "--doc-gardening"]);
      expect(verifyRes.code).toBe(0);

      const skList = await captureCli(["skills", "list", "--skills-dir", skillsDir]);
      expect(skList.code).toBe(0);
      expect(JSON.parse(skList.stdout)["count"]).toBe(1);

      const skAct = await captureCli([
        "skills",
        "activate",
        "repo_review",
        "--skills-dir",
        skillsDir,
      ]);
      expect(skAct.code).toBe(0);
      expect(JSON.parse(skAct.stdout)["name"]).toBe("repo_review");

      const rmRes = await captureCli(["repomap", "--workspace", root]);
      expect(rmRes.code).toBe(0);
      expect(String(JSON.parse(rmRes.stdout)["repo_map"])).toContain("computeDelta");

      const scInit = await captureCli(["scaffold", "init", "--workspace", scaffoldDir, "--name", "s1"]);
      expect(scInit.code).toBe(0);
      const scSmoke = await captureCli(["scaffold", "smoke", "--workspace", scaffoldDir]);
      expect(scSmoke.code).toBe(0);

      const gardenRes = await captureCli(["garden", "--workspace", root]);
      expect(gardenRes.code).toBe(0);

      const sessRes = await captureCli(["sessions"]);
      expect(sessRes.code).toBe(0);

      // Interactive chat REPL slash commands via simulated PassThrough streams
      const replSvc = new MeowHarnessService({ workspaceRoot: root, skillsRoot: skillsDir });
      const input = new PassThrough();
      const output = new PassThrough();
      let replOut = "";
      output.on("data", (c: Buffer) => {
        replOut += c.toString("utf8");
      });
      input.write(
        [
          "/help",
          "/status",
          "/act",
          "/plan",
          "/skills",
          "/verify",
          "Inspect workspace health",
          "/fork",
          "/rewind conversation_only",
          "/exit",
          "",
        ].join("\n"),
      );
      input.end();
      try {
        const code = await runChatRepl({
          service: replSvc,
          principal: new Principal({ tenant_id: "tenant_default", user_id: "repl_user" }),
          input,
          output,
        });
        expect(code).toBe(0);
        expect(replOut).toContain("Commands: /plan | /act");
        expect(replOut).toContain("[mode] switched to acceptEdits");
        expect(replOut).toContain("[mode] switched to plan");
        expect(replOut).toContain("[completed]");
        expect(replOut).toContain("[fork] active session is now");
        expect(replOut).toContain("Bye.");
      } finally {
        await replSvc.aclose();
      }
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
});
