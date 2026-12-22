import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";

import Fastify from "fastify";
import { describe, expect, it } from "vitest";

import {
  EightEncodingStreamRedactor,
  Rational,
  TeamFinOpsLedger,
  TenantRateLimiter,
  createPinnedUndiciAgent,
  installStandardHttpGovernance,
  loadPrefixedBaseSettingsEnv,
  parseTarEntriesSafe,
  pinnedFetch,
  readSandboxGitDiffSafely,
  redactByokTelemetryCopy,
  resolveStrictEnvironment,
} from "../src/index.js";

function makeTarHeader(name: string, typeflag: string, size: number): Buffer {
  const buf = Buffer.alloc(512, 0);
  buf.write(name, 0, Math.min(name.length, 100), "utf8");
  buf.write("0000644\0", 100, 8, "ascii");
  buf.write("0000000\0", 108, 8, "ascii");
  buf.write("0000000\0", 116, 8, "ascii");
  buf.write(`${size.toString(8).padStart(11, "0")}\0`, 124, 12, "ascii");
  buf.write("00000000000\0", 136, 12, "ascii");
  buf.fill(0x20, 148, 156);
  buf[156] = typeflag.charCodeAt(0);
  buf.write("ustar\0", 257, 6, "ascii");
  buf.write("00", 263, 2, "ascii");
  let sum = 0;
  for (let i = 0; i < 512; i += 1) sum += buf[i]!;
  buf.write(`${sum.toString(8).padStart(6, "0")}\0 `, 148, 8, "ascii");
  return buf;
}

describe("Wave R5 MeowCore security & runtime hardening", () => {
  it("P0-10: EightEncodingStreamRedactor never leaks special-char or >256-char boundary secrets", () => {
    const r1 = new EightEncodingStreamRedactor(["my!secret!token!99"]);
    const out1 = r1.feedChunk(`${"A".repeat(26)}my!secret!token!99${"B".repeat(56)}`) + r1.flush();
    expect(out1).not.toContain("my!secret!token!99");
    expect(out1).toContain("[REDACTED_SECRET]");

    const r2 = new EightEncodingStreamRedactor(["SuperSecretKey123456"]);
    const out2 =
      r2.feedChunk(`${"a".repeat(44)}SuperSecretKey123456${"b".repeat(310)}`) + r2.flush();
    expect(out2).not.toContain("SuperSecretKey123456");
    expect(out2).toContain("[REDACTED_SECRET]");

    // True cross-chunk split with URL-encoded special chars
    const secret = "my!secret!token!99";
    const encoded = encodeURIComponent(secret);
    const r3 = new EightEncodingStreamRedactor([secret]);
    const mid = Math.floor(encoded.length / 2);
    const out3 =
      r3.feedChunk(`${"X".repeat(120)}${encoded.slice(0, mid)}`) +
      r3.feedChunk(`${encoded.slice(mid)}${"Y".repeat(120)}`) +
      r3.flush();
    expect(out3).not.toContain(encoded);
    expect(out3).toContain("[REDACTED_SECRET]");
  });

  it("P0-16 & P1-13: resolveStrictEnvironment & /metrics fail closed when ANY env signal is production", async () => {
    expect(
      resolveStrictEnvironment("MEOWRAG", { NODE_ENV: "production", MEOW_ENV: "dev" }),
    ).toBe("production");
    expect(
      resolveStrictEnvironment("MEOWVOICE", { MEOWVOICE_PROFILE: "production", MEOW_ENV: "dev" }),
    ).toBe("production");
    const loaded = loadPrefixedBaseSettingsEnv(
      "MEOWGATE_",
      { NODE_ENV: "production", MEOW_ENV: "dev" },
      { fallbackToMeow: true },
    );
    expect(loaded.environment).toBe("production");

    const prevRagEnv = process.env["MEOWRAG_ENVIRONMENT"];
    const prevMetricsTok = process.env["MEOW_METRICS_BEARER_TOKEN"];
    process.env["MEOWRAG_ENVIRONMENT"] = "production";
    delete process.env["MEOW_METRICS_BEARER_TOKEN"];
    const app = Fastify();
    try {
      installStandardHttpGovernance(app, { serviceName: "MeowRAG" });
      const res = await app.inject({ method: "GET", url: "/metrics" });
      expect(res.statusCode).toBe(401);
    } finally {
      await app.close();
      if (prevRagEnv === undefined) delete process.env["MEOWRAG_ENVIRONMENT"];
      else process.env["MEOWRAG_ENVIRONMENT"] = prevRagEnv;
      if (prevMetricsTok === undefined) delete process.env["MEOW_METRICS_BEARER_TOKEN"];
      else process.env["MEOW_METRICS_BEARER_TOKEN"] = prevMetricsTok;
    }
  });

  it("P1-8: redactByokTelemetryCopy scrubs camelCase, header keys, and inline secrets", () => {
    const out = redactByokTelemetryCopy({
      accessToken: "ya29.a0AfH6SMB_real_google_oauth_token",
      "x-api-key": "sk-ant-real-key-1234567890123456",
      "x-goog-api-key": "AIzaSyD-1234567890123456789012345",
      detail:
        "upstream failed with Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig and sk-proj-12345678901234567890",
      safeCount: 42,
    });
    expect(out["accessToken"]).toBe("[redacted]");
    expect(out["x-api-key"]).toBe("[redacted]");
    expect(out["x-goog-api-key"]).toBe("[redacted]");
    expect(String(out["detail"])).not.toContain("sk-proj-");
    expect(String(out["detail"])).not.toContain("eyJhbGci");
    expect(out["safeCount"]).toBe(42);
  });

  it("P1-11: createPinnedUndiciAgent handles both all:true and all:false lookup signatures", async () => {
    const server = http.createServer((_req, res) => {
      res.end("pinned-ok");
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address();
    const port = typeof addr === "object" && addr ? addr.port : 0;
    try {
      const target = {
        scheme: "http" as const,
        hostname: "example.test",
        port,
        path: "/check",
        pinned_ip: "127.0.0.1",
        sni_host: "example.test",
        safe_accept_encoding: "identity, gzip",
      };
      const agent = createPinnedUndiciAgent(target);
      await agent.close();

      const { response, close } = await pinnedFetch(`http://example.test:${port}/check`, {
        pinnedTarget: target,
        timeoutMs: 3000,
      });
      expect(response.status).toBe(200);
      expect(await response.text()).toBe("pinned-ok");
      await close();
    } finally {
      server.close();
    }
  });

  it("P1-12: readSandboxGitDiffSafely copies .git/packed-refs so packed repos report clean status", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "meowcore-git-packed-"));
    try {
      execFileSync("git", ["init", "-b", "main"], { cwd: dir, stdio: "ignore" });
      execFileSync("git", ["config", "user.email", "test@example.invalid"], { cwd: dir });
      execFileSync("git", ["config", "user.name", "Test"], { cwd: dir });
      fs.writeFileSync(path.join(dir, "hello.txt"), "world\n", "utf8");
      execFileSync("git", ["add", "hello.txt"], { cwd: dir });
      execFileSync("git", ["commit", "-m", "init"], { cwd: dir, stdio: "ignore" });
      execFileSync("git", ["pack-refs", "--all"], { cwd: dir });
      const res = readSandboxGitDiffSafely(dir);
      expect(res["has_git"]).toBe(true);
      expect(res["status_lines"]).toEqual([]);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("P2-16: TeamFinOpsLedger releases reserved hold on duplicate dedupToken & TenantRateLimiter.close cleans up", async () => {
    const ledger = new TeamFinOpsLedger({
      "gpt-test": {
        input_per_1m: Rational.of(10, 1),
        cache_write_per_1m: Rational.of(10, 1),
        cache_read_per_1m: Rational.of(1, 1),
        output_per_1m: Rational.of(10, 1),
      },
    });
    ledger.setTeamBudget({
      org_id: "org1",
      team_id: "team1",
      monthly_hard_cap_usd: Rational.of(100, 1),
      soft_warn_ratio: Rational.of(8, 10),
      downgrade_model_id: "gpt-test",
    });
    const attr = {
      org_id: "org1",
      team_id: "team1",
      user_id: "u1",
      cost_center: "cc-1",
      project_id: "proj-1",
      harness_id: "test",
      model_id: "gpt-test",
    };
    const [r1] = ledger.reserveLlmBudget({
      attribution: attr,
      estimatedInputTokens: 1_000_000,
      maxOutputTokens: 0,
      dedupToken: "dup-1",
    });
    const [r2] = ledger.reserveLlmBudget({
      attribution: attr,
      estimatedInputTokens: 1_000_000,
      maxOutputTokens: 0,
      dedupToken: "dup-1",
    });
    ledger.commitLlmUsage(r1.reservation_id, { inputUncachedTokens: 100_000, outputTokens: 0 });
    ledger.commitLlmUsage(r2.reservation_id, { inputUncachedTokens: 100_000, outputTokens: 0 });
    // After committing both (second deduplicated), reserved hold must be 0 so only $1 committed counts
    expect(ledger.effectiveCommittedAndReserved("org1", "team1").toNumber()).toBeCloseTo(1, 5);

    const limiter = new TenantRateLimiter({
      maxRequestsPerMinute: 10,
      redisUrl: "redis://127.0.0.1:1",
    });
    await limiter.close();
    expect(limiter.usesRedis).toBe(false);
    const v = await limiter.check("t1", "/x", "GET");
    expect(v.allowed).toBe(true);
  });

  it("P1-11: parseTarEntriesSafe caps excessive PAX metadata records", () => {
    const blocks: Buffer[] = [];
    for (let i = 0; i < 40; i += 1) {
      blocks.push(makeTarHeader(`pax_${i}`, "x", 0));
    }
    blocks.push(Buffer.alloc(1024, 0));
    expect(() =>
      parseTarEntriesSafe(Buffer.concat(blocks), 1024 * 1024, { maxEntries: 5 }),
    ).toThrow(/TAR_METADATA_RECORD_CAP_EXCEEDED/);
  });
});
