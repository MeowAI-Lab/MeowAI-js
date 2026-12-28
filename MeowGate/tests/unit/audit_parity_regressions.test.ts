/**
 * Regression tests for audited P1/P2 parity, security, and contract fixes in MeowGate.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { Rational } from "@meowai/core";
import { describe, expect, it } from "vitest";
import { z } from "zod";

import { parseCliArgs, runCli } from "../../src/cli.js";
import {
  BatchJobStatus,
  DEFAULT_DEV_GATE_ADMIN_TOKEN,
  DeterministicInvoiceTableParser,
  EightEncodingStreamScrubber,
  GateSettings,
  GeminiBatchHttpAdapter,
  MimeAndPageCostRouter,
  OpenAIBatchHttpAdapter,
  type TypedSchemaContract,
  createBatchItemRequest,
  quantizeTwoDecimals,
  runParallelInputGuardrail,
  runReadonlyShadowTraffic,
  safeJsonParseAndRepair,
  sha256Hex,
  validateTypedPayload,
} from "../../src/index.js";
import {
  HttpAuthRejection,
  createApp,
  issueGateBearerToken,
  verifyBearerPrincipal,
} from "../../src/server-entry.js";

function withTempEnv(overrides: Record<string, string | undefined>, fn: () => void): void {
  const prev = new Map<string, string | undefined>();
  for (const [k, v] of Object.entries(overrides)) {
    prev.set(k, process.env[k]);
    if (v === undefined) {
      delete process.env[k];
    } else {
      process.env[k] = v;
    }
  }
  try {
    fn();
  } finally {
    for (const [k, v] of prev.entries()) {
      if (v === undefined) {
        delete process.env[k];
      } else {
        process.env[k] = v;
      }
    }
  }
}

describe("Audited P1/P2 Parity & Security Regressions", () => {
  it("loads prefixed & MEOW_ fallback GateSettings fail-closed and validates MEOWGATE_PORT strictly", () => {
    // 1. MEOWGATE_ENVIRONMENT=production rejects default/weak secret fail-closed
    withTempEnv(
      {
        MEOWGATE_ENVIRONMENT: "production",
        MEOWGATE_ENV: undefined,
        MEOW_ENV: undefined,
        MEOWGATE_HMAC_SECRET: undefined,
        MEOW_HMAC_SECRET: undefined,
      },
      () => {
        expect(() => new GateSettings()).toThrow(/FAIL_CLOSED_SECRET_VIOLATION/);
      },
    );

    // 2. Weak secret or weak admin token in production -> rejected; strong secrets -> accepted
    const strongSecret = "k8Q9vR2xP7mN4wZ1cF6hJ3bL5yT0dS8aX9uV2eK4gM7";
    const strongAdminToken = "A9f3K7mQ2xR8wZ4cN6pL1vB5tY0hJ8dS";
    withTempEnv(
      {
        MEOWGATE_ENVIRONMENT: "production",
        MEOWGATE_HMAC_SECRET: "weak-dev-placeholder-secret-32chars-minimum",
        MEOWGATE_ADMIN_TOKEN: strongAdminToken,
      },
      () => {
        expect(() => new GateSettings()).toThrow(/FAIL_CLOSED_SECRET_VIOLATION/);
      },
    );
    withTempEnv(
      {
        MEOWGATE_ENVIRONMENT: "production",
        MEOWGATE_HMAC_SECRET: strongSecret,
        MEOWGATE_ADMIN_TOKEN: undefined,
      },
      () => {
        expect(() => new GateSettings()).toThrow(/FAIL_CLOSED_SECRET_VIOLATION/);
      },
    );
    withTempEnv(
      {
        MEOWGATE_ENVIRONMENT: "production",
        MEOWGATE_HMAC_SECRET: strongSecret,
        MEOWGATE_ADMIN_TOKEN: strongAdminToken,
        MEOWGATE_PORT: "0",
        MEOWGATE_ZDR_ENFORCED: "false",
        MEOWGATE_INFERENCE_GEO: "eu-central-1",
      },
      () => {
        const cfg = new GateSettings();
        expect(cfg.environment).toBe("production");
        expect(cfg.port).toBe(0);
        expect(cfg.zdr_enforced).toBe(false);
        expect(cfg.inference_geo).toBe("eu-central-1");
        expect(cfg.admin_token).toBe(strongAdminToken);
      },
    );

    // 3. Inherited MeowBaseSettings env vars fail-closed & MEOW_ENV fallback works
    withTempEnv(
      {
        MEOWGATE_ENVIRONMENT: undefined,
        MEOWGATE_ENV: undefined,
        MEOW_ENV: "production",
        MEOWGATE_HMAC_SECRET: undefined,
        MEOW_HMAC_SECRET: undefined,
      },
      () => {
        expect(() => new GateSettings()).toThrow(/FAIL_CLOSED_SECRET_VIOLATION/);
      },
    );
    withTempEnv({ MEOWGATE_TELEMETRY_PRIVACY_MODE: "full" }, () => {
      expect(() => new GateSettings()).toThrow(/FAIL_CLOSED_PRIVACY_VIOLATION/);
    });
    withTempEnv({ MEOWGATE_INNER_LLM_MAX_RETRIES: "2" }, () => {
      expect(() => new GateSettings()).toThrow();
    });
    withTempEnv({ MEOWGATE_CORS_ALLOWED_ORIGINS: "*", MEOWGATE_CORS_ALLOW_CREDENTIALS: "true" }, () => {
      expect(() => new GateSettings()).toThrow(/FAIL_CLOSED_CORS_VIOLATION/);
    });
    withTempEnv({ MEOWGATE_PORT: "abc" }, () => {
      expect(() => new GateSettings()).toThrow(/INVALID_ENV_INT/);
    });
  });

  it("defaults kill-switch tool_shedding empty shed_lanes: [] to batch and extraction", async () => {
    const app = createApp();
    const adminHdr = { authorization: `Bearer ${DEFAULT_DEV_GATE_ADMIN_TOKEN}` };
    try {
      const resp = await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        headers: adminHdr,
        payload: { level: "tool_shedding", shed_lanes: [] },
      });
      expect(resp.statusCode).toBe(200);
      expect(resp.json()["shed_lanes"]).toEqual(["batch", "extraction"]);
      expect(app.sidecar.kill_switch.shed_lanes.has("batch")).toBe(true);
      expect(app.sidecar.kill_switch.shed_lanes.has("extraction")).toBe(true);
    } finally {
      await app.close();
    }
  });

  it("scrubs RFC 3986 !'()* encodings and ASCII \\uXXXX JSON escapes in 8-encoding DLP", () => {
    const asciiSecret = "tok!en'1(2)*3";
    const scrubber = new EightEncodingStreamScrubber([asciiSecret]);
    const rfc3986 = encodeURIComponent(asciiSecret).replace(
      /[!'()*]/g,
      (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`,
    );
    expect(rfc3986).toContain("%21");
    expect(rfc3986).toContain("%27");
    expect(rfc3986).toContain("%28");
    expect(rfc3986).toContain("%29");
    expect(rfc3986).toContain("%2A");
    const scrubbedRfc = scrubber.scrubComplete(`leak=${rfc3986} done`);
    expect(scrubbedRfc).not.toContain(rfc3986);
    expect(scrubbedRfc).toContain("[SECRET_REDACTED]");

    const unicodeSecret = "密钥_Token99";
    const uScrubber = new EightEncodingStreamScrubber([unicodeSecret]);
    const asciiJsonEscaped = "\\u5bc6\\u94a5_Token99";
    const scrubbedUni = uScrubber.scrubComplete(`{"k":"${asciiJsonEscaped}"}`);
    expect(scrubbedUni).not.toContain(asciiJsonEscaped);
    expect(scrubbedUni).toContain("[SECRET_REDACTED]");
  });

  it("aborts mainFn in runParallelInputGuardrail when guardFn throws", async () => {
    let mainAborted = false;
    await expect(
      runParallelInputGuardrail({
        guardFn: async () => {
          throw new Error("guardrail backend timeout");
        },
        mainFn: async (signal) =>
          new Promise<string>((resolve, reject) => {
            const timer = setTimeout(() => resolve("should_not_finish"), 5000);
            signal?.addEventListener("abort", () => {
              clearTimeout(timer);
              mainAborted = true;
              reject(new Error("aborted"));
            });
          }),
        hasSideEffects: false,
      }),
    ).rejects.toThrow("guardrail backend timeout");
    expect(mainAborted).toBe(true);
  });

  it("enforces CLI exit codes, parseArgs strict flags, --flag=value syntax, and --port 0", async () => {
    expect(await runCli([])).toBe(2);
    expect(await runCli(["--help"])).toBe(0);
    expect(await runCli(["-h"])).toBe(0);
    expect(await runCli(["serve", "--help"])).toBe(0);
    expect(await runCli(["version"])).toBe(0);
    expect(await runCli(["nonexistent_cmd"])).toBe(2);
    expect(await runCli(["--unknown-flag"])).toBe(2);
    expect(await runCli(["serve", "--unknown"])).toBe(2);
    expect(await runCli(["serve", "--port", "abc"])).toBe(2);
    expect(await runCli(["serve", "--port=abc"])).toBe(2);
    expect(await runCli(["serve", "--port"])).toBe(2);
    expect(await runCli(["serve", "--port", "-1"])).toBe(2);
    expect(await runCli(["serve", "--port=70000"])).toBe(2);
    expect(await runCli(["serve", "--tenant-id", "t1"])).toBe(2);
    expect(await runCli(["route", "--port", "8095", "hello"])).toBe(2);
    expect(await runCli(["route", "--tenant-id"])).toBe(2);
    expect(await runCli(["route"])).toBe(2);
    expect(await runCli(["route", "--tenant-id=tenant_eq", "status inquiry"])).toBe(0);

    // Verify parseCliArgs handles --port 0, --host, --sqlite-path, and mcp-stdio cleanly
    expect(
      parseCliArgs([
        "serve",
        "--host",
        "0.0.0.0",
        "--port",
        "0",
        "--sqlite-path",
        "/tmp/gate_test.db",
      ]),
    ).toEqual({
      kind: "serve",
      host: "0.0.0.0",
      port: 0,
      sqlitePath: "/tmp/gate_test.db",
    });
    expect(parseCliArgs(["serve", "--port=0"])).toMatchObject({ kind: "serve", port: 0 });
    expect(parseCliArgs(["mcp-stdio", "--sqlite-path=/tmp/mcp.db"])).toEqual({
      kind: "mcp-stdio",
      sqlitePath: "/tmp/mcp.db",
    });
  });

  it("applies banker's rounding in quantizeTwoDecimals, rejects multi-dot amounts, and handles empty pageProbes", () => {
    // Banker's rounding (round-half-to-even)
    expect(quantizeTwoDecimals(Rational.fromString("0.005")).equals(Rational.of(0, 100))).toBe(true);
    expect(quantizeTwoDecimals(Rational.fromString("0.015")).equals(Rational.of(2, 100))).toBe(true);
    expect(quantizeTwoDecimals(Rational.fromString("0.025")).equals(Rational.of(2, 100))).toBe(true);
    expect(quantizeTwoDecimals(Rational.fromString("0.035")).equals(Rational.of(4, 100))).toBe(true);
    expect(quantizeTwoDecimals(Rational.fromString("-0.025")).equals(Rational.of(-2, 100))).toBe(
      true,
    );
    expect(quantizeTwoDecimals(Rational.fromString("-0.035")).equals(Rational.of(-4, 100))).toBe(
      true,
    );

    // Multi-dot amounts like "1.2.3" are rejected cleanly in both KV fields and table lines
    const parser = new DeterministicInvoiceTableParser();
    const [recKv] = parser.parseText(
      "发票号: INV-BAD-DOT\n不含税合计: 1.2.3\n税额: 0.0.1\n价税合计: 9.8.7\n",
    );
    expect(recKv.net_amount).toBeNull();
    expect(recKv.tax_amount).toBeNull();
    expect(recKv.gross_amount).toBeNull();

    const [recTbl, tblErrs] = parser.parseText(
      "发票号: INV-BAD-LINE\n| SKU-1 | Unit | 2 | 1.2.3 | 2.4.6 |\n",
    );
    expect(recTbl.lines).toHaveLength(0);
    expect(tblErrs.some((e) => e.includes("LINE_AMOUNT_MALFORMED"))).toBe(true);

    // Empty pageProbes: [] falls back to default single digital probe
    const emptyProbes = new MimeAndPageCostRouter().routeDocument({
      mimeType: "application/pdf",
      pageProbes: [],
    });
    expect(emptyProbes).toHaveLength(1);
    expect(emptyProbes[0]?.tier).toBe("flash_text");
  });

  it("allows booleans in number | boolean unions and repairs double-encoded JSON with trailing prose", () => {
    const UnionZod = z
      .object({
        flag_or_num: z.union([z.number(), z.boolean()]),
        anyof_flag_or_int: z.union([z.number().int(), z.boolean()]),
      })
      .strict();
    type UnionPayload = z.infer<typeof UnionZod>;
    const unionContract: TypedSchemaContract<UnionPayload> = {
      name: "UnionTest",
      zodSchema: UnionZod,
      jsonSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          flag_or_num: { type: ["number", "boolean"] },
          anyof_flag_or_int: { anyOf: [{ type: "integer" }, { type: "boolean" }] },
        },
        required: ["flag_or_num", "anyof_flag_or_int"],
      },
    };

    const validBool = validateTypedPayload(
      { flag_or_num: true, anyof_flag_or_int: false },
      unionContract,
    );
    expect(validBool).toEqual({ flag_or_num: true, anyof_flag_or_int: false });

    const validNum = validateTypedPayload({ flag_or_num: 3.5, anyof_flag_or_int: 7 }, unionContract);
    expect(validNum).toEqual({ flag_or_num: 3.5, anyof_flag_or_int: 7 });

    // Double-encoded JSON string literal followed by trailing prose
    const doubleWithProse = `${JSON.stringify(JSON.stringify({ status: "ok", count: 2 }))} Here is the explanation.`;
    const [parsed, repaired] = safeJsonParseAndRepair(doubleWithProse);
    expect(repaired).toBe(true);
    expect(parsed).toEqual({ status: "ok", count: 2 });
  });

  it("compares shadow results order-independently via JCS and supports Uint8Array in sha256Hex", async () => {
    const [, report] = await runReadonlyShadowTraffic({
      primaryFn: async () => ({ a: 1, b: { y: 2, x: 3 } }),
      shadowFn: async () => ({ b: { x: 3, y: 2 }, a: 1 }),
      shadowHasWriteSideEffects: false,
    });
    expect(report["shadow_executed"]).toBe(true);
    expect(report["matched"]).toBe(true);

    const bytes = new Uint8Array([109, 101, 111, 119]);
    expect(sha256Hex(bytes)).toBe(sha256Hex(Buffer.from(bytes)));
  });

  it("treats empty error: {} as success and falls back on empty Gemini state string", async () => {
    const oaiFetch: typeof fetch = async (input) => {
      const url = new URL(typeof input === "string" ? input : input.toString());
      if (url.pathname.endsWith("/batches/b_empty_err")) {
        return new Response(
          JSON.stringify({ id: "b_empty_err", status: "completed", output_file_id: "f_out" }),
          { status: 200 },
        );
      }
      if (url.pathname.endsWith("/files/f_out/content")) {
        const line = JSON.stringify({
          custom_id: "i1",
          error: {},
          response: { body: { choices: [{ message: { content: '{"ok":true}' } }] } },
        });
        return new Response(`${line}\n`, { status: 200 });
      }
      return new Response("not found", { status: 404 });
    };
    const oai = new OpenAIBatchHttpAdapter({ apiKey: "k", fetchImpl: oaiFetch });
    const oaiRes = await oai.getBatchResults("b_empty_err");
    expect(oaiRes).toHaveLength(1);
    expect(oaiRes[0]?.ok).toBe(true);
    expect(oaiRes[0]?.data).toEqual({ ok: true });

    const gemFetch: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          name: "batches/g_empty",
          metadata: { state: "" },
          done: true,
          response: {
            inlinedResponses: {
              inlinedResponses: [
                {
                  metadata: { key: "g1" },
                  error: {},
                  response: { candidates: [{ content: { parts: [{ text: '{"v":1}' }] } }] },
                },
              ],
            },
          },
        }),
        { status: 200 },
      );
    const gem = new GeminiBatchHttpAdapter({ apiKey: "k", fetchImpl: gemFetch });
    const gemStatus = await gem.getBatchStatus("g_empty");
    expect(gemStatus.status).toBe(BatchJobStatus.COMPLETED);
    const gemRes = await gem.getBatchResults("g_empty");
    expect(gemRes).toHaveLength(1);
    expect(gemRes[0]?.ok).toBe(true);
    expect(gemRes[0]?.data).toEqual({ v: 1 });

    // Confirm Dockerfile tightens builder/runtime copies, prunes devDeps, and preserves /data ownership
    const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
    const dockerfile = fs.readFileSync(path.join(root, "Dockerfile"), "utf8");
    expect(dockerfile).toContain("mkdir -p /data");
    expect(dockerfile).toContain("10001:10001 /data");
    expect(dockerfile).toContain("npm prune --omit=dev");
    expect(dockerfile).toContain("COPY MeowCore/src /workspace/MeowCore/src");
    expect(dockerfile).toContain("COPY MeowGate/src /workspace/MeowGate/src");
    expect(dockerfile).not.toContain("COPY MeowCore /workspace/MeowCore");
    expect(dockerfile).not.toContain("COPY MeowGate /workspace/MeowGate");
    expect(dockerfile).not.toContain("tests");
    expect(createBatchItemRequest({ item_id: "x", payload: {} }).item_id).toBe("x");
  });

  it("accepts POST /mcp with Accept: */* via @meowai/core bridge and preserves empty MEOWGATE_HMAC_SECRET semantics", async () => {
    const app = createApp();
    const token = issueGateBearerToken({
      tenantId: "tenant_mcp",
      userId: "usr_mcp",
      roles: ["engineer"],
    });
    try {
      const resp = await app.inject({
        method: "POST",
        url: "/mcp",
        headers: {
          authorization: `Bearer ${token}`,
          accept: "*/*",
          "content-type": "application/json",
          "mcp-method": "tools/list",
        },
        payload: { jsonrpc: "2.0", id: 1, method: "tools/list", params: {} },
      });
      expect(resp.statusCode).toBe(200);
      expect(resp.headers["x-observed-mcp-method"]).toBe("tools/list");
      expect(resp.body).toContain("meowgate_route");
    } finally {
      await app.close();
    }

    // MEOWGATE_HMAC_SECRET="" must NOT silently fall back to DEFAULT_DEV_GATE_HMAC_SECRET
    withTempEnv({ MEOWGATE_HMAC_SECRET: "" }, () => {
      expect(() => verifyBearerPrincipal(`Bearer ${token}`)).toThrow(HttpAuthRejection);
    });
    withTempEnv({ MEOWGATE_HMAC_SECRET: undefined }, () => {
      const principal = verifyBearerPrincipal(`Bearer ${token}`);
      expect(principal.tenant_id).toBe("tenant_mcp");
    });
  });
});
