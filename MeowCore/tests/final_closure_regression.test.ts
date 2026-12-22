import http from "node:http";
import type { AddressInfo } from "node:net";

import Fastify from "fastify";
import { describe, expect, it } from "vitest";

import {
  DEFAULT_LOCAL_HOSTS,
  DEFAULT_MODEL_PRICING,
  DrfFairScheduler,
  EightEncodingStreamRedactor,
  MeowSpanRecord,
  OpenAICompatibleChatAdapter,
  OpenAICompatibleConfig,
  OtlpHttpSpanExporter,
  TeamFinOpsLedger,
  createBillingAttribution,
  mountStandardOpsRoutes,
  parseTarEntriesSafe,
  pinnedFetch,
  resolveAllowedHosts,
} from "../src/index.js";

function makeTarHeader(name: string, size = 0): Buffer {
  const header = Buffer.alloc(512, 0);
  header.write(name, 0, Math.min(name.length, 100), "utf8");
  header.write("0000644\0", 100, 8, "ascii");
  header.write("0000000\0", 108, 8, "ascii");
  header.write("0000000\0", 116, 8, "ascii");
  header.write(`${size.toString(8).padStart(11, "0")}\0`, 124, 12, "ascii");
  header.write("00000000000\0", 136, 12, "ascii");
  header.fill(0x20, 148, 156);
  header[156] = 0x30; // '0' regular file
  header.write("ustar\0", 257, 6, "ascii");
  header.write("00", 263, 2, "ascii");
  let checksum = 0;
  for (let i = 0; i < 512; i += 1) {
    checksum += header[i]!;
  }
  header.write(`${checksum.toString(8).padStart(6, "0")}\0 `, 148, 8, "ascii");
  return header;
}

describe("Track A Final Closure Regression Tests (MeowCore)", () => {
  it("[P0-02] EightEncodingStreamRedactor never leaks trailing sk-proj-/sk-ant- keys after earlier redactions", () => {
    const redactor = new EightEncodingStreamRedactor();
    const firstKey = ["sk", "proj", "AAAABBBBCCCCDDDDEEEEFFFF1111222233334444"].join("-");
    const secondKeyPart1 = ["sk", "ant", "api03", "XXXXYYYYZZZZ11112222"].join("-");
    const secondKeyPart2 = "33334444555566667777888899990000";
    // Pad enough text before/between so combined.length > holdback (64) and cut would slice into secondKey if offset wasn't shifted
    const chunk1 = `${"x".repeat(40)} ${firstKey} ${"y".repeat(30)} ${secondKeyPart1}`;
    const chunk2 = `${secondKeyPart2} done.`;

    const out1 = redactor.feedChunk(chunk1);
    const out2 = redactor.feedChunk(chunk2);
    const out3 = redactor.flush();
    const fullOut = out1 + out2 + out3;

    expect(out1).not.toContain("sk-proj-");
    expect(out1).not.toContain("sk-ant-");
    expect(out1).not.toContain("XXXXYYYY");
    expect(fullOut).not.toContain("AAAABBBB");
    expect(fullOut).not.toContain("XXXXYYYY");
    expect(fullOut).not.toContain("55556666");
    expect(fullOut.match(/\[REDACTED_KEY\]/g)?.length).toBe(2);
    expect(fullOut).toContain("done.");
  });

  it("[Core-P1-1] parseTarEntriesSafe enforces options.maxEntries on regular TAR entries", () => {
    const blocks: Buffer[] = [];
    for (let i = 0; i < 10; i += 1) {
      blocks.push(makeTarHeader(`file_${i}.txt`, 0));
    }
    blocks.push(Buffer.alloc(1024, 0));
    const archive = Buffer.concat(blocks);

    expect(() => parseTarEntriesSafe(archive, 1024 * 1024, { maxEntries: 5 })).toThrow(
      /TAR_ENTRY_CAP_EXCEEDED/,
    );
    const ok = parseTarEntriesSafe(archive, 1024 * 1024, { maxEntries: 10 });
    expect(ok).toHaveLength(10);
  });

  it("[Core-P1-2] pinnedFetch cancels unread body on close() without hanging and enforces safe Accept-Encoding", async () => {
    let seenAcceptEncoding: string | string[] | undefined;
    const server = http.createServer((req, res) => {
      seenAcceptEncoding = req.headers["accept-encoding"];
      res.writeHead(200, { "Content-Type": "text/plain" });
      // Write a chunk and keep stream open so an uncancelled body would hang agent.close()
      res.write("chunk-1\n");
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = (server.address() as AddressInfo).port;
    try {
      const { response, pinned, close } = await pinnedFetch(`http://127.0.0.1:${port}/stream`, {
        headers: {
          "accept-encoding": "br, zstd",
          "Accept-Encoding": "br",
        },
        timeoutMs: 5000,
        pinnedTarget: {
          scheme: "http",
          hostname: "127.0.0.1",
          port,
          path: "/stream",
          pinned_ip: "127.0.0.1",
          sni_host: "127.0.0.1",
          safe_accept_encoding: "identity, gzip",
        },
      });
      expect(response.status).toBe(200);
      expect(seenAcceptEncoding).toBe(pinned.safe_accept_encoding);

      // Must resolve rapidly without waiting for timeoutMs (5000ms)
      const start = Date.now();
      await close();
      expect(Date.now() - start).toBeLessThan(2000);
    } finally {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it("[Core-P1-3] TeamFinOpsLedger prevents double-charge after dedupTokens eviction and bounds terminal reservations", () => {
    const ledger = new TeamFinOpsLedger(undefined, {
      maxDedupTokens: 100,
      maxReservations: 5,
    });
    const attr = createBillingAttribution({ model_id: "gpt-4o-mini" });

    // 1. Reserve and commit one reservation
    const [firstRes] = ledger.reserveLlmBudget({
      attribution: attr,
      estimatedInputTokens: 1000,
      maxOutputTokens: 1000,
      dedupToken: "tok-first",
    });
    const firstCost = ledger.commitLlmUsage(firstRes.reservation_id, {
      inputUncachedTokens: 1000,
      outputTokens: 500,
    });
    expect(firstCost.toNumber()).toBeGreaterThan(0);

    // 2. Keep an active RESERVED entry intact while creating > maxReservations terminal entries
    const [activeRes] = ledger.reserveLlmBudget({
      attribution: attr,
      estimatedInputTokens: 100,
      maxOutputTokens: 100,
    });

    // Evict dedupTokens by creating & committing 105 distinct reservations
    for (let i = 0; i < 105; i += 1) {
      const [r] = ledger.reserveLlmBudget({
        attribution: attr,
        estimatedInputTokens: 100,
        maxOutputTokens: 100,
        dedupToken: `tok-evict-${i}`,
      });
      ledger.commitLlmUsage(r.reservation_id, {
        inputUncachedTokens: 100,
        outputTokens: 50,
      });
    }

    // Active reservation must still be present and committable
    const activeCost = ledger.commitLlmUsage(activeRes.reservation_id, {
      inputUncachedTokens: 100,
      outputTokens: 50,
    });
    expect(activeCost.toNumber()).toBeGreaterThan(0);

    // Re-committing a still-retained COMMITTED reservation after its dedupToken was evicted must NOT double-charge
    const ledger2 = new TeamFinOpsLedger(undefined, {
      maxDedupTokens: 100,
      maxReservations: 200,
    });
    const [r0] = ledger2.reserveLlmBudget({
      attribution: attr,
      estimatedInputTokens: 1_000_000,
      maxOutputTokens: 1_000_000,
      dedupToken: "tok-0",
    });
    ledger2.commitLlmUsage(r0.reservation_id, {
      inputUncachedTokens: 1_000_000,
      outputTokens: 1_000_000,
    });
    const beforeTotal = ledger2.effectiveCommittedAndReserved(attr.org_id, attr.team_id);

    // Evict tok-0 from dedupTokens (using another team so beforeTotal for attr is unaffected)
    const otherAttr = createBillingAttribution({ team_id: "team-other", model_id: "gpt-4o-mini" });
    for (let i = 0; i < 110; i += 1) {
      const [rx] = ledger2.reserveLlmBudget({
        attribution: otherAttr,
        estimatedInputTokens: 10,
        maxOutputTokens: 10,
        dedupToken: `other-${i}`,
      });
      ledger2.commitLlmUsage(rx.reservation_id, {
        inputUncachedTokens: 10,
        outputTokens: 10,
      });
    }

    // Attempt double-commit on r0 after dedupToken eviction
    ledger2.commitLlmUsage(r0.reservation_id, {
      inputUncachedTokens: 1_000_000,
      outputTokens: 1_000_000,
    });
    const afterTotal = ledger2.effectiveCommittedAndReserved(attr.org_id, attr.team_id);
    expect(afterTotal.equals(beforeTotal)).toBe(true);
  });

  it("[P0-07 & Core-P2-2] DEFAULT_LOCAL_HOSTS includes host.docker.internal and resolveAllowedHosts normalizes hyphenated service names", () => {
    expect(DEFAULT_LOCAL_HOSTS.has("host.docker.internal")).toBe(true);
    const hosts = resolveAllowedHosts("meowhub-proxy", {
      env: { MEOWHUB_PROXY_ALLOWED_HOSTS: "proxy.corp.internal,edge.local" },
    });
    expect(hosts.has("host.docker.internal")).toBe(true);
    expect(hosts.has("proxy.corp.internal")).toBe(true);
    expect(hosts.has("edge.local")).toBe(true);
  });

  it("[Core-P2-3] OpenAICompatibleChatAdapter.stream ignores empty SSE data: heartbeat lines", async () => {
    const encoder = new TextEncoder();
    const ssePayload = [
      "data:",
      "data:   ",
      'data: {"choices":[{"delta":{"content":"hello"}}]}',
      "data:",
      "data: [DONE]",
      "",
    ].join("\n");

    const adapter = new OpenAICompatibleChatAdapter(
      new OpenAICompatibleConfig({
        baseUrl: "http://127.0.0.1:9999/v1",
        apiKey: "test-key",
        model: "gpt-4o-mini",
      }),
      {
        transport: () =>
          new Response(
            new ReadableStream({
              start(controller) {
                controller.enqueue(encoder.encode(ssePayload));
                controller.close();
              },
            }),
            { status: 200, headers: { "Content-Type": "text/event-stream" } },
          ),
      },
    );

    const chunks: Array<Record<string, unknown>> = [];
    for await (const chunk of adapter.stream([{ role: "user", content: "hi" }])) {
      chunks.push(chunk);
    }
    expect(chunks).toHaveLength(1);
    expect(chunks[0]).toEqual({ choices: [{ delta: { content: "hello" } }] });
  });

  it("[Core-P2-4] OtlpHttpSpanExporter.exportSpans fails on 3xx redirects", async () => {
    const exporter = new OtlpHttpSpanExporter({
      endpoint: "http://127.0.0.1:4318",
      fetchImpl: async () => new Response("redirect", { status: 302 }),
    });
    await expect(
      exporter.exportSpans([
        new MeowSpanRecord({
          traceId: "0123456789abcdef0123456789abcdef",
          spanId: "0123456789abcdef",
          name: "test.span",
          kind: "INTERNAL",
          status: "OK",
          attributes: {},
        }),
      ]),
    ).rejects.toThrow(/OTLP_EXPORT_FAILED: HTTP 302/);
  });

  it("[Core-P2-5] mountStandardOpsRoutes forwards environment to mountMetricsRoute", async () => {
    const app = Fastify();
    mountStandardOpsRoutes(app, {
      serviceName: "test-svc",
      environment: "production",
      metricsBearerToken: "",
    });
    const res = await app.inject({ method: "GET", url: "/metrics" });
    expect(res.statusCode).toBe(401);
    await app.close();
  });

  it("[Core-P2-6] DrfFairScheduler.admitSandbox does not leak zero-usage tenant entry on rejection", () => {
    const sched = new DrfFairScheduler({
      totalVcpus: 8,
      totalRamGb: 32,
      maxDominantSharePerTenant: 0.25,
    });
    const [admitted] = sched.admitSandbox("oversized-tenant", { vcpus: 4, ramGb: 4 });
    expect(admitted).toBe(false);
    const usageMap = (sched as unknown as { usage: Map<string, unknown> }).usage;
    expect(usageMap.has("oversized-tenant")).toBe(false);
  });

  it("[Infra-P1-8] DEFAULT_MODEL_PRICING includes gpt-4o-mini and gpt-4o", () => {
    expect(DEFAULT_MODEL_PRICING["gpt-4o-mini"]).toBeDefined();
    expect(DEFAULT_MODEL_PRICING["gpt-4o"]).toBeDefined();
  });
});
