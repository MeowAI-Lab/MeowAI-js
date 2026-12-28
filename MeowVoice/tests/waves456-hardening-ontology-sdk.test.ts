/**
 * Waves 4, 5 & 6 regression tests:
 * - Wave 4 (P1 hardening): ExternalDstStore Redis hydration/cleanup, runtime capacity/idle TTL & close(),
 *   AEC echo-guard non-lockout on Barge-In, MCP crypto approval + tenant isolation + admin SLA RBAC,
 *   voice-prompt stateless regex / CRLF table / CJK-safe URL, IsolatedMediaWorker Symbol.asyncDispose,
 *   ws-gateway BigInt monotonic diff, app.ts sample_rate_hz upper bound.
 * - Wave 5 (Ontology sibling): meowontologyUrl/meowontologyJwtSecret config, queryOntologySchemaHints,
 *   fetchOntologyVersion with aud="https://meowontology.local/api" HS256 JWT & local_fallback degradation.
 * - Wave 6 (Unified CLI + ESM Subpath Lazy-Loading SDK): `mcp-stdio` + `mcp` alias, `info` metadata,
 *   dist/index.js & dist/sdk.js zero eager import of fastify / @modelcontextprotocol/sdk / cli.js,
 *   lazy loadServer() / loadMcpServer().
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { describe, expect, it } from "vitest";

import { main as cliMain } from "../src/cli.js";
import {
  type DstRedisStoreLike,
  EngineMode,
  ExternalDstStore,
  IsolatedMediaWorker,
  KillSwitchLevel,
  loadMcpServer,
  loadServer,
  MeowVoiceRuntime,
  nowMonotonicSeconds,
  RedisVoiceSessionStore,
  sanitizeSpokenText,
  SixSiblingClientHub,
  synthesizeSinePcm16,
  VoiceSettings,
} from "../src/index.js";
import { buildMcpServer, signMcpWriteApproval } from "../src/mcp-entry.js";
import { createApp } from "../src/server-entry.js";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

class InMemoryRedisStub implements DstRedisStoreLike {
  public readonly store = new Map<string, Record<string, unknown>>();

  public async saveSession(sessionId: string, state: Record<string, unknown>): Promise<void> {
    this.store.set(sessionId, structuredClone(state));
  }

  public async loadSession(sessionId: string): Promise<Record<string, unknown> | null> {
    const val = this.store.get(sessionId);
    return val ? structuredClone(val) : null;
  }

  public async deleteSession(sessionId: string): Promise<void> {
    this.store.delete(sessionId);
  }
}

describe("Wave 4: P1 Hardening Regressions", () => {
  it("ExternalDstStore preserves recording_consented, pci_recording_paused, revision & cleans Redis on delete", async () => {
    const redis = new InMemoryRedisStub();
    const storeA = new ExternalDstStore({ rotationMinutes: 30, redisStore: redis });
    await storeA.getOrCreate("sess_dst_1", { tenantId: "tenant_alpha" });
    await storeA.updateSlots("sess_dst_1", {
      currentIntent: "billing_check",
      slots: { case_id: "C-100" },
      recordingConsented: true,
      pciRecordingPaused: true,
    });
    const rev = await storeA.persistRevisionBump("sess_dst_1");
    expect(rev).toBe(1);

    // Cold replica B hydrates without clobbering revision or PCI/consent state
    const storeB = new ExternalDstStore({ rotationMinutes: 30, redisStore: redis });
    const revAfterBump = await storeB.persistRevisionBump("sess_dst_1");
    expect(revAfterBump).toBe(2);
    const hydrated = await storeB.getOrCreate("sess_dst_1");
    expect(hydrated.recording_consented).toBe(true);
    expect(hydrated.pci_recording_paused).toBe(true);
    expect(hydrated.revision).toBe(2);
    expect(hydrated.verified_slots["case_id"]).toBe("C-100");

    // Rotation persists updated rotation_count to Redis
    const rot = await storeB.maybeRotateSessionOnTurnGap("sess_dst_1", { elapsedOverrideS: 2000 });
    expect(rot.rotated).toBe(true);
    const rawInRedis = await redis.loadSession("dst:sess_dst_1");
    expect(rawInRedis?.["rotation_count"]).toBe(1);

    // Delete removes Redis key
    await storeB.deleteSession("sess_dst_1");
    expect(await redis.loadSession("dst:sess_dst_1")).toBeNull();
  });

  it("Runtime hydrates mute & PCI pause across replicas, enforces capacity/idle TTL, cleans SSE/WebRTC on close(), and never locks Barge-In at AEC max threshold", async () => {
    const backing = new Map<string, string>();
    const fakeRedisClient = {
      set: async (k: string, v: string) => {
        backing.set(k, v);
        return "OK";
      },
      get: async (k: string) => backing.get(k) ?? null,
      del: async (k: string) => (backing.delete(k) ? 1 : 0),
      quit: async () => "OK",
    };
    const sharedRedis = new RedisVoiceSessionStore(fakeRedisClient);

    const rtA = new MeowVoiceRuntime(new VoiceSettings({ replica_id: "rep-a" }), {
      redis_session_store: sharedRedis,
      max_active_sessions: 2,
      session_idle_ttl_ms: 5_000,
    });
    const rtB = new MeowVoiceRuntime(new VoiceSettings({ replica_id: "rep-b" }), {
      redis_session_store: sharedRedis,
    });

    try {
      const ctxA = await rtA.createSession({ tenant_id: "t1", engine_mode: EngineMode.S2S_NATIVE });
      ctxA.mute.setMuted(true, 1);
      ctxA.pci_gate.grantRecordingConsent();
      ctxA.pci_gate.pause("pci_card_entry");
      await rtA.dst_store.updateSlots(ctxA.session_id, {
        recordingConsented: true,
        pciRecordingPaused: true,
      });
      await rtA.processUserTurn(ctxA.session_id, {
        utterance: "测试同步静音和PCI停录状态",
        use_scripted: true,
      });

      // Replica B hydrates mute & PCI paused state faithfully
      const ctxB = await rtB.resolveSession(ctxA.session_id);
      expect(ctxB.mute.is_muted).toBe(true);
      expect(ctxB.pci_gate.paused_for_pci).toBe(true);
      expect(ctxB.pci_gate.recording_consented).toBe(true);

      // Capacity cap & idle TTL eviction on rtA
      const ctx2 = await rtA.createSession({ tenant_id: "t1" });
      await expect(rtA.createSession({ tenant_id: "t1" })).rejects.toThrow(
        /SESSION_CAPACITY_EXCEEDED/,
      );
      ctx2.last_activity_at_ms = Date.now() - 10_000;
      const evicted = await rtA.evictIdleSessions();
      expect(evicted).toBe(1);

      // AEC echo guard at maximum threshold (0.25) must NOT permanently lock out Barge-In
      const ctxBarge = await rtA.createSession({ tenant_id: "t1" });
      for (let i = 0; i < 20; i += 1) {
        ctxBarge.vad.raiseEchoGuardThreshold();
      }
      expect(ctxBarge.vad.rms_threshold).toBe(0.25);
      ctxBarge.playback.registerSentAudio({
        itemId: "item_aec_1",
        contentIndex: 0,
        audioBytes: synthesizeSinePcm16(320, { sampleRateHz: ctxBarge.audio_format.sample_rate_hz }),
        audioFormat: ctxBarge.audio_format,
        transcriptDelta: "这是一段正在播放的长语音回复，用于测试回声护栏满阈值下的打断能力。",
      });
      const bargeRes = await rtA.handleBargeIn(ctxBarge.session_id, {
        provisional_transcript: "停一下，换一个方案",
        played_ms: 120,
      });
      expect(bargeRes["action"]).toBe("commit_barge_in");

      // WebRTC + SSE cleanup on runtime.close()
      const offer = rtA.webrtc.acceptOffer({
        session_id: ctxBarge.session_id,
        offer_sdp: "v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\n",
      });
      ctxBarge.active_webrtc_call_id = offer.call_id;
      expect(ctxBarge.active_webrtc_call_id).toBeTruthy();
      expect(offer.call_id).toBeTruthy();
      await rtA.close();
      expect(rtA.active_session_count).toBe(0);
      expect(rtA.control_bus.tracked_session_count).toBe(0);
    } finally {
      await rtA.close();
      await rtB.close();
    }
  });

  it("MCP enforces crypto approval (rejects self-reported human_approved), tenant isolation on list_sessions, and admin RBAC on get_sla_status", async () => {
    const settings = new VoiceSettings();
    const rt = new MeowVoiceRuntime(settings);
    try {
      await rt.createSession({ tenant_id: "tenant_a" });
      await rt.createSession({ tenant_id: "tenant_b" });

      // 1. Unscoped non-admin principal rejected fail-closed on voice_list_sessions & voice_get_sla_status
      const unscopedMcp = buildMcpServer(rt, { principal: "static_svc", roles: ["service"] });
      const [cT1, sT1] = InMemoryTransport.createLinkedPair();
      const client1 = new Client({ name: "unscoped-client", version: "0.1.0" });
      await unscopedMcp.connect(sT1);
      await client1.connect(cT1);
      try {
        const listRes = await client1.callTool({ name: "voice_list_sessions", arguments: {} });
        expect(listRes.isError).toBe(true);
        expect(JSON.stringify(listRes.content)).toContain("TENANT_SCOPE_REQUIRED");

        const slaRes = await client1.callTool({ name: "voice_get_sla_status", arguments: {} });
        expect(slaRes.isError).toBe(true);
        expect(JSON.stringify(slaRes.content)).toContain("ADMIN_ROLE_REQUIRED");
      } finally {
        await client1.close();
        await unscopedMcp.close();
      }

      // 2. Tenant-scoped non-admin only sees own tenant & cannot bypass write approval with human_approved=true
      const tenantMcp = buildMcpServer(rt, {
        principal: "svc_a",
        roles: ["engineer"],
        tenant_id: "tenant_a",
      });
      const [cT2, sT2] = InMemoryTransport.createLinkedPair();
      const client2 = new Client({ name: "tenant-a-client", version: "0.1.0" });
      await tenantMcp.connect(sT2);
      await client2.connect(cT2);
      try {
        const listRes = await client2.callTool({ name: "voice_list_sessions", arguments: {} });
        expect(listRes.isError).toBeFalsy();
        const text = (listRes.content as Array<{ text: string }>)[0]!.text;
        const parsed = JSON.parse(text) as { sessions: Array<{ tenant_id: string }> };
        expect(parsed.sessions.length).toBe(1);
        expect(parsed.sessions[0]!.tenant_id).toBe("tenant_a");

        // Bare human_approved=true rejected
        const outboundBad = await client2.callTool({
          name: "voice_start_outbound_call",
          arguments: {
            customer_name: "Alice",
            phone_masked: "138****0000",
            human_approved: true,
          },
        });
        expect(outboundBad.isError).toBe(true);
        expect(JSON.stringify(outboundBad.content)).toContain("CRYPTO_APPROVAL_REQUIRED");

        // Valid crypto approval succeeds
        const sig = signMcpWriteApproval(settings.hitl_hmac_secret, {
          tool_name: "voice_start_outbound_call",
          tenant_id: "tenant_a",
          canonical_fields: ["Alice", "138****0000"],
        });
        const outboundOk = await client2.callTool({
          name: "voice_start_outbound_call",
          arguments: {
            customer_name: "Alice",
            phone_masked: "138****0000",
            approval_hmac: sig.approval_hmac,
            approval_expires_at: sig.approval_expires_at,
          },
        });
        expect(outboundOk.isError).toBeFalsy();
        const outboundPayload = JSON.parse(
          (outboundOk.content as Array<{ text: string }>)[0]!.text,
        ) as Record<string, unknown>;
        expect(outboundPayload["ok"]).toBe(true);
        expect(outboundPayload["tenant_id"]).toBe("tenant_a");
      } finally {
        await client2.close();
        await tenantMcp.close();
      }

      // 3. Admin principal can read voice_get_sla_status and toggle kill switch with crypto approval
      const adminMcp = buildMcpServer(rt, {
        principal: "ops_admin",
        roles: ["admin"],
        is_admin: true,
      });
      const [cT3, sT3] = InMemoryTransport.createLinkedPair();
      const client3 = new Client({ name: "admin-client", version: "0.1.0" });
      await adminMcp.connect(sT3);
      await client3.connect(cT3);
      try {
        const slaOk = await client3.callTool({ name: "voice_get_sla_status", arguments: {} });
        expect(slaOk.isError).toBeFalsy();
        expect(JSON.stringify(slaOk.content)).toContain("p90_e2e_ms");

        const ksSig = signMcpWriteApproval(settings.hitl_hmac_secret, {
          tool_name: "voice_set_kill_switch",
          tenant_id: "admin",
          canonical_fields: [KillSwitchLevel.READ_ONLY_INBOUND, "maintenance"],
        });
        const ksOk = await client3.callTool({
          name: "voice_set_kill_switch",
          arguments: {
            level: KillSwitchLevel.READ_ONLY_INBOUND,
            reason: "maintenance",
            approval_hmac: ksSig.approval_hmac,
            approval_expires_at: ksSig.approval_expires_at,
          },
        });
        expect(ksOk.isError).toBeFalsy();
        expect(rt.kill_switch.state.level).toBe(KillSwitchLevel.READ_ONLY_INBOUND);
      } finally {
        await client3.close();
        await adminMcp.close();
      }
    } finally {
      await rt.close();
    }
  });

  it("voice-prompt handles CRLF tables, does not swallow Chinese after URLs, and is stateless across repeated calls", () => {
    const crlfTable = "| ColA | ColB |\r\n| --- | --- |\r\n| 1 | 2 |";
    const [cleanedTable, rules1] = sanitizeSpokenText(crlfTable);
    expect(rules1).toContain("markdown_table");
    expect(cleanedTable).toContain("详细数据表格已推送至您的文字界面");

    const urlFollowedByChinese = "请访问 https://example.com/docs/v1查看详细说明。";
    const [cleanedUrl, rules2] = sanitizeSpokenText(urlFollowedByChinese);
    expect(rules2).toContain("raw_url");
    expect(cleanedUrl).toContain("查看详细说明。");
    expect(cleanedUrl).not.toContain("https://example.com");

    // Repeated calls must produce identical results (no stateful /g lastIndex drift)
    const [cleanedAgain, rulesAgain] = sanitizeSpokenText(urlFollowedByChinese);
    expect(cleanedAgain).toBe(cleanedUrl);
    expect(rulesAgain).toEqual(rules2);
  });

  it("IsolatedMediaWorker supports Symbol.asyncDispose, ws-gateway monotonic diff is non-negative & finite, and app.ts caps sample_rate_hz", async () => {
    const worker = new IsolatedMediaWorker({ useWorkerThread: false });
    expect(typeof worker[Symbol.asyncDispose]).toBe("function");
    await worker[Symbol.asyncDispose]();
    expect(worker.is_closed).toBe(true);

    const t1 = nowMonotonicSeconds();
    const t2 = nowMonotonicSeconds();
    expect(Number.isFinite(t1)).toBe(true);
    expect(t2).toBeGreaterThanOrEqual(t1);
    expect(t1).toBeLessThan(86400); // relative to process epoch, not huge uptime float

    const settings = new VoiceSettings({ auth_bearer_token: "test-sample-rate-cap-token" });
    const app = createApp(new MeowVoiceRuntime(settings));
    try {
      const badRate = await app.inject({
        method: "POST",
        url: "/v1/sessions",
        headers: { authorization: "Bearer test-sample-rate-cap-token" },
        payload: { direction: "webrtc", sample_rate_hz: 1_000_000_000 },
      });
      expect(badRate.statusCode).toBe(422);

      const okRate = await app.inject({
        method: "POST",
        url: "/v1/sessions",
        headers: { authorization: "Bearer test-sample-rate-cap-token" },
        payload: { direction: "webrtc", sample_rate_hz: 24000 },
      });
      expect(okRate.statusCode).toBe(200);
    } finally {
      await app.close();
    }
  });
});

describe("Wave 5: Ontology Sibling Integration", () => {
  it("supports meowontologyUrl/meowontologyJwtSecret, independent HS256 JWT aud, live HTTP, and graceful local_fallback", async () => {
    const settings = new VoiceSettings({
      meowontologyUrl: "http://ontology.internal:8040",
      meowontologyJwtSecret: "ont-test-secret-must-be-at-least-32-chars!!",
    });
    expect(settings.meowontologyUrl).toBe("http://ontology.internal:8040");
    expect(settings.meowontologyJwtSecret).toBe("ont-test-secret-must-be-at-least-32-chars!!");

    let capturedUrl = "";
    let capturedAuth = "";
    const mockFetch: typeof fetch = async (input, init) => {
      capturedUrl = String(input);
      const hdrs = (init?.headers ?? {}) as Record<string, string>;
      capturedAuth = hdrs["authorization"] ?? "";
      if (capturedUrl.endsWith("/v1/ontology/schema-hints")) {
        return new Response(
          JSON.stringify({
            schema_version: "2026.12.1",
            hints: [{ entity_type: "ticket", canonical_slots: ["ticket_id", "severity"] }],
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response(JSON.stringify({ version: "2026.12.1", status: "ready" }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    };

    const liveHub = new SixSiblingClientHub(settings, {
      allow_live_http: true,
      fetch_impl: mockFetch,
    });
    const hints = await liveHub.queryOntologySchemaHints("device fault lookup", {
      tenant_id: "tenant_ont",
    });
    expect(hints.mode).toBe("live_http");
    expect(hints.ok).toBe(true);
    expect(capturedUrl).toBe("http://ontology.internal:8040/v1/ontology/schema-hints");
    expect(capturedAuth.startsWith("Bearer ")).toBe(true);

    // Decode JWT payload and verify independent audience "https://meowontology.local/api"
    const jwtParts = capturedAuth.slice(7).split(".");
    expect(jwtParts.length).toBe(3);
    const jwtPayload = JSON.parse(
      Buffer.from(jwtParts[1]!, "base64url").toString("utf8"),
    ) as Record<string, unknown>;
    expect(jwtPayload["aud"]).toBe("https://meowontology.local/api");
    expect(jwtPayload["tenant_id"]).toBe("tenant_ont");

    const ver = await liveHub.fetchOntologyVersion({ tenant_id: "tenant_ont" });
    expect(ver.mode).toBe("live_http");
    expect(ver.data["version"]).toBe("2026.12.1");

    // Graceful degradation to local_fallback when live HTTP fails
    const failingHub = new SixSiblingClientHub(settings, {
      allow_live_http: true,
      fetch_impl: async () => {
        throw new Error("ECONNREFUSED");
      },
    });
    const degradedHints = await failingHub.queryOntologySchemaHints("fault");
    expect(degradedHints.mode).toBe("local_fallback");
    expect(degradedHints.ok).toBe(true);
    expect(degradedHints.data["degraded"]).toBe(true);

    const degradedVer = await failingHub.fetchOntologyVersion();
    expect(degradedVer.mode).toBe("local_fallback");
    expect(degradedVer.ok).toBe(true);
    expect(degradedVer.data["degraded"]).toBe(true);

    // Offline default local_fallback
    const offlineHub = new SixSiblingClientHub(settings, { allow_live_http: false });
    expect(offlineHub.siblingEndpointsMetadata()["meowontology"]).toBe(
      "http://ontology.internal:8040",
    );
    const offlineVer = await offlineHub.fetchOntologyVersion();
    expect(offlineVer.mode).toBe("local_fallback");
    expect(offlineVer.data["degraded"]).toBe(false);
  });
});

describe("Wave 6: Unified CLI & ESM Subpath Lazy-Loading SDK", () => {
  it("CLI `info` outputs canonical metadata including meowontology & mcp-stdio command", async () => {
    let stdout = "";
    const origWrite = process.stdout.write.bind(process.stdout);
    process.stdout.write = ((chunk: string | Uint8Array) => {
      stdout += typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8");
      return true;
    }) as typeof process.stdout.write;
    try {
      const code = await cliMain(["info"]);
      expect(code).toBe(0);
    } finally {
      process.stdout.write = origWrite;
    }
    const info = JSON.parse(stdout) as Record<string, unknown>;
    expect(info["service"]).toBe("meowvoice");
    expect(info["cli_commands"]).toEqual(["info", "eval", "serve", "mcp-stdio"]);
    const siblings = info["siblings"] as Record<string, string>;
    expect(typeof siblings["meowontology"]).toBe("string");

    // Help output advertises mcp-stdio and mcp alias
    let helpOut = "";
    process.stdout.write = ((chunk: string | Uint8Array) => {
      helpOut += typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8");
      return true;
    }) as typeof process.stdout.write;
    try {
      const code = await cliMain(["--help"]);
      expect(code).toBe(0);
    } finally {
      process.stdout.write = origWrite;
    }
    expect(helpOut).toContain("mcp-stdio");
  });

  it("dist/index.js and dist/sdk.js have ZERO eager static imports of fastify, @modelcontextprotocol/sdk, or cli.js, and lazy loaders resolve cleanly", async () => {
    const distIndex = path.join(REPO_ROOT, "dist", "index.js");
    const distSdk = path.join(REPO_ROOT, "dist", "sdk.js");
    expect(fs.existsSync(distIndex)).toBe(true);
    expect(fs.existsSync(distSdk)).toBe(true);

    // Static check on dist/index.js & dist/sdk.js + transitive local imports
    const visited = new Set<string>();
    const forbiddenHits: string[] = [];
    const scanStaticImports = (filePath: string): void => {
      const resolved = path.resolve(filePath);
      if (visited.has(resolved) || !fs.existsSync(resolved)) return;
      visited.add(resolved);
      const src = fs.readFileSync(resolved, "utf8");
      const staticImportRe = /(?:^|\n)\s*(?:import|export)\s+(?:[^'"]*?\s+from\s+)?["']([^"']+)["']/g;
      for (const match of src.matchAll(staticImportRe)) {
        const spec = match[1]!;
        if (
          spec === "fastify" ||
          spec.startsWith("@fastify/") ||
          spec.startsWith("@modelcontextprotocol/sdk") ||
          spec.endsWith("/cli.js") ||
          spec === "./cli.js"
        ) {
          forbiddenHits.push(`${path.relative(REPO_ROOT, resolved)} -> ${spec}`);
        } else if (spec.startsWith(".")) {
          scanStaticImports(path.resolve(path.dirname(resolved), spec));
        }
      }
    };
    scanStaticImports(distIndex);
    scanStaticImports(distSdk);
    expect(forbiddenHits).toEqual([]);

    // Runtime subprocess verification: importing dist/index.js & dist/sdk.js does not touch fastify or MCP SDK
    const probeScript = `
      const modIndex = await import(${JSON.stringify(distIndex)});
      const modSdk = await import(${JSON.stringify(distSdk)});
      if (typeof modIndex.MeowVoiceRuntime !== "function") throw new Error("missing MeowVoiceRuntime");
      if (typeof modIndex.loadServer !== "function") throw new Error("missing loadServer");
      if (typeof modIndex.loadMcpServer !== "function") throw new Error("missing loadMcpServer");
      if (typeof modSdk.VoiceSettings !== "function") throw new Error("missing VoiceSettings");
      if ("createApp" in modIndex) throw new Error("createApp must not be eagerly exported on index");
      if ("buildMcpServer" in modIndex) throw new Error("buildMcpServer must not be eagerly exported on index");
      process.stdout.write("OK");
    `;
    const out = execFileSync(process.execPath, ["--input-type=module", "-e", probeScript], {
      cwd: REPO_ROOT,
      encoding: "utf8",
    });
    expect(out.trim()).toBe("OK");

    // Lazy loaders resolve server & MCP entries on demand
    const srv = await loadServer();
    expect(typeof srv.createApp).toBe("function");
    const mcp = await loadMcpServer();
    expect(typeof mcp.buildMcpServer).toBe("function");
  });
});
