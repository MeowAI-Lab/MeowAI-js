import { readFileSync } from "node:fs";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";
import {
  ALL_REAL_BACKENDS,
  broadcastKillSwitchToBackends,
  broadcastToolSheddingToBackends,
  getBackendRegistry,
  getEnabledBackends,
  isBackendEnabled,
  probeAllBackendsHealth,
} from "@/server/adapters/backend-adapters";
import {
  SESSION_COOKIE_NAME,
  createSignedSessionToken,
} from "@/server/auth/session";
import { TextDeltaCoalescer } from "@/server/streaming/event-log";
import { GET as getOpsHealth } from "@/app/api/ops/health/route";
import { GET as getOntology } from "@/app/api/ontology/route";
import {
  GET as getComponents,
  POST as postComponents,
} from "@/app/api/components/route";

const savedEnv = { ...process.env };

function restoreEnv(): void {
  for (const key of Object.keys(process.env)) {
    if (!(key in savedEnv)) {
      delete process.env[key];
    }
  }
  Object.assign(process.env, savedEnv);
}

function makeSignedRequest(
  url: string,
  options?: {
    method?: string;
    role?: "engineer" | "approver" | "admin";
    origin?: string;
    csrf?: boolean;
    body?: unknown;
  },
): NextRequest {
  const { token, principal } = createSignedSessionToken(options?.role ?? "engineer");
  const headers: Record<string, string> = {
    cookie: `${SESSION_COOKIE_NAME}=${token}`,
  };
  if (options?.origin) {
    headers["origin"] = options.origin;
  }
  if (options?.csrf) {
    headers["x-csrf-token"] = principal.csrfToken;
  }
  if (options?.body !== undefined) {
    headers["content-type"] = "application/json";
  }
  return new NextRequest(url, {
    method: options?.method ?? "GET",
    headers,
    ...(options?.body !== undefined ? { body: JSON.stringify(options.body) } : {}),
  });
}

afterEach(() => {
  vi.restoreAllMocks();
  vi.useRealTimers();
  restoreEnv();
});

describe("Wave 4: P1 Security, Streaming & Sandbox Hardening", () => {
  it("TextDeltaCoalescer catches timer flush exceptions via onError and implements Symbol.dispose", () => {
    vi.useFakeTimers();
    const errors: unknown[] = [];
    const coalescer = new TextDeltaCoalescer(
      () => {
        throw new Error("downstream_closed");
      },
      4096,
      50,
      (err) => errors.push(err),
    );
    coalescer.pushText("hello");
    expect(() => vi.advanceTimersByTime(60)).not.toThrow();
    expect(errors).toHaveLength(1);
    expect((errors[0] as Error).message).toBe("downstream_closed");

    // Verify [Symbol.dispose]() cancels pending timers cleanly
    const flushed: string[] = [];
    const disposable = new TextDeltaCoalescer((d) => flushed.push(d), 4096, 50);
    disposable.pushText("pending");
    disposable[Symbol.dispose]();
    vi.advanceTimersByTime(100);
    expect(flushed).toEqual([]);
  });

  it("sandbox-proxy/server.mjs fails closed in production when SANDBOX_ALLOWED_ANCESTORS is missing and tightens outer CSP", async () => {
    const serverPath = path.resolve(process.cwd(), "sandbox-proxy/server.mjs");
    const mod = (await import(serverPath)) as {
      parseAllowedAncestors: (raw?: string) => string[];
      createSandboxProxyServer: (opts?: Record<string, unknown>) => Promise<{
        cspHeader: string;
        server: { close: () => void };
      }>;
    };

    const origNodeEnv = process.env.NODE_ENV;
    const origMode = process.env.MEOWCONSOLE_RUNTIME_MODE;
    try {
      (process.env as Record<string, string | undefined>).NODE_ENV = "production";
      delete process.env.MEOWCONSOLE_RUNTIME_MODE;
      delete process.env.SANDBOX_ALLOWED_ANCESTORS;
      expect(() => mod.parseAllowedAncestors(undefined)).toThrow(
        /SANDBOX_ALLOWED_ANCESTORS_REQUIRED_IN_PRODUCTION/,
      );
      expect(() => mod.parseAllowedAncestors("not-a-url")).toThrow(
        /SANDBOX_ALLOWED_ANCESTORS_REQUIRED_IN_PRODUCTION/,
      );
      expect(mod.parseAllowedAncestors("https://console.corp.internal")).toEqual([
        "https://console.corp.internal",
      ]);
    } finally {
      (process.env as Record<string, string | undefined>).NODE_ENV = origNodeEnv;
      if (origMode !== undefined) {
        process.env.MEOWCONSOLE_RUNTIME_MODE = origMode;
      }
    }

    const { cspHeader, server } = await mod.createSandboxProxyServer({
      port: 0,
      allowedAncestors: "https://console.corp.internal",
    });
    server.close();
    expect(cspHeader).toContain("form-action 'none'");
    expect(cspHeader).toContain("frame-src 'self'");
    expect(cspHeader).not.toContain("frame-src 'self' data: blob:");
  });

  it("sandbox-proxy.html enforces mandatory mountNonce, Number.isFinite resize, and blocks backslash protocol-relative links", () => {
    const html = readFileSync(
      path.resolve(process.cwd(), "sandbox-proxy/public/sandbox-proxy.html"),
      "utf8",
    );
    expect(html).toContain("typeof msg.params.mountNonce !== \"string\"");
    expect(html).toContain("Number.isFinite(msg.params.height)");
    expect(html).toContain("cleaned.startsWith(\"/\\\\\")");
    expect(html).toContain("const myMountGen = ++mountGen;");
  });

  it("next.config.ts defaults to strict image CSP without cdn.example.internal and validates sandboxOrigin", () => {
    const src = readFileSync(path.resolve(process.cwd(), "next.config.ts"), "utf8");
    expect(src).toContain('process.env.NEXT_PUBLIC_STRICT_IMG_CSP !== "0"');
    expect(src).not.toContain("cdn.example.internal");
    expect(src).toContain('"object-src \'none\'"');
    expect(src).toContain("parseSafeSandboxOrigin");
  });
});

describe("Wave 5: /api/ontology Read-Only Workbench Proxy", () => {
  it("proxies MeowOntology endpoints with bearer auth headers when online", async () => {
    delete process.env.MEOWCONSOLE_ENABLED_BACKENDS;
    process.env.MEOWONTOLOGY_URL = "http://127.0.0.1:8050";

    const seenUrls: string[] = [];
    const seenAuthHeaders: string[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      seenUrls.push(url);
      const headers = new Headers(init?.headers);
      seenAuthHeaders.push(headers.get("authorization") ?? "");

      if (url.endsWith("/v1/ontology/version")) {
        return new Response(JSON.stringify({ version: "2.1.0", schema_hash: "abc123" }), { status: 200 });
      }
      if (url.endsWith("/v1/ontology/glossary")) {
        return new Response(
          JSON.stringify({ terms: [{ term: "NetRevenue", formula: "gross - refunds" }] }),
          { status: 200 },
        );
      }
      if (url.endsWith("/v1/ontology/taxonomy")) {
        return new Response(
          JSON.stringify({ nodes: [{ id: "t1", name: "RestrictedPII", classification: "L3" }] }),
          { status: 200 },
        );
      }
      if (url.endsWith("/v1/ontology/schema-hints")) {
        return new Response(JSON.stringify({ object_types: ["Account", "Order"] }), { status: 200 });
      }
      if (url.endsWith("/v1/ontology/rules")) {
        return new Response(JSON.stringify({ rules: [{ id: "r1", name: "RequireApproval" }] }), {
          status: 200,
        });
      }
      if (url.endsWith("/v1/ontology/actions")) {
        return new Response(
          JSON.stringify({ actions: [{ id: "a1", name: "ArchiveRecord", risk_tier: "L2" }] }),
          { status: 200 },
        );
      }
      return new Response("Not Found", { status: 404 });
    });

    const req = makeSignedRequest("http://127.0.0.1:3000/api/ontology");
    const res = await getOntology(req);
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      online: boolean;
      status: string;
      version: { version: string };
      glossary: Array<{ term: string }>;
      taxonomy: Array<{ name: string }>;
      rules: Array<{ id: string }>;
      actions: Array<{ id: string }>;
    };
    expect(body.online).toBe(true);
    expect(body.status).toBe("connected");
    expect(body.version.version).toBe("2.1.0");
    expect(body.glossary[0]?.term).toBe("NetRevenue");
    expect(body.taxonomy[0]?.name).toBe("RestrictedPII");
    expect(body.rules[0]?.id).toBe("r1");
    expect(body.actions[0]?.id).toBe("a1");
    expect(seenUrls).toHaveLength(6);
    expect(seenAuthHeaders.every((h) => h.startsWith("Bearer "))).toBe(true);
  });

  it("degrades gracefully when MeowOntology is offline or disabled", async () => {
    delete process.env.MEOWCONSOLE_ENABLED_BACKENDS;
    vi.spyOn(globalThis, "fetch").mockRejectedValue(new Error("ECONNREFUSED"));

    const req1 = makeSignedRequest("http://127.0.0.1:3000/api/ontology");
    const res1 = await getOntology(req1);
    expect(res1.status).toBe(200);
    const offlineBody = (await res1.json()) as { online: boolean; status: string };
    expect(offlineBody.online).toBe(false);
    expect(offlineBody.status).toBe("offline");

    process.env.MEOWCONSOLE_ENABLED_BACKENDS = "meowrag,meowwiki";
    const req2 = makeSignedRequest("http://127.0.0.1:3000/api/ontology");
    const res2 = await getOntology(req2);
    expect(res2.status).toBe(200);
    const disabledBody = (await res2.json()) as { online: boolean; status: string };
    expect(disabledBody.online).toBe(false);
    expect(disabledBody.status).toBe("disabled");
  });
});

describe("Wave 6: MEOWCONSOLE_ENABLED_BACKENDS Subset Trimming & /api/components Proxy", () => {
  it("defaults to all 8 backends when unset, and restricts registry/probe/broadcast when set", async () => {
    delete process.env.MEOWCONSOLE_ENABLED_BACKENDS;
    expect(getEnabledBackends()).toEqual([...ALL_REAL_BACKENDS]);
    expect(Object.keys(getBackendRegistry())).toHaveLength(8);
    expect(isBackendEnabled("meowontology")).toBe(true);

    process.env.MEOWCONSOLE_ENABLED_BACKENDS = "meowrag, meowflow, unknown_backend, meowrag";
    expect(getEnabledBackends()).toEqual(["meowrag", "meowflow"]);
    expect(Object.keys(getBackendRegistry())).toEqual(["meowrag", "meowflow"]);
    expect(isBackendEnabled("meowrag")).toBe(true);
    expect(isBackendEnabled("meowvoice")).toBe(false);

    const probedUrls: string[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      probedUrls.push(url);
      return new Response(JSON.stringify({ status: "ok" }), { status: 200 });
    });

    const { principal } = createSignedSessionToken("admin");
    const traceparent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

    const health = await probeAllBackendsHealth(principal, traceparent);
    expect(health.map((h) => h.kind)).toEqual(["meowrag", "meowflow"]);

    const ks = await broadcastKillSwitchToBackends(principal, traceparent, "tool_shedding", "test");
    expect(ks.map((r) => r.kind)).toEqual(["meowrag", "meowflow"]);

    const shed = await broadcastToolSheddingToBackends(principal, traceparent, "exec_shell", true, [
      "exec_shell",
    ]);
    expect(shed.map((r) => r.kind)).toEqual(["meowrag", "meowflow"]);
    expect(probedUrls.every((u) => u.includes(":8000") || u.includes(":8010"))).toBe(true);

    // /api/ops/health returns enabledBackends for InteractionModeHeader dynamic filtering
    const healthReq = makeSignedRequest("http://127.0.0.1:3000/api/ops/health?detail=1");
    const healthRes = await getOpsHealth(healthReq);
    expect(healthRes.status).toBe(200);
    const healthBody = (await healthRes.json()) as { enabledBackends: string[] };
    expect(healthBody.enabledBackends).toEqual(["meowrag", "meowflow"]);
  });

  it("GET & POST /api/components enforce auth/CSRF/allowlist and proxy MeowHarness + MeowFlow", async () => {
    process.env.MEOWCONSOLE_ENABLED_BACKENDS = "meowharness,meowflow";

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.endsWith("/acp/manifest")) {
        return new Response(JSON.stringify({ protocol: "acp/1.0", name: "MeowHarness" }), {
          status: 200,
        });
      }
      if (url.includes(":8090/v1/components/policy-check")) {
        return new Response(JSON.stringify({ allowed: true }), { status: 200 });
      }
      if (url.includes(":8090/v1/components")) {
        return new Response(JSON.stringify({ components: ["/v1/components/policy-check"] }), {
          status: 200,
        });
      }
      if (url.includes(":8010/v1/components")) {
        return new Response(JSON.stringify({ components: ["/v1/components/guard"] }), {
          status: 200,
        });
      }
      return new Response("Not Found", { status: 404 });
    });

    // GET /api/components
    const getReq = makeSignedRequest("http://127.0.0.1:3000/api/components?backend=all");
    const getRes = await getComponents(getReq);
    expect(getRes.status).toBe(200);
    const getBody = (await getRes.json()) as {
      ok: boolean;
      backends: {
        meowharness: { online: boolean; acpManifest: { protocol: string } };
        meowflow: { online: boolean };
      };
    };
    expect(getBody.ok).toBe(true);
    expect(getBody.backends.meowharness.online).toBe(true);
    expect(getBody.backends.meowharness.acpManifest.protocol).toBe("acp/1.0");
    expect(getBody.backends.meowflow.online).toBe(true);

    // POST /api/components without CSRF fails closed (403)
    const noCsrfReq = makeSignedRequest("http://127.0.0.1:3000/api/components", {
      method: "POST",
      origin: "http://127.0.0.1:3000",
      csrf: false,
      body: { backend: "meowharness", component: "policy-check", payload: {} },
    });
    const noCsrfRes = await postComponents(noCsrfReq);
    expect(noCsrfRes.status).toBe(403);

    // POST /api/components with non-allowlisted component fails closed (400)
    const badCompReq = makeSignedRequest("http://127.0.0.1:3000/api/components", {
      method: "POST",
      origin: "http://127.0.0.1:3000",
      csrf: true,
      body: { backend: "meowharness", component: "evil-admin", payload: {} },
    });
    const badCompRes = await postComponents(badCompReq);
    expect(badCompRes.status).toBe(400);

    // POST /api/components with valid allowlisted component succeeds (200)
    const okPostReq = makeSignedRequest("http://127.0.0.1:3000/api/components", {
      method: "POST",
      origin: "http://127.0.0.1:3000",
      csrf: true,
      body: { backend: "meowharness", component: "policy-check", payload: { tool: "read_file" } },
    });
    const okPostRes = await postComponents(okPostReq);
    expect(okPostRes.status).toBe(200);
    const okPostBody = (await okPostRes.json()) as { ok: boolean; data: { allowed: boolean } };
    expect(okPostBody.ok).toBe(true);
    expect(okPostBody.data.allowed).toBe(true);
  });
});
