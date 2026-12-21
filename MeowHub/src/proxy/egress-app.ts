/**
 * Independent Zero-Credential Outbound Egress Proxy Fastify Server (:8041).
 */

import Fastify, { type FastifyInstance } from "fastify";
import { z } from "zod";

import { VERSION } from "../version.js";
import { CredentialBrokerError, ZeroCredentialBroker } from "./credential-broker.js";
import { EightEncodingStreamRedactor, scrubUrlsForLogs } from "./dlp-redactor.js";
import { DialTimeDnsPinningGuard, SsrfBlockedError } from "./ssrf-dns.js";

const SCRUBBED_RESP_HEADERS: ReadonlySet<string> = new Set([
  "authorization",
  "proxy-authorization",
  "set-cookie",
]);

const RegisterBindingRequestSchema = z.object({
  binding_id: z.string(),
  real_secret: z.string(),
  allowed_host: z.string(),
  allowed_path_prefix: z.string().default("/"),
  allowed_methods: z.array(z.string()).default(["GET", "POST"]),
  allow_body_substitution: z.boolean().default(false),
  aws_region: z.string().nullable().optional(),
  aws_service: z.string().nullable().optional(),
  aws_access_key_id: z.string().nullable().optional(),
});

const ForwardEgressRequestSchema = z.object({
  method: z.string().default("POST"),
  url: z.string(),
  headers: z.record(z.string(), z.string()).default({}),
  body_text: z.string().default(""),
  simulate_upstream_response: z.string().nullable().optional(),
  timeout_seconds: z.number().gt(0).lte(120).default(30.0),
});

export interface EgressUpstreamResponse {
  readonly status: number;
  readonly headers: Record<string, string>;
  readonly text: string;
}

export type EgressHttpFetcher = (input: {
  method: string;
  url: string;
  headers: Record<string, string>;
  body: Buffer;
  timeout_ms: number;
}) => Promise<EgressUpstreamResponse>;

export interface EgressProxyApp extends FastifyInstance {
  dnsGuard: DialTimeDnsPinningGuard;
  broker: ZeroCredentialBroker;
  dlp: EightEncodingStreamRedactor;
  liveForward: boolean;
}

export interface CreateEgressProxyAppOptions {
  dns_guard?: DialTimeDnsPinningGuard | null;
  broker?: ZeroCredentialBroker | null;
  redactor?: EightEncodingStreamRedactor | null;
  http_fetcher?: EgressHttpFetcher | null;
  live_forward?: boolean | null;
}

async function defaultLiveFetcher(input: {
  method: string;
  url: string;
  headers: Record<string, string>;
  body: Buffer;
  timeout_ms: number;
}): Promise<EgressUpstreamResponse> {
  const hasBody =
    input.method.toUpperCase() !== "GET" &&
    input.method.toUpperCase() !== "HEAD" &&
    input.body.byteLength > 0;
  const resp = await fetch(input.url, {
    method: input.method,
    headers: input.headers,
    body: hasBody ? new Uint8Array(input.body) : undefined,
    redirect: "manual",
    signal: AbortSignal.timeout(Math.max(1, Math.round(input.timeout_ms))),
  });
  const headers: Record<string, string> = {};
  resp.headers.forEach((v, k) => {
    headers[k] = v;
  });
  return {
    status: resp.status,
    headers,
    text: await resp.text(),
  };
}

export function createEgressProxyApp(options: CreateEgressProxyAppOptions = {}): EgressProxyApp {
  const guard =
    options.dns_guard ??
    new DialTimeDnsPinningGuard({
      allowedDomains: [
        "api.openai.com",
        "api.anthropic.com",
        "generativelanguage.googleapis.com",
        "api.github.com",
        "s3.cn-shanghai.amazonaws.com",
      ],
      resolverOverride: {
        "api.openai.com": ["104.18.7.192"],
        "api.anthropic.com": ["160.79.104.10"],
        "generativelanguage.googleapis.com": ["142.250.72.202"],
        "api.github.com": ["140.82.121.6"],
        "s3.cn-shanghai.amazonaws.com": ["52.219.88.10"],
      },
    });
  const credBroker = options.broker ?? new ZeroCredentialBroker();
  const dlp = options.redactor ?? new EightEncodingStreamRedactor();
  const envMode = (process.env["MEOWHUB_PROXY_FORWARD_MODE"] ?? "simulate").trim().toLowerCase();
  const useLiveHttp =
    options.live_forward !== undefined && options.live_forward !== null
      ? options.live_forward
      : options.http_fetcher != null || envMode === "live";
  const fetcher = options.http_fetcher ?? defaultLiveFetcher;

  const app = Fastify({ logger: false }) as unknown as EgressProxyApp;
  app.dnsGuard = guard;
  app.broker = credBroker;
  app.dlp = dlp;
  app.liveForward = useLiveHttp;

  app.get("/healthz", async () => ({
    status: "ok",
    service: "meowhub-egress-proxy",
    version: VERSION,
    allow_redirects: false,
    live_forward: useLiveHttp,
    allowed_domains_count: guard.allowedDomains.size,
  }));

  app.post("/proxy/bindings", async (request, reply) => {
    const parsed = RegisterBindingRequestSchema.safeParse(request.body ?? {});
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.message });
    }
    const req = parsed.data;
    try {
      const b = credBroker.registerBinding({
        binding_id: req.binding_id,
        real_secret: req.real_secret,
        allowed_host: req.allowed_host,
        allowed_path_prefix: req.allowed_path_prefix,
        allowed_methods: req.allowed_methods,
        allow_body_substitution: req.allow_body_substitution,
        aws_region: req.aws_region ?? null,
        aws_service: req.aws_service ?? null,
        aws_access_key_id: req.aws_access_key_id ?? null,
      });
      dlp.registerSecret(req.real_secret);
      return {
        binding_id: b.binding_id,
        placeholder: b.placeholder,
        allowed_host: b.allowed_host,
        allowed_path_prefix: b.allowed_path_prefix,
      };
    } catch (err) {
      if (err instanceof CredentialBrokerError) {
        return reply.code(400).send({ detail: err.message });
      }
      throw err;
    }
  });

  app.post("/proxy/forward", async (request, reply) => {
    const parsed = ForwardEgressRequestSchema.safeParse(request.body ?? {});
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.message });
    }
    const req = parsed.data;

    let pinned;
    let transformed;
    try {
      pinned = await guard.validateAndPinAsync(req.url, {
        hostHeader: req.headers["Host"] ?? req.headers["host"] ?? null,
        allowHttpPlain: false,
      });
      transformed = credBroker.transformOutboundRequest({
        method: req.method,
        host: pinned.hostname,
        path: pinned.path,
        port: pinned.port,
        headers: req.headers,
        body: Buffer.from(req.body_text, "utf8"),
      });
    } catch (err) {
      if (err instanceof SsrfBlockedError || err instanceof CredentialBrokerError) {
        return reply.code(403).send({ detail: err.message });
      }
      throw err;
    }

    let statusCode = 200;
    let upstreamForwarded = false;
    const safeRespHeaders: Record<string, string> = {};
    let rawResponse: string;

    if (req.simulate_upstream_response != null) {
      rawResponse = req.simulate_upstream_response;
    } else if (useLiveHttp) {
      const outboundHeaders: Record<string, string> = {
        ...transformed.headers,
        "Accept-Encoding": pinned.safe_accept_encoding,
      };
      let upstreamResp: EgressUpstreamResponse;
      try {
        upstreamResp = await fetcher({
          method: transformed.method,
          url: req.url,
          headers: outboundHeaders,
          body: transformed.body,
          timeout_ms: req.timeout_seconds * 1000,
        });
      } catch (err) {
        const name = err instanceof Error ? err.name : "Error";
        return reply.code(502).send({ detail: `UPSTREAM_EGRESS_ERROR: ${name}` });
      }
      if (upstreamResp.status >= 300 && upstreamResp.status < 400) {
        return reply.code(403).send({
          detail: `UPSTREAM_REDIRECT_BLOCKED_FAIL_CLOSED:${upstreamResp.status}`,
        });
      }
      statusCode = upstreamResp.status;
      rawResponse = upstreamResp.text;
      upstreamForwarded = true;
      for (const [hk, hv] of Object.entries(upstreamResp.headers)) {
        if (!SCRUBBED_RESP_HEADERS.has(hk.toLowerCase())) {
          const [scrubbedHv] = dlp.redactText(hv);
          safeRespHeaders[hk] = scrubbedHv;
        }
      }
    } else {
      rawResponse = `OK upstream=${pinned.hostname}(${pinned.pinned_ip}) path=${transformed.path}`;
    }

    const [scrubbedResp, redactions] = dlp.redactText(rawResponse);
    return {
      status_code: statusCode,
      upstream_forwarded: upstreamForwarded,
      pinned_ip: pinned.pinned_ip,
      sni_host: pinned.sni_host,
      rewritten_path: transformed.path,
      injected_binding_ids: transformed.injected_binding_ids,
      sigv4_resigned: transformed.sigv4_resigned,
      accept_encoding_enforced: pinned.safe_accept_encoding,
      scrubbed_url_log: scrubUrlsForLogs(req.url),
      dlp_redactions: redactions,
      response_headers: safeRespHeaders,
      response_body: scrubbedResp,
    };
  });

  app.get("/proxy/audit", async () => ({
    decisions: credBroker.audit_decisions,
  }));

  return app;
}
