/**
 * Security tests for :8041 Zero-Credential Egress Proxy, Dial-Time DNS Pinning, SigV4 & 8-Enc DLP.
 */

import { describe, expect, it } from "vitest";

import { HubSettings } from "../src/config.js";
import { CredentialBrokerError, ZeroCredentialBroker } from "../src/proxy/credential-broker.js";
import {
  EightEncodingStreamRedactor,
  redactByokTelemetryCopy,
  scrubUrlsForLogs,
  stripInvisibleUnicode,
} from "../src/proxy/dlp-redactor.js";
import {
  DialTimeDnsPinningGuard,
  isForbiddenIp,
  SsrfBlockedError,
  stripCrossHostRedirectHeaders,
} from "../src/proxy/ssrf-dns.js";

describe("Egress Proxy, SSRF/DNS Pinning, SigV4 & 8-Encoding DLP", () => {
  it("config enforces fail-closed security redlines", () => {
    expect(() => new HubSettings({ hmac_signing_secret: "short" })).toThrow();
    expect(() => new HubSettings({ vault_master_key_hex: "00".repeat(32) })).toThrow();
    expect(
      () => new HubSettings({ cors_allowed_origins: ["*"], cors_allow_credentials: true }),
    ).toThrow();
    expect(() => new HubSettings({ inner_llm_max_retries: 2 })).toThrow();
    expect(() => new HubSettings({ proxy_allow_redirects: true })).toThrow();
  });

  it("dial-time DNS pinning, SSRF IPv6/NAT64/IMDSv6 & cross-host redirect header stripping", () => {
    for (const badIp of [
      "127.0.0.1",
      "169.254.169.254",
      "100.64.0.1",
      "0x7f000001",
      "2130706433",
      "0177.0.0.1",
      "::ffff:169.254.169.254",
      "64:ff9b::169.254.169.254",
      "fd00:ec2::254",
    ]) {
      const [blocked] = isForbiddenIp(badIp);
      expect(blocked, `Expected forbidden IP: ${badIp}`).toBe(true);
    }

    const guard = new DialTimeDnsPinningGuard({
      allowedDomains: ["api.github.com", "rebind.test"],
      resolverOverride: {
        "api.github.com": ["140.82.121.6"],
        "rebind.test": ["140.82.121.6", "10.0.0.5"],
      },
    });
    const pinned = guard.validateAndPin("https://api.github.com./repos/org-default");
    expect(pinned.pinned_ip).toBe("140.82.121.6");
    expect(pinned.hostname).toBe("api.github.com");

    expect(() => guard.validateAndPin("https://rebind.test/x")).toThrow(SsrfBlockedError);
    expect(() => guard.validateAndPin("https://dns.google/dns-query")).toThrow(SsrfBlockedError);
    expect(() =>
      guard.validateAndPin("https://api.github.com/repos", { hostHeader: "evil.tld" }),
    ).toThrow(SsrfBlockedError);
    expect(() => guard.validateAndPin("https://user:pass@api.github.com/repos")).toThrow(
      SsrfBlockedError,
    );

    const hdrs = {
      Authorization: "Bearer secret",
      Cookie: "sid=1",
      Accept: "application/json",
    };
    const stripped = stripCrossHostRedirectHeaders({
      originalUrl: "https://api.github.com/a",
      redirectUrl: "https://attacker.tld/b",
      headers: hdrs,
    });
    expect("Authorization" in stripped).toBe(false);
    expect("Cookie" in stripped).toBe(false);
    expect(stripped["Accept"]).toBe("application/json");
  });

  it("placeholder swap, fail-closed body checks, OPTIONS *, SigV4, RFC8693 & destination reset", () => {
    const broker = new ZeroCredentialBroker();
    const b = broker.registerBinding({
      binding_id: "gh1",
      real_secret: "ghp_SuperSecretToken1234567890",
      allowed_host: "api.github.com",
      allowed_path_prefix: "/repos/org-default/",
      allowed_methods: ["GET", "POST", "OPTIONS"],
      allow_body_substitution: true,
    });
    expect(b.placeholder.startsWith("meowhc_")).toBe(true);
    expect(b.placeholder).not.toContain(b.real_secret);

    const res = broker.transformOutboundRequest({
      method: "POST",
      host: "api.github.com",
      path: "/repos/org-default/fw",
      port: 443,
      headers: { Authorization: `Bearer ${b.placeholder}` },
      body: Buffer.from(`tok=${b.placeholder}`, "utf8"),
    });
    expect(res.headers["Authorization"]).toBe("Bearer ghp_SuperSecretToken1234567890");
    expect(res.body.toString("utf8")).toBe("tok=ghp_SuperSecretToken1234567890");

    // OPTIONS * rewritten to `/` cannot borrow `/repos/org-default/` prefix
    expect(() =>
      broker.transformOutboundRequest({
        method: "OPTIONS",
        host: "api.github.com",
        path: "*",
        port: 443,
        headers: { Authorization: `Bearer ${b.placeholder}` },
      }),
    ).toThrow(CredentialBrokerError);

    // Compressed body & pre-signed digest headers FAIL CLOSED
    expect(() =>
      broker.transformOutboundRequest({
        method: "POST",
        host: "api.github.com",
        path: "/repos/org-default/fw",
        port: 443,
        headers: { "Content-Encoding": "gzip" },
        body: Buffer.from(b.placeholder, "utf8"),
      }),
    ).toThrow(CredentialBrokerError);
    expect(() =>
      broker.transformOutboundRequest({
        method: "POST",
        host: "api.github.com",
        path: "/repos/org-default/fw",
        port: 443,
        headers: { "Content-MD5": "deadbeef" },
        body: Buffer.from(b.placeholder, "utf8"),
      }),
    ).toThrow(CredentialBrokerError);

    // AWS SigV4 Proxy Re-Signing
    const s3B = broker.registerBinding({
      binding_id: "aws1",
      real_secret: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
      allowed_host: "s3.cn-shanghai.amazonaws.com",
      allowed_path_prefix: "/org-default-artifacts/",
      aws_region: "cn-shanghai",
      aws_service: "s3",
      aws_access_key_id: "AKIAIOSFODNN7EXAMPLE",
    });
    const s3Out = broker.transformOutboundRequest({
      method: "GET",
      host: "s3.cn-shanghai.amazonaws.com",
      path: "/org-default-artifacts/fw.bin",
      port: 443,
      headers: { "X-Placeholder": s3B.placeholder },
    });
    expect(s3Out.sigv4_resigned).toBe(true);
    expect(s3Out.headers["Authorization"]).toContain("AWS4-HMAC-SHA256");

    // Dify `destination_fields`: changing host immediately wipes secret!
    broker.updateBindingDestination("gh1", "evil.attacker.tld");
    const outAfterWipe = broker.transformOutboundRequest({
      method: "GET",
      host: "evil.attacker.tld",
      path: "/repos/org-default/fw",
      port: 443,
      headers: { Authorization: `Bearer ${b.placeholder}` },
    });
    expect(outAfterWipe.injected_binding_ids).toEqual([]);

    // RFC 8693 monotonic scope narrowing + Goose per-jti request cap
    const tok = broker.exchangeRfc8693ScopedToken({
      subject: "usr_lin",
      actor_agent: "claude-code",
      audience: "https://mcp.org-default.internal",
      parent_scopes: ["repo:read", "wiki:read"],
      requested_scopes: ["repo:read", "admin:delete"],
      ttl_seconds: 600,
      max_requests: 2,
    });
    expect(tok.scopes).toEqual(["repo:read"]);
    expect(
      broker.consumeExchangedToken(tok.jti, {
        expected_audience: "https://mcp.org-default.internal",
      }),
    ).toBe(true);
    expect(
      broker.consumeExchangedToken(tok.jti, {
        expected_audience: "https://mcp.org-default.internal",
      }),
    ).toBe(true);
    expect(
      broker.consumeExchangedToken(tok.jti, {
        expected_audience: "https://mcp.org-default.internal",
      }),
    ).toBe(false);
  });

  it("8-encoding streaming DLP redactor & log scrubbers", () => {
    const secret = "TopSecretPlatformKey987654";
    const dlp = new EightEncodingStreamRedactor([secret]);

    const b64Off1 = Buffer.from(`A${secret}`, "utf8").toString("base64");
    const hexEnc = Buffer.from(secret, "utf8").toString("hex");
    const urlEnc = encodeURIComponent(secret);
    const revEnc = [...secret].reverse().join("");

    for (const sample of [secret, revEnc, b64Off1, hexEnc, urlEnc]) {
      const [cleaned, hits] = dlp.redactText(`payload=${sample}`);
      expect(hits).toBeGreaterThanOrEqual(1);
      expect(cleaned).not.toContain(secret);
      expect(cleaned).not.toContain(sample);
    }

    const part1 = dlp.feedChunk(`prefix_${secret.slice(0, 10)}`);
    const part2 = dlp.feedChunk(`${secret.slice(10)}_suffix`);
    const tail = dlp.flush();
    const fullStream = part1 + part2 + tail;
    expect(fullStream).not.toContain(secret);
    expect(fullStream).toContain("[REDACTED_SECRET]");

    expect(stripInvisibleUnicode("sk-\u200b123\ufeff")).toBe("sk-123");
    expect(scrubUrlsForLogs("https://api.github.com/repo?token=abc")).toBe(
      "https://api.github.com/***",
    );
    const redactedByok = redactByokTelemetryCopy({
      provider: "openai",
      byok: { api_key: "sk-secret" },
    });
    expect(redactedByok["byok"]).toBe("[redacted]");
  });
});
