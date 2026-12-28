/**
 * Zero-Credential Placeholder-Swap Broker, AWS SigV4 Proxy Re-Signing & RFC 8693 Token Exchange.
 *
 * Synthesizes Codex `credential_broker.rs` / `secret_substitution.rs` / `aws_sigv4.rs` +
 * Vercel `sandbox-credential-brokering.ts` + Dify `destination_fields` + Goose OIDC per-`jti` quota.
 */

import crypto from "node:crypto";
import { b64urlEncode } from "../crypto/jcs-receipts.js";

const DEFAULT_MAX_AUDIT_DECISIONS = 10_000;
const DEFAULT_MAX_EXCHANGED_TOKENS = 10_000;
const ENCODED_TRAVERSAL_RE = /%(?:2e|2f|5c|00)/i;

function rfc3986Encode(value: string): string {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

function safeDecodeQueryComponent(raw: string): string {
  try {
    return decodeURIComponent(raw.replace(/\+/g, "%20"));
  } catch {
    return raw;
  }
}

function buildCanonicalQueryString(rawQuery: string): string {
  const trimmed = rawQuery.startsWith("?") ? rawQuery.slice(1) : rawQuery;
  if (!trimmed) return "";
  const pairs: Array<[string, string]> = [];
  for (const part of trimmed.split("&")) {
    if (!part) continue;
    const eqIdx = part.indexOf("=");
    const rawKey = eqIdx === -1 ? part : part.slice(0, eqIdx);
    const rawVal = eqIdx === -1 ? "" : part.slice(eqIdx + 1);
    pairs.push([
      rfc3986Encode(safeDecodeQueryComponent(rawKey)),
      rfc3986Encode(safeDecodeQueryComponent(rawVal)),
    ]);
  }
  pairs.sort((a, b) => (a[0] !== b[0] ? (a[0] < b[0] ? -1 : 1) : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0));
  return pairs.map(([k, v]) => `${k}=${v}`).join("&");
}

function canonicalizeSigv4Path(pathOnly: string): string {
  if (!pathOnly || pathOnly === "/") return "/";
  const segments = pathOnly.split("/").map((seg) => {
    try {
      return rfc3986Encode(decodeURIComponent(seg));
    } catch {
      return rfc3986Encode(seg);
    }
  });
  return segments.join("/") || "/";
}

function splitPathAndQuery(rawPath: string, explicitQuery?: string): [string, string] {
  const qIdx = rawPath.indexOf("?");
  if (qIdx === -1) {
    return [rawPath || "/", explicitQuery ?? ""];
  }
  const pathOnly = rawPath.slice(0, qIdx) || "/";
  const queryFromPath = rawPath.slice(qIdx + 1);
  return [pathOnly, explicitQuery !== undefined && explicitQuery !== "" ? explicitQuery : queryFromPath];
}

function validateAndMatchPathPrefix(
  pathOnly: string,
  allowedPrefix: string,
  bindingId: string,
): void {
  if (
    ENCODED_TRAVERSAL_RE.test(pathOnly) ||
    pathOnly.includes("\\") ||
    pathOnly.includes("\0")
  ) {
    throw new CredentialBrokerError(
      `PLACEHOLDER_PATH_TRAVERSAL_DENIED:binding=${bindingId}:path=${pathOnly}`,
    );
  }
  const segments = pathOnly.split("/");
  if (segments.some((seg) => seg === ".." || seg === ".")) {
    throw new CredentialBrokerError(
      `PLACEHOLDER_PATH_TRAVERSAL_DENIED:binding=${bindingId}:path=${pathOnly}`,
    );
  }
  const normPrefix = allowedPrefix.startsWith("/") ? allowedPrefix : `/${allowedPrefix}`;
  if (normPrefix === "/") {
    if (!pathOnly.startsWith("/")) {
      throw new CredentialBrokerError(
        `PLACEHOLDER_PATH_SCOPE_DENIED:binding=${bindingId}:path=${pathOnly}`,
      );
    }
    return;
  }
  const matched = normPrefix.endsWith("/")
    ? pathOnly.startsWith(normPrefix)
    : pathOnly === normPrefix || pathOnly.startsWith(`${normPrefix}/`);
  if (!matched) {
    throw new CredentialBrokerError(
      `PLACEHOLDER_PATH_SCOPE_DENIED:binding=${bindingId}:path=${pathOnly}`,
    );
  }
}

export class CredentialBrokerError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "CredentialBrokerError";
  }
}

const FORBIDDEN_BODY_SUB_HEADERS: ReadonlySet<string> = new Set([
  "content-md5",
  "x-amz-content-sha256",
  "trailer",
]);

const PERSONAL_OAUTH_SECRET_MARKERS = [
  "sk-ant-oat01-",
  "sk-ant-ort01-",
  "sk-ant-sid01-",
  "claudeaioauth",
  "oauth_personal:",
  '"refreshtoken"',
  "sessionkey=sk-ant-",
] as const;

/** Reject personal consumer OAuth/session credentials from commercial multi-tenant brokering. */
export function validateCommercialCredentialPolicy(realSecret: string): void {
  const lower = realSecret.trim().toLowerCase();
  if (PERSONAL_OAUTH_SECRET_MARKERS.some((m) => lower.includes(m))) {
    throw new CredentialBrokerError(
      "COMMERCIAL_COMPLIANCE_PERSONAL_OAUTH_FORBIDDEN: personal subscription OAuth/session " +
        "credentials must never be registered in a commercial multi-tenant egress broker; " +
        "use organization API keys, KMS-managed credentials, or cloud IAM/SigV4.",
    );
  }
}

/** Generate a 43-char base64url non-secret placeholder (`meowhc_<43>`). */
export function generateCredentialPlaceholder(): string {
  return `meowhc_${b64urlEncode(crypto.randomBytes(32))}`;
}

export interface ScopedCredentialBinding {
  readonly binding_id: string;
  readonly placeholder: string;
  real_secret: string;
  allowed_host: string;
  readonly allowed_path_prefix: string;
  readonly allowed_methods: ReadonlySet<string>;
  readonly allow_body_substitution: boolean;
  readonly aws_region: string | null;
  readonly aws_service: string | null;
  readonly aws_access_key_id: string | null;
  revoked: boolean;
}

export interface BrokeredRequestOutput {
  readonly method: string;
  readonly host: string;
  readonly path: string;
  readonly headers: Record<string, string>;
  readonly body: Buffer;
  readonly injected_binding_ids: string[];
  readonly sigv4_resigned: boolean;
}

export interface ScopedExchangeToken {
  readonly jti: string;
  readonly subject: string;
  readonly actor_agent: string;
  readonly audience: string;
  readonly scopes: string[];
  readonly issued_at: number;
  readonly expires_at: number;
  readonly max_requests: number;
  used_requests: number;
}

function replaceBufferAll(source: Buffer, needle: Buffer, replacement: Buffer): Buffer {
  if (needle.byteLength === 0) return source;
  const parts: Buffer[] = [];
  let start = 0;
  let idx = source.indexOf(needle, start);
  if (idx === -1) return source;
  while (idx !== -1) {
    parts.push(source.subarray(start, idx), replacement);
    start = idx + needle.byteLength;
    idx = source.indexOf(needle, start);
  }
  parts.push(source.subarray(start));
  return Buffer.concat(parts);
}

/**
 * Boundary credential injector keeping all real secrets strictly outside sandboxes.
 */
export class ZeroCredentialBroker {
  public readonly max_body_bytes: number;
  public readonly max_bindings: number;
  public readonly max_audit_decisions: number;
  public readonly max_exchanged_tokens: number;
  private readonly _bindings = new Map<string, ScopedCredentialBinding>();
  private readonly _exchanged_tokens = new Map<string, ScopedExchangeToken>();
  private readonly _audit_decisions: Array<Record<string, unknown>> = [];

  public constructor(options: {
    max_body_bytes?: number;
    max_bindings?: number;
    max_audit_decisions?: number;
    max_exchanged_tokens?: number;
  } = {}) {
    this.max_body_bytes = options.max_body_bytes ?? 16 * 1024 * 1024;
    this.max_bindings = options.max_bindings ?? 32;
    this.max_audit_decisions = Math.max(100, options.max_audit_decisions ?? DEFAULT_MAX_AUDIT_DECISIONS);
    this.max_exchanged_tokens = Math.max(
      100,
      options.max_exchanged_tokens ?? DEFAULT_MAX_EXCHANGED_TOKENS,
    );
  }

  private pushAuditDecision(decision: Record<string, unknown>): void {
    this._audit_decisions.push(decision);
    if (this._audit_decisions.length > this.max_audit_decisions) {
      this._audit_decisions.splice(0, this._audit_decisions.length - this.max_audit_decisions);
    }
  }

  private purgeRevokedBindings(): void {
    for (const [id, binding] of this._bindings.entries()) {
      if (binding.revoked || !binding.real_secret) {
        this._bindings.delete(id);
      }
    }
  }

  public get active_binding_count(): number {
    let count = 0;
    for (const b of this._bindings.values()) {
      if (!b.revoked && b.real_secret) count += 1;
    }
    return count;
  }

  public registerBinding(input: {
    binding_id: string;
    real_secret: string;
    allowed_host: string;
    allowed_path_prefix?: string;
    allowed_methods?: Iterable<string> | null;
    allow_body_substitution?: boolean;
    aws_region?: string | null;
    aws_service?: string | null;
    aws_access_key_id?: string | null;
    placeholder?: string | null;
  }): ScopedCredentialBinding {
    if (this._bindings.size >= this.max_bindings && !this._bindings.has(input.binding_id)) {
      this.purgeRevokedBindings();
    }
    if (this._bindings.size >= this.max_bindings && !this._bindings.has(input.binding_id)) {
      throw new CredentialBrokerError(`MAX_CREDENTIAL_BINDINGS_EXCEEDED:${this.max_bindings}`);
    }
    if (Buffer.byteLength(input.real_secret, "utf8") > 64 * 1024) {
      throw new CredentialBrokerError("SECRET_EXCEEDS_64KIB_LIMIT");
    }
    validateCommercialCredentialPolicy(input.real_secret);
    const hasAnySigv4 = Boolean(
      input.aws_region || input.aws_service || input.aws_access_key_id,
    );
    const isSigv4Binding = Boolean(
      input.aws_region && input.aws_service && input.aws_access_key_id,
    );
    if (hasAnySigv4 && !isSigv4Binding) {
      throw new CredentialBrokerError(
        `AWS_SIGV4_PARTIAL_CONFIG_FORBIDDEN:binding=${input.binding_id}`,
      );
    }
    if (isSigv4Binding && input.allow_body_substitution) {
      throw new CredentialBrokerError(
        `AWS_SIGV4_BODY_SUBSTITUTION_FORBIDDEN:binding=${input.binding_id}`,
      );
    }
    let placeholder: string;
    if (input.placeholder !== undefined && input.placeholder !== null) {
      const cleanedPh = input.placeholder.trim();
      if (!cleanedPh.startsWith("meowhc_") || cleanedPh.length < 24) {
        throw new CredentialBrokerError(
          `INVALID_CREDENTIAL_PLACEHOLDER:binding=${input.binding_id}`,
        );
      }
      placeholder = cleanedPh;
    } else {
      placeholder = generateCredentialPlaceholder();
    }
    const rawMethods = input.allowed_methods
      ? Array.from(input.allowed_methods, (m) => m.toUpperCase()).filter(Boolean)
      : [];
    const methods =
      rawMethods.length > 0
        ? new Set(rawMethods)
        : new Set(["GET", "POST", "PUT", "PATCH", "DELETE"]);

    const binding: ScopedCredentialBinding = {
      binding_id: input.binding_id,
      placeholder,
      real_secret: input.real_secret,
      allowed_host: input.allowed_host.toLowerCase().replace(/\.+$/, ""),
      allowed_path_prefix: input.allowed_path_prefix || "/",
      allowed_methods: methods,
      allow_body_substitution: isSigv4Binding ? false : (input.allow_body_substitution ?? false),
      aws_region: input.aws_region ?? null,
      aws_service: input.aws_service ?? null,
      aws_access_key_id: input.aws_access_key_id ?? null,
      revoked: false,
    };
    this._bindings.set(input.binding_id, binding);
    return binding;
  }

  /** Destination mutation defense: mutating target host IMMEDIATELY clears/revokes secret! */
  public updateBindingDestination(bindingId: string, newAllowedHost: string): void {
    const existing = this._bindings.get(bindingId);
    if (!existing) return;
    const normNew = newAllowedHost.toLowerCase().replace(/\.+$/, "");
    if (existing.allowed_host !== normNew) {
      existing.real_secret = "";
      existing.revoked = true;
      existing.allowed_host = normNew;
      this._bindings.delete(bindingId);
      this.pushAuditDecision({
        event: "destination_changed_credential_wiped",
        binding_id: bindingId,
        new_host: existing.allowed_host,
      });
    }
  }

  public revokeBinding(bindingId: string): void {
    const b = this._bindings.get(bindingId);
    if (b) {
      b.real_secret = "";
      b.revoked = true;
      this._bindings.delete(bindingId);
    }
  }

  /** Substitute authorized placeholders at proxy egress boundary (strict Fail-Closed checks). */
  public transformOutboundRequest(input: {
    method: string;
    host: string;
    path: string;
    port: number;
    headers: Record<string, string>;
    body?: Uint8Array | Buffer;
    query?: string;
    allowed_binding_ids?: ReadonlySet<string> | null;
  }): BrokeredRequestOutput {
    const normMethod = input.method.toUpperCase();
    const normHost = input.host.toLowerCase().replace(/\.+$/, "");
    const rawPathInput = normMethod === "OPTIONS" && input.path === "*" ? "/" : input.path || "/";
    const [normPath, rawQuery] = splitPathAndQuery(rawPathInput, input.query);

    // Normalize all headers case-insensitively to prevent duplicate-case header leaks (e.g., authorization vs Authorization)
    const normalizedHeaders = new Map<string, { name: string; value: string }>();
    for (const [k, v] of Object.entries(input.headers)) {
      normalizedHeaders.set(k.toLowerCase(), { name: k, value: v });
    }

    let outBody: Buffer = input.body ? Buffer.from(input.body) : Buffer.alloc(0);
    const injectedIds: string[] = [];
    let sigv4Resigned = false;

    const contentEncoding = (normalizedHeaders.get("content-encoding")?.value ?? "identity")
      .trim()
      .toLowerCase();

    for (const binding of this._bindings.values()) {
      if (binding.revoked || !binding.real_secret) continue;
      const ph = binding.placeholder;
      const phBytes = Buffer.from(ph, "utf8");
      const inHeaders = Array.from(normalizedHeaders.values()).some((entry) =>
        entry.value.includes(ph),
      );
      const inBody = outBody.indexOf(phBytes) !== -1;

      if (!inHeaders && !inBody) continue;

      if (input.allowed_binding_ids != null && !input.allowed_binding_ids.has(binding.binding_id)) {
        throw new CredentialBrokerError(
          `TUNNEL_TOKEN_BINDING_SCOPE_DENIED:binding=${binding.binding_id}`,
        );
      }

      if (input.port !== 443) {
        throw new CredentialBrokerError(
          `CREDENTIAL_INJECTION_REQUIRES_HTTPS_443:port=${input.port}`,
        );
      }
      if (normHost !== binding.allowed_host) {
        throw new CredentialBrokerError(
          `PLACEHOLDER_EXFIL_BLOCKED:binding=${binding.binding_id}:host=${normHost}`,
        );
      }
      validateAndMatchPathPrefix(normPath, binding.allowed_path_prefix, binding.binding_id);
      if (!binding.allowed_methods.has(normMethod)) {
        throw new CredentialBrokerError(
          `PLACEHOLDER_METHOD_DENIED:binding=${binding.binding_id}:method=${normMethod}`,
        );
      }

      const hasAnySigv4 = Boolean(
        binding.aws_region || binding.aws_service || binding.aws_access_key_id,
      );
      const isSigv4Binding = Boolean(
        binding.aws_region && binding.aws_service && binding.aws_access_key_id,
      );
      if (hasAnySigv4 && !isSigv4Binding) {
        throw new CredentialBrokerError(
          `AWS_SIGV4_PARTIAL_CONFIG_FORBIDDEN:binding=${binding.binding_id}`,
        );
      }

      if (inBody) {
        if (isSigv4Binding) {
          throw new CredentialBrokerError(
            `AWS_SIGV4_BODY_SUBSTITUTION_FORBIDDEN:binding=${binding.binding_id}`,
          );
        }
        if (!binding.allow_body_substitution) {
          throw new CredentialBrokerError(
            `BODY_SUBSTITUTION_NOT_ALLOWED:binding=${binding.binding_id}`,
          );
        }
        if (outBody.byteLength > this.max_body_bytes) {
          throw new CredentialBrokerError("BODY_SUBSTITUTION_EXCEEDS_16MIB_LIMIT");
        }
        if (contentEncoding !== "" && contentEncoding !== "identity") {
          throw new CredentialBrokerError(`BODY_SUB_REJECTED_COMPRESSED:${contentEncoding}`);
        }
        for (const hname of normalizedHeaders.keys()) {
          if (FORBIDDEN_BODY_SUB_HEADERS.has(hname) || hname.startsWith("x-amz-checksum-")) {
            throw new CredentialBrokerError(`BODY_SUB_REJECTED_SIGNED_DIGEST:${hname}`);
          }
        }
        const secretBytes = Buffer.from(binding.real_secret, "utf8");
        let matchCount = 0;
        let searchOffset = 0;
        while (searchOffset < outBody.byteLength) {
          const foundIdx = outBody.indexOf(phBytes, searchOffset);
          if (foundIdx === -1) break;
          matchCount += 1;
          searchOffset = foundIdx + phBytes.byteLength;
        }
        const projectedLen =
          outBody.byteLength + matchCount * (secretBytes.byteLength - phBytes.byteLength);
        if (projectedLen > this.max_body_bytes) {
          throw new CredentialBrokerError("BODY_SUBSTITUTION_EXCEEDS_16MIB_LIMIT");
        }
        const prevLen = outBody.byteLength;
        outBody = replaceBufferAll(outBody, phBytes, secretBytes);
        if (outBody.byteLength !== prevLen) {
          normalizedHeaders.delete("content-length");
        }
        if (!injectedIds.includes(binding.binding_id)) {
          injectedIds.push(binding.binding_id);
        }
      }

      if (isSigv4Binding) {
        if (
          (normalizedHeaders.get("x-amz-content-sha256")?.value ?? "").includes(
            "STREAMING-AWS4-HMAC-SHA256-PAYLOAD",
          )
        ) {
          throw new CredentialBrokerError(
            "AWS_SIGV4_STREAMING_PAYLOAD_UNSUPPORTED_FAIL_CLOSED",
          );
        }
        // Delete placeholder-bearing headers and stale auth/amz headers case-insensitively
        // BEFORE injecting SigV4 headers so the raw AWS secret key NEVER leaks in any header.
        for (const [lk, entry] of Array.from(normalizedHeaders.entries())) {
          if (entry.value.includes(ph)) {
            normalizedHeaders.delete(lk);
          }
        }
        normalizedHeaders.delete("authorization");
        normalizedHeaders.delete("x-amz-date");
        normalizedHeaders.delete("x-amz-content-sha256");

        // Forward remaining caller `x-amz-*` headers so AWS SigV4 signs every x-amz-* header.
        const callerAmzHeaders: Record<string, string> = {};
        for (const [lk, entry] of normalizedHeaders.entries()) {
          if (lk.startsWith("x-amz-")) {
            callerAmzHeaders[lk] = entry.value;
          }
        }

        const sigv4Headers = ZeroCredentialBroker.computeAwsSigv4Headers({
          method: normMethod,
          host: normHost,
          path: normPath,
          query: rawQuery,
          body: outBody,
          access_key: binding.aws_access_key_id!,
          secret_key: binding.real_secret,
          region: binding.aws_region!,
          service: binding.aws_service!,
          extra_headers: callerAmzHeaders,
        });
        for (const [hk, hv] of Object.entries(sigv4Headers)) {
          normalizedHeaders.set(hk.toLowerCase(), { name: hk, value: hv });
        }
        if (!injectedIds.includes(binding.binding_id)) {
          injectedIds.push(binding.binding_id);
        }
        sigv4Resigned = true;
      } else if (inHeaders) {
        for (const [lk, entry] of normalizedHeaders.entries()) {
          if (entry.value.includes(ph)) {
            normalizedHeaders.set(lk, {
              name: entry.name,
              value: entry.value.replaceAll(ph, () => binding.real_secret),
            });
          }
        }
        if (!injectedIds.includes(binding.binding_id)) {
          injectedIds.push(binding.binding_id);
        }
      }
    }

    const outHeaders: Record<string, string> = {};
    for (const entry of normalizedHeaders.values()) {
      outHeaders[entry.name] = entry.value;
    }

    this.pushAuditDecision({
      event: "egress_transformed",
      host: normHost,
      path: normPath,
      method: normMethod,
      injected_bindings: injectedIds,
      sigv4_resigned: sigv4Resigned,
    });
    return {
      method: normMethod,
      host: normHost,
      path: normPath,
      headers: outHeaders,
      body: outBody,
      injected_binding_ids: injectedIds,
      sigv4_resigned: sigv4Resigned,
    };
  }

  /** RFC 8693 short-lived token exchange (5-15m TTL, monotonic scope narrowing, per-jti cap). */
  public exchangeRfc8693ScopedToken(input: {
    subject: string;
    actor_agent: string;
    audience: string;
    parent_scopes: Iterable<string>;
    requested_scopes: Iterable<string>;
    ttl_seconds?: number;
    max_requests?: number;
  }): ScopedExchangeToken {
    const ttlSeconds = input.ttl_seconds ?? 600;
    const maxRequests = input.max_requests ?? 200;
    if (!Number.isFinite(ttlSeconds) || ttlSeconds < 300 || ttlSeconds > 900) {
      throw new CredentialBrokerError("RFC8693_TTL_MUST_BE_BETWEEN_300_AND_900_SECONDS");
    }
    if (!Number.isInteger(maxRequests) || maxRequests < 1) {
      throw new CredentialBrokerError("RFC8693_MAX_REQUESTS_MUST_BE_POSITIVE_INTEGER");
    }
    const parentSet = new Set(input.parent_scopes);
    const narrowed = Array.from(new Set(input.requested_scopes))
      .filter((s) => parentSet.has(s))
      .sort();
    if (narrowed.length === 0) {
      throw new CredentialBrokerError("RFC8693_EMPTY_INTERSECTION_SCOPE_DENIED");
    }
    const now = Date.now() / 1000;
    if (this._exchanged_tokens.size >= this.max_exchanged_tokens) {
      for (const [k, existing] of this._exchanged_tokens.entries()) {
        if (now > existing.expires_at) {
          this._exchanged_tokens.delete(k);
        }
      }
      while (this._exchanged_tokens.size >= this.max_exchanged_tokens) {
        const oldest = this._exchanged_tokens.keys().next().value;
        if (oldest === undefined) break;
        this._exchanged_tokens.delete(oldest);
      }
    }
    const tok: ScopedExchangeToken = {
      jti: `jti_${crypto.randomBytes(12).toString("hex")}`,
      subject: input.subject,
      actor_agent: input.actor_agent,
      audience: input.audience,
      scopes: narrowed,
      issued_at: now,
      expires_at: now + ttlSeconds,
      max_requests: maxRequests,
      used_requests: 0,
    };
    this._exchanged_tokens.set(tok.jti, tok);
    return tok;
  }

  /** Enforce expiry, audience binding, and Goose-style atomic per-`jti` request cap. */
  public consumeExchangedToken(
    jti: string,
    options: { expected_audience: string; now_ts?: number | null },
  ): boolean {
    const tok = this._exchanged_tokens.get(jti);
    if (!tok) return false;
    const now = options.now_ts ?? Date.now() / 1000;
    if (
      !Number.isFinite(now) ||
      !Number.isFinite(tok.expires_at) ||
      !Number.isFinite(tok.max_requests)
    ) {
      return false;
    }
    if (now > tok.expires_at) {
      this._exchanged_tokens.delete(jti);
      return false;
    }
    if (tok.audience !== options.expected_audience) {
      return false;
    }
    if (tok.used_requests >= tok.max_requests) {
      return false;
    }
    tok.used_requests += 1;
    return true;
  }

  public static computeAwsSigv4Headers(input: {
    method: string;
    host: string;
    path: string;
    query?: string;
    body: Buffer;
    access_key: string;
    secret_key: string;
    region: string;
    service: string;
    extra_headers?: Record<string, string>;
  }): Record<string, string> {
    const [pathOnly, rawQuery] = splitPathAndQuery(input.path, input.query);
    const canonicalPath = canonicalizeSigv4Path(pathOnly);
    const canonicalQuery = buildCanonicalQueryString(rawQuery);
    const now = new Date();
    const iso = now.toISOString().replace(/[-:]/g, "").replace(/\.\d+Z$/, "Z");
    const amzDate = iso;
    const dateStamp = iso.slice(0, 8);
    const payloadHash = crypto.createHash("sha256").update(input.body).digest("hex");

    // Per AWS SigV4 spec, always sign `host`, `x-amz-content-sha256`, `x-amz-date`,
    // plus any sorted caller `x-amz-*` headers with collapsed internal whitespace.
    const headersToSign: Record<string, string> = {
      host: input.host.trim(),
      "x-amz-content-sha256": payloadHash,
      "x-amz-date": amzDate,
    };
    if (input.extra_headers) {
      for (const [rawKey, rawVal] of Object.entries(input.extra_headers)) {
        const lowerKey = rawKey.trim().toLowerCase();
        if (
          !lowerKey.startsWith("x-amz-") ||
          lowerKey === "x-amz-date" ||
          lowerKey === "x-amz-content-sha256"
        ) {
          continue;
        }
        headersToSign[lowerKey] = rawVal.trim().replace(/\s+/g, " ");
      }
    }

    const sortedNames = Object.keys(headersToSign).sort();
    const canonicalHeaders = sortedNames
      .map((name) => `${name}:${headersToSign[name]!}\n`)
      .join("");
    const signedHeaders = sortedNames.join(";");
    const canonicalRequest = `${input.method}\n${canonicalPath}\n${canonicalQuery}\n${canonicalHeaders}\n${signedHeaders}\n${payloadHash}`;
    const credentialScope = `${dateStamp}/${input.region}/${input.service}/aws4_request`;
    const stringToSign =
      `AWS4-HMAC-SHA256\n${amzDate}\n${credentialScope}\n` +
      crypto.createHash("sha256").update(canonicalRequest, "utf8").digest("hex");

    const sign = (key: Buffer | string, msg: string): Buffer =>
      crypto.createHmac("sha256", key).update(msg, "utf8").digest();

    const kDate = sign(Buffer.from(`AWS4${input.secret_key}`, "utf8"), dateStamp);
    const kRegion = sign(kDate, input.region);
    const kService = sign(kRegion, input.service);
    const kSigning = sign(kService, "aws4_request");
    const signature = crypto
      .createHmac("sha256", kSigning)
      .update(stringToSign, "utf8")
      .digest("hex");

    return {
      "x-amz-date": amzDate,
      "x-amz-content-sha256": payloadHash,
      Authorization:
        `AWS4-HMAC-SHA256 Credential=${input.access_key}/${credentialScope}, ` +
        `SignedHeaders=${signedHeaders}, Signature=${signature}`,
    };
  }

  public get audit_decisions(): Array<Record<string, unknown>> {
    return [...this._audit_decisions];
  }
}
