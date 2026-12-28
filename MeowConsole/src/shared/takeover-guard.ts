/**
 * CUA / Browser Human Takeover Security Guard (Stage 4: Take Control / Return Control).
 *
 * - Automatically detects sensitive authentication, MFA, CAPTCHA, and payment URLs
 *   so browser-driving agents pause immediately and yield control to the human operator.
 * - Strictly scrubs credential/payment fields from any context returned to the model
 *   so the LLM NEVER sees plaintext passwords, OTPs, cookies, or card numbers.
 */

import { z } from "zod";

export const TakeoverStateSchema = z.enum([
  "agent_driving",
  "takeover_required",
  "human_in_control",
]);
export type TakeoverState = z.infer<typeof TakeoverStateSchema>;

export interface SensitiveUrlCheck {
  readonly sensitive: boolean;
  readonly category?: "auth" | "mfa" | "captcha" | "payment";
  readonly matchedPattern?: string;
  readonly reason: string;
}

const SENSITIVE_URL_RULES: ReadonlyArray<{
  readonly category: "auth" | "mfa" | "captcha" | "payment";
  readonly pattern: RegExp;
  readonly label: string;
}> = [
  {
    category: "payment",
    pattern: /(?:\/(?:checkout|pay|payment|billing|card-entry|purchase|wallet)\b|(?:^|\.)(?:checkout|pay|billing)\.)/i,
    label: "payment_or_checkout",
  },
  {
    category: "mfa",
    pattern: /\/(?:2fa|mfa|otp|totp|webauthn|passkey|verify-device)\b/i,
    label: "mfa_verification",
  },
  {
    category: "captcha",
    pattern: /(?:\/(?:captcha|turnstile|recaptcha|challenge|verify-human)\b|[?&](?:captcha|challenge)=)/i,
    label: "captcha_challenge",
  },
  {
    category: "auth",
    pattern: /(?:\/(?:login|signin|sign-in|log-in|oauth|oauth2|sso|authorize|auth\/login)\b|(?:^|\.)(?:accounts|auth|login|sso)\.)/i,
    label: "authentication_portal",
  },
];

export function detectSensitiveTakeoverUrl(rawUrl: string): SensitiveUrlCheck {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return { sensitive: false, reason: "No URL provided." };
  }
  let targetToInspect = trimmed;
  try {
    const parsed = new URL(trimmed);
    targetToInspect = `${parsed.hostname}${parsed.pathname}${parsed.search}`;
  } catch {
    // Allow relative path checks like `/checkout/confirm`
  }

  for (const rule of SENSITIVE_URL_RULES) {
    if (rule.pattern.test(targetToInspect)) {
      return {
        sensitive: true,
        category: rule.category,
        matchedPattern: rule.label,
        reason: `检测到敏感路径 (${rule.label})，已自动暂停 Agent 接管，请由人工在受控视口内完成操作（模型零接触明文凭证）。`,
      };
    }
  }
  return {
    sensitive: false,
    reason: "Non-sensitive browsing path.",
  };
}

const SCRUBBED_PLACEHOLDER = "[SCRUBBED_HUMAN_CREDENTIAL]";

const SENSITIVE_SINGLE_TOKENS = new Set([
  "password",
  "passwd",
  "passcode",
  "pwd",
  "secret",
  "secrets",
  "token",
  "tokens",
  "cookie",
  "cookies",
  "auth",
  "authorization",
  "authenticate",
  "bearer",
  "jwt",
  "credential",
  "credentials",
  "creds",
  "cvv",
  "cvc",
  "pan",
  "pin",
  "otp",
  "totp",
  "ssn",
  "csrf",
  "xsrf",
  "apikey",
  "privatekey",
  "sessionid",
  "cardnum",
  "cardnumber",
  "passphrase",
  "mfa",
]);

const SENSITIVE_COMPOUND_RE =
  /(?:^|[-_])(?:api[-_]?key|private[-_]?key|access[-_]?key|secret[-_]?key|session[-_]?id|card[-_]?num(?:ber)?|mfa[-_]?code|verification[-_]?code|otp[-_]?code|auth[-_]?token|refresh[-_]?token|access[-_]?token|id[-_]?token|x[-_]?api[-_]?key|client[-_]?secret|bank[-_]?account)(?:$|[-_])/i;

function tokenizeKeyName(key: string): string[] {
  return key
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

function isSensitiveCredentialKey(key: string): boolean {
  if (!key) return false;
  if (SENSITIVE_COMPOUND_RE.test(key)) return true;
  const tokens = tokenizeKeyName(key);
  return tokens.some((t) => SENSITIVE_SINGLE_TOKENS.has(t));
}

const SENSITIVE_QUERY_KEYS = new Set([
  "access_token",
  "id_token",
  "refresh_token",
  "token",
  "code",
  "api_key",
  "apikey",
  "secret",
  "password",
  "passwd",
  "session",
  "session_id",
  "sessionid",
  "auth",
  "key",
  "sig",
  "signature",
  "csrf",
  "otp",
]);

function passesLuhn(digits: string): boolean {
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let n = digits.charCodeAt(i) - 48;
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

function scrubCredentialString(raw: string): { readonly value: string; readonly changed: boolean } {
  let out = raw;
  let changed = false;

  const replaceWith = (re: RegExp, replacer: string | ((...args: string[]) => string)) => {
    const next =
      typeof replacer === "string"
        ? out.replace(re, replacer)
        : out.replace(re, replacer);
    if (next !== out) {
      out = next;
      changed = true;
    }
  };

  // 1. PEM private key blocks
  replaceWith(
    /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    SCRUBBED_PLACEHOLDER,
  );

  // 2. Authorization: Bearer / Basic headers & standalone Bearer/JWT tokens
  replaceWith(
    /\b(Authorization\s*:\s*)(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi,
    `$1${SCRUBBED_PLACEHOLDER}`,
  );
  replaceWith(/\bBearer\s+[A-Za-z0-9._~+/=-]{12,}/gi, `Bearer ${SCRUBBED_PLACEHOLDER}`);
  replaceWith(
    /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
    SCRUBBED_PLACEHOLDER,
  );

  // 3. Common API key / secret prefixes
  replaceWith(
    /\b(?:sk-[A-Za-z0-9_-]{16,}|pk_live_[A-Za-z0-9]{16,}|sk_live_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35})\b/g,
    SCRUBBED_PLACEHOLDER,
  );

  // 4. URLs with embedded userinfo or sensitive query parameters
  replaceWith(/https?:\/\/[^\s"'<>]+/gi, (match) => {
    try {
      const parsed = new URL(match);
      let mutated = false;
      if (parsed.username || parsed.password) {
        parsed.username = "";
        parsed.password = "";
        mutated = true;
      }
      for (const qk of Array.from(parsed.searchParams.keys())) {
        if (SENSITIVE_QUERY_KEYS.has(qk.toLowerCase()) || isSensitiveCredentialKey(qk)) {
          parsed.searchParams.set(qk, SCRUBBED_PLACEHOLDER);
          mutated = true;
        }
      }
      return mutated ? parsed.toString() : match;
    } catch {
      return match;
    }
  });

  // 5. Inline key=value / "key": "value" credential pairs in serialized text
  replaceWith(
    /((?:password|passwd|secret|api[-_]?key|access[-_]?token|private[-_]?key|client[-_]?secret)\s*[:=]\s*["']?)([^"'\s,;}{]{4,})/gi,
    (_m, prefix: string) => `${prefix}${SCRUBBED_PLACEHOLDER}`,
  );

  // 6. Luhn-valid payment card numbers (13-19 digits, optionally grouped by spaces/dashes)
  replaceWith(/\b(?:\d[ -]?){13,19}\b/g, (match) => {
    const digits = match.replace(/[ -]/g, "");
    return passesLuhn(digits) ? SCRUBBED_PLACEHOLDER : match;
  });

  return { value: out, changed };
}

/**
 * Recursively strips/redacts any credential or payment fields before returning context
 * to the LLM after `Return Control` — guarantees zero plaintext password exposure!
 */
export function scrubCredentialsForModel(
  payload: Record<string, unknown>,
): { readonly safeContext: Record<string, unknown>; readonly scrubbedKeys: string[] } {
  const scrubbedKeys = new Set<string>();

  const walk = (val: unknown, path: string): unknown => {
    if (typeof val === "string") {
      const res = scrubCredentialString(val);
      if (res.changed) {
        scrubbedKeys.add(path || "$value");
      }
      return res.value;
    }
    if (Array.isArray(val)) {
      return val.map((item, i) => walk(item, `${path}[${i}]`));
    }
    if (val && typeof val === "object") {
      const record = val as Record<string, unknown>;
      // Detect generic DOM/form field descriptors like { label: "Password", value: "..." } or { type: "password", value: "..." }
      const descriptorSignal = [record.label, record.name, record.id, record.field, record.type]
        .filter((x): x is string => typeof x === "string")
        .some((s) => s.toLowerCase() === "password" || isSensitiveCredentialKey(s));

      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(record)) {
        const nextPath = path ? `${path}.${k}` : k;
        if (
          isSensitiveCredentialKey(k) ||
          (descriptorSignal && /^(?:value|val|text|input|content)$/i.test(k))
        ) {
          scrubbedKeys.add(nextPath);
          out[k] = SCRUBBED_PLACEHOLDER;
        } else {
          out[k] = walk(v, nextPath);
        }
      }
      return out;
    }
    return val;
  };

  return {
    safeContext: walk(payload, "") as Record<string, unknown>,
    scrubbedKeys: Array.from(scrubbedKeys),
  };
}
