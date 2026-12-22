/**
 * Fail-Closed Base Settings for all Meow Enterprise AI Services (Ch14 / Ch15 / Ch17 / Ch20).
 *
 * Enforces common startup invariants across all 7 Node/TypeScript templates:
 * 1. Minimum cryptographic secret length (>= 32 bytes) & rejection of weak placeholder keys in non-dev mode.
 * 2. Prohibition of wildcard CORS (`*`) combined with `cors_allow_credentials=true`.
 * 3. OTel telemetry privacy mode forced to `metadata_only` by default.
 * 4. Inner SDK LLM client retries forced to `0` (`inner_llm_max_retries === 0`) so outer orchestrators
 *    never suffer multiplicative retry storms (e.g. `3 x 5 = 15x`).
 */

import cluster from "node:cluster";
import { z } from "zod";

export const DEFAULT_LOCAL_HOSTS: ReadonlySet<string> = new Set([
  "localhost",
  "127.0.0.1",
  "testserver",
  "::1",
  "host.docker.internal",
]);

export const DEV_ENVIRONMENTS: ReadonlySet<string> = new Set([
  "dev",
  "development",
  "local",
  "test",
  "testing",
  "local_zero_docker",
]);

const WEAK_SECRET_TOKEN_RE =
  /(?:^|[-_.:/\s])(dev|placeholder|changeme|change[-_]in[-_]prod|replace[-_]?with|example|your[-_](?:secret|key|token|password)|dummy|insecure)(?:$|[-_.:/\s])/i;

const ANGLE_PLACEHOLDER_RE = /<[^>\s]{2,}>/;

const KNOWN_WEAK_DEFAULTS: ReadonlySet<string> = new Set([
  "meowcore-dev-hmac-secret-must-be-32bytes-minimum!",
  "meowconsole-dev-hmac-secret-change-in-prod",
  "replace-with-32-byte-random-hmac-secret-in-prod!!",
  "replace-with-32-byte-random-session-secret-in-prod!!",
  "meowai-dev-password",
  "meowai-minio-secret",
  "meowvoice-dev-token",
  "meowhub-dev-admin-token",
  "meowhub-dev-scim-token",
  "twilio-dev-auth-token",
  "plivo-dev-auth-token",
  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
]);

export function resolveAllowedHosts(
  serviceName: string,
  options: {
    extraHosts?: readonly string[];
    envVars?: readonly string[];
    env?: NodeJS.ProcessEnv;
  } = {},
): ReadonlySet<string> {
  const env = options.env ?? process.env;
  const svc = serviceName.trim().toLowerCase();
  const hosts = new Set<string>(DEFAULT_LOCAL_HOSTS);
  if (svc) {
    hosts.add(svc);
    hosts.add(`${svc}.local`);
    hosts.add(`${svc}.internal`);
  }
  for (const h of options.extraHosts ?? []) {
    const cleaned = h.trim().toLowerCase();
    if (cleaned) hosts.add(cleaned);
  }
  const svcEnvPrefix = svc.toUpperCase().replace(/[^A-Z0-9]+/g, "_");
  const allEnvVars = [
    "MEOW_ALLOWED_HOSTS",
    ...(svcEnvPrefix ? [`${svcEnvPrefix}_ALLOWED_HOSTS`] : []),
    ...(options.envVars ?? []),
  ];
  for (const varName of allEnvVars) {
    const raw = env[varName] ?? "";
    if (!raw) continue;
    for (const item of raw.split(",")) {
      const cleaned = item.trim().toLowerCase();
      if (cleaned) hosts.add(cleaned);
    }
  }
  return hosts;
}

function isLowEntropySecret(cleaned: string): boolean {
  if (new Set(cleaned).size < 8) {
    return true;
  }
  const n = cleaned.length;
  const maxPeriod = Math.min(8, Math.floor(n / 3));
  for (let period = 1; period <= maxPeriod; period += 1) {
    const unit = cleaned.slice(0, period);
    const repeated = unit.repeat(Math.floor(n / period) + 1).slice(0, n);
    if (cleaned === repeated) {
      return true;
    }
  }
  return false;
}

export function assertSingleWorkerForSqlite(options: {
  databaseUrl?: string | null;
  sqlitePath?: string | null;
  workers?: number | null;
  env?: NodeJS.ProcessEnv;
} = {}): void {
  const { databaseUrl, sqlitePath, workers } = options;
  if (databaseUrl && databaseUrl.trim()) {
    return;
  }
  if (sqlitePath !== undefined && sqlitePath !== null && String(sqlitePath).trim() === ":memory:") {
    return;
  }
  const env = options.env ?? process.env;
  let detected = workers ?? null;
  if (detected === null) {
    if (cluster.isWorker) {
      detected = 2;
    } else {
      const raw = (env["WEB_CONCURRENCY"] || env["NODE_WORKERS"] || "1").trim();
      const parsed = Number.parseInt(raw, 10);
      detected = Number.isNaN(parsed) ? 1 : parsed;
    }
  }
  if (detected > 1) {
    throw new Error(
      `FAIL_CLOSED_SQLITE_MULTI_WORKER: detected ${detected} workers without DATABASE_URL. ` +
        "SQLite WAL is single-process only; configure PostgreSQL DATABASE_URL or set workers=1.",
    );
  }
}

export function isDevEnvironment(environment: string): boolean {
  return DEV_ENVIRONMENTS.has(environment.trim().toLowerCase());
}

export function validateProductionSecret(
  secret: string,
  options: {
    fieldName: string;
    environment: string;
    minLength?: number;
  },
): void {
  const minLength = options.minLength ?? 32;
  if (isDevEnvironment(options.environment)) {
    return;
  }
  const cleaned = secret.trim();
  if (cleaned.length < minLength) {
    throw new Error(
      `FAIL_CLOSED_SECRET_VIOLATION: ${options.fieldName} must be >= ${minLength} chars in '${options.environment}'`,
    );
  }
  const lowered = cleaned.toLowerCase();
  if (
    KNOWN_WEAK_DEFAULTS.has(lowered) ||
    WEAK_SECRET_TOKEN_RE.test(cleaned) ||
    ANGLE_PLACEHOLDER_RE.test(cleaned)
  ) {
    throw new Error(
      `FAIL_CLOSED_SECRET_VIOLATION: dev/placeholder ${options.fieldName} forbidden in '${options.environment}'`,
    );
  }
  if (isLowEntropySecret(cleaned)) {
    throw new Error(
      `FAIL_CLOSED_SECRET_VIOLATION: low-entropy ${options.fieldName} forbidden in '${options.environment}'`,
    );
  }
}

export const MeowBaseSettingsSchema = z
  .object({
    service_name: z.string().default("meow-service"),
    environment: z.string().default("dev"),
    telemetry_privacy_mode: z.string().default("metadata_only"),
    inner_llm_max_retries: z.number().int().min(0).max(0).default(0),
    cors_allowed_origins: z
      .array(z.string())
      .default(["http://127.0.0.1:3000", "http://localhost:3000"]),
    cors_allow_credentials: z.boolean().default(true),
    hmac_secret: z
      .string()
      .min(32)
      .default("meowcore-dev-hmac-secret-must-be-32bytes-minimum!"),
    zdr_enforced: z.boolean().default(true),
    inference_geo: z.string().default("cn-shanghai"),
  })
  .superRefine((val, ctx) => {
    if (val.telemetry_privacy_mode !== "metadata_only") {
      ctx.addIssue({
        code: "custom",
        message:
          `FAIL_CLOSED_PRIVACY_VIOLATION: telemetry_privacy_mode must be 'metadata_only', ` +
          `got '${val.telemetry_privacy_mode}'`,
        path: ["telemetry_privacy_mode"],
      });
    }
    if (val.cors_allow_credentials && val.cors_allowed_origins.includes("*")) {
      ctx.addIssue({
        code: "custom",
        message:
          "FAIL_CLOSED_CORS_VIOLATION: wildcard '*' origin cannot be combined with allow_credentials=true",
        path: ["cors_allowed_origins"],
      });
    }
    try {
      validateProductionSecret(val.hmac_secret, {
        fieldName: "hmac_secret",
        environment: val.environment,
        minLength: 32,
      });
    } catch (err) {
      ctx.addIssue({
        code: "custom",
        message: err instanceof Error ? err.message : String(err),
        path: ["hmac_secret"],
      });
    }
  });

export type MeowBaseSettingsInput = z.input<typeof MeowBaseSettingsSchema>;
export type MeowBaseSettingsData = z.output<typeof MeowBaseSettingsSchema>;

export function parseEnvBool(raw: string, fieldName = "bool"): boolean {
  const lower = raw.trim().toLowerCase();
  if (lower === "1" || lower === "true" || lower === "yes" || lower === "on") {
    return true;
  }
  if (lower === "0" || lower === "false" || lower === "no" || lower === "off") {
    return false;
  }
  throw new Error(`INVALID_ENV_BOOLEAN:${fieldName}=${raw}`);
}

export function parseEnvIntStrict(raw: string, fieldName: string): number {
  const trimmed = raw.trim();
  if (!/^[+-]?\d+$/.test(trimmed)) {
    throw new Error(`INVALID_ENV_INT:${fieldName}=${raw}`);
  }
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isSafeInteger(parsed)) {
    throw new Error(`INVALID_ENV_INT:${fieldName}=${raw}`);
  }
  return parsed;
}

export function parseEnvStringList(raw: string): string[] {
  const trimmed = raw.trim();
  if (!trimmed) return [];
  if (trimmed.startsWith("[")) {
    const parsed: unknown = JSON.parse(trimmed);
    if (Array.isArray(parsed)) {
      return parsed.map((v) => String(v).trim()).filter(Boolean);
    }
  }
  return trimmed
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

/**
 * Strict fail-closed runtime environment resolver.
 *
 * Security invariant: If ANY environment signal (`explicitEnvironment`, `<PREFIX>_ENVIRONMENT`,
 * `<PREFIX>_ENV`, `<PREFIX>_PROFILE=production`, `MEOW_ENVIRONMENT`, `MEOW_ENV`, or `NODE_ENV=production`)
 * indicates a non-dev environment, production/non-dev ALWAYS wins — a stray `MEOW_ENV=dev` can NEVER
 * silently downgrade a `NODE_ENV=production` container into dev secret fallback mode.
 */
export function resolveStrictEnvironment(
  prefix: string,
  env: NodeJS.ProcessEnv = process.env,
  options: { explicitEnvironment?: string | null; fallbackToMeow?: boolean } = {},
): string {
  const p = prefix.endsWith("_") ? prefix : `${prefix}_`;
  const fb = options.fallbackToMeow ?? true;
  const candidates: string[] = [];

  if (options.explicitEnvironment !== undefined && options.explicitEnvironment !== null) {
    const cleaned = options.explicitEnvironment.trim();
    if (cleaned) candidates.push(cleaned);
  }
  for (const key of [`${p}ENVIRONMENT`, `${p}ENV`]) {
    const val = env[key]?.trim();
    if (val) candidates.push(val);
  }
  const profileVal = env[`${p}PROFILE`]?.trim().toLowerCase();
  if (profileVal === "production") {
    candidates.push("production");
  }
  if (fb && p !== "MEOW_") {
    for (const key of ["MEOW_ENVIRONMENT", "MEOW_ENV"]) {
      const val = env[key]?.trim();
      if (val) candidates.push(val);
    }
  }
  const nodeEnv = env["NODE_ENV"]?.trim().toLowerCase();
  if (nodeEnv === "production") {
    candidates.push("production");
  }

  for (const cand of candidates) {
    if (!isDevEnvironment(cand)) {
      return cand;
    }
  }
  return candidates[0] ?? "dev";
}

/**
 * Extract all `MeowBaseSettings` fields from `<PREFIX>_*` env vars, optionally falling back to `MEOW_*`.
 * Checks `!== undefined` (not truthiness) so explicitly empty secrets/modes still fail-closed!
 */
export function loadPrefixedBaseSettingsEnv(
  prefix: string,
  env: NodeJS.ProcessEnv = process.env,
  options: { fallbackToMeow?: boolean } = {},
): MeowBaseSettingsInput {
  const p = prefix.endsWith("_") ? prefix : `${prefix}_`;
  const fb = options.fallbackToMeow ?? false;
  const pick = (...suffixes: string[]): string | undefined => {
    for (const suf of suffixes) {
      if (env[`${p}${suf}`] !== undefined) return env[`${p}${suf}`];
    }
    if (fb && p !== "MEOW_") {
      for (const suf of suffixes) {
        if (env[`MEOW_${suf}`] !== undefined) return env[`MEOW_${suf}`];
      }
    }
    return undefined;
  };

  const out: MeowBaseSettingsInput = {};
  const svc = pick("SERVICE_NAME");
  if (svc !== undefined) out.service_name = svc;

  const hasExplicitEnv =
    pick("ENVIRONMENT", "ENV") !== undefined ||
    env[`${p}PROFILE`]?.trim().toLowerCase() === "production" ||
    (env["NODE_ENV"] ?? "").trim().toLowerCase() === "production";
  if (hasExplicitEnv) {
    out.environment = resolveStrictEnvironment(p, env, { fallbackToMeow: fb });
  }

  const privacy = pick("TELEMETRY_PRIVACY_MODE");
  if (privacy !== undefined) out.telemetry_privacy_mode = privacy;

  const retries = pick("INNER_LLM_MAX_RETRIES");
  if (retries !== undefined) {
    out.inner_llm_max_retries = parseEnvIntStrict(retries, `${p}INNER_LLM_MAX_RETRIES`);
  }

  const origins = pick("CORS_ALLOWED_ORIGINS");
  if (origins !== undefined) {
    out.cors_allowed_origins = parseEnvStringList(origins);
  }

  const corsCreds = pick("CORS_ALLOW_CREDENTIALS");
  if (corsCreds !== undefined) {
    out.cors_allow_credentials = parseEnvBool(corsCreds, `${p}CORS_ALLOW_CREDENTIALS`);
  }

  const hmac = pick("HMAC_SECRET");
  if (hmac !== undefined) out.hmac_secret = hmac;

  const zdr = pick("ZDR_ENFORCED");
  if (zdr !== undefined) {
    out.zdr_enforced = parseEnvBool(zdr, `${p}ZDR_ENFORCED`);
  }

  const geo = pick("INFERENCE_GEO");
  if (geo !== undefined) out.inference_geo = geo;

  return out;
}

export class MeowBaseSettings implements MeowBaseSettingsData {
  public readonly service_name: string;
  public readonly environment: string;
  public readonly telemetry_privacy_mode: string;
  public readonly inner_llm_max_retries: number;
  public readonly cors_allowed_origins: string[];
  public readonly cors_allow_credentials: boolean;
  public readonly hmac_secret: string;
  public readonly zdr_enforced: boolean;
  public readonly inference_geo: string;

  public constructor(input: MeowBaseSettingsInput = {}) {
    const parsed = MeowBaseSettingsSchema.safeParse(input);
    if (!parsed.success) {
      const msg = parsed.error.issues.map((i) => i.message).join("; ");
      throw new Error(msg);
    }
    this.service_name = parsed.data.service_name;
    this.environment = parsed.data.environment;
    this.telemetry_privacy_mode = parsed.data.telemetry_privacy_mode;
    this.inner_llm_max_retries = parsed.data.inner_llm_max_retries;
    this.cors_allowed_origins = [...parsed.data.cors_allowed_origins];
    this.cors_allow_credentials = parsed.data.cors_allow_credentials;
    this.hmac_secret = parsed.data.hmac_secret;
    this.zdr_enforced = parsed.data.zdr_enforced;
    this.inference_geo = parsed.data.inference_geo;
  }

  public static fromEnv(env: NodeJS.ProcessEnv = process.env): MeowBaseSettings {
    return new MeowBaseSettings(loadPrefixedBaseSettingsEnv("MEOW_", env));
  }
}
