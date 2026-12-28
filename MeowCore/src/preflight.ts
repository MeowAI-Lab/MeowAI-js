/**
 * Startup Preflight Engine: Env Validation, Endpoint Regex, Keyless Auth, 401/403 Triage,
 * RAG Embedding Dimension Check & Local Ollama `num_ctx >= 8192` Guard.
 */

import { fetch as undiciFetch } from "undici";

import {
  type AuthMode,
  type AuthTokenProvider,
  type HttpTransportHandler,
  MIN_OLLAMA_NUM_CTX,
  ModelAdapterError,
  type OpenAICompatibleConfig,
  OpenAICompatibleEmbeddingAdapter,
  type SelfHostedProfile,
  classifyHttpStatus,
  isOllamaEndpoint,
} from "./adapters.js";
import { isDevEnvironment } from "./config-base.js";
import { VendorAdapterConfig, resolveVendorAdapterProvider } from "./vendor-adapters.js";

export const ENDPOINT_URL_RE =
  /^https?:\/\/(?:localhost|127\.0\.0\.1|\[::1\]|[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*)(?::\d{1,5})?(?:\/[a-zA-Z0-9._~:/?#[\]@!$&'()*+,;=%-]*)?$/;

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "[::1]", "host.docker.internal"]);

const DUPLICATE_ENDPOINT_SUFFIXES = [
  "/chat/completions",
  "/completions",
  "/responses",
  "/messages",
  "/embeddings",
  ":generatecontent",
] as const;

export const KEYLESS_IDENTITY_ENV_MARKERS: ReadonlyArray<readonly [string, string]> = Object.freeze([
  ["AZURE_CLIENT_ID", "azure_managed_identity"],
  ["MSI_ENDPOINT", "azure_msi"],
  ["IDENTITY_ENDPOINT", "azure_app_service_msi"],
  ["GOOGLE_APPLICATION_CREDENTIALS", "gcp_adc_or_workload_identity"],
  ["GCE_METADATA_HOST", "gcp_metadata_identity"],
  ["AWS_WEB_IDENTITY_TOKEN_FILE", "aws_eks_irsa_oidc"],
  ["AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "aws_ecs_task_role"],
]);

export interface PreflightCheckItem {
  readonly name: string;
  readonly ok: boolean;
  readonly severity: "error" | "warning" | "info";
  readonly code: string;
  readonly message: string;
  readonly hint: string;
  readonly details: Record<string, unknown>;
}

export interface PreflightReport {
  readonly service: string;
  readonly environment: string;
  readonly provider: string;
  readonly auth_mode: AuthMode | "scripted_offline";
  readonly ok: boolean;
  readonly failed_checks: readonly string[];
  readonly warnings: readonly string[];
  readonly checks: readonly PreflightCheckItem[];
}

export class PreflightError extends Error {
  public readonly report: PreflightReport;

  public constructor(report: PreflightReport) {
    const failed = report.checks.filter((c) => !c.ok).map((c) => `${c.name}:${c.code}`);
    super(`STARTUP_PREFLIGHT_FAILED (${report.service}): ${failed.join(", ")}`);
    this.name = "PreflightError";
    this.report = report;
  }
}

export function detectKeylessIdentityEnv(
  env: Readonly<Record<string, string | undefined>> = process.env,
): string | null {
  for (const [varName, label] of KEYLESS_IDENTITY_ENV_MARKERS) {
    if ((env[varName] ?? "").trim().length > 0) {
      return label;
    }
  }
  return null;
}

export function validateEndpointUrl(
  url: string,
  options: { environment?: string } = {},
): PreflightCheckItem {
  const environment = options.environment ?? "dev";
  const cleaned = (url || "").trim();
  if (!cleaned) {
    return {
      name: "endpoint_url",
      ok: false,
      severity: "error",
      code: "ENDPOINT_URL_EMPTY",
      message: "Model endpoint base URL is empty.",
      hint: "Set MEOW_LLM_BASE_URL (or vendor *_BASE_URL) to a valid https:// base endpoint.",
      details: {},
    };
  }
  if (/^https?:\/\/[^/]*@/.test(cleaned)) {
    return {
      name: "endpoint_url",
      ok: false,
      severity: "error",
      code: "ENDPOINT_EMBEDDED_CREDENTIALS_FORBIDDEN",
      message: "Model endpoint URL must not contain embedded user:pass@ credentials.",
      hint: "Move credentials to Keyless Managed Identity or secret env vars.",
      details: {},
    };
  }
  if (!ENDPOINT_URL_RE.test(cleaned)) {
    return {
      name: "endpoint_url",
      ok: false,
      severity: "error",
      code: "ENDPOINT_URL_INVALID",
      message: `Endpoint URL '${cleaned}' failed strict URL regex validation.`,
      hint: "Use clean scheme://host[:port][/path] format without spaces or malformed host.",
      details: {},
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(cleaned);
  } catch {
    return {
      name: "endpoint_url",
      ok: false,
      severity: "error",
      code: "ENDPOINT_URL_INVALID",
      message: `Endpoint URL '${cleaned}' could not be parsed.`,
      hint: "Use valid https://host[:port][/path] format.",
      details: {},
    };
  }

  if (parsed.port) {
    const portNum = Number.parseInt(parsed.port, 10);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      return {
        name: "endpoint_url",
        ok: false,
        severity: "error",
        code: "ENDPOINT_PORT_OUT_OF_RANGE",
        message: `Endpoint port ${parsed.port} is outside valid TCP range 1..65535.`,
        hint: "Fix the port in baseUrl.",
        details: {},
      };
    }
  }

  const loweredPath = parsed.pathname.replace(/\/+$/, "").toLowerCase();
  for (const suffix of DUPLICATE_ENDPOINT_SUFFIXES) {
    if (loweredPath.endsWith(suffix)) {
      return {
        name: "endpoint_url",
        ok: false,
        severity: "error",
        code: "ENDPOINT_DUPLICATE_SUFFIX",
        message: `Endpoint baseUrl must not include operation suffix '${suffix}'.`,
        hint: "Pass only the API root (e.g. https://api.openai.com/v1), not the full action path.",
        details: {},
      };
    }
  }

  const host = parsed.hostname.toLowerCase();
  if (parsed.protocol === "http:" && !LOOPBACK_HOSTS.has(host) && !isDevEnvironment(environment)) {
    return {
      name: "endpoint_url",
      ok: false,
      severity: "error",
      code: "ENDPOINT_PLAINTEXT_HTTP_FORBIDDEN",
      message: `Plaintext http:// endpoint '${cleaned}' is forbidden in non-dev environment '${environment}'.`,
      hint: "Switch endpoint URL to https:// (TLS required outside loopback/dev).",
      details: {},
    };
  }

  return {
    name: "endpoint_url",
    ok: true,
    severity: "info",
    code: "ENDPOINT_URL_OK",
    message: `Validated endpoint URL '${cleaned}'.`,
    hint: "",
    details: {
      scheme: parsed.protocol.replace(":", ""),
      host,
      port: parsed.port ? Number.parseInt(parsed.port, 10) : null,
    },
  };
}

export function resolveAuthMode(options: {
  provider: string;
  baseUrl: string;
  apiKey?: string;
  tokenProvider?: AuthTokenProvider | null;
  selfHostedProfile?: SelfHostedProfile | null;
  env?: Readonly<Record<string, string | undefined>>;
}): readonly [AuthMode | "scripted_offline", string | null] {
  if (options.provider === "scripted") {
    return ["scripted_offline", null];
  }
  if (options.tokenProvider) {
    return ["keyless_managed_identity", options.tokenProvider.providerLabel ?? "custom_token_provider"];
  }
  const envKeyless = detectKeylessIdentityEnv(options.env ?? process.env);
  if (envKeyless !== null) {
    return ["keyless_managed_identity", envKeyless];
  }
  if ((options.apiKey ?? "").trim().length > 0) {
    return ["static_api_key", null];
  }
  let host = "";
  try {
    host = new URL((options.baseUrl || "").trim()).hostname.toLowerCase();
  } catch {
    host = "";
  }
  if (isOllamaEndpoint(options.baseUrl, options.selfHostedProfile) || LOOPBACK_HOSTS.has(host)) {
    return ["local_no_auth", "loopback_or_ollama"];
  }
  return ["static_api_key", null];
}

function buildReport(input: {
  service: string;
  environment: string;
  provider: string;
  authMode: AuthMode | "scripted_offline";
  checks: readonly PreflightCheckItem[];
}): PreflightReport {
  const failed = input.checks.filter((c) => !c.ok).map((c) => c.code);
  const warnings = input.checks.filter((c) => c.ok && c.severity === "warning").map((c) => c.code);
  return Object.freeze({
    service: input.service,
    environment: input.environment,
    provider: input.provider,
    auth_mode: input.authMode,
    ok: failed.length === 0,
    failed_checks: Object.freeze(failed),
    warnings: Object.freeze(warnings),
    checks: Object.freeze([...input.checks]),
  });
}

export function runStaticPreflight(options: {
  service: string;
  environment?: string;
  provider?: string | null;
  config?: OpenAICompatibleConfig | VendorAdapterConfig | null;
  requiredEnvVars?: readonly string[];
  tokenProvider?: AuthTokenProvider | null;
  requireEmbeddingDim?: number | null;
  configuredEmbeddingDim?: number | null;
  preferKeylessAuth?: boolean;
  env?: Readonly<Record<string, string | undefined>>;
}): PreflightReport {
  const environment = options.environment ?? "dev";
  const srcEnv = options.env ?? process.env;
  const requiredVars = options.requiredEnvVars ?? [];
  const checks: PreflightCheckItem[] = [];

  // 1. Required environment variables
  const missing = requiredVars.filter((v) => !(srcEnv[v] ?? "").trim());
  if (missing.length > 0) {
    checks.push({
      name: "required_env_vars",
      ok: false,
      severity: "error",
      code: "REQUIRED_ENV_MISSING",
      message: `Missing required environment variables: ${missing.join(", ")}`,
      hint: "Export all required environment variables before starting the service.",
      details: { missing },
    });
  } else {
    checks.push({
      name: "required_env_vars",
      ok: true,
      severity: "info",
      code: "REQUIRED_ENV_OK",
      message: `All ${requiredVars.length} required environment variables present.`,
      hint: "",
      details: {},
    });
  }

  let resolvedProvider = (
    options.provider ??
    (options.config instanceof VendorAdapterConfig ? options.config.provider : null) ??
    (srcEnv["MEOW_LLM_PROVIDER"] ?? "").trim().toLowerCase() ??
    ""
  )
    .trim()
    .toLowerCase();
  if (!resolvedProvider) {
    resolvedProvider = resolveVendorAdapterProvider("MEOW_LLM_PROVIDER", srcEnv as NodeJS.ProcessEnv);
  }
  if (resolvedProvider === "mock" || resolvedProvider === "local" || !resolvedProvider) {
    resolvedProvider = "scripted";
  }

  let authMode: AuthMode | "scripted_offline" = "scripted_offline";
  if (resolvedProvider === "scripted") {
    checks.push({
      name: "provider_mode",
      ok: true,
      severity: "info",
      code: "SCRIPTED_OFFLINE_MODE",
      message: "Running in zero-key offline scripted mode.",
      hint: "",
      details: {},
    });
  } else {
    const effCfg =
      options.config ??
      VendorAdapterConfig.fromEnv({ provider: resolvedProvider, env: srcEnv as NodeJS.ProcessEnv });
    checks.push(validateEndpointUrl(effCfg.baseUrl, { environment }));
    if (effCfg.rerankBaseUrl) {
      const rerankChk = validateEndpointUrl(effCfg.rerankBaseUrl, { environment });
      checks.push({ ...rerankChk, name: "rerank_endpoint_url" });
    }

    const [mode, keylessSource] = resolveAuthMode({
      provider: resolvedProvider,
      baseUrl: effCfg.baseUrl,
      apiKey: effCfg.apiKey,
      tokenProvider: options.tokenProvider,
      selfHostedProfile: effCfg.selfHostedProfile,
      env: srcEnv,
    });
    authMode = mode;

    if (authMode === "keyless_managed_identity") {
      checks.push({
        name: "auth_strategy",
        ok: true,
        severity: "info",
        code: "AUTH_KEYLESS_ACTIVE",
        message: `Keyless Managed Identity auth active (${keylessSource ?? "managed"}).`,
        hint: "",
        details: { keyless_source: keylessSource },
      });
    } else if (authMode === "local_no_auth") {
      checks.push({
        name: "auth_strategy",
        ok: true,
        severity: "info",
        code: "AUTH_LOCAL_NO_AUTH",
        message: "Local loopback/Ollama endpoint requires no static cloud API key.",
        hint: "",
        details: {},
      });
    } else if (!effCfg.apiKey.trim()) {
      checks.push({
        name: "auth_strategy",
        ok: false,
        severity: "error",
        code: "AUTH_CREDENTIALS_MISSING",
        message: `Online provider '${resolvedProvider}' has neither Keyless Managed Identity nor API key.`,
        hint: "Prefer configuring Keyless Managed Identity / AuthTokenProvider, or set MEOW_LLM_API_KEY.",
        details: {},
      });
    } else {
      const warnKeyless = (options.preferKeylessAuth ?? true) && !isDevEnvironment(environment);
      checks.push({
        name: "auth_strategy",
        ok: true,
        severity: warnKeyless ? "warning" : "info",
        code: warnKeyless ? "AUTH_STATIC_KEY_PREFER_KEYLESS" : "AUTH_STATIC_KEY_OK",
        message: warnKeyless
          ? "Static API key configured in non-dev; prefer Keyless Managed Identity / OIDC token provider."
          : "Static API key configured.",
        hint: warnKeyless
          ? "Bind an AuthTokenProvider (Azure Managed Identity / GCP Workload Identity / AWS IRSA) where supported."
          : "",
        details: {},
      });
    }

    // Local Ollama num_ctx >= 8192 guard
    if (isOllamaEndpoint(effCfg.baseUrl, effCfg.selfHostedProfile)) {
      const profCtx = effCfg.selfHostedProfile?.num_ctx ?? null;
      const rawEnvCtx = (srcEnv["OLLAMA_CONTEXT_LENGTH"] ?? "").trim();
      const envCtx = /^\d+$/.test(rawEnvCtx) ? Number.parseInt(rawEnvCtx, 10) : null;
      const effectiveCtx = profCtx !== null ? profCtx : envCtx;
      if (effectiveCtx !== null && effectiveCtx < MIN_OLLAMA_NUM_CTX) {
        checks.push({
          name: "ollama_num_ctx",
          ok: false,
          severity: "error",
          code: "OLLAMA_NUM_CTX_TOO_SMALL",
          message:
            `Local Ollama num_ctx=${effectiveCtx} is below minimum ${MIN_OLLAMA_NUM_CTX}; ` +
            "large Strict JSON tool schemas will be silently truncated.",
          hint: `Set selfHostedProfile: { engine: "ollama", num_ctx: ${MIN_OLLAMA_NUM_CTX} } or OLLAMA_CONTEXT_LENGTH=${MIN_OLLAMA_NUM_CTX}.`,
          details: { configured_num_ctx: effectiveCtx, min_num_ctx: MIN_OLLAMA_NUM_CTX },
        });
      } else {
        const enforced = effectiveCtx ?? MIN_OLLAMA_NUM_CTX;
        checks.push({
          name: "ollama_num_ctx",
          ok: true,
          severity: "info",
          code: "OLLAMA_NUM_CTX_OK",
          message: `Ollama context window guard verified (num_ctx=${enforced} >= ${MIN_OLLAMA_NUM_CTX}).`,
          hint: "",
          details: { effective_num_ctx: enforced, min_num_ctx: MIN_OLLAMA_NUM_CTX },
        });
      }
    }
  }

  // Optional RAG embedding dimension static validation
  if (
    (options.requireEmbeddingDim !== undefined && options.requireEmbeddingDim !== null) ||
    (options.configuredEmbeddingDim !== undefined && options.configuredEmbeddingDim !== null)
  ) {
    const expDim = options.requireEmbeddingDim ?? null;
    const cfgDim = options.configuredEmbeddingDim ?? null;
    if ((expDim !== null && expDim <= 0) || (cfgDim !== null && cfgDim <= 0)) {
      checks.push({
        name: "embedding_dimension",
        ok: false,
        severity: "error",
        code: "EMBEDDING_DIM_INVALID",
        message: `Embedding dimension must be positive (expected=${expDim}, configured=${cfgDim}).`,
        hint: "Set MEOWRAG_EMBEDDING_DIMENSION to match your embedding model's vector dimension.",
        details: {},
      });
    } else if (expDim !== null && cfgDim !== null && expDim !== cfgDim) {
      checks.push({
        name: "embedding_dimension",
        ok: false,
        severity: "error",
        code: "EMBEDDING_DIM_MISMATCH",
        message: `Configured embedding dimension ${cfgDim} does not match expected ${expDim}.`,
        hint: "Align MEOWRAG_EMBEDDING_DIMENSION and vector index schema before startup.",
        details: { expected: expDim, configured: cfgDim },
      });
    } else {
      checks.push({
        name: "embedding_dimension",
        ok: true,
        severity: "info",
        code: "EMBEDDING_DIM_OK",
        message: `Embedding dimension validated (${cfgDim ?? expDim}).`,
        hint: "",
        details: { dimension: cfgDim ?? expDim },
      });
    }
  }

  return buildReport({
    service: options.service,
    environment,
    provider: resolvedProvider,
    authMode,
    checks,
  });
}

export function assertStartupPreflight(report: PreflightReport): PreflightReport {
  if (!report.ok) {
    throw new PreflightError(report);
  }
  return report;
}

export async function runLivePreflight(options: {
  service: string;
  environment?: string;
  provider?: string | null;
  config?: OpenAICompatibleConfig | VendorAdapterConfig | null;
  requiredEnvVars?: readonly string[];
  tokenProvider?: AuthTokenProvider | null;
  expectedEmbeddingDim?: number | null;
  embeddingAdapter?: OpenAICompatibleEmbeddingAdapter | null;
  transport?: HttpTransportHandler | null;
  timeoutSeconds?: number;
  env?: Readonly<Record<string, string | undefined>>;
}): Promise<PreflightReport> {
  const environment = options.environment ?? "dev";
  const srcEnv = options.env ?? process.env;
  const staticReport = runStaticPreflight({
    service: options.service,
    environment,
    provider: options.provider,
    config: options.config,
    requiredEnvVars: options.requiredEnvVars,
    tokenProvider: options.tokenProvider,
    requireEmbeddingDim: options.expectedEmbeddingDim,
    configuredEmbeddingDim: options.expectedEmbeddingDim,
    env: srcEnv,
  });
  const checks = [...staticReport.checks];
  if (!staticReport.ok || staticReport.provider === "scripted") {
    return staticReport;
  }

  const effCfg =
    options.config ??
    VendorAdapterConfig.fromEnv({ provider: staticReport.provider, env: srcEnv as NodeJS.ProcessEnv });
  const headers: Record<string, string> = { "Content-Type": "application/json", ...effCfg.extraHeaders };
  if (options.tokenProvider) {
    try {
      const tok = (await options.tokenProvider.getToken()).trim();
      if (!tok) throw new Error("empty token");
      headers["Authorization"] = `Bearer ${tok}`;
    } catch (err) {
      checks.push({
        name: "live_auth_probe",
        ok: false,
        severity: "error",
        code: "PREFLIGHT_AUTH_401",
        message: `Keyless AuthTokenProvider failed to issue token: ${err instanceof Error ? err.message : String(err)}`,
        hint: "Verify Managed Identity / Workload Identity / OIDC binding before startup.",
        details: {},
      });
      return buildReport({
        service: options.service,
        environment,
        provider: staticReport.provider,
        authMode: staticReport.auth_mode,
        checks,
      });
    }
  } else if (effCfg.apiKey) {
    if (staticReport.provider === "anthropic") {
      headers["x-api-key"] = effCfg.apiKey;
      headers["anthropic-version"] =
        effCfg instanceof VendorAdapterConfig ? effCfg.anthropicVersion : "2023-06-01";
    } else if (staticReport.provider === "gemini") {
      headers["x-goog-api-key"] = effCfg.apiKey;
    } else {
      headers["Authorization"] = `Bearer ${effCfg.apiKey}`;
    }
  }

  const probePath = "/models";
  const url = `${effCfg.baseUrl.replace(/\/+$/, "")}${probePath}`;
  try {
    let resp: Response;
    if (options.transport) {
      const parsed = new URL(url);
      resp = await options.transport({
        url,
        path: parsed.pathname,
        method: "GET",
        headers,
        body: "",
      });
    } else {
      const rawResp = await undiciFetch(url, {
        method: "GET",
        headers,
        redirect: "manual",
        signal: AbortSignal.timeout(Math.max(100, Math.round((options.timeoutSeconds ?? 5.0) * 1000))),
      });
      resp = rawResp as unknown as Response;
    }

    const cat = classifyHttpStatus(resp.status);
    if (resp.status >= 300 && resp.status < 400) {
      await resp.body?.cancel?.().catch(() => undefined);
      checks.push({
        name: "live_auth_probe",
        ok: false,
        severity: "error",
        code: "PREFLIGHT_REDIRECT_BLOCKED",
        message: `Live endpoint probe refused HTTP ${resp.status} redirect to prevent credential leakage / SSRF.`,
        hint: "Configure the exact canonical baseUrl without HTTP redirects.",
        details: { status_code: resp.status, category: "redirect_blocked" },
      });
    } else if (resp.status >= 200 && resp.status < 300) {
      await resp.body?.cancel?.().catch(() => undefined);
      checks.push({
        name: "live_auth_probe",
        ok: true,
        severity: "info",
        code: "PREFLIGHT_ENDPOINT_OK",
        message: `Live endpoint probe succeeded (HTTP ${resp.status}).`,
        hint: "",
        details: { status_code: resp.status, probe_path: probePath },
      });
    } else if (cat === "auth_401") {
      const txt = (await resp.text()).slice(0, 200);
      checks.push({
        name: "live_auth_probe",
        ok: false,
        severity: "error",
        code: "PREFLIGHT_AUTH_401",
        message: `Authentication rejected at startup (HTTP 401): ${txt}`,
        hint: "Check API key, Keyless Managed Identity token audience/expiry, or baseUrl.",
        details: { status_code: 401, category: "auth_401" },
      });
    } else if (cat === "rbac_403") {
      const txt = (await resp.text()).slice(0, 200);
      checks.push({
        name: "live_auth_probe",
        ok: false,
        severity: "error",
        code: "PREFLIGHT_RBAC_403",
        message: `RBAC / permission denied at startup (HTTP 403): ${txt}`,
        hint: "Identity is valid, but lacks RBAC role, model deployment access, or region allowlist.",
        details: { status_code: 403, category: "rbac_403" },
      });
    } else {
      const txt = (await resp.text()).slice(0, 200);
      checks.push({
        name: "live_auth_probe",
        ok: false,
        severity: "error",
        code: `PREFLIGHT_HTTP_${resp.status}`,
        message: `Live endpoint probe returned HTTP ${resp.status}: ${txt}`,
        hint: "Check upstream gateway availability and baseUrl path.",
        details: { status_code: resp.status, category: cat },
      });
    }
  } catch (err) {
    checks.push({
      name: "live_auth_probe",
      ok: false,
      severity: "error",
      code: "PREFLIGHT_NETWORK_ERROR",
      message: `Live endpoint probe failed with network/timeout error: ${err instanceof Error ? err.message : String(err)}`,
      hint: "Check DNS, egress firewall, TLS certificates, or local Ollama daemon status.",
      details: {},
    });
  }

  if (options.expectedEmbeddingDim !== undefined && options.expectedEmbeddingDim !== null) {
    const embClient =
      options.embeddingAdapter ??
      new OpenAICompatibleEmbeddingAdapter(effCfg, {
        transport: options.transport,
        tokenProvider: options.tokenProvider,
      });
    const ownsEmb = !options.embeddingAdapter;
    try {
      const vecs = await embClient.embed(["preflight_dim_probe"]);
      const actualDim = vecs[0]?.length ?? 0;
      if (actualDim !== options.expectedEmbeddingDim) {
        checks.push({
          name: "live_embedding_dim",
          ok: false,
          severity: "error",
          code: "PREFLIGHT_EMBEDDING_DIM_MISMATCH",
          message: `Live embedding model returned dim=${actualDim}, expected ${options.expectedEmbeddingDim}.`,
          hint: "Reindex or update MEOWRAG_EMBEDDING_DIMENSION / embeddingModel before serving traffic.",
          details: { expected: options.expectedEmbeddingDim, actual: actualDim },
        });
      } else {
        checks.push({
          name: "live_embedding_dim",
          ok: true,
          severity: "info",
          code: "PREFLIGHT_EMBEDDING_DIM_OK",
          message: `Live embedding dimension matches expected (${actualDim}).`,
          hint: "",
          details: { dimension: actualDim },
        });
      }
    } catch (err) {
      if (err instanceof ModelAdapterError) {
        const code =
          err.errorCategory === "auth_401"
            ? "PREFLIGHT_AUTH_401"
            : err.errorCategory === "rbac_403"
              ? "PREFLIGHT_RBAC_403"
              : "PREFLIGHT_EMBEDDING_ERROR";
        checks.push({
          name: "live_embedding_dim",
          ok: false,
          severity: "error",
          code,
          message: `Live embedding probe failed: ${err.message}`,
          hint: "Verify embedding endpoint auth, RBAC role, and model name.",
          details: { status_code: err.statusCode, category: err.errorCategory },
        });
      } else {
        checks.push({
          name: "live_embedding_dim",
          ok: false,
          severity: "error",
          code: "PREFLIGHT_EMBEDDING_ERROR",
          message: `Live embedding probe failed: ${err instanceof Error ? err.message : String(err)}`,
          hint: "Check embedding service connectivity.",
          details: {},
        });
      }
    } finally {
      if (ownsEmb) {
        await embClient.aclose();
      }
    }
  }

  return buildReport({
    service: options.service,
    environment,
    provider: staticReport.provider,
    authMode: staticReport.auth_mode,
    checks,
  });
}
