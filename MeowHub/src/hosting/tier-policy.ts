/**
 * Stage 2 Hosting Tier Policy: Same-Image Tier 1/2/3 Contract & Sandbox Necessity Boundary.
 */

import { SandboxBackendKind } from "../models.js";

export enum HostingTier {
  TIER1_DOCKER = "tier1_docker",
  TIER2_SERVERLESS = "tier2_serverless",
  TIER3_K8S_POD_PER_SESSION = "tier3_k8s_pod_per_session",
}

export const NON_SECURITY_BOUNDARY_MECHANISMS: ReadonlySet<string> = new Set([
  "os.killpg",
  "git_worktree",
  "mktemp_env_i",
  "app_command_allowlist",
  "local_isolated",
]);

export const STRONG_MULTI_TENANT_BACKENDS: ReadonlySet<SandboxBackendKind> = new Set([
  SandboxBackendKind.DOCKER,
  SandboxBackendKind.K8S_POD_POOL,
  SandboxBackendKind.E2B,
  SandboxBackendKind.DAYTONA,
  SandboxBackendKind.MODAL,
]);

export const MANDATORY_SANDBOX_RISK_SIGNALS: ReadonlySet<string> = new Set([
  "arbitrary_code",
  "shell_exec",
  "untrusted_pdf_zip",
  "browser_gui",
  "third_party_skill",
  "yolo_ci_autofix",
]);

export const EXEMPT_LOW_RISK_WORKLOADS: ReadonlySet<string> = new Set([
  "pure_chat",
  "readonly_rag",
  "fixed_schema_api",
]);

export interface SandboxNecessityDecision {
  readonly sandbox_required: boolean;
  readonly recommended_isolation: "none" | "microvm" | "gvisor" | "wasm";
  readonly matched_risk_signals: readonly string[];
  readonly reason: string;
}

export function classifySandboxRequirement(input: {
  workload_kind?: string;
  risk_signals?: readonly string[];
  pure_compute_only?: boolean;
  multi_tenant_prod?: boolean;
} = {}): SandboxNecessityDecision {
  const normKind = (input.workload_kind ?? "pure_chat").trim().toLowerCase();
  const normSignals = Array.from(
    new Set((input.risk_signals ?? []).map((s) => s.trim().toLowerCase()).filter(Boolean)),
  ).sort();
  const triggered = normSignals.filter((s) => MANDATORY_SANDBOX_RISK_SIGNALS.has(s));
  const multiTenant = input.multi_tenant_prod ?? true;

  if (triggered.length > 0) {
    let iso: "microvm" | "gvisor" | "wasm";
    if (input.pure_compute_only && triggered.length === 1 && triggered[0] === "arbitrary_code") {
      iso = "wasm";
    } else if (multiTenant) {
      iso = "microvm";
    } else {
      iso = "gvisor";
    }
    return Object.freeze({
      sandbox_required: true,
      recommended_isolation: iso,
      matched_risk_signals: triggered,
      reason: `MANDATORY_SANDBOX_RISK_SIGNALS:${triggered.join(",")}`,
    });
  }

  if (EXEMPT_LOW_RISK_WORKLOADS.has(normKind) && normSignals.length === 0) {
    return Object.freeze({
      sandbox_required: false,
      recommended_isolation: "none",
      matched_risk_signals: [],
      reason: `EXEMPT_NO_SANDBOX:${normKind}`,
    });
  }

  return Object.freeze({
    sandbox_required: true,
    recommended_isolation: multiTenant ? "microvm" : "gvisor",
    matched_risk_signals: normSignals.length > 0 ? normSignals : [normKind || "unknown_workload"],
    reason: `UNCLASSIFIED_WORKLOAD_FAIL_CLOSED:${normKind || "unknown"}`,
  });
}

export function assertProductionSandboxIsolation(
  backend: SandboxBackendKind | string,
  options: { is_non_dev: boolean; require_strong_sandbox_in_prod?: boolean },
): void {
  if (!options.is_non_dev || !(options.require_strong_sandbox_in_prod ?? true)) {
    return;
  }
  const norm = String(backend).trim().toLowerCase();
  if (NON_SECURITY_BOUNDARY_MECHANISMS.has(norm)) {
    throw new Error(
      `WEAK_SANDBOX_FORBIDDEN_IN_PRODUCTION:${norm} ` +
        "(os.killpg / git worktree / env -i / command allowlist / local_isolated are NOT multi-tenant security boundaries)",
    );
  }
  if (!STRONG_MULTI_TENANT_BACKENDS.has(norm as SandboxBackendKind)) {
    throw new Error(
      `WEAK_SANDBOX_FORBIDDEN_IN_PRODUCTION:${norm} ` +
        "(production multi-tenant runs require docker/k8s_pod_pool/e2b/daytona/modal strong isolation)",
    );
  }
}

export function validateTier2ServerlessContract(input: {
  public_endpoint: boolean;
  bearer_auth_enforced: boolean;
  estimated_duration_s: number;
  async_split_enabled: boolean;
  max_sync_window_s?: number;
}): { ok: boolean; violations: readonly string[] } {
  const maxSync = input.max_sync_window_s ?? 180.0;
  const violations: string[] = [];
  if (input.public_endpoint && !input.bearer_auth_enforced) {
    violations.push("TIER2_PUBLIC_ENDPOINT_REQUIRES_BEARER_AUTH");
  }
  if (input.estimated_duration_s > maxSync && !input.async_split_enabled) {
    violations.push("TIER2_LONG_TASK_REQUIRES_ASYNC_SPLIT");
  }
  return { ok: violations.length === 0, violations };
}
