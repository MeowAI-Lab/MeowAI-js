/**
 * 11-Vendor Elastic Sandbox Compute Broker, Application/Webhook-Managed Driver & Dual-Cleanup Guard.
 */

import crypto from "node:crypto";
import type { PendingStartJournal } from "@meowai/core";

import { utcNowIso } from "../models.js";

export enum CloudSandboxProviderKind {
  FIRECRACKER = "firecracker",
  E2B = "e2b",
  MODAL = "modal",
  DAYTONA = "daytona",
  GVISOR_K8S = "gvisor_k8s",
  DOCKER_HARDENED = "docker_hardened",
  WASM_WASI = "wasm_wasi",
  CLOUDFLARE_SANDBOX = "cloudflare_sandbox",
  FLY_MACHINES = "fly_machines",
  VERCEL_SANDBOX = "vercel_sandbox",
  SPRITES = "sprites",
}

export interface CloudSandboxVendorProfile {
  readonly provider: CloudSandboxProviderKind;
  readonly isolation_layer: "microvm" | "gvisor" | "wasm" | "hardened_container";
  readonly supports_memory_snapshot: boolean;
  readonly supports_scale_to_zero: boolean;
  readonly multi_tenant_prod_approved: boolean;
  readonly default_cold_start_ms: number;
}

export const SANDBOX_VENDOR_CATALOG: Readonly<
  Record<CloudSandboxProviderKind, CloudSandboxVendorProfile>
> = Object.freeze({
  [CloudSandboxProviderKind.FIRECRACKER]: Object.freeze({
    provider: CloudSandboxProviderKind.FIRECRACKER,
    isolation_layer: "microvm",
    supports_memory_snapshot: true,
    supports_scale_to_zero: true,
    multi_tenant_prod_approved: true,
    default_cold_start_ms: 150,
  }),
  [CloudSandboxProviderKind.E2B]: Object.freeze({
    provider: CloudSandboxProviderKind.E2B,
    isolation_layer: "microvm",
    supports_memory_snapshot: true,
    supports_scale_to_zero: true,
    multi_tenant_prod_approved: true,
    default_cold_start_ms: 200,
  }),
  [CloudSandboxProviderKind.MODAL]: Object.freeze({
    provider: CloudSandboxProviderKind.MODAL,
    isolation_layer: "gvisor",
    supports_memory_snapshot: true,
    supports_scale_to_zero: true,
    multi_tenant_prod_approved: true,
    default_cold_start_ms: 500,
  }),
  [CloudSandboxProviderKind.DAYTONA]: Object.freeze({
    provider: CloudSandboxProviderKind.DAYTONA,
    isolation_layer: "microvm",
    supports_memory_snapshot: true,
    supports_scale_to_zero: true,
    multi_tenant_prod_approved: true,
    default_cold_start_ms: 300,
  }),
  [CloudSandboxProviderKind.GVISOR_K8S]: Object.freeze({
    provider: CloudSandboxProviderKind.GVISOR_K8S,
    isolation_layer: "gvisor",
    supports_memory_snapshot: false,
    supports_scale_to_zero: false,
    multi_tenant_prod_approved: true,
    default_cold_start_ms: 800,
  }),
  [CloudSandboxProviderKind.DOCKER_HARDENED]: Object.freeze({
    provider: CloudSandboxProviderKind.DOCKER_HARDENED,
    isolation_layer: "hardened_container",
    supports_memory_snapshot: false,
    supports_scale_to_zero: false,
    multi_tenant_prod_approved: true,
    default_cold_start_ms: 1200,
  }),
  [CloudSandboxProviderKind.WASM_WASI]: Object.freeze({
    provider: CloudSandboxProviderKind.WASM_WASI,
    isolation_layer: "wasm",
    supports_memory_snapshot: true,
    supports_scale_to_zero: true,
    multi_tenant_prod_approved: true,
    default_cold_start_ms: 20,
  }),
  [CloudSandboxProviderKind.CLOUDFLARE_SANDBOX]: Object.freeze({
    provider: CloudSandboxProviderKind.CLOUDFLARE_SANDBOX,
    isolation_layer: "microvm",
    supports_memory_snapshot: true,
    supports_scale_to_zero: true,
    multi_tenant_prod_approved: true,
    default_cold_start_ms: 250,
  }),
  [CloudSandboxProviderKind.FLY_MACHINES]: Object.freeze({
    provider: CloudSandboxProviderKind.FLY_MACHINES,
    isolation_layer: "microvm",
    supports_memory_snapshot: true,
    supports_scale_to_zero: true,
    multi_tenant_prod_approved: true,
    default_cold_start_ms: 350,
  }),
  [CloudSandboxProviderKind.VERCEL_SANDBOX]: Object.freeze({
    provider: CloudSandboxProviderKind.VERCEL_SANDBOX,
    isolation_layer: "microvm",
    supports_memory_snapshot: true,
    supports_scale_to_zero: true,
    multi_tenant_prod_approved: true,
    default_cold_start_ms: 400,
  }),
  [CloudSandboxProviderKind.SPRITES]: Object.freeze({
    provider: CloudSandboxProviderKind.SPRITES,
    isolation_layer: "microvm",
    supports_memory_snapshot: true,
    supports_scale_to_zero: true,
    multi_tenant_prod_approved: true,
    default_cold_start_ms: 300,
  }),
});

export const FORBIDDEN_SANDBOX_SECRET_KEYS: ReadonlySet<string> = new Set([
  "OPENAI_API_KEY",
  "ANTHROPIC_API_KEY",
  "GEMINI_API_KEY",
  "DATABASE_URL",
  "MEOWHUB_DATABASE_URL",
  "MEOWHUB_VAULT_MASTER_KEY_HEX",
  "MEOWHUB_HMAC_SIGNING_SECRET",
  "AWS_SECRET_ACCESS_KEY",
]);

export const CODEX_REMOTE_REQUIRED_SCOPE = "api.agents.environments.connect";

export interface RemoteExecutorCredentialBundle {
  readonly mode: "codex_exec_server_remote" | "anthropic_per_session_secret";
  readonly env_vars: Record<string, string>;
  readonly allowed_scopes: readonly string[];
  readonly allowed_egress_ips: readonly string[];
  readonly token_in_sandbox: false;
}

export function buildRemoteExecutorCredentials(input: {
  session_id: string;
  mode?: "codex_exec_server_remote" | "anthropic_per_session_secret";
  allowed_egress_ips?: readonly string[];
  extra_env?: Record<string, string>;
}): RemoteExecutorCredentialBundle {
  const mode = input.mode ?? "codex_exec_server_remote";
  const ips = (input.allowed_egress_ips ?? ["10.0.0.0/8"]).map((ip) => ip.trim()).filter(Boolean);
  if (ips.length === 0) {
    throw new Error("REMOTE_EXECUTOR_IP_ALLOWLIST_REQUIRED");
  }
  if (input.extra_env) {
    for (const k of Object.keys(input.extra_env)) {
      if (FORBIDDEN_SANDBOX_SECRET_KEYS.has(k.toUpperCase())) {
        throw new Error(
          `PRIMARY_SECRET_FORBIDDEN_IN_SANDBOX:${k} (only scoped executor token or per-session secret may enter remote sandbox)`,
        );
      }
    }
  }

  if (mode === "codex_exec_server_remote") {
    const scopedTok = `oa_exec_${input.session_id.slice(0, 8)}_${crypto.randomBytes(18).toString("base64url")}`;
    return Object.freeze({
      mode,
      env_vars: {
        OPENAI_EXECUTOR_API_KEY: scopedTok,
        CODEX_EXEC_SERVER_MODE: "remote",
        CODEX_EXECUTOR_SCOPES: CODEX_REMOTE_REQUIRED_SCOPE,
        CODEX_EXECUTOR_IP_ALLOWLIST: ips.join(","),
        ...(input.extra_env ?? {}),
      },
      allowed_scopes: [CODEX_REMOTE_REQUIRED_SCOPE],
      allowed_egress_ips: ips,
      token_in_sandbox: false,
    });
  }

  const perSess = `ant_sess_${input.session_id.slice(0, 8)}_${crypto.randomBytes(18).toString("base64url")}`;
  return Object.freeze({
    mode,
    env_vars: {
      ANTHROPIC_PER_SESSION_SECRET: perSess,
      ANTHROPIC_EXECUTOR_IP_ALLOWLIST: ips.join(","),
      ...(input.extra_env ?? {}),
    },
    allowed_scopes: ["session.exec.connect"],
    allowed_egress_ips: ips,
    token_in_sandbox: false,
  });
}

export interface ProvisionedCloudSandbox {
  readonly instance_id: string;
  readonly provider: CloudSandboxProviderKind;
  readonly session_id: string;
  readonly tenant_id: string;
  readonly driver_mode: "application_managed" | "webhook_managed";
  readonly created_at_epoch: number;
  readonly ttl_seconds: number;
  cloud_api_session_deleted: boolean;
  destroyed: boolean;
  readonly created_at: string;
}

export class SandboxComputeBroker {
  private readonly _webhookSecret: string;
  private readonly _journal: PendingStartJournal | null;
  private readonly _remoteDestroyHook:
    | ((inst: ProvisionedCloudSandbox) => Promise<boolean> | boolean)
    | null;
  private readonly _instances = new Map<string, ProvisionedCloudSandbox>();
  private readonly _destroyedHistory: Array<Record<string, unknown>> = [];

  public constructor(
    options: {
      webhook_signing_secret?: string;
      journal?: PendingStartJournal | null;
      remote_destroy_hook?: (inst: ProvisionedCloudSandbox) => Promise<boolean> | boolean;
    } = {},
  ) {
    this._webhookSecret = options.webhook_signing_secret ?? "";
    this._journal = options.journal ?? null;
    this._remoteDestroyHook = options.remote_destroy_hook ?? null;
  }

  public listSupportedProviders(): CloudSandboxVendorProfile[] {
    return Object.values(SANDBOX_VENDOR_CATALOG);
  }

  public provisionInstance(input: {
    provider: CloudSandboxProviderKind;
    session_id: string;
    tenant_id: string;
    driver_mode?: "application_managed" | "webhook_managed";
    ttl_seconds?: number;
    now_epoch?: number;
  }): ProvisionedCloudSandbox {
    if (!(input.provider in SANDBOX_VENDOR_CATALOG)) {
      throw new Error(`UNSUPPORTED_SANDBOX_PROVIDER:${String(input.provider)}`);
    }
    const instId = `csbx_${input.provider}_${crypto.randomBytes(6).toString("hex")}`;
    const now = input.now_epoch ?? Date.now() / 1000;
    const ttl = Math.max(1.0, input.ttl_seconds ?? 1800.0);
    const driver = input.driver_mode ?? "application_managed";
    const inst: ProvisionedCloudSandbox = {
      instance_id: instId,
      provider: input.provider,
      session_id: input.session_id,
      tenant_id: input.tenant_id,
      driver_mode: driver,
      created_at_epoch: now,
      ttl_seconds: ttl,
      cloud_api_session_deleted: false,
      destroyed: false,
      created_at: utcNowIso(),
    };
    this._instances.set(instId, inst);
    if (this._journal) {
      this._journal.recordPending(instId, {
        provider: input.provider,
        session_id: input.session_id,
        tenant_id: input.tenant_id,
        driver_mode: driver,
        ttl_seconds: ttl,
      });
    }
    return inst;
  }

  public async withManagedSandbox<T>(
    input: {
      provider: CloudSandboxProviderKind;
      session_id: string;
      tenant_id: string;
      ttl_seconds?: number;
    },
    fn: (inst: ProvisionedCloudSandbox) => Promise<T>,
  ): Promise<T> {
    const inst = this.provisionInstance({
      ...input,
      driver_mode: "application_managed",
    });
    try {
      return await fn(inst);
    } finally {
      await this.destroyInstance(inst.instance_id, "try_finally_cleanup");
    }
  }

  public markCloudApiSessionDeleted(sessionId: string): number {
    let affected = 0;
    for (const inst of this._instances.values()) {
      if (inst.session_id === sessionId && !inst.destroyed) {
        inst.cloud_api_session_deleted = true;
        affected += 1;
      }
    }
    return affected;
  }

  public async destroyInstance(instanceId: string, reason = "explicit_destroy"): Promise<boolean> {
    const inst = this._instances.get(instanceId);
    if (!inst || inst.destroyed) return false;
    if (this._remoteDestroyHook) {
      const ok = await this._remoteDestroyHook(inst);
      if (!ok) return false;
    }
    inst.destroyed = true;
    this._instances.delete(instanceId);
    if (this._journal) {
      this._journal.markCleaned(instanceId);
    }
    this._destroyedHistory.push({
      instance_id: instanceId,
      provider: inst.provider,
      session_id: inst.session_id,
      reason,
      timestamp: utcNowIso(),
    });
    return true;
  }

  public async reapStaleInstances(options: { now_epoch?: number } = {}): Promise<string[]> {
    const now = options.now_epoch ?? Date.now() / 1000;
    const reaped: string[] = [];
    for (const [instId, inst] of Array.from(this._instances.entries())) {
      const expired = now - inst.created_at_epoch >= inst.ttl_seconds;
      const orphaned = inst.cloud_api_session_deleted;
      if (expired || orphaned) {
        const reason = orphaned ? "reaper_orphaned_after_session_delete" : "reaper_ttl_expired";
        if (await this.destroyInstance(instId, reason)) {
          reaped.push(instId);
        }
      }
    }
    return reaped;
  }

  public verifyWebhookSignature(rawBody: Buffer | string, signatureHex: string): boolean {
    if (!this._webhookSecret || !signatureHex) return false;
    const expected = crypto
      .createHmac("sha256", this._webhookSecret)
      .update(rawBody)
      .digest("hex");
    const got = signatureHex.trim().toLowerCase();
    if (expected.length !== got.length) return false;
    return crypto.timingSafeEqual(Buffer.from(expected, "utf8"), Buffer.from(got, "utf8"));
  }

  public async handleWebhookEvent(input: {
    event_type: string;
    session_id: string;
    tenant_id: string;
    provider?: CloudSandboxProviderKind;
  }): Promise<Record<string, unknown>> {
    const norm = input.event_type.trim().toLowerCase();
    if (norm === "agent.session.action_required") {
      const inst = this.provisionInstance({
        provider: input.provider ?? CloudSandboxProviderKind.E2B,
        session_id: input.session_id,
        tenant_id: input.tenant_id,
        driver_mode: "webhook_managed",
      });
      return {
        action: "provisioned",
        instance_id: inst.instance_id,
        provider: inst.provider,
        session_id: input.session_id,
      };
    }
    if (
      norm === "agent.session.failed" ||
      norm === "agent.session.completed" ||
      norm === "agent.session.deleted"
    ) {
      const destroyed: string[] = [];
      for (const [instId, inst] of Array.from(this._instances.entries())) {
        if (
          inst.session_id === input.session_id &&
          inst.tenant_id === input.tenant_id &&
          (await this.destroyInstance(instId, `webhook:${norm}`))
        ) {
          destroyed.push(instId);
        }
      }
      return {
        action: "destroyed",
        destroyed_instance_ids: destroyed,
        session_id: input.session_id,
      };
    }
    throw new Error(`UNSUPPORTED_SANDBOX_WEBHOOK_EVENT:${input.event_type}`);
  }

  public get active_instances(): ProvisionedCloudSandbox[] {
    return Array.from(this._instances.values());
  }

  public get destroyed_history(): Array<Record<string, unknown>> {
    return [...this._destroyedHistory];
  }
}
