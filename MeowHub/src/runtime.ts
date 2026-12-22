/**
 * Unified MeowHubRuntime Coordinator (zero global mutable state, full dependency injection).
 */

import crypto from "node:crypto";
import { isDevEnvironment, Rational } from "@meowai/core";

import { createTeamBudgetPolicy, TeamFinOpsLedger } from "./billing/ledger.js";
import { UnifiedModelRouter } from "./billing/llm-router.js";
import { AtomicBoundedRateLimiter, DrfFairScheduler } from "./billing/rate-limit-drf.js";
import { HubSettings, RuntimeProfile } from "./config.js";
import { createBridgeAuthKeypair, type HostBridgeKeyPair } from "./crypto/bridge-auth.js";
import { Aes256GcmVaultCipher, PinnedKeyRegistry } from "./crypto/jcs-receipts.js";
import { AuthzDeniedError, EnterpriseIdentityAndScimManager } from "./governance/auth-scim.js";
import { FidesTaintController } from "./governance/fides-taint.js";
import { ServerAuthoritativeHitlEngine } from "./governance/hitl-engine.js";
import { FiveTierOpaPolicyEngine } from "./governance/opa-policy.js";
import type { HarnessSessionHandle } from "./harnesses/base.js";
import { ADAPTER_REGISTRY } from "./harnesses/registry.js";
import { EnterpriseMcpKnowledgeGateway } from "./integrations/siblings.js";
import {
  ApprovalStatus,
  type BillingAttribution,
  createBillingAttribution,
  createPrincipalRecord,
  type HarnessEventFrame,
  HarnessKind,
  type HubSessionStatus,
  type PrincipalRecord,
  SandboxBackendKind,
  type SessionSummary,
  UnifiedPermissionTier,
  utcNowIso,
} from "./models.js";
import { DualTrackAuditTrail } from "./observability/audit-trail.js";
import { CrashSafeToolEffectLedger, HubKillSwitchController } from "./observability/kill-switch.js";
import { HubTelemetryCollector, type TraceStateSnapshot } from "./observability/telemetry.js";
import { ZeroCredentialBroker } from "./proxy/credential-broker.js";
import { EightEncodingStreamRedactor } from "./proxy/dlp-redactor.js";
import { DialTimeDnsPinningGuard } from "./proxy/ssrf-dns.js";
import type { NetworkSandboxSession } from "./sandbox/base.js";
import { K8sOneShotPrewarmPool } from "./sandbox/containers-cloud.js";
import { createLocalIsolatedSandbox } from "./sandbox/local-and-os.js";
import { OrphanSandboxReaper } from "./sandbox/reaper.js";

export class HostedSessionNotFoundError extends Error {
  public constructor(sessionId: string) {
    super(`Hosted session not found: ${sessionId}`);
    this.name = "HostedSessionNotFoundError";
  }
}

export interface HostedSessionRecord {
  readonly session_id: string;
  readonly principal_id: string;
  readonly attribution: BillingAttribution;
  readonly harness_kind: HarnessKind;
  readonly requested_sandbox_backend: SandboxBackendKind;
  readonly sandbox: NetworkSandboxSession;
  readonly sandbox_env: Record<string, string>;
  readonly bridge_keypair: HostBridgeKeyPair;
  readonly handle: HarnessSessionHandle;
  readonly fides: FidesTaintController;
  readonly trace_snapshot: TraceStateSnapshot;
  readonly created_at: string;
  status: HubSessionStatus;
  readonly binding_ids: string[];
  readonly tunnel_token: string;
  readonly registered_secrets: string[];
  readonly external_proxy_synced: boolean;
}

export interface MeowHubRuntimeOptions {
  /** Synchronize session credential bindings and tunnel tokens to external `:8041` egress proxy. */
  sync_external_proxy?: boolean;
  /** Override Bearer token used when calling external `:8041` control endpoints. */
  proxy_control_token?: string;
  /** Optional custom `fetch` implementation for `:8041` proxy synchronization (useful in tests). */
  proxy_fetch?: typeof fetch;
}

function normalizePemEnv(raw: string | undefined): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  return trimmed.includes("\\n") ? trimmed.replace(/\\n/g, "\n") : trimmed;
}

function loadEd25519KeyPairFromEnv(
  roleLabel: "APPROVER" | "AGENT",
): { publicKey: crypto.KeyObject; privateKey: crypto.KeyObject } | null {
  const privPem = normalizePemEnv(process.env[`MEOWHUB_${roleLabel}_PRIVATE_KEY_PEM`]);
  const pubPem = normalizePemEnv(process.env[`MEOWHUB_${roleLabel}_PUBLIC_KEY_PEM`]);
  if (!privPem && !pubPem) return null;
  if (!privPem) {
    throw new Error(
      `SECURITY REDLINE: MEOWHUB_${roleLabel}_PUBLIC_KEY_PEM requires MEOWHUB_${roleLabel}_PRIVATE_KEY_PEM for receipt signing`,
    );
  }
  const privateKey = crypto.createPrivateKey(privPem);
  const publicKey = pubPem ? crypto.createPublicKey(pubPem) : crypto.createPublicKey(privateKey);
  return { publicKey, privateKey };
}

function buildPinnedKeyRegistry(isProd: boolean): PinnedKeyRegistry {
  const approverEnv = loadEd25519KeyPairFromEnv("APPROVER");
  const agentEnv = loadEd25519KeyPairFromEnv("AGENT");
  if (approverEnv || agentEnv) {
    const reg = new PinnedKeyRegistry();
    const approverKp = approverEnv ?? crypto.generateKeyPairSync("ed25519");
    const agentKp = agentEnv ?? crypto.generateKeyPairSync("ed25519");
    reg.register({
      key_id: process.env["MEOWHUB_APPROVER_KEY_ID"]?.trim() || "approver-ed25519-k1",
      role: "human_approver",
      public_key: approverKp.publicKey,
      private_key: approverKp.privateKey,
    });
    reg.register({
      key_id: process.env["MEOWHUB_AGENT_KEY_ID"]?.trim() || "agent-ed25519-k1",
      role: "agent_executor",
      public_key: agentKp.publicKey,
      private_key: agentKp.privateKey,
    });
    if (isProd && (!approverEnv || !agentEnv)) {
      process.stderr.write(
        "[MeowHub] WARNING: Partial Ed25519 receipt key configuration in production; configure both MEOWHUB_APPROVER_PRIVATE_KEY_PEM and MEOWHUB_AGENT_PRIVATE_KEY_PEM for cross-restart receipt verification.\n",
      );
    }
    return reg;
  }
  if (isProd) {
    process.stderr.write(
      "[MeowHub] WARNING: Using ephemeral in-memory Ed25519 receipt keys in production; configure MEOWHUB_APPROVER_PRIVATE_KEY_PEM and MEOWHUB_AGENT_PRIVATE_KEY_PEM for persistent cross-restart receipt verification.\n",
    );
  }
  return PinnedKeyRegistry.createDefaultDevRegistry();
}

/**
 * Authoritative Multi-Harness Hosting Gateway Runtime (:8040 control + :8041 proxy).
 */
export class MeowHubRuntime {
  public readonly settings: HubSettings;
  public readonly vault_cipher: Aes256GcmVaultCipher;
  public readonly key_registry: PinnedKeyRegistry;

  public readonly dns_guard: DialTimeDnsPinningGuard;
  public readonly broker: ZeroCredentialBroker;
  public readonly dlp: EightEncodingStreamRedactor;

  public readonly reaper: OrphanSandboxReaper;
  public readonly k8s_pool: K8sOneShotPrewarmPool;

  public readonly identity: EnterpriseIdentityAndScimManager;
  public readonly opa: FiveTierOpaPolicyEngine;
  public readonly hitl: ServerAuthoritativeHitlEngine;

  public readonly finops: TeamFinOpsLedger;
  public readonly rate_limiter: AtomicBoundedRateLimiter;
  public readonly drf: DrfFairScheduler;
  public readonly router: UnifiedModelRouter;
  public readonly telemetry: HubTelemetryCollector;
  public readonly audit: DualTrackAuditTrail;
  public readonly kill_switch: HubKillSwitchController;
  public readonly effect_ledger: CrashSafeToolEffectLedger;
  public readonly mcp_gateway: EnterpriseMcpKnowledgeGateway;

  public readonly sync_external_proxy: boolean;

  private readonly _sessions = new Map<string, HostedSessionRecord>();
  private readonly _proxy_control_token: string;
  private readonly _proxy_fetch: typeof fetch;
  private readonly _pending_proxy_cleanups = new Set<Promise<void>>();

  public constructor(settings?: HubSettings | null, options: MeowHubRuntimeOptions = {}) {
    this.settings = settings ?? new HubSettings();
    this.vault_cipher = new Aes256GcmVaultCipher(
      Buffer.from(this.settings.vault_master_key_hex, "hex"),
    );

    const isProd =
      this.settings.profile === RuntimeProfile.PRODUCTION ||
      !isDevEnvironment(this.settings.environment);
    this.key_registry = buildPinnedKeyRegistry(isProd);

    const envSyncRaw = process.env["MEOWHUB_SYNC_EXTERNAL_PROXY"];
    this.sync_external_proxy =
      options.sync_external_proxy ??
      (envSyncRaw !== undefined
        ? envSyncRaw.trim().toLowerCase() === "true" || envSyncRaw.trim() === "1"
        : this.settings.profile === RuntimeProfile.PRODUCTION);
    this._proxy_control_token = (
      options.proxy_control_token ??
      process.env["MEOWHUB_PROXY_CONTROL_TOKEN"] ??
      this.settings.admin_bearer_token
    ).trim();
    this._proxy_fetch = options.proxy_fetch ?? fetch;
    this.dns_guard = new DialTimeDnsPinningGuard({
      allowedDomains: [
        "api.openai.com",
        "api.anthropic.com",
        "generativelanguage.googleapis.com",
        "api.github.com",
        "s3.cn-shanghai.amazonaws.com",
      ],
      resolverOverride: isProd
        ? {}
        : {
            "api.openai.com": ["104.18.7.192"],
            "api.anthropic.com": ["160.79.104.10"],
            "generativelanguage.googleapis.com": ["142.250.72.202"],
            "api.github.com": ["140.82.121.6"],
            "s3.cn-shanghai.amazonaws.com": ["52.219.88.10"],
          },
    });
    this.broker = new ZeroCredentialBroker({
      max_body_bytes: this.settings.proxy_max_body_sub_bytes,
      max_bindings: this.settings.proxy_max_bindings,
    });
    this.dlp = new EightEncodingStreamRedactor();

    this.reaper = new OrphanSandboxReaper();
    this.k8s_pool = new K8sOneShotPrewarmPool(2);

    this.identity = new EnterpriseIdentityAndScimManager();
    this.opa = new FiveTierOpaPolicyEngine();
    this.hitl = new ServerAuthoritativeHitlEngine({
      hmac_secret: this.settings.hitl_hmac_secret,
      key_registry: this.key_registry,
    });

    this.finops = new TeamFinOpsLedger();
    this.rate_limiter = new AtomicBoundedRateLimiter({ maxRequestsPerMinute: 120 });
    this.drf = new DrfFairScheduler({
      totalVcpus: 64.0,
      totalRamGb: 256.0,
      maxDominantSharePerTenant: 0.5,
    });
    this.router = new UnifiedModelRouter({
      zdrEnforced: this.settings.zero_data_retention,
      inferenceGeo: this.settings.inference_geo,
    });
    this.telemetry = new HubTelemetryCollector(this.settings.telemetry_privacy_mode);
    this.audit = new DualTrackAuditTrail();
    this.kill_switch = new HubKillSwitchController();
    this.effect_ledger = new CrashSafeToolEffectLedger();
    this.mcp_gateway = new EnterpriseMcpKnowledgeGateway(this.settings);

    this.seedDefaultOrg();
  }

  private seedDefaultOrg(): void {
    this.finops.setTeamBudget(
      createTeamBudgetPolicy({
        org_id: "org-default",
        team_id: "platform-team",
        monthly_hard_cap_usd: Rational.of(500, 1),
      }),
    );
    this.finops.setTeamBudget(
      createTeamBudgetPolicy({
        org_id: "org-default",
        team_id: "cloud-ops-team",
        monthly_hard_cap_usd: Rational.of(300, 1),
      }),
    );

    const allCaps = [
      "harness.session.create",
      "harness.session.read",
      "harness.session.prompt",
      "harness.approval.resolve",
      "finops.billing.read",
      "eval.benchmark.run",
    ];
    this.identity.upsertPrincipal(
      createPrincipalRecord({
        principal_id: "usr_lead_eng",
        org_id: "org-default",
        team_id: "platform-team",
        kind: "human",
        capabilities: allCaps,
        allowed_harnesses: Object.values(HarnessKind),
      }),
    );
    this.identity.upsertPrincipal(
      createPrincipalRecord({
        principal_id: "usr_ops_eng",
        org_id: "org-default",
        team_id: "cloud-ops-team",
        kind: "human",
        capabilities: allCaps,
        allowed_harnesses: Object.values(HarnessKind),
      }),
    );
    this.identity.upsertPrincipal(
      createPrincipalRecord({
        principal_id: "sa:ci-release-bot",
        org_id: "org-default",
        team_id: "platform-team",
        kind: "service_account",
        capabilities: ["harness.session.create", "harness.session.read", "harness.session.prompt"],
        allowed_harnesses: [
          HarnessKind.CLAUDE_CODE,
          HarnessKind.CODEX,
          HarnessKind.MEOW_HARNESS,
        ],
        human_sponsor: "usr_lead_eng",
      }),
    );
  }

  /**
   * JIT-provision a standard human principal for a verified signed `v1.*` Bearer caller
   * without granting superadmin privileges and without resurrecting SCIM-offboarded tombstones.
   */
  public ensureSignedBearerPrincipal(input: {
    principal_id: string;
    org_id: string;
    team_id?: string | null;
    roles: readonly string[];
  }): PrincipalRecord {
    const existing = this.identity.getPrincipal(input.principal_id);
    if (existing) {
      if (existing.disabled) {
        throw new AuthzDeniedError("PRINCIPAL_DISABLED_TOMBSTONE");
      }
      return existing;
    }
    const normRoles = new Set(input.roles.map((r) => r.trim().toLowerCase()));
    const capabilities = [
      "harness.session.create",
      "harness.session.read",
      "harness.session.prompt",
    ];
    if (normRoles.has("approver") || normRoles.has("admin")) {
      capabilities.push("harness.approval.resolve");
    }
    if (normRoles.has("admin") || normRoles.has("finops")) {
      capabilities.push("finops.billing.read", "eval.benchmark.run");
    }
    return this.identity.upsertPrincipal(
      createPrincipalRecord({
        principal_id: input.principal_id,
        org_id: input.org_id,
        team_id: input.team_id || "platform-team",
        kind: "human",
        capabilities,
        allowed_harnesses: Object.values(HarnessKind),
      }),
    );
  }

  private egressProxyBaseUrl(): string {
    return `http://${this.settings.egress_proxy_host}:${this.settings.egress_proxy_port}`;
  }

  private isProductionMode(): boolean {
    return (
      this.settings.profile === RuntimeProfile.PRODUCTION ||
      !isDevEnvironment(this.settings.environment)
    );
  }

  private async pushSessionToExternalProxy(input: {
    bindings: Array<{
      binding_id: string;
      placeholder: string;
      real_secret: string;
      allowed_host: string;
      allowed_path_prefix: string;
      allowed_methods: string[];
      allow_body_substitution: boolean;
    }>;
    tunnel_token: string;
  }): Promise<{ synced: boolean; placeholders: Map<string, string> }> {
    const baseUrl = this.egressProxyBaseUrl();
    const headers: Record<string, string> = {
      "content-type": "application/json",
      authorization: `Bearer ${this._proxy_control_token}`,
    };
    const pushedBindingIds: string[] = [];
    const placeholders = new Map<string, string>();
    let tunnelPushed = false;

    try {
      for (const b of input.bindings) {
        const resp = await this._proxy_fetch(`${baseUrl}/proxy/bindings`, {
          method: "POST",
          headers,
          body: JSON.stringify(b),
        });
        if (!resp.ok) {
          throw new Error(`EGRESS_PROXY_BINDING_SYNC_HTTP_${resp.status}:${b.binding_id}`);
        }
        const data = (await resp.json()) as Record<string, unknown>;
        pushedBindingIds.push(b.binding_id);
        const returnedPh = typeof data["placeholder"] === "string" ? data["placeholder"] : b.placeholder;
        placeholders.set(b.binding_id, returnedPh);
      }

      const tunResp = await this._proxy_fetch(`${baseUrl}/proxy/tunnels`, {
        method: "POST",
        headers,
        body: JSON.stringify({ token: input.tunnel_token }),
      });
      if (!tunResp.ok) {
        throw new Error(`EGRESS_PROXY_TUNNEL_SYNC_HTTP_${tunResp.status}`);
      }
      tunnelPushed = true;
      return { synced: true, placeholders };
    } catch (err) {
      await this.revokeSessionFromExternalProxy(
        pushedBindingIds,
        tunnelPushed ? input.tunnel_token : null,
      );
      if (this.isProductionMode()) {
        throw new Error(
          `EGRESS_PROXY_SYNC_FAILED:${err instanceof Error ? err.message : String(err)}`,
        );
      }
      return { synced: false, placeholders: new Map() };
    }
  }

  private async revokeSessionFromExternalProxy(
    bindingIds: readonly string[],
    tunnelToken: string | null,
  ): Promise<void> {
    const baseUrl = this.egressProxyBaseUrl();
    const headers: Record<string, string> = {
      authorization: `Bearer ${this._proxy_control_token}`,
    };
    for (const bid of bindingIds) {
      try {
        await this._proxy_fetch(
          `${baseUrl}/proxy/bindings/${encodeURIComponent(bid)}`,
          { method: "DELETE", headers },
        );
      } catch {
        // Best-effort cleanup when external proxy is unavailable
      }
    }
    if (tunnelToken) {
      try {
        await this._proxy_fetch(`${baseUrl}/proxy/tunnels/revoke`, {
          method: "POST",
          headers: { ...headers, "content-type": "application/json" },
          body: JSON.stringify({ token: tunnelToken }),
        });
      } catch {
        // Best-effort cleanup when external proxy is unavailable
      }
    }
  }

  private scheduleExternalProxyRevocation(
    bindingIds: readonly string[],
    tunnelToken: string | null,
  ): Promise<void> {
    const p = this.revokeSessionFromExternalProxy(bindingIds, tunnelToken).finally(() => {
      this._pending_proxy_cleanups.delete(p);
    });
    this._pending_proxy_cleanups.add(p);
    return p;
  }

  public async flushPendingProxyRevocations(): Promise<void> {
    await Promise.allSettled([...this._pending_proxy_cleanups]);
  }

  public async createHostedSession(
    options: {
      principal_id?: string;
      org_id?: string;
      team_id?: string;
      project_id?: string;
      harness_kind?: HarnessKind;
      permission_tier?: UnifiedPermissionTier;
      model_id?: string;
      sandbox_backend?: SandboxBackendKind;
      trusted_rules_prompt?: string;
    } = {},
  ): Promise<HostedSessionRecord> {
    if (!this.kill_switch.state.allowAnyExecution()) {
      throw new Error("KILL_SWITCH_GLOBAL_ACTIVE");
    }
    if (!this.kill_switch.state.allowNewSandboxes()) {
      throw new Error("KILL_SWITCH_NEW_SANDBOXES_SHED");
    }

    const principalId = options.principal_id ?? "usr_lead_eng";
    const orgId = options.org_id ?? "org-default";
    const teamId = options.team_id ?? "platform-team";
    const projectId = options.project_id ?? "default-project";
    const harnessKind = options.harness_kind ?? HarnessKind.CLAUDE_CODE;
    const permissionTier = options.permission_tier ?? UnifiedPermissionTier.STRICT_ASK;
    const modelId = options.model_id ?? "";
    const sandboxBackend = options.sandbox_backend ?? SandboxBackendKind.LOCAL_ISOLATED;
    const trustedRulesPrompt = options.trusted_rules_prompt ?? "";

    const rl = this.rate_limiter.checkAndConsume(`${orgId}:${principalId}`);
    if (!rl.allowed) {
      throw new Error(`RATE_LIMITED:${rl.reason}`);
    }

    const tenantKey = `${orgId}/${teamId}`;
    const [admitted] = this.drf.admitSandbox(tenantKey, { vcpus: 2.0, ramGb: 4.0 });
    if (!admitted) {
      throw new Error(`DRF_NOISY_NEIGHBOR_LIMIT:${tenantKey}`);
    }

    const principal = this.identity.getPrincipal(principalId);
    if (!principal) {
      this.drf.releaseSandbox(tenantKey, { vcpus: 2.0, ramGb: 4.0 });
      throw new AuthzDeniedError(`UNKNOWN_PRINCIPAL:${principalId}`);
    }
    try {
      this.identity.authorizeAction(principal, {
        route_key: "sessions:create",
        target_org_id: orgId,
        requested_harness: harnessKind,
      });
    } catch (err) {
      this.drf.releaseSandbox(tenantKey, { vcpus: 2.0, ramGb: 4.0 });
      throw err;
    }

    const sid = `mhs_${crypto.randomBytes(6).toString("hex")}`;
    const tunnelToken = `mht_${crypto.randomBytes(24).toString("hex")}`;
    const bridgeKp = createBridgeAuthKeypair(sid);
    const createdBindingIds: string[] = [];
    const registeredSecrets: string[] = [];
    let externalProxySynced = false;

    let bGh;
    let bLlm;
    let sbx: NetworkSandboxSession;
    let sbxEnv: Record<string, string>;
    try {
      bGh = this.broker.registerBinding({
        binding_id: `gh_${sid}`,
        real_secret:
          process.env["MEOWHUB_UPSTREAM_GITHUB_TOKEN"] || `meowhub-dev-scoped-gh-${sid}`,
        allowed_host: "api.github.com",
        allowed_path_prefix: `/repos/${orgId}/`,
      });
      createdBindingIds.push(bGh.binding_id);

      bLlm = this.broker.registerBinding({
        binding_id: `llm_${sid}`,
        real_secret:
          process.env["MEOWHUB_UPSTREAM_LLM_KEY"] || `meowhub-dev-upstream-llm-${sid}`,
        allowed_host: "api.anthropic.com",
        allowed_path_prefix: "/v1/",
      });
      createdBindingIds.push(bLlm.binding_id);

      this.dlp.registerSecret(bGh.real_secret);
      registeredSecrets.push(bGh.real_secret);
      this.dlp.registerSecret(bLlm.real_secret);
      registeredSecrets.push(bLlm.real_secret);

      let ghPlaceholder = bGh.placeholder;
      let llmPlaceholder = bLlm.placeholder;
      if (this.sync_external_proxy) {
        const syncRes = await this.pushSessionToExternalProxy({
          bindings: [
            {
              binding_id: bGh.binding_id,
              placeholder: bGh.placeholder,
              real_secret: bGh.real_secret,
              allowed_host: bGh.allowed_host,
              allowed_path_prefix: bGh.allowed_path_prefix,
              allowed_methods: [...bGh.allowed_methods],
              allow_body_substitution: bGh.allow_body_substitution,
            },
            {
              binding_id: bLlm.binding_id,
              placeholder: bLlm.placeholder,
              real_secret: bLlm.real_secret,
              allowed_host: bLlm.allowed_host,
              allowed_path_prefix: bLlm.allowed_path_prefix,
              allowed_methods: [...bLlm.allowed_methods],
              allow_body_substitution: bLlm.allow_body_substitution,
            },
          ],
          tunnel_token: tunnelToken,
        });
        externalProxySynced = syncRes.synced;
        ghPlaceholder = syncRes.placeholders.get(bGh.binding_id) ?? ghPlaceholder;
        llmPlaceholder = syncRes.placeholders.get(bLlm.binding_id) ?? llmPlaceholder;
      }

      const placeholders = {
        GITHUB_TOKEN: ghPlaceholder,
        ANTHROPIC_API_KEY: llmPlaceholder,
      };

      const proxyUrl = this.egressProxyBaseUrl();
      [sbx, sbxEnv] = createLocalIsolatedSandbox({
        session_id: sid,
        egress_proxy_url: proxyUrl,
        tunnel_token: tunnelToken,
        bridge_public_key_env: bridgeKp.sandboxEnvFragment(),
        placeholders,
      });
      // Keep sbx.backend_kind truthful (LOCAL_ISOLATED); record requested_sandbox_backend separately
      sbx.setNetworkPolicy(["api.github.com", "api.anthropic.com", "api.openai.com"]);
      this.reaper.track(sbx, { session_id: sid });
    } catch (err) {
      this.reaper.killForSession(sid);
      for (const bid of createdBindingIds) {
        this.broker.revokeBinding(bid);
      }
      this.dlp.unregisterSecrets(registeredSecrets);
      if (externalProxySynced) {
        await this.revokeSessionFromExternalProxy(createdBindingIds, tunnelToken);
      }
      this.drf.releaseSandbox(tenantKey, { vcpus: 2.0, ramGb: 4.0 });
      throw err;
    }

    const adapter = ADAPTER_REGISTRY[harnessKind];
    let handle: HarnessSessionHandle;
    try {
      handle = await adapter.doStart({
        session_id: sid,
        permission_tier: permissionTier,
        managed_locks: this.settings.managed_locks,
        restricted_sandbox: sbx.restricted(),
        host_keypair: bridgeKp,
        model_id: modelId,
        trusted_rules_prompt: trustedRulesPrompt,
      });
    } catch (err) {
      this.reaper.killForSession(sid);
      for (const bid of createdBindingIds) {
        this.broker.revokeBinding(bid);
      }
      this.dlp.unregisterSecrets(registeredSecrets);
      if (externalProxySynced) {
        await this.revokeSessionFromExternalProxy(createdBindingIds, tunnelToken);
      }
      this.drf.releaseSandbox(tenantKey, { vcpus: 2.0, ramGb: 4.0 });
      throw err;
    }

    const attr = createBillingAttribution({
      org_id: orgId,
      cost_center: teamId === "platform-team" ? "CC-RD-PLAT" : "CC-RD-OPS",
      team_id: teamId,
      project_id: projectId,
      principal_id: principalId,
      harness_id: harnessKind,
      model_id: handle.active_model,
    });
    const traceSnap = this.telemetry.startTrace({ workflowName: `meowhub.${harnessKind}` });
    this.telemetry.recordSpan({
      name: "meowhub.session.start",
      traceId: traceSnap.trace_id,
      kind: "SERVER",
      status: "UNSET",
      attributes: { "session.id": sid, "harness.kind": harnessKind, "team.id": teamId },
    });
    this.audit.appendAccessDecision({
      orgId,
      principalId,
      action: "sessions:create",
      outcome: "allow",
      detail: `session=${sid} harness=${harnessKind} sandbox=${sbx.sandbox_id} effective_backend=${sbx.backend_kind} requested_backend=${sandboxBackend}`,
    });

    const rec: HostedSessionRecord = {
      session_id: sid,
      principal_id: principalId,
      attribution: attr,
      harness_kind: harnessKind,
      requested_sandbox_backend: sandboxBackend,
      sandbox: sbx,
      sandbox_env: sbxEnv,
      bridge_keypair: bridgeKp,
      handle,
      fides: new FidesTaintController(),
      trace_snapshot: traceSnap,
      created_at: utcNowIso(),
      status: "active",
      binding_ids: createdBindingIds,
      tunnel_token: tunnelToken,
      registered_secrets: registeredSecrets,
      external_proxy_synced: externalProxySynced,
    };
    this._sessions.set(sid, rec);
    return rec;
  }

  public async promptSession(
    sessionId: string,
    input: { prompt: string; trigger_prod_release_approval?: boolean },
  ): Promise<Record<string, unknown>> {
    const rec = this.requireSession(sessionId);
    if (rec.status === "killed" || rec.status === "closed" || rec.status === "suspended") {
      throw new Error(`SESSION_NOT_ACTIVE:${rec.status}`);
    }
    if (!this.kill_switch.state.allowAnyExecution()) {
      throw new Error("KILL_SWITCH_GLOBAL_ACTIVE");
    }

    const [reservation, softWarn, downgradeModel] = this.finops.reserveLlmBudget({
      attribution: rec.attribution,
      estimatedInputTokens: Math.max(400, input.prompt.length * 2),
      maxOutputTokens: 1000,
    });
    const effectiveModel =
      softWarn && downgradeModel ? downgradeModel : rec.attribution.model_id;

    let routed;
    let kbHits;
    let frames;
    let pendingTicketDict: Record<string, unknown> | null = null;
    try {
      routed = this.router.prepareRequest({
        orgId: rec.attribution.org_id,
        targetProvider: effectiveModel.includes("claude") ? "anthropic" : "openai",
        modelId: effectiveModel,
        systemPrefix: "MeowHub-Enterprise-System-Prefix",
        frozenTools: ["read", "write", "edit", "bash", "grep", "glob"],
      });

      kbHits = this.mcp_gateway.queryEnterpriseKnowledge({
        tenant_id: rec.attribution.org_id,
        question: input.prompt,
      });

      const adapter = ADAPTER_REGISTRY[rec.harness_kind];
      frames = await adapter.doPromptTurn(rec.handle, { prompt: input.prompt });

      if (
        input.trigger_prod_release_approval ||
        input.prompt.includes("发布") ||
        input.prompt.toLowerCase().includes("prod")
      ) {
        const opaRes = this.opa.evaluateToolCall({
          responseTurnId: `turn_${rec.handle.seq}`,
          toolName: "deploy_prod_release",
          args: { release: "service-v1.0.0", target: "prod-cluster" },
        });
        if (opaRes.decision === "user_approval") {
          const ticket = this.hitl.createTicket({
            session_id: sessionId,
            org_id: rec.attribution.org_id,
            tool_call_id: `tc_${crypto.randomBytes(4).toString("hex")}`,
            tool_name: "deploy_prod_release",
            args: { release: "service-v1.0.0", target: "prod-cluster" },
          });
          rec.status = "awaiting_approval";
          // Security invariant: NEVER emit hmac_signature in SSE/history frames or prompt response!
          // Authorized approver clients (MeowConsole) compute the HMAC independently using MEOWHUB_HITL_HMAC_SECRET.
          const payload = {
            ticket_id: ticket.ticket_id,
            session_id: ticket.session_id,
            tool_call_id: ticket.tool_call_id,
            tool_name: ticket.tool_name,
            input_digest: ticket.input_digest,
            plan_hash: ticket.plan_hash,
            action_digest: ticket.action_digest,
            args: ticket.args,
          };
          rec.handle.emit("tool_approval_request", payload);
          pendingTicketDict = payload;
        }
      }
    } catch (err) {
      this.finops.lockReservationFailClosed(reservation.reservation_id);
      throw err;
    }

    const actualLlm = this.finops.commitLlmUsage(reservation.reservation_id, {
      inputUncachedTokens: 320,
      cacheReadTokens: 960,
      outputTokens: 280,
      reasoningTokens: 80,
      spanKind: "SERVER",
    });
    const sbxTco = this.finops.chargeSandboxTco({
      attribution: rec.attribution,
      vcpuSeconds: 4.0,
      ramGbSeconds: 8.0,
      egressGb: 0.002,
    });
    this.telemetry.recordSpan({
      name: "meowhub.turn.execute",
      traceId: rec.trace_snapshot.trace_id,
      kind: "SERVER",
      status: "UNSET",
      attributes: {
        "session.id": sessionId,
        "harness.kind": rec.harness_kind,
        prompt_cache_key: routed.prompt_cache_key,
        llm_usd_fraction: actualLlm.toString(),
        sandbox_tco_fraction: sbxTco.toString(),
      },
    });

    return {
      session_id: sessionId,
      harness_kind: rec.harness_kind,
      model_used: effectiveModel,
      soft_budget_warn: softWarn,
      prompt_cache_key: routed.prompt_cache_key,
      knowledge_hits: kbHits.map((k) => k.doc_id),
      frames,
      pending_approval: pendingTicketDict,
      turn_llm_usd_fraction: actualLlm.toString(),
      turn_sandbox_tco_fraction: sbxTco.toString(),
    };
  }

  public resolveHitlApproval(
    sessionId: string,
    input: {
      ticket_id: string;
      decision: string;
      hmac_signature: string;
      presented_args?: Record<string, unknown> | null;
      approver_principal_id?: string | null;
    },
  ): Record<string, unknown> {
    const rec = this.requireSession(sessionId);
    if (rec.status === "killed" || rec.status === "closed") {
      return { ok: false, code: `SESSION_NOT_ACTIVE:${rec.status}` };
    }
    if (!this.kill_switch.state.allowAnyExecution()) {
      return { ok: false, code: "KILL_SWITCH_GLOBAL_ACTIVE" };
    }
    if (input.decision === "approved" && !this.kill_switch.state.allowHighRiskWrites()) {
      return { ok: false, code: "KILL_SWITCH_HIGH_RISK_WRITES_BLOCKED" };
    }
    const [ok, code, ticket] = this.hitl.claimAndSettleApproval({
      ticket_id: input.ticket_id,
      decision: input.decision,
      hmac_signature: input.hmac_signature,
      expected_session_id: sessionId,
      presented_args: input.presented_args ?? null,
    });
    this.audit.appendPolicyMutation({
      orgId: rec.attribution.org_id,
      principalId: input.approver_principal_id ?? rec.principal_id,
      action: "sessions:approve",
      outcome: ok ? "allow" : "deny",
      detail: `session=${sessionId} ticket=${input.ticket_id} code=${code}`,
    });
    if (!ok || !ticket) {
      return { ok: false, code };
    }
    rec.status = "active";
    const executed = ticket.status === ApprovalStatus.SETTLED;
    const responseText = executed
      ? `Approved and settled ${ticket.tool_name} (${ticket.ticket_id}).`
      : `Rejected ${ticket.tool_name} (${ticket.ticket_id}).`;
    rec.handle.emit("durable", {
      event: "approval_settled",
      ticket_id: ticket.ticket_id,
      status: ticket.status,
      executed,
      response_text: responseText,
      human_receipt_hash: ticket.human_receipt?.receipt_hash ?? null,
      agent_receipt_hash: ticket.agent_receipt?.receipt_hash ?? null,
    });
    return {
      ok: true,
      code,
      status: ticket.status,
      ticket_id: ticket.ticket_id,
      session_id: sessionId,
      response_text: responseText,
      executed,
      human_receipt_id: ticket.human_receipt?.receipt_id ?? null,
      agent_receipt_id: ticket.agent_receipt?.receipt_id ?? null,
      receipt_chain_head: this.hitl.receipt_chain_head,
    };
  }

  /** Instant SCIM 2.0 offboarding: tombstone + cascade to sponsored service accounts + revoke keys/bindings + kill sandboxes. */
  public scimOffboardUser(principalId: string): Record<string, unknown> {
    const principal = this.identity.getPrincipal(principalId);
    const killSandboxes = (pid: string): string[] => {
      const killed: string[] = [];
      for (const rec of this._sessions.values()) {
        if (rec.principal_id === pid && rec.status !== "killed" && rec.status !== "closed") {
          killed.push(...this.reaper.killForSession(rec.session_id));
          for (const bid of rec.binding_ids) {
            this.broker.revokeBinding(bid);
          }
          this.dlp.unregisterSecrets(rec.registered_secrets);
          if (rec.external_proxy_synced) {
            void this.scheduleExternalProxyRevocation(rec.binding_ids, rec.tunnel_token);
          }
          rec.status = "killed";
          this.drf.releaseSandbox(`${rec.attribution.org_id}/${rec.attribution.team_id}`);
        }
      }
      return killed;
    };

    const revokedVaultBindings: string[] = [];
    const res = this.identity.scimOffboardUserInstantKill(principalId, {
      on_revoke_vault_binding: (bid) => {
        this.broker.revokeBinding(bid);
        revokedVaultBindings.push(bid);
      },
      on_kill_user_sandboxes: killSandboxes,
    });
    if (this.sync_external_proxy && revokedVaultBindings.length > 0) {
      void this.scheduleExternalProxyRevocation(revokedVaultBindings, null);
    }
    const effectiveOrgId = String(res["org_id"] ?? principal?.org_id ?? "org-default");
    this.audit.appendPolicyMutation({
      orgId: effectiveOrgId,
      principalId: "scim-idp",
      action: "scim:offboard_instant_kill",
      outcome: "executed",
      detail: JSON.stringify(res),
    });
    return res;
  }

  public async scimOffboardUserAsync(principalId: string): Promise<Record<string, unknown>> {
    const res = this.scimOffboardUser(principalId);
    await this.flushPendingProxyRevocations();
    return res;
  }

  public closeSession(sessionId: string): SessionSummary {
    const rec = this.requireSession(sessionId);
    if (rec.status === "closed" || rec.status === "killed") {
      return this.summarizeSession(sessionId);
    }
    this.reaper.killForSession(sessionId);
    for (const bid of rec.binding_ids) {
      this.broker.revokeBinding(bid);
    }
    this.dlp.unregisterSecrets(rec.registered_secrets);
    if (rec.external_proxy_synced) {
      void this.scheduleExternalProxyRevocation(rec.binding_ids, rec.tunnel_token);
    }
    this.drf.releaseSandbox(`${rec.attribution.org_id}/${rec.attribution.team_id}`);
    rec.status = "closed";
    rec.handle.emit("durable", { event: "run_completed", reason: "closed" });
    return this.summarizeSession(sessionId);
  }

  public async closeSessionAsync(sessionId: string): Promise<SessionSummary> {
    const summary = this.closeSession(sessionId);
    await this.flushPendingProxyRevocations();
    return summary;
  }

  public close(): void {
    for (const rec of this._sessions.values()) {
      if (rec.status !== "closed" && rec.status !== "killed") {
        this.closeSession(rec.session_id);
      }
    }
  }

  public async [Symbol.asyncDispose](): Promise<void> {
    this.close();
    await this.flushPendingProxyRevocations();
  }

  public summarizeSession(sessionId: string): SessionSummary {
    const rec = this.requireSession(sessionId);
    const spent = this.finops.effectiveCommittedAndReserved(
      rec.attribution.org_id,
      rec.attribution.team_id,
    );
    return {
      session_id: rec.session_id,
      harness_kind: rec.harness_kind,
      sandbox_backend: rec.sandbox.backend_kind,
      requested_sandbox_backend: rec.requested_sandbox_backend,
      sandbox_id: rec.sandbox.sandbox_id,
      token_in_sandbox: rec.sandbox.token_in_sandbox,
      permission_tier: rec.handle.permission_tier,
      attribution: rec.attribution,
      status: rec.status,
      last_seq: rec.handle.seq,
      suspended_cursor_seq: rec.handle.suspended_at_seq,
      created_at: rec.created_at,
      spent_usd_fraction: spent.toString(),
    };
  }

  public listSessions(options: { org_id?: string | null } = {}): SessionSummary[] {
    const out: SessionSummary[] = [];
    for (const rec of this._sessions.values()) {
      if (options.org_id != null && rec.attribution.org_id !== options.org_id) {
        continue;
      }
      out.push(this.summarizeSession(rec.session_id));
    }
    return out;
  }

  public readHistory(sessionId: string, options: { since_seq?: number } = {}): HarnessEventFrame[] {
    return this.requireSession(sessionId).handle.doReadHistory(options);
  }

  /** Render durable HarnessEventFrames into MeowConsole-compatible AG-UI 1.0 SSE frames. */
  public formatAguiSse(sessionId: string, options: { after_seq?: number } = {}): string {
    const lines: string[] = [];
    for (const ev of this.readHistory(sessionId, { since_seq: options.after_seq ?? 0 })) {
      let evName: string;
      switch (ev.frame_type) {
        case "sync":
          evName = "run_started";
          break;
        case "delta":
          evName = "text_delta";
          break;
        case "tool_call":
          evName = "tool_call";
          break;
        case "tool_approval_request":
          evName = "approval_required";
          break;
        case "file_change":
          evName = "state_delta";
          break;
        case "durable":
          evName = ev.payload["event"] === "run_completed" ? "completed" : "state_delta";
          break;
        case "error":
          evName = "error";
          break;
        default:
          evName = "state_delta";
      }
      const wire = {
        seq: ev.seq,
        run_id: ev.session_id,
        event_type: evName,
        payload: ev.payload,
      };
      lines.push(`id: ${ev.seq}\nevent: ${evName}\ndata: ${JSON.stringify(wire)}\n\n`);
    }
    return lines.join("");
  }

  public requireSession(sessionId: string): HostedSessionRecord {
    const rec = this._sessions.get(sessionId);
    if (!rec) {
      throw new HostedSessionNotFoundError(sessionId);
    }
    return rec;
  }
}
