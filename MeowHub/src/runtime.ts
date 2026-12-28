/**
 * Unified MeowHubRuntime Coordinator (zero global mutable state, full dependency injection).
 */

import crypto from "node:crypto";
import path from "node:path";
import {
  assertSingleWorkerForSqlite,
  type AuditRecord,
  createReleaseBundle,
  escapeSseData,
  isDevEnvironment,
  PendingStartJournal,
  Rational,
  type ReleaseBundle,
  sha256JcsHex,
  stripInvisibleUnicode,
  ThinControllerGuard,
  TraceFeedbackStore,
} from "@meowai/core";

import { GpuMigSliceAllocator, WeightedFairQueueScheduler } from "./billing/fair-scheduler.js";
import { ComputeCreditsConverter, createTeamBudgetPolicy, TeamFinOpsLedger } from "./billing/ledger.js";
import { UnifiedModelRouter } from "./billing/llm-router.js";
import { AtomicBoundedRateLimiter, DrfFairScheduler } from "./billing/rate-limit-drf.js";
import {
  HubSettings,
  isPostgresDatabaseUrl,
  resolveSqlitePathFromDatabaseUrl,
  RuntimeProfile,
} from "./config.js";
import { createBridgeAuthKeypair, type HostBridgeKeyPair } from "./crypto/bridge-auth.js";
import { Aes256GcmVaultCipher, PinnedKeyRegistry } from "./crypto/jcs-receipts.js";
import {
  EnterpriseMcpGatewayProxy,
  EnterpriseMcpToolSecurityHub,
  McpHostPolicy,
  SemanticToolRagRetriever,
  VaultLifecycleManager,
} from "./gateways/mcp-gateway/index.js";
import { EnterpriseModelGateway, KmsProviderKeyVault } from "./gateways/model-gateway/index.js";
import { AuthzDeniedError, EnterpriseIdentityAndScimManager } from "./governance/auth-scim.js";
import {
  DataClassificationRouter,
  DomesticComplianceGate,
  OverseasTopologyValidator,
  PluggableSm4Adapter,
  XinchuangModelArtifactGuard,
} from "./governance/compliance-delivery.js";
import { FidesTaintController } from "./governance/fides-taint.js";
import { ServerAuthoritativeHitlEngine } from "./governance/hitl-engine.js";
import { FiveTierOpaPolicyEngine } from "./governance/opa-policy.js";
import {
  FixedReleaseQuotaController,
  WorkspaceAndKeyGovernanceManager,
} from "./governance/org-admin.js";
import {
  anonymizeApprovalTicketForReviewer,
  DualEndPiiGateway,
} from "./governance/pii-anonymizer.js";
import {
  beforeToolIdentityGuard,
  ManagedHardLockEnforcer,
  MultiLoraTenantRegistry,
  runWithVerifiedTenantContext,
  TenantNamespaceResolver,
  type VerifiedTenantContext,
} from "./governance/tenant-isolation.js";
import {
  enforceHarnessBoundaryConstraints,
  type HarnessSessionHandle,
  mapInterruptToHitlRequest,
} from "./harnesses/base.js";
import { ADAPTER_REGISTRY } from "./harnesses/registry.js";
import {
  assertProductionSandboxIsolation,
  LocalFirstMirroredSessionStore,
  PodPerSessionGateway,
  SandboxComputeBroker,
} from "./hosting/index.js";
import { EnterpriseMcpKnowledgeGateway } from "./integrations/siblings.js";
import { GracefulShutdownCoordinator, ServiceDrainingError } from "./lifecycle.js";
import {
  ApprovalStatus,
  type BillingAttribution,
  ConfidentialityLabel,
  createBillingAttribution,
  createFidesLabel,
  createPrincipalRecord,
  type HarnessEventFrame,
  HarnessKind,
  type HubSessionStatus,
  IntegrityLabel,
  type PrincipalRecord,
  SandboxBackendKind,
  type SessionSummary,
  UnifiedPermissionTier,
  utcNowIso,
} from "./models.js";
import { DualTrackAuditTrail } from "./observability/audit-trail.js";
import { FinOpsReconciler } from "./observability/finops-reconciler.js";
import { CrashSafeToolEffectLedger, HubKillSwitchController } from "./observability/kill-switch.js";
import {
  buildRootBusinessAttributes,
  getCurrentTraceContext,
  ZdrSafeOtelPipeline,
} from "./observability/otel-pipeline.js";
import { PostHocSecurityAuditor } from "./observability/post-hoc-auditor.js";
import { GatewaySloMonitor } from "./observability/slo-metrics.js";
import { HubTelemetryCollector, type TraceStateSnapshot } from "./observability/telemetry.js";
import { ZeroCredentialBroker } from "./proxy/credential-broker.js";
import { EightEncodingStreamRedactor } from "./proxy/dlp-redactor.js";
import { DialTimeDnsPinningGuard } from "./proxy/ssrf-dns.js";
import {
  DeclarativeSmokeTestRunner,
  IncidentRunbookOrchestrator,
  OwaspSkillStaticScanner,
  ReleaseBundleRegistry,
  ShadowTrafficMirror,
  StickyCanaryController,
} from "./release/index.js";
import type { NetworkSandboxSession } from "./sandbox/base.js";
import { SandboxSecurityError } from "./sandbox/fs-archive-git.js";
import { K8sOneShotPrewarmPool } from "./sandbox/containers-cloud.js";
import { createLocalIsolatedSandbox } from "./sandbox/local-and-os.js";
import { OrphanSandboxReaper } from "./sandbox/reaper.js";
import {
  type HubStateStoreProtocol,
  InMemoryHubStore,
  SqliteHubStore,
} from "./storage/index.js";
import { VERSION } from "./version.js";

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
  readonly k8s_pod_uid?: string | null;
  readonly boundary_runtime_flags?: Record<string, unknown>;
}

export interface MeowHubRuntimeOptions {
  /** Synchronize session credential bindings and tunnel tokens to external `:8041` egress proxy. */
  sync_external_proxy?: boolean;
  /** Override Bearer token used when calling external `:8041` control endpoints. */
  proxy_control_token?: string;
  /** Optional custom `fetch` implementation for `:8041` proxy synchronization (useful in tests). */
  proxy_fetch?: typeof fetch;
  /** Optional explicit dual-mode state store (defaults to SqliteHubStore when sqlite_path is set, else InMemoryHubStore). */
  state_store?: HubStateStoreProtocol | null;
  /** Optional explicit PinnedKeyRegistry override. */
  key_registry?: PinnedKeyRegistry | null;
}

function normalizePemEnv(raw: string | undefined | null): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  return trimmed.includes("\\n") ? trimmed.replace(/\\n/g, "\n") : trimmed;
}

function buildPinnedKeyRegistry(settings: HubSettings): PinnedKeyRegistry {
  const approverMat =
    normalizePemEnv(settings.pinned_approver_private_key) ??
    normalizePemEnv(process.env["MEOWHUB_PINNED_APPROVER_PRIVATE_KEY"]) ??
    normalizePemEnv(process.env["MEOWHUB_APPROVER_PRIVATE_KEY_PEM"]);
  const agentMat =
    normalizePemEnv(settings.pinned_agent_private_key) ??
    normalizePemEnv(process.env["MEOWHUB_PINNED_AGENT_PRIVATE_KEY"]) ??
    normalizePemEnv(process.env["MEOWHUB_AGENT_PRIVATE_KEY_PEM"]);

  if (normalizePemEnv(process.env["MEOWHUB_APPROVER_PUBLIC_KEY_PEM"]) && !approverMat) {
    throw new Error(
      "SECURITY REDLINE: MEOWHUB_APPROVER_PUBLIC_KEY_PEM requires MEOWHUB_APPROVER_PRIVATE_KEY_PEM for receipt signing",
    );
  }
  if (normalizePemEnv(process.env["MEOWHUB_AGENT_PUBLIC_KEY_PEM"]) && !agentMat) {
    throw new Error(
      "SECURITY REDLINE: MEOWHUB_AGENT_PUBLIC_KEY_PEM requires MEOWHUB_AGENT_PRIVATE_KEY_PEM for receipt signing",
    );
  }

  const approverKeyId =
    process.env["MEOWHUB_APPROVER_KEY_ID"]?.trim() || "approver-ed25519-k1";
  const agentKeyId = process.env["MEOWHUB_AGENT_KEY_ID"]?.trim() || "agent-ed25519-k1";

  if (approverMat && agentMat) {
    return PinnedKeyRegistry.fromEd25519KeyMaterial({
      approverPrivateKeyMaterial: approverMat,
      agentPrivateKeyMaterial: agentMat,
      approverKeyId,
      agentKeyId,
    });
  }

  if (settings.is_non_dev) {
    throw new Error(
      "SECURITY REDLINE: non-dev/production requires both pinned Ed25519 receipt keys " +
        "(MEOWHUB_PINNED_APPROVER_PRIVATE_KEY / MEOWHUB_APPROVER_PRIVATE_KEY_PEM and " +
        "MEOWHUB_PINNED_AGENT_PRIVATE_KEY / MEOWHUB_AGENT_PRIVATE_KEY_PEM); ephemeral keys are forbidden",
    );
  }

  if (approverMat || agentMat) {
    const reg = new PinnedKeyRegistry();
    const approverKp = approverMat
      ? (() => {
          const priv = crypto.createPrivateKey(approverMat);
          return { privateKey: priv, publicKey: crypto.createPublicKey(priv) };
        })()
      : crypto.generateKeyPairSync("ed25519");
    const agentKp = agentMat
      ? (() => {
          const priv = crypto.createPrivateKey(agentMat);
          return { privateKey: priv, publicKey: crypto.createPublicKey(priv) };
        })()
      : crypto.generateKeyPairSync("ed25519");
    reg.register({
      key_id: approverKeyId,
      role: "human_approver",
      public_key: approverKp.publicKey,
      private_key: approverKp.privateKey,
    });
    reg.register({
      key_id: agentKeyId,
      role: "agent_executor",
      public_key: agentKp.publicKey,
      private_key: agentKp.privateKey,
    });
    return reg;
  }

  return PinnedKeyRegistry.createDefaultDevRegistry();
}

/**
 * Authoritative Multi-Harness Hosting Gateway Runtime (:8040 control + :8041 proxy).
 */
export class MeowHubRuntime {
  public readonly settings: HubSettings;
  public readonly state_store: HubStateStoreProtocol;
  public readonly shutdown: GracefulShutdownCoordinator;
  public readonly vault_cipher: Aes256GcmVaultCipher;
  public readonly key_registry: PinnedKeyRegistry;

  public readonly dns_guard: DialTimeDnsPinningGuard;
  public readonly broker: ZeroCredentialBroker;
  public readonly dlp: EightEncodingStreamRedactor;

  public readonly reaper: OrphanSandboxReaper;
  public readonly recovered_orphans: Array<Record<string, unknown>>;
  public readonly k8s_pool: K8sOneShotPrewarmPool;
  public readonly pod_gateway: PodPerSessionGateway;
  public readonly session_store: LocalFirstMirroredSessionStore;
  public readonly sandbox_broker: SandboxComputeBroker;

  public readonly identity: EnterpriseIdentityAndScimManager;
  public readonly opa: FiveTierOpaPolicyEngine;
  public readonly hitl: ServerAuthoritativeHitlEngine;

  public readonly finops: TeamFinOpsLedger;
  public readonly rate_limiter: AtomicBoundedRateLimiter;
  public readonly drf: DrfFairScheduler;
  public readonly wfq_scheduler: WeightedFairQueueScheduler;
  public readonly mig_allocator: GpuMigSliceAllocator;
  public readonly tenant_namespaces: TenantNamespaceResolver;
  public readonly multi_lora: MultiLoraTenantRegistry;
  public readonly hard_locks_enforcer: ManagedHardLockEnforcer;
  public readonly fixed_release_quotas: FixedReleaseQuotaController;
  public readonly workspace_admin: WorkspaceAndKeyGovernanceManager;
  public readonly pii_gateway: DualEndPiiGateway;
  public readonly classification_router: DataClassificationRouter;
  public readonly sm4_cipher: PluggableSm4Adapter;
  public readonly domestic_compliance: DomesticComplianceGate;
  public readonly overseas_validator: OverseasTopologyValidator;
  public readonly xinchuang_guard: XinchuangModelArtifactGuard;
  public readonly router: UnifiedModelRouter;
  public readonly kms_vault: KmsProviderKeyVault;
  public readonly model_gateway: EnterpriseModelGateway;
  public readonly telemetry: HubTelemetryCollector;
  public readonly otel_pipeline: ZdrSafeOtelPipeline;
  public readonly slo_monitor: GatewaySloMonitor;
  public readonly feedback_store: TraceFeedbackStore;
  public readonly finops_reconciler: FinOpsReconciler;
  public readonly post_hoc_auditor: PostHocSecurityAuditor;
  public readonly audit: DualTrackAuditTrail;
  public readonly kill_switch: HubKillSwitchController;
  public readonly effect_ledger: CrashSafeToolEffectLedger;
  public readonly release_registry: ReleaseBundleRegistry;
  public readonly skill_scanner: OwaspSkillStaticScanner;
  public readonly smoke_runner: DeclarativeSmokeTestRunner;
  public readonly shadow_mirror: ShadowTrafficMirror;
  public readonly canary_controller: StickyCanaryController;
  public readonly incident_runbook: IncidentRunbookOrchestrator;
  public readonly mcp_gateway: EnterpriseMcpKnowledgeGateway;
  public readonly mcp_security_hub: EnterpriseMcpToolSecurityHub;
  public readonly vault_manager: VaultLifecycleManager;
  public readonly tool_rag: SemanticToolRagRetriever;
  public readonly enterprise_mcp_proxy: EnterpriseMcpGatewayProxy;

  public readonly sync_external_proxy: boolean;
  public readonly pending_proxy_revocations: string[] = [];
  public readonly proxy_sync_errors: Array<{ op: string; binding_id: string; error: string }> = [];

  private readonly _sessions = new Map<string, HostedSessionRecord>();
  private readonly _streamSubscribers = new Map<string, Set<(frame: HarnessEventFrame) => void>>();
  private readonly _encrypted_org_secrets = new Map<string, string>();
  private readonly _proxy_control_token: string;
  private readonly _proxy_fetch: typeof fetch;
  private readonly _pending_proxy_cleanups = new Set<Promise<boolean>>();

  public constructor(settings?: HubSettings | null, options: MeowHubRuntimeOptions = {}) {
    this.settings = settings ?? new HubSettings();
    if (options.state_store) {
      this.state_store = options.state_store;
    } else if (this.settings.database_url && this.settings.database_url.trim().length > 0) {
      const dbUrl = this.settings.database_url.trim();
      const sqliteFromUrl = resolveSqlitePathFromDatabaseUrl(dbUrl);
      if (sqliteFromUrl !== null) {
        assertSingleWorkerForSqlite({ databaseUrl: null, sqlitePath: sqliteFromUrl });
        this.state_store = new SqliteHubStore(sqliteFromUrl);
      } else if (isPostgresDatabaseUrl(dbUrl)) {
        throw new Error(
          "POSTGRES_DATABASE_URL_REQUIRES_EXPLICIT_STATE_STORE: MeowHubRuntime refuses to silently " +
            "downgrade MEOWHUB_DATABASE_URL/DATABASE_URL to InMemoryHubStore; pass options.state_store or use sqlite://",
        );
      } else {
        throw new Error(`UNSUPPORTED_DATABASE_URL_SCHEME:${dbUrl.split(":")[0] ?? "unknown"}`);
      }
    } else if (this.settings.sqlite_path) {
      assertSingleWorkerForSqlite({ databaseUrl: null, sqlitePath: this.settings.sqlite_path });
      this.state_store = new SqliteHubStore(this.settings.sqlite_path);
    } else {
      this.state_store = new InMemoryHubStore();
    }
    this.shutdown = new GracefulShutdownCoordinator({
      defaultTimeoutSeconds: this.settings.graceful_shutdown_timeout_s,
    });
    this.vault_cipher = new Aes256GcmVaultCipher(
      Buffer.from(this.settings.vault_master_key_hex, "hex"),
    );

    const isProd = this.settings.is_non_dev;
    this.key_registry = options.key_registry ?? buildPinnedKeyRegistry(this.settings);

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

    const journal = this.settings.runtime_state_dir
      ? new PendingStartJournal(
          path.join(this.settings.runtime_state_dir, "pending_sandboxes.json"),
        )
      : null;
    this.reaper = new OrphanSandboxReaper({ journal });
    this.recovered_orphans = this.reaper.recoverOrphans();
    this.k8s_pool = new K8sOneShotPrewarmPool(this.settings.standby_pool_size);
    this.pod_gateway = new PodPerSessionGateway({
      standby_pool_size: this.settings.standby_pool_size,
      pool: this.k8s_pool,
    });
    this.session_store = new LocalFirstMirroredSessionStore({
      local_root: this.settings.session_store_local_dir,
    });
    this.sandbox_broker = new SandboxComputeBroker({
      webhook_signing_secret: this.settings.webhook_signing_secret,
      journal,
    });

    this.identity = new EnterpriseIdentityAndScimManager({ state_store: this.state_store });
    this.opa = new FiveTierOpaPolicyEngine();
    this.hitl = new ServerAuthoritativeHitlEngine({
      hmac_secret: this.settings.hitl_hmac_secret,
      key_registry: this.key_registry,
      state_store: this.state_store,
    });

    const creditRateNum = BigInt(Math.max(1, Math.round(this.settings.compute_credit_usd_rate * 10_000)));
    this.finops = new TeamFinOpsLedger(undefined, {
      credits_converter: new ComputeCreditsConverter(Rational.of(creditRateNum, 10_000n)),
    });
    this.rate_limiter = new AtomicBoundedRateLimiter({ maxRequestsPerMinute: 120 });
    this.drf = new DrfFairScheduler({
      totalVcpus: 64.0,
      totalRamGb: 256.0,
      maxDominantSharePerTenant: 0.5,
    });
    this.wfq_scheduler = new WeightedFairQueueScheduler();
    this.mig_allocator = new GpuMigSliceAllocator();
    this.tenant_namespaces = new TenantNamespaceResolver();
    this.multi_lora = new MultiLoraTenantRegistry();
    this.hard_locks_enforcer = new ManagedHardLockEnforcer(this.settings.managed_locks);
    this.fixed_release_quotas = new FixedReleaseQuotaController();
    this.workspace_admin = new WorkspaceAndKeyGovernanceManager({
      default_allowed_geos: [...this.settings.allowed_inference_geos, this.settings.inference_geo],
    });
    this.pii_gateway = new DualEndPiiGateway();
    this.classification_router = new DataClassificationRouter();
    this.sm4_cipher = new PluggableSm4Adapter({ require_certified_backend: false });
    this.domestic_compliance = new DomesticComplianceGate({
      algorithm_filing_id: this.settings.china_algorithm_filing_id,
      llm_filing_id: this.settings.china_llm_filing_id,
      watermark_secret: this.settings.hmac_signing_secret,
    });
    this.overseas_validator = new OverseasTopologyValidator();
    this.xinchuang_guard = new XinchuangModelArtifactGuard();
    this.router = new UnifiedModelRouter({
      zdrEnforced: this.settings.zero_data_retention,
      inferenceGeo: this.settings.inference_geo,
    });
    this.kms_vault = new KmsProviderKeyVault(this.vault_cipher);
    this.model_gateway = new EnterpriseModelGateway({ kms_vault: this.kms_vault });
    this.telemetry = new HubTelemetryCollector(this.settings.telemetry_privacy_mode);
    this.otel_pipeline = new ZdrSafeOtelPipeline({
      zdr_enforced: this.settings.zero_data_retention,
      otlp_endpoint: this.settings.otlp_endpoint,
      zdr_allowed_internal_hosts: this.settings.zdr_allowed_internal_otlp_hosts,
      base_sample_rate: this.settings.otel_tail_sample_rate,
    });
    this.slo_monitor = new GatewaySloMonitor();
    this.feedback_store = new TraceFeedbackStore();
    this.finops_reconciler = new FinOpsReconciler(this.finops.pricing);
    const stage2MaxCents = BigInt(
      Math.max(1, Math.round(this.settings.post_hoc_stage2_max_cost_per_20_sessions_usd * 1000)),
    );
    this.post_hoc_auditor = new PostHocSecurityAuditor({
      max_cost_per_20_sessions_usd: Rational.of(stage2MaxCents, 1000n),
    });
    this.audit = new DualTrackAuditTrail();
    this.kill_switch = new HubKillSwitchController();
    this.effect_ledger = new CrashSafeToolEffectLedger();
    this.release_registry = new ReleaseBundleRegistry();
    this.skill_scanner = new OwaspSkillStaticScanner();
    this.smoke_runner = new DeclarativeSmokeTestRunner();
    this.shadow_mirror = new ShadowTrafficMirror();
    this.canary_controller = new StickyCanaryController({
      stable_version: `${this.settings.service_name}@${VERSION}`,
      canary_version: `${this.settings.service_name}@${VERSION}`,
    });
    this.incident_runbook = new IncidentRunbookOrchestrator({
      kill_switch: this.kill_switch,
      release_registry: this.release_registry,
      effect_ledger: this.effect_ledger,
      audit_trail: this.audit,
    });
    this.mcp_gateway = new EnterpriseMcpKnowledgeGateway(this.settings);
    this.mcp_security_hub = new EnterpriseMcpToolSecurityHub({
      host_policy: new McpHostPolicy({ defaultAction: "confirm" }),
    });
    this.vault_manager = new VaultLifecycleManager(this.vault_cipher, {
      on_revoke_proxy_binding: (bid) => {
        this.broker.revokeBinding(bid);
        if (this.sync_external_proxy) {
          void this.scheduleExternalProxyRevocation([bid], null);
        }
      },
    });
    this.tool_rag = new SemanticToolRagRetriever({ rag_threshold: 30 });
    this.enterprise_mcp_proxy = new EnterpriseMcpGatewayProxy({
      security_hub: this.mcp_security_hub,
      vault_manager: this.vault_manager,
      dlp_redactor: this.dlp,
      audit_trail: this.audit,
    });

    this.shutdown.registerFlushCallback(() => {
      this.flushCheckpoints();
    });

    if (this.settings.should_seed_dev_principals) {
      this.seedDefaultOrg();
    }
    this.registerCurrentReleaseBundle({
      version_tag: `${this.settings.service_name}@${VERSION}`,
    });
  }

  /** Encrypt and store an org-scoped upstream secret using AES-256-GCM bound to `org:<orgId>` AAD. */
  public storeEncryptedOrgSecret(orgId: string, secretName: string, plaintext: string): string {
    const sealed = this.vault_cipher.encrypt(plaintext, { aad: `org:${orgId}` });
    this._encrypted_org_secrets.set(`${orgId}:${secretName}`, sealed);
    return sealed;
  }

  /** Decrypt an org-scoped secret from the AES-256-GCM vault (or seal env value on first read). */
  public resolveOrgSecret(
    orgId: string,
    secretName: string,
    options: { envVar?: string; devPlaceholder: string },
  ): string {
    const key = `${orgId}:${secretName}`;
    const existing = this._encrypted_org_secrets.get(key);
    if (existing !== undefined) {
      return this.vault_cipher.decrypt(existing, { aad: `org:${orgId}` });
    }
    const envRaw = options.envVar ? process.env[options.envVar] : undefined;
    if (envRaw && envRaw.trim()) {
      const sealed = this.storeEncryptedOrgSecret(orgId, secretName, envRaw.trim());
      return this.vault_cipher.decrypt(sealed, { aad: `org:${orgId}` });
    }
    return options.devPlaceholder;
  }

  private persistSession(rec: HostedSessionRecord): void {
    const summary = this.summarizeSession(rec.session_id);
    this.state_store.saveSessionSnapshot(
      rec.session_id,
      rec.attribution.org_id,
      summary as unknown as Record<string, unknown>,
    );
  }

  private persistAudit(track: string, orgId: string, record: AuditRecord): void {
    const recTrack = String(record.track || track);
    this.state_store.appendAuditRecord({
      record_id: `${recTrack}:${record.seq}:${record.record_hash.slice(0, 12)}`,
      track,
      org_id: orgId,
      seq: record.seq,
      prev_hash: record.prev_hash,
      record_hash: record.record_hash,
      payload: {
        principal_id: record.principal_id,
        action: record.action,
        outcome: record.outcome,
        detail: record.detail,
        timestamp: record.timestamp,
      },
    });
  }

  /** Dynamically compute immutable `ReleaseBundle` from real AGENTS.md, registered tools, adapters, locks, hooks & policy. */
  public buildReleaseBundle(options: { agents_md_text?: string } = {}): ReleaseBundle {
    const agentsMdText = options.agents_md_text ?? "";
    const adapterManifest: Record<string, Record<string, unknown>> = {};
    for (const kind of Object.values(HarnessKind).sort()) {
      const adapter = ADAPTER_REGISTRY[kind];
      adapterManifest[kind] = {
        spec_version: adapter.specification_version,
        topology: adapter.boundary_spec.execution_topology,
        thread_safe: adapter.boundary_spec.is_thread_safe,
        preview_status: adapter.boundary_spec.preview_status,
      };
    }
    const registeredTools = this.mcp_security_hub
      .listTools()
      .map((t) => ({ name: t.namespaced_name, server_id: t.server_id, schema: t.input_schema }))
      .sort((a, b) => a.name.localeCompare(b.name));
    const policyDoc = {
      profile: this.settings.profile,
      environment: this.settings.environment,
      kill_switch: this.kill_switch.state.level,
      zdr: this.settings.zero_data_retention,
      geo: this.settings.inference_geo,
      forbid_personal_oauth_commercial_wrap: this.settings.forbid_personal_oauth_commercial_wrap,
      managed_locks: this.settings.managed_locks,
    };
    const hooksDoc = {
      ed25519_bridge_auth: true,
      opa_enabled: true,
      fides_enabled: true,
      effect_ledger_enabled: true,
    };
    const skillsDoc = {
      agents_md_sha256: crypto.createHash("sha256").update(agentsMdText, "utf8").digest("hex"),
      registered_tools: registeredTools,
      managed_locks: this.settings.managed_locks,
    };
    return createReleaseBundle({
      service: this.settings.service_name,
      codeVersion: VERSION,
      modelSnapshots: {
        "claude-code": "claude-sonnet-4-6",
        codex: "gpt-5.5",
        "gemini-cli": "gemini-2.5-pro",
      },
      promptSha256: sha256JcsHex({ adapters: adapterManifest, agents_md: agentsMdText }),
      skillsSha256: sha256JcsHex(skillsDoc),
      hooksSha256: sha256JcsHex(hooksDoc),
      policySha256: sha256JcsHex(policyDoc),
    });
  }

  public registerCurrentReleaseBundle(input: {
    version_tag: string;
    agents_md_text?: string;
    created_by?: string;
    activate?: boolean;
  }): ReleaseBundle {
    const agentsMd = input.agents_md_text ?? "";
    const bundle = this.buildReleaseBundle({ agents_md_text: agentsMd });
    const agentsSha = crypto.createHash("sha256").update(agentsMd, "utf8").digest("hex");
    const toolsSha = sha256JcsHex(
      this.mcp_security_hub
        .listTools()
        .map((t) => t.namespaced_name)
        .sort(),
    );
    this.release_registry.registerBundle({
      version_tag: input.version_tag,
      bundle,
      agents_md_sha256: agentsSha,
      tool_schemas_sha256: toolsSha,
      created_by: input.created_by ?? "system",
      activate: input.activate ?? true,
    });
    return bundle;
  }

  /** Flush all active session snapshots & event frame checkpoints into the durable state store. */
  public flushCheckpoints(): void {
    for (const rec of this._sessions.values()) {
      this.persistSession(rec);
      for (const frame of rec.handle.history) {
        this.state_store.appendEventFrame(
          rec.session_id,
          rec.attribution.org_id,
          frame.seq,
          frame as unknown as Record<string, unknown>,
        );
      }
    }
    this.state_store.flush();
  }

  private seedDefaultOrg(): void {
    const platBudget = createTeamBudgetPolicy({
      org_id: "org-default",
      team_id: "platform-team",
      monthly_hard_cap_usd: Rational.of(500, 1),
    });
    this.finops.setTeamBudget(platBudget);
    this.state_store.saveBudgetPolicy({
      org_id: platBudget.org_id,
      team_id: platBudget.team_id,
      cap_num: platBudget.monthly_hard_cap_usd.numerator.toString(),
      cap_den: platBudget.monthly_hard_cap_usd.denominator.toString(),
      warn_num: platBudget.soft_warn_ratio.numerator.toString(),
      warn_den: platBudget.soft_warn_ratio.denominator.toString(),
      downgrade_model_id: platBudget.downgrade_model_id,
    });

    const opsBudget = createTeamBudgetPolicy({
      org_id: "org-default",
      team_id: "cloud-ops-team",
      monthly_hard_cap_usd: Rational.of(300, 1),
    });
    this.finops.setTeamBudget(opsBudget);
    this.state_store.saveBudgetPolicy({
      org_id: opsBudget.org_id,
      team_id: opsBudget.team_id,
      cap_num: opsBudget.monthly_hard_cap_usd.numerator.toString(),
      cap_den: opsBudget.monthly_hard_cap_usd.denominator.toString(),
      warn_num: opsBudget.soft_warn_ratio.numerator.toString(),
      warn_den: opsBudget.soft_warn_ratio.denominator.toString(),
      downgrade_model_id: opsBudget.downgrade_model_id,
    });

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
        body: JSON.stringify({
          token: input.tunnel_token,
          allowed_binding_ids: pushedBindingIds,
        }),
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
  ): Promise<boolean> {
    const baseUrl = this.egressProxyBaseUrl();
    const headers: Record<string, string> = {
      authorization: `Bearer ${this._proxy_control_token}`,
    };
    let allOk = true;
    for (const bid of bindingIds) {
      try {
        const resp = await this._proxy_fetch(
          `${baseUrl}/proxy/bindings/${encodeURIComponent(bid)}`,
          { method: "DELETE", headers },
        );
        if (!resp.ok) {
          allOk = false;
          this.pending_proxy_revocations.push(bid);
          this.proxy_sync_errors.push({
            op: "revoke_binding",
            binding_id: bid,
            error: `HTTP_${resp.status}`,
          });
        }
      } catch (err) {
        allOk = false;
        this.pending_proxy_revocations.push(bid);
        this.proxy_sync_errors.push({
          op: "revoke_binding",
          binding_id: bid,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }
    if (tunnelToken) {
      try {
        const resp = await this._proxy_fetch(`${baseUrl}/proxy/tunnels/revoke`, {
          method: "POST",
          headers: { ...headers, "content-type": "application/json" },
          body: JSON.stringify({ token: tunnelToken }),
        });
        if (!resp.ok) {
          allOk = false;
          this.pending_proxy_revocations.push(`tunnel:${tunnelToken.slice(0, 10)}`);
          this.proxy_sync_errors.push({
            op: "revoke_tunnel",
            binding_id: `tunnel:${tunnelToken.slice(0, 10)}`,
            error: `HTTP_${resp.status}`,
          });
        }
      } catch (err) {
        allOk = false;
        this.pending_proxy_revocations.push(`tunnel:${tunnelToken.slice(0, 10)}`);
        this.proxy_sync_errors.push({
          op: "revoke_tunnel",
          binding_id: `tunnel:${tunnelToken.slice(0, 10)}`,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }
    return allOk;
  }

  private scheduleExternalProxyRevocation(
    bindingIds: readonly string[],
    tunnelToken: string | null,
  ): Promise<boolean> {
    const p = this.revokeSessionFromExternalProxy(bindingIds, tunnelToken).finally(() => {
      this._pending_proxy_cleanups.delete(p);
    });
    this._pending_proxy_cleanups.add(p);
    return p;
  }

  public async flushPendingProxyRevocations(): Promise<boolean> {
    const results = await Promise.allSettled([...this._pending_proxy_cleanups]);
    return results.every((r) => r.status === "fulfilled" && r.value === true);
  }

  public async createHostedSession(
    options: {
      principal_id?: string;
      org_id?: string;
      team_id?: string;
      project_id?: string;
      app_id?: string;
      workspace_id?: string;
      harness_kind?: HarnessKind;
      permission_tier?: UnifiedPermissionTier;
      model_id?: string;
      sandbox_backend?: SandboxBackendKind;
      trusted_rules_prompt?: string;
      conversation_id?: string | null;
      hot_switch_from_harness?: HarnessKind | null;
    } = {},
  ): Promise<HostedSessionRecord> {
    if (this.shutdown.isDraining) {
      throw new ServiceDrainingError(`SERVICE_DRAINING:${this.shutdown.drainReason}`);
    }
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
    const appId = options.app_id ?? "default-app";
    const workspaceId = options.workspace_id ?? "ws-default";
    const harnessKind = options.harness_kind ?? HarnessKind.CLAUDE_CODE;
    const permissionTier = options.permission_tier ?? UnifiedPermissionTier.STRICT_ASK;
    const modelId = options.model_id ?? "";
    const sandboxBackend =
      options.sandbox_backend ??
      (this.settings.is_non_dev
        ? SandboxBackendKind.K8S_POD_POOL
        : SandboxBackendKind.LOCAL_ISOLATED);
    const trustedRulesPrompt = options.trusted_rules_prompt ?? "";

    assertProductionSandboxIsolation(sandboxBackend, {
      is_non_dev: this.settings.is_non_dev,
      require_strong_sandbox_in_prod: this.settings.require_strong_sandbox_in_prod,
    });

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

    if (this.workspace_admin.getWorkspace(workspaceId)) {
      try {
        this.workspace_admin.enforceInferenceGeoForTurn(workspaceId, this.settings.inference_geo);
      } catch (err) {
        this.drf.releaseSandbox(tenantKey, { vcpus: 2.0, ramGb: 4.0 });
        throw err;
      }
    }

    const baseAdapter = ADAPTER_REGISTRY[harnessKind];
    let boundaryFlags: Record<string, unknown>;
    try {
      boundaryFlags = enforceHarnessBoundaryConstraints(baseAdapter.boundary_spec, {
        conversationId: options.conversation_id ?? null,
        customModelByom: Boolean(modelId.trim()),
        hotSwitchFromHarness: options.hot_switch_from_harness ?? null,
        targetHarness: harnessKind,
      });
    } catch (err) {
      this.drf.releaseSandbox(tenantKey, { vcpus: 2.0, ramGb: 4.0 });
      throw err;
    }
    const adapter = baseAdapter.resolveRequestAdapter();

    const sid = `mhs_${crypto.randomBytes(6).toString("hex")}`;
    const tunnelToken = `mht_${crypto.randomBytes(24).toString("hex")}`;
    const bridgeKp = createBridgeAuthKeypair(sid);
    const createdBindingIds: string[] = [];
    const registeredSecrets: string[] = [];
    let externalProxySynced = false;
    let k8sPodUid: string | null = null;

    let bGh;
    let bLlm;
    let sbx: NetworkSandboxSession;
    let sbxEnv: Record<string, string>;
    try {
      const ghSecret = this.resolveOrgSecret(orgId, "github_api_token", {
        envVar: "MEOWHUB_UPSTREAM_GITHUB_TOKEN",
        devPlaceholder: `meowhub-dev-scoped-gh-${sid}`,
      });
      const llmSecret = this.resolveOrgSecret(orgId, "anthropic_api_key", {
        envVar: "MEOWHUB_UPSTREAM_LLM_KEY",
        devPlaceholder: `meowhub-dev-upstream-llm-${sid}`,
      });

      bGh = this.broker.registerBinding({
        binding_id: `gh_${sid}`,
        real_secret: ghSecret,
        allowed_host: "api.github.com",
        allowed_path_prefix: `/repos/${orgId}/`,
      });
      createdBindingIds.push(bGh.binding_id);

      bLlm = this.broker.registerBinding({
        binding_id: `llm_${sid}`,
        real_secret: llmSecret,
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

      if (
        this.settings.is_non_dev &&
        this.settings.require_strong_sandbox_in_prod &&
        this.sync_external_proxy
      ) {
        throw new SandboxSecurityError(
          `STRONG_SANDBOX_EXECUTOR_NOT_PROVISIONED:backend=${sandboxBackend}:silent_downgrade_to_local_isolated_forbidden_in_production`,
        );
      }

      if (sandboxBackend === SandboxBackendKind.K8S_POD_POOL) {
        const podRoute = this.pod_gateway.allocatePodForSession({
          session_id: sid,
          tenant_id: orgId,
        });
        k8sPodUid = podRoute.pod_uid;
      }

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
      if (k8sPodUid !== null) {
        this.pod_gateway.destroySessionPod(sid);
      }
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
      Object.assign(handle.extra_meta, boundaryFlags);
      if (options.conversation_id) {
        handle.extra_meta["conversation_id"] = options.conversation_id;
      }
    } catch (err) {
      this.reaper.killForSession(sid);
      if (k8sPodUid !== null) {
        this.pod_gateway.destroySessionPod(sid);
      }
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
      workspace_id: workspaceId,
      cost_center: teamId === "platform-team" ? "CC-RD-PLAT" : "CC-RD-OPS",
      team_id: teamId,
      app_id: appId,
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
    const auditRec = this.audit.appendAccessDecision({
      orgId,
      principalId,
      action: "sessions:create",
      outcome: "allow",
      detail: `session=${sid} harness=${harnessKind} sandbox=${sbx.sandbox_id} effective_backend=${sbx.backend_kind} requested_backend=${sandboxBackend}`,
    });
    this.persistAudit("access_decision", orgId, auditRec);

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
      k8s_pod_uid: k8sPodUid,
      boundary_runtime_flags: boundaryFlags,
    };
    this._sessions.set(sid, rec);
    this.persistSession(rec);
    for (const frame of handle.history) {
      this.state_store.appendEventFrame(
        sid,
        orgId,
        frame.seq,
        frame as unknown as Record<string, unknown>,
      );
    }
    return rec;
  }

  private emitHitlApprovalTicket(input: {
    rec: HostedSessionRecord;
    tool_call_id: string;
    tool_name: string;
    args: Record<string, unknown>;
  }): Record<string, unknown> {
    const ticket = this.hitl.createTicket({
      session_id: input.rec.session_id,
      org_id: input.rec.attribution.org_id,
      tool_call_id: input.tool_call_id,
      tool_name: input.tool_name,
      args: input.args,
    });
    input.rec.status = "awaiting_approval";
    // Security invariant: NEVER emit hmac_signature in SSE/history frames or prompt response!
    // Authorized approver clients (MeowConsole) compute the HMAC independently using MEOWHUB_HITL_HMAC_SECRET.
    let payload: Record<string, unknown> = {
      ticket_id: ticket.ticket_id,
      session_id: ticket.session_id,
      tool_call_id: ticket.tool_call_id,
      tool_name: ticket.tool_name,
      input_digest: ticket.input_digest,
      plan_hash: ticket.plan_hash,
      action_digest: ticket.action_digest,
      args: ticket.args,
    };
    if (this.settings.enable_reviewer_anonymization) {
      payload = anonymizeApprovalTicketForReviewer(payload, { gateway: this.pii_gateway });
    }
    const aprFrame = input.rec.handle.emit("tool_approval_request", payload);
    this.publishFrame(input.rec.session_id, input.rec.attribution.org_id, aprFrame);
    return payload;
  }

  /** Subscribe to live HarnessEventFrame emissions for long-lived SSE follow streams. */
  public subscribeSessionStream(
    sessionId: string,
    listener: (frame: HarnessEventFrame) => void,
  ): () => void {
    let set = this._streamSubscribers.get(sessionId);
    if (!set) {
      set = new Set();
      this._streamSubscribers.set(sessionId, set);
    }
    set.add(listener);
    return () => {
      set?.delete(listener);
      if (set && set.size === 0) {
        this._streamSubscribers.delete(sessionId);
      }
    };
  }

  public publishFrame(sessionId: string, orgId: string, frame: HarnessEventFrame): void {
    this.state_store.appendEventFrame(
      sessionId,
      orgId,
      frame.seq,
      frame as unknown as Record<string, unknown>,
    );
    const subs = this._streamSubscribers.get(sessionId);
    if (subs) {
      for (const listener of [...subs]) {
        try {
          listener(frame);
        } catch {
          // ignore subscriber callback error
        }
      }
    }
  }

  public async promptSession(
    sessionId: string,
    input: { prompt: string; trigger_prod_release_approval?: boolean },
  ): Promise<Record<string, unknown>> {
    if (this.shutdown.isDraining) {
      throw new ServiceDrainingError(`SERVICE_DRAINING:${this.shutdown.drainReason}`);
    }
    const cleanPrompt = stripInvisibleUnicode(input.prompt);
    const rec = this.requireSession(sessionId);
    if (
      rec.status === "killed" ||
      rec.status === "closed" ||
      rec.status === "suspended" ||
      rec.status === "awaiting_approval"
    ) {
      throw new Error(`SESSION_NOT_ACTIVE:${rec.status}`);
    }
    if (!this.kill_switch.state.allowAnyExecution()) {
      throw new Error("KILL_SWITCH_GLOBAL_ACTIVE");
    }

    const principalRec = this.identity.getPrincipal(rec.principal_id);
    if (!principalRec) {
      throw new AuthzDeniedError(`UNKNOWN_PRINCIPAL:${rec.principal_id}`);
    }
    if (principalRec.disabled) {
      throw new AuthzDeniedError(`PRINCIPAL_DISABLED_TOMBSTONE:${rec.principal_id}`);
    }
    this.identity.authorizeAction(principalRec, {
      route_key: "sessions:prompt",
      target_org_id: rec.attribution.org_id,
      requested_harness: rec.harness_kind,
    });

    const rl = this.rate_limiter.checkAndConsume(`${rec.attribution.org_id}:${rec.principal_id}`);
    if (!rl.allowed) {
      throw new Error(`RATE_LIMITED:${rl.reason}`);
    }

    // Stage 5 Per-Turn Inference Geo Lock Check (tightening workspace geo immediately blocks active sessions!)
    if (this.workspace_admin.getWorkspace(rec.attribution.workspace_id)) {
      this.workspace_admin.enforceInferenceGeoForTurn(
        rec.attribution.workspace_id,
        this.settings.inference_geo,
      );
    }

    const effectivePrompt = this.settings.enable_dual_end_pii_redaction
      ? this.pii_gateway.redactIngress(cleanPrompt).redacted_text
      : cleanPrompt;

    const tenantCtx: VerifiedTenantContext = {
      org_id: rec.attribution.org_id,
      workspace_id: rec.attribution.workspace_id,
      app_id: rec.attribution.app_id,
      user_id: rec.principal_id,
      scopes: [...principalRec.capabilities],
    };

    return await runWithVerifiedTenantContext(tenantCtx, async () =>
      await this.shutdown.trackTurn(async () => {
        const [reservation, softWarn, downgradeModel] = this.finops.reserveLlmBudget({
          attribution: rec.attribution,
          estimatedInputTokens: Math.max(400, effectivePrompt.length * 2),
          maxOutputTokens: 1000,
        });
        const effectiveModel =
          this.kill_switch.state.forced_fallback_model ??
          (softWarn && downgradeModel ? downgradeModel : rec.attribution.model_id);

      let routed;
      let kbHits;
      let frames: HarnessEventFrame[];
      let pendingTicketDict: Record<string, unknown> | null = null;
      try {
        routed = this.router.prepareRequest({
          orgId: rec.attribution.org_id,
          targetProvider: effectiveModel.includes("claude") ? "anthropic" : "openai",
          modelId: effectiveModel,
          systemPrefix: "MeowHub-Enterprise-System-Prefix",
          frozenTools: ["read", "write", "edit", "bash", "grep", "glob"],
        });

        kbHits = this.mcp_gateway.stripRevokedHistoricalEvidence(
          this.mcp_gateway.queryEnterpriseKnowledge({
            tenant_id: rec.attribution.org_id,
            question: effectivePrompt,
          }),
        );

        // Register KB evidence behind opaque FIDES handles so downstream external sinks enforce taint checks
        for (const hit of kbHits) {
          rec.fides.ingestToolOutput({
            payload: hit.text,
            label: createFidesLabel({
              integrity: IntegrityLabel.TRUSTED,
              confidentiality: ConfidentialityLabel.CONFIDENTIAL,
              source: hit.source,
            }),
            auto_hide_untrusted: true,
          });
        }

        const adapter = ADAPTER_REGISTRY[rec.harness_kind].resolveRequestAdapter();
        frames = await adapter.doPromptTurn(rec.handle, { prompt: effectivePrompt });

        const EXTERNAL_SINK_TOOLS = new Set([
          "web_fetch",
          "webfetch",
          "http_get",
          "http_post",
          "curl",
          "send_email",
          "webhook",
          "upload",
          "deploy_prod_release",
        ]);
        const turnId = `turn_${rec.handle.seq}`;
        for (const frame of frames) {
          if (frame.frame_type === "tool_call") {
            const tName = String(frame.payload["tool_name"] ?? "unknown");
            const rawArgs = frame.payload["args"];
            const tArgs: Record<string, unknown> =
              rawArgs !== null && typeof rawArgs === "object" && !Array.isArray(rawArgs)
                ? { ...(rawArgs as Record<string, unknown>) }
                : {};
            const tCallId = String(
              frame.payload["tool_call_id"] ?? `tc_${crypto.randomBytes(4).toString("hex")}`,
            );

            // Pre-tool governance BEFORE publishing or recording effect:
            // 1. Stage 7 Level-2 Per-Tool Capability Shedding check (keeps L0 read-only alive!)
            if (!this.kill_switch.state.isToolAllowed(tName)) {
              throw new AuthzDeniedError(`KILL_SWITCH_TOOL_SHED:${tName}`);
            }

            // 2. Stage 5 before_tool_callback identity spoofing & OBO scope guard
            beforeToolIdentityGuard(tArgs);

            // 3. OPA 5-tier policy evaluation (handle both "denied" AND "user_approval"!)
            const opaEval = this.opa.evaluateToolCall({
              responseTurnId: turnId,
              toolName: tName,
              args: tArgs,
            });
            if (opaEval.decision === "denied") {
              const denyRec = this.audit.appendAccessDecision({
                orgId: rec.attribution.org_id,
                principalId: rec.principal_id,
                action: `tool:${tName}`,
                outcome: "deny",
                detail: `OPA_DENIED:${opaEval.reason}`,
              });
              this.persistAudit("access_decision", rec.attribution.org_id, denyRec);
              throw new AuthzDeniedError(`OPA_TOOL_DENIED:${tName}:${opaEval.reason}`);
            }
            if (opaEval.decision === "user_approval") {
              if (pendingTicketDict === null) {
                pendingTicketDict = this.emitHitlApprovalTicket({
                  rec,
                  tool_call_id: tCallId,
                  tool_name: tName,
                  args: tArgs,
                });
              }
              continue;
            }

            // 4. FIDES sink check with real referenced var:// handles
            const argHandles =
              JSON.stringify(tArgs).match(/var:\/\/[a-zA-Z0-9_-]+/g) ?? [];
            const isExternalSink = EXTERNAL_SINK_TOOLS.has(tName.trim().toLowerCase());
            const fidesChk = rec.fides.checkSinkInvocation({
              sink_name: tName,
              referenced_handles: [...new Set(argHandles)],
              max_allowed_confidentiality: isExternalSink
                ? ConfidentialityLabel.PUBLIC
                : ConfidentialityLabel.INTERNAL,
              actor_present: true,
            });
            if (!fidesChk.allowed) {
              throw new AuthzDeniedError(`FIDES_TOOL_BLOCKED:${fidesChk.reason}`);
            }

            // 5. Wrap allowed tool frame publication in crash-safe effect ledger
            this.effect_ledger.recordStarted({
              tool_call_id: tCallId,
              session_id: sessionId,
              tool_name: tName,
              idempotency_key: `eff_${sessionId}_${tCallId}`,
            });
            try {
              this.publishFrame(sessionId, rec.attribution.org_id, frame);
              this.effect_ledger.recordCompleted(tCallId);
            } catch (err) {
              this.effect_ledger.recordFailed(tCallId);
              throw err;
            }
            continue;
          }

          this.publishFrame(sessionId, rec.attribution.org_id, frame);

          if (
            pendingTicketDict === null &&
            frame.frame_type === "durable" &&
            frame.payload["event"] === "interrupt"
          ) {
            const normInt = mapInterruptToHitlRequest(frame.payload, {
              fallbackCallId: `tc_${crypto.randomBytes(4).toString("hex")}`,
            });
            pendingTicketDict = this.emitHitlApprovalTicket({
              rec,
              tool_call_id: normInt.tool_call_id,
              tool_name: normInt.tool_name,
              args: normInt.args,
            });
          }
        }

        if (
          pendingTicketDict === null &&
          (input.trigger_prod_release_approval ||
            cleanPrompt.includes("发布") ||
            cleanPrompt.toLowerCase().includes("prod"))
        ) {
          const opaRes = this.opa.evaluateToolCall({
            responseTurnId: `turn_${rec.handle.seq}`,
            toolName: "deploy_prod_release",
            args: { release: "service-v1.0.0", target: "prod-cluster" },
          });
          if (opaRes.decision === "user_approval") {
            pendingTicketDict = this.emitHitlApprovalTicket({
              rec,
              tool_call_id: `tc_${crypto.randomBytes(4).toString("hex")}`,
              tool_name: "deploy_prod_release",
              args: { release: "service-v1.0.0", target: "prod-cluster" },
            });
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
      this.state_store.appendFinopsEntry({
        entry_id: `fin_${crypto.randomBytes(6).toString("hex")}`,
        org_id: rec.attribution.org_id,
        team_id: rec.attribution.team_id,
        harness_id: rec.harness_kind,
        category: "llm_usage",
        cost_num: actualLlm.numerator.toString(),
        cost_den: actualLlm.denominator.toString(),
        payload: { session_id: sessionId, model_used: effectiveModel },
      });
      this.state_store.appendFinopsEntry({
        entry_id: `fin_${crypto.randomBytes(6).toString("hex")}`,
        org_id: rec.attribution.org_id,
        team_id: rec.attribution.team_id,
        harness_id: rec.harness_kind,
        category: "sandbox_tco",
        cost_num: sbxTco.numerator.toString(),
        cost_den: sbxTco.denominator.toString(),
        payload: { session_id: sessionId },
      });
      this.persistSession(rec);
      const traceCtx = getCurrentTraceContext();
      const genaiSpan = this.telemetry.recordSpan({
        name: `invoke_agent ${rec.harness_kind}`,
        traceId: traceCtx?.trace_id ?? rec.trace_snapshot.trace_id,
        parentSpanId: traceCtx?.parent_span_id ?? null,
        kind: "SERVER",
        status: "UNSET",
        attributes: buildRootBusinessAttributes({
          tenant_id: rec.attribution.org_id,
          customer_tier: "enterprise",
          routed_model: effectiveModel,
          release_version: VERSION,
          extra: {
            "gen_ai.operation.name": "invoke_agent",
            "gen_ai.request.model": effectiveModel,
            "gen_ai.agent.name": rec.harness_kind,
            "gen_ai.usage.input_tokens": 320,
            "gen_ai.usage.output_tokens": 280,
            "gen_ai.usage.cache_read_input_tokens": 960,
            "gen_ai.response.finish_reason": "end_turn",
            "gen_ai.usage.cost_usd": actualLlm.toString(),
            "session.id": sessionId,
            "harness.kind": rec.harness_kind,
            prompt_cache_key: routed.prompt_cache_key,
            llm_usd_fraction: actualLlm.toString(),
            sandbox_tco_fraction: sbxTco.toString(),
          },
        }),
      });
      this.otel_pipeline.processSpan(genaiSpan, {
        cost_usd: actualLlm,
        negative_feedback: this.feedback_store.hasNegativeFeedback(genaiSpan.trace_id),
      });
      this.slo_monitor.recordTurnMetrics({
        ttft_ms: 120.0,
        tpot_ms: 18.0,
        prompt_cache_hit: true,
        agent_steps: Math.max(1, frames.length),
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
      }),
    );
  }

  public resolveHitlApproval(
    sessionId: string,
    input: {
      ticket_id: string;
      decision: string;
      hmac_signature: string;
      presented_args?: Record<string, unknown> | null;
      approver_principal_id?: string | null;
      allow_admin_override?: boolean;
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
    if (input.approver_principal_id && !input.allow_admin_override) {
      try {
        ThinControllerGuard.assertDistinctActorAndVerifier({
          actorId: rec.principal_id,
          verifierId: input.approver_principal_id,
        });
      } catch {
        return { ok: false, code: "SOD_SELF_APPROVAL_DENIED" };
      }
    }
    const [ok, code, ticket] = this.hitl.claimAndSettleApproval({
      ticket_id: input.ticket_id,
      decision: input.decision,
      hmac_signature: input.hmac_signature,
      expected_session_id: sessionId,
      presented_args: input.presented_args ?? null,
    });
    const auditRec = this.audit.appendPolicyMutation({
      orgId: rec.attribution.org_id,
      principalId: input.approver_principal_id ?? rec.principal_id,
      action: "sessions:approve",
      outcome: ok ? "allow" : "deny",
      detail: `session=${sessionId} ticket=${input.ticket_id} code=${code}`,
    });
    this.persistAudit("policy_mutation", rec.attribution.org_id, auditRec);
    if (!ok || !ticket) {
      return { ok: false, code };
    }
    rec.status = "active";
    const executed = ticket.status === ApprovalStatus.SETTLED;
    const responseText = executed
      ? `Approved and settled ${ticket.tool_name} (${ticket.ticket_id}).`
      : `Rejected ${ticket.tool_name} (${ticket.ticket_id}).`;
    const settledFrame = rec.handle.emit("durable", {
      event: "approval_settled",
      ticket_id: ticket.ticket_id,
      status: ticket.status,
      executed,
      response_text: responseText,
      human_receipt_hash: ticket.human_receipt?.receipt_hash ?? null,
      agent_receipt_hash: ticket.agent_receipt?.receipt_hash ?? null,
    });
    this.publishFrame(sessionId, rec.attribution.org_id, settledFrame);
    this.persistSession(rec);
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
          if (rec.k8s_pod_uid) {
            this.pod_gateway.destroySessionPod(rec.session_id);
          }
          for (const bid of rec.binding_ids) {
            this.broker.revokeBinding(bid);
          }
          this.dlp.unregisterSecrets(rec.registered_secrets);
          if (rec.external_proxy_synced) {
            void this.scheduleExternalProxyRevocation(rec.binding_ids, rec.tunnel_token);
          }
          rec.status = "killed";
          this.drf.releaseSandbox(`${rec.attribution.org_id}/${rec.attribution.team_id}`);
          this.persistSession(rec);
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
    const effectiveOrgId = String(res["org_id"] ?? principal?.org_id ?? "org-default");
    res["archived_user_vaults"] = this.vault_manager.safeArchiveUserVaults(principalId, {
      org_id: effectiveOrgId,
    });
    if (this.sync_external_proxy && revokedVaultBindings.length > 0) {
      void this.scheduleExternalProxyRevocation(revokedVaultBindings, null);
    }
    const scimAudit = this.audit.appendPolicyMutation({
      orgId: effectiveOrgId,
      principalId: "scim-idp",
      action: "scim:offboard_instant_kill",
      outcome: "executed",
      detail: JSON.stringify(res),
    });
    this.persistAudit("policy_mutation", effectiveOrgId, scimAudit);
    return res;
  }

  public async scimOffboardUserAsync(principalId: string): Promise<Record<string, unknown>> {
    const errStart = this.proxy_sync_errors.length;
    const res = this.scimOffboardUser(principalId);
    const syncedOk = await this.flushPendingProxyRevocations();
    const newErrors = this.proxy_sync_errors.slice(errStart);
    return {
      ...res,
      proxy_sync_ok: syncedOk && newErrors.length === 0,
      proxy_revocation_pending: newErrors.map((e) => e.binding_id),
    };
  }

  public suspendSession(sessionId: string): number {
    const rec = this.requireSession(sessionId);
    if (rec.status === "killed" || rec.status === "closed") {
      throw new Error(`SESSION_NOT_ACTIVE:${rec.status}`);
    }
    const cursor = rec.handle.doSuspendTurn();
    rec.status = "suspended";
    this.persistSession(rec);
    return cursor;
  }

  public closeSession(sessionId: string): SessionSummary {
    const rec = this.requireSession(sessionId);
    if (rec.status === "closed" || rec.status === "killed") {
      return this.summarizeSession(sessionId);
    }
    this.reaper.killForSession(sessionId);
    if (rec.k8s_pod_uid) {
      this.pod_gateway.destroySessionPod(sessionId);
    }
    for (const bid of rec.binding_ids) {
      this.broker.revokeBinding(bid);
    }
    this.dlp.unregisterSecrets(rec.registered_secrets);
    if (rec.external_proxy_synced) {
      void this.scheduleExternalProxyRevocation(rec.binding_ids, rec.tunnel_token);
    }
    this.drf.releaseSandbox(`${rec.attribution.org_id}/${rec.attribution.team_id}`);
    rec.status = "closed";
    const doneFrame = rec.handle.emit("durable", { event: "run_completed", reason: "closed" });
    this.publishFrame(sessionId, rec.attribution.org_id, doneFrame);
    this.persistSession(rec);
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
    this.state_store.flush();
    this.state_store.close();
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

  public readHistory(
    sessionId: string,
    options: { since_seq?: number; org_id?: string | null; limit?: number | null } = {},
  ): HarnessEventFrame[] {
    const rec = this._sessions.get(sessionId);
    if (rec) {
      if (options.org_id != null && rec.attribution.org_id !== options.org_id) {
        throw new AuthzDeniedError(`CROSS_ORG_ACCESS_DENIED:${options.org_id}!=${rec.attribution.org_id}`);
      }
      const frames = rec.handle.doReadHistory({ since_seq: options.since_seq ?? 0 });
      return options.limit != null ? frames.slice(0, options.limit) : frames;
    }

    // Cross-replica durable replay fallback from external state_store (SQLite WAL / PostgreSQL)
    const snap = this.state_store.getSessionSnapshot(sessionId, { orgId: options.org_id ?? null });
    if (!snap) {
      throw new HostedSessionNotFoundError(sessionId);
    }
    const rawFrames = this.state_store.listEventFrames(sessionId, {
      orgId: options.org_id ?? null,
      sinceSeq: options.since_seq ?? 0,
    });
    const frames = rawFrames as unknown as HarnessEventFrame[];
    return options.limit != null ? frames.slice(0, options.limit) : frames;
  }

  public formatSingleAguiFrame(
    ev: HarnessEventFrame,
    options: { wire_format?: "console" | "agui_v1" } = {},
  ): string {
    const wireFormat = options.wire_format ?? "console";
    if (wireFormat === "agui_v1") {
      let evType: string;
      switch (ev.frame_type) {
        case "sync":
          evType = "RUN_STARTED";
          break;
        case "delta":
          evType = "TEXT_MESSAGE_CONTENT";
          break;
        case "tool_call":
          evType = "TOOL_CALL_START";
          break;
        case "tool_approval_request":
          evType = "CUSTOM";
          break;
        case "file_change":
          evType = "STATE_DELTA";
          break;
        case "durable":
          evType = ev.payload["event"] === "run_completed" ? "RUN_FINISHED" : "STATE_DELTA";
          break;
        case "error":
          evType = "RUN_ERROR";
          break;
        default:
          evType = "STATE_DELTA";
      }
      const normalizedPayload: Record<string, unknown> =
        ev.frame_type === "delta"
          ? {
              ...ev.payload,
              text: String(ev.payload["text"] ?? ev.payload["content"] ?? ""),
              content: String(ev.payload["content"] ?? ev.payload["text"] ?? ""),
            }
          : ev.payload;
      const wire: Record<string, unknown> = {
        type: evType,
        timestamp: ev.timestamp,
        seq: ev.seq,
        runId: ev.session_id,
        threadId: ev.session_id,
        payload: normalizedPayload,
      };
      if (ev.frame_type === "delta") {
        const deltaStr = String(normalizedPayload["text"] ?? "");
        wire["delta"] = deltaStr;
        wire["text"] = deltaStr;
        wire["content"] = deltaStr;
      }
      return `id: ${ev.seq}\nevent: ${evType}\ndata: ${escapeSseData(JSON.stringify(wire))}\n\n`;
    }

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
    const normalizedPayload: Record<string, unknown> =
      ev.frame_type === "delta"
        ? {
            ...ev.payload,
            text: String(ev.payload["text"] ?? ev.payload["content"] ?? ""),
            content: String(ev.payload["content"] ?? ev.payload["text"] ?? ""),
          }
        : ev.payload;
    const wire = {
      seq: ev.seq,
      run_id: ev.session_id,
      event_type: evName,
      payload: normalizedPayload,
    };
    return `id: ${ev.seq}\nevent: ${evName}\ndata: ${escapeSseData(JSON.stringify(wire))}\n\n`;
  }

  /** Render durable HarnessEventFrames into escaped AG-UI SSE frames (supports cross-replica replay). */
  public formatAguiSse(
    sessionId: string,
    options: { after_seq?: number; org_id?: string | null; wire_format?: "console" | "agui_v1" } = {},
  ): string {
    return this.readHistory(sessionId, {
      since_seq: options.after_seq ?? 0,
      org_id: options.org_id ?? null,
    })
      .map((ev) => this.formatSingleAguiFrame(ev, { wire_format: options.wire_format ?? "console" }))
      .join("");
  }

  public requireSession(sessionId: string): HostedSessionRecord {
    const rec = this._sessions.get(sessionId);
    if (!rec) {
      throw new HostedSessionNotFoundError(sessionId);
    }
    return rec;
  }
}
