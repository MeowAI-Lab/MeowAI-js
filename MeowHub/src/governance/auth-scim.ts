/**
 * Deny-by-Default RBAC, Virtual Keys, Cascade Vault Revocation & SCIM 2.0 Instant Offboarding Kill.
 */

import crypto from "node:crypto";
import { intersectOnBehalfOfScopes, timingSafeEqualStr } from "@meowai/core";

import { type HarnessKind, type PrincipalRecord, utcNowIso } from "../models.js";
import type { HubStateStoreProtocol } from "../storage/protocol.js";

export class AuthzDeniedError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "AuthzDeniedError";
  }
}

export interface VirtualApiKey {
  readonly key_id: string;
  readonly token_hash: string;
  readonly principal_id: string;
  readonly org_id: string;
  readonly team_id: string;
  readonly vault_binding_ids: string[];
  revoked: boolean;
  readonly password_version_bound: number;
  readonly created_at: string;
}

/** Explicit Deny-by-Default route capability table (unmapped routes -> DENY!). */
export const ROUTE_CAPABILITY_TABLE: Readonly<Record<string, string>> = Object.freeze({
  "sessions:create": "harness.session.create",
  "sessions:read": "harness.session.read",
  "sessions:prompt": "harness.session.prompt",
  "sessions:approve": "harness.approval.resolve",
  "billing:read": "finops.billing.read",
  "admin:kill_switch": "ops.kill_switch.write",
  "admin:scim": "identity.scim.write",
  "admin:org": "org.admin.write",
  "eval:run": "eval.benchmark.run",
});

/**
 * Zero-trust identity, Virtual Keys, Deny-by-Default RBAC & SCIM 2.0 instant kill switch.
 */
export class EnterpriseIdentityAndScimManager {
  private readonly _state_store: HubStateStoreProtocol | null;
  private readonly _principals = new Map<string, PrincipalRecord>();
  private readonly _virtual_keys = new Map<string, VirtualApiKey>();
  private readonly _hash_to_key_id = new Map<string, string>();
  private readonly _offboarding_log: Array<Record<string, unknown>> = [];

  public constructor(options: { state_store?: HubStateStoreProtocol | null } = {}) {
    this._state_store = options.state_store ?? null;
  }

  public getPrincipal(principalId: string): PrincipalRecord | undefined {
    if (this._state_store) {
      const loaded = this._state_store.getPrincipal(principalId);
      if (loaded) {
        this._principals.set(principalId, loaded);
        return loaded;
      }
    }
    return this._principals.get(principalId);
  }

  /** Upsert principal while honoring atomic `disabled` tombstone (anti-JIT-resurrection!). */
  public upsertPrincipal(principal: PrincipalRecord): PrincipalRecord {
    const existing = this.getPrincipal(principal.principal_id);
    let next: PrincipalRecord =
      existing && existing.disabled
        ? { ...principal, disabled: true }
        : { ...principal };
    if (this._state_store) {
      next = this._state_store.upsertPrincipal(next);
    }
    this._principals.set(next.principal_id, next);
    return next;
  }

  public issueVirtualKey(input: {
    principal_id: string;
    vault_binding_ids?: readonly string[] | null;
  }): [string, VirtualApiKey] {
    const principal = this.getPrincipal(input.principal_id);
    if (!principal || principal.disabled) {
      throw new AuthzDeniedError(`PRINCIPAL_MISSING_OR_DISABLED:${input.principal_id}`);
    }
    const rawSecret = `mh_vk_${crypto.randomBytes(24).toString("base64url")}`;
    const tokenHash = crypto.createHash("sha256").update(rawSecret, "utf8").digest("hex");
    const keyId = `vk_${crypto.randomBytes(6).toString("hex")}`;
    const vk: VirtualApiKey = {
      key_id: keyId,
      token_hash: tokenHash,
      principal_id: principal.principal_id,
      org_id: principal.org_id,
      team_id: principal.team_id,
      vault_binding_ids: [...(input.vault_binding_ids ?? [])],
      revoked: false,
      password_version_bound: principal.password_version,
      created_at: utcNowIso(),
    };
    this._virtual_keys.set(keyId, vk);
    this._hash_to_key_id.set(tokenHash, keyId);
    return [rawSecret, vk];
  }

  public authenticateVirtualKey(rawToken: string): PrincipalRecord {
    const tokenHash = crypto.createHash("sha256").update(rawToken, "utf8").digest("hex");
    const keyId = this._hash_to_key_id.get(tokenHash);
    if (!keyId) {
      throw new AuthzDeniedError("INVALID_VIRTUAL_KEY");
    }
    const vk = this._virtual_keys.get(keyId)!;
    if (vk.revoked || !timingSafeEqualStr(vk.token_hash, tokenHash)) {
      throw new AuthzDeniedError("VIRTUAL_KEY_REVOKED");
    }
    const principal = this.getPrincipal(vk.principal_id);
    if (!principal || principal.disabled) {
      throw new AuthzDeniedError("PRINCIPAL_DISABLED_TOMBSTONE");
    }
    if (vk.password_version_bound !== principal.password_version) {
      throw new AuthzDeniedError("TOKEN_INVALIDATED_BY_PASSWORD_ROTATION");
    }
    return principal;
  }

  /** Deny-by-Default RBAC + strict Org boundary + Harness allowlist check. */
  public authorizeAction(
    principal: PrincipalRecord,
    input: {
      route_key: string;
      target_org_id: string;
      requested_harness?: HarnessKind | null;
      agent_scopes?: readonly string[] | null;
    },
  ): void {
    if (principal.disabled) {
      throw new AuthzDeniedError("PRINCIPAL_DISABLED");
    }
    if (principal.org_id !== input.target_org_id) {
      throw new AuthzDeniedError(
        `CROSS_ORG_ACCESS_DENIED:${principal.org_id}!=${input.target_org_id}`,
      );
    }
    const requiredCap = Object.hasOwn(ROUTE_CAPABILITY_TABLE, input.route_key)
      ? ROUTE_CAPABILITY_TABLE[input.route_key]
      : undefined;
    if (!requiredCap) {
      throw new AuthzDeniedError(`UNMAPPED_ROUTE_DEFAULT_DENY:${input.route_key}`);
    }
    const effectiveCaps = intersectOnBehalfOfScopes(
      principal.capabilities,
      input.agent_scopes ?? null,
    );
    if (!effectiveCaps.includes(requiredCap)) {
      throw new AuthzDeniedError(`MISSING_CAPABILITY:${requiredCap}`);
    }
    if (
      input.requested_harness != null &&
      !principal.allowed_harnesses.includes(input.requested_harness)
    ) {
      throw new AuthzDeniedError(`HARNESS_NOT_ALLOWED:${input.requested_harness}`);
    }
  }

  public rotatePasswordVersion(principalId: string): number {
    const p = this.getPrincipal(principalId);
    if (!p) {
      throw new Error(`Principal not found: ${principalId}`);
    }
    const updated: PrincipalRecord = {
      ...p,
      password_version: p.password_version + 1,
      updated_at: utcNowIso(),
    };
    const persisted = this._state_store ? this._state_store.upsertPrincipal(updated) : updated;
    this._principals.set(principalId, persisted);
    return persisted.password_version;
  }

  /** SCIM 2.0 Instant Offboarding Kill: tombstone + cascade to sponsored service accounts + revoke all keys/bindings + kill sandboxes. */
  public scimOffboardUserInstantKill(
    principalId: string,
    options: {
      on_revoke_vault_binding?: ((bindingId: string) => void) | null;
      on_kill_user_sandboxes?: ((principalId: string) => string[]) | null;
    } = {},
  ): Record<string, unknown> {
    const p = this.getPrincipal(principalId);
    if (!p) {
      throw new Error(`Principal not found: ${principalId}`);
    }

    const targets = new Set<string>([principalId]);
    const cascadedServiceAccounts: string[] = [];
    const queue: string[] = [principalId];
    while (queue.length > 0) {
      const sponsorId = queue.shift()!;
      for (const candidate of this._principals.values()) {
        if (
          candidate.kind === "service_account" &&
          candidate.human_sponsor === sponsorId &&
          !targets.has(candidate.principal_id)
        ) {
          targets.add(candidate.principal_id);
          cascadedServiceAccounts.push(candidate.principal_id);
          queue.push(candidate.principal_id);
        }
      }
    }

    const nowIso = utcNowIso();
    for (const pid of targets) {
      const targetPrincipal = this.getPrincipal(pid);
      if (targetPrincipal) {
        targetPrincipal.disabled = true;
        targetPrincipal.updated_at = nowIso;
        this._state_store?.setPrincipalDisabled(pid, true);
      }
    }

    const revokedKeys: string[] = [];
    const revokedBindings: string[] = [];
    for (const vk of this._virtual_keys.values()) {
      if (targets.has(vk.principal_id) && !vk.revoked) {
        vk.revoked = true;
        revokedKeys.push(vk.key_id);
        for (const bid of vk.vault_binding_ids) {
          options.on_revoke_vault_binding?.(bid);
          revokedBindings.push(bid);
        }
      }
    }

    const killedSandboxes: string[] = [];
    if (options.on_kill_user_sandboxes) {
      for (const pid of targets) {
        killedSandboxes.push(...options.on_kill_user_sandboxes(pid));
      }
    }
    const event: Record<string, unknown> = {
      principal_id: principalId,
      org_id: p.org_id,
      tombstone_set: true,
      cascaded_service_accounts: cascadedServiceAccounts,
      revoked_virtual_keys: revokedKeys,
      cascade_revoked_vault_bindings: revokedBindings,
      killed_sandboxes: killedSandboxes,
      timestamp: nowIso,
    };
    this._offboarding_log.push(event);
    return event;
  }

  public get offboarding_log(): Array<Record<string, unknown>> {
    return [...this._offboarding_log];
  }
}
