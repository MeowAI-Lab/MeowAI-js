/**
 * Stage 4 Vault Credential Broker: OAuth 2.1 PKCE + RFC 8707/8693 (No Token Passthrough) & Archive Order Iron Law.
 */

import crypto from "node:crypto";
import { type Aes256GcmVaultCipher, TokenPassthroughError } from "@meowai/core";

import { utcNowIso } from "../../models.js";

export class VaultArchiveOrderViolationError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "VaultArchiveOrderViolationError";
  }
}

export class OAuthValidationError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "OAuthValidationError";
  }
}

export function computePkceS256Challenge(codeVerifier: string): string {
  return crypto.createHash("sha256").update(codeVerifier, "ascii").digest("base64url");
}

export function verifyPkceS256(input: {
  code_verifier: string;
  expected_challenge: string;
}): boolean {
  if (!input.code_verifier || !input.expected_challenge) return false;
  const actual = computePkceS256Challenge(input.code_verifier);
  const exp = input.expected_challenge.trim();
  if (actual.length !== exp.length) return false;
  return crypto.timingSafeEqual(Buffer.from(actual, "utf8"), Buffer.from(exp, "utf8"));
}

export function verifyRfc8707Audience(input: {
  token_audience: string | readonly string[];
  expected_resource_uri: string;
}): void {
  const target = input.expected_resource_uri.trim().replace(/\/+$/, "").toLowerCase();
  if (!target) throw new OAuthValidationError("RFC8707_EXPECTED_RESOURCE_EMPTY");
  const list = typeof input.token_audience === "string" ? [input.token_audience] : input.token_audience;
  const normAuds = new Set(list.map((a) => a.trim().replace(/\/+$/, "").toLowerCase()).filter(Boolean));
  if (!normAuds.has(target)) {
    throw new OAuthValidationError(
      `RFC8707_AUDIENCE_MISMATCH:expected=${target} got=${Array.from(normAuds).sort().join(",")}`,
    );
  }
}

export interface Rfc8693ActToken {
  readonly token_value: string;
  readonly jti: string;
  readonly subject: string;
  readonly audience: string;
  readonly scopes: readonly string[];
  readonly act: Record<string, unknown>;
  readonly issued_at: number;
  readonly expires_at: number;
}

export function exchangeRfc8693WithActChain(input: {
  upstream_caller_token: string;
  subject: string;
  actor_agent: string;
  target_resource_uri: string;
  parent_scopes: ReadonlySet<string>;
  requested_scopes: ReadonlySet<string>;
  parent_act?: Record<string, unknown> | null;
  ttl_seconds?: number;
}): Rfc8693ActToken {
  const ttl = input.ttl_seconds ?? 600;
  if (ttl < 300 || ttl > 900) {
    throw new OAuthValidationError("RFC8693_TTL_MUST_BE_300_TO_900_SECONDS");
  }
  const narrowed = Array.from(input.parent_scopes)
    .filter((s) => input.requested_scopes.has(s))
    .sort();
  if (narrowed.length === 0) {
    throw new OAuthValidationError("RFC8693_EMPTY_SCOPE_INTERSECTION");
  }
  const tokenValue = `mh_exch_${crypto.randomBytes(24).toString("base64url")}`;
  if (tokenValue === input.upstream_caller_token.trim()) {
    throw new TokenPassthroughError("MCP_TOKEN_PASSTHROUGH_FORBIDDEN");
  }
  const actClaim: Record<string, unknown> = { sub: input.actor_agent };
  if (input.parent_act) actClaim["act"] = { ...input.parent_act };
  const now = Date.now() / 1000;
  return Object.freeze({
    token_value: tokenValue,
    jti: `jti_${crypto.randomBytes(12).toString("hex")}`,
    subject: input.subject,
    audience: input.target_resource_uri.trim().replace(/\/+$/, ""),
    scopes: narrowed,
    act: actClaim,
    issued_at: now,
    expires_at: now + ttl,
  });
}

export interface VaultCredentialRecord {
  readonly credential_id: string;
  readonly vault_id: string;
  readonly org_id: string;
  readonly user_id: string;
  readonly target_host: string;
  readonly header_name: string;
  readonly ciphertext: string;
  readonly proxy_binding_id: string | null;
  status: "active" | "archived";
  readonly created_at: string;
  archived_at: string | null;
}

export interface UserCredentialVault {
  readonly vault_id: string;
  readonly org_id: string;
  readonly user_id: string;
  status: "active" | "archived";
  readonly credentials: Map<string, VaultCredentialRecord>;
  readonly created_at: string;
  archived_at: string | null;
}

export class VaultLifecycleManager {
  private readonly _cipher: Aes256GcmVaultCipher;
  public on_revoke_proxy_binding: ((bindingId: string) => void) | null;
  private readonly _vaults = new Map<string, UserCredentialVault>();
  private readonly _archiveOrderLog: Array<Record<string, unknown>> = [];

  public constructor(
    vaultCipher: Aes256GcmVaultCipher,
    options: { on_revoke_proxy_binding?: (bindingId: string) => void } = {},
  ) {
    this._cipher = vaultCipher;
    this.on_revoke_proxy_binding = options.on_revoke_proxy_binding ?? null;
  }

  public createVault(input: {
    org_id: string;
    user_id: string;
    vault_id?: string | null;
  }): UserCredentialVault {
    const vid = input.vault_id ?? `vlt_${crypto.randomBytes(6).toString("hex")}`;
    if (this._vaults.has(vid)) {
      throw new Error(`VAULT_ALREADY_EXISTS:${vid}`);
    }
    const vault: UserCredentialVault = {
      vault_id: vid,
      org_id: input.org_id,
      user_id: input.user_id,
      status: "active",
      credentials: new Map(),
      created_at: utcNowIso(),
      archived_at: null,
    };
    this._vaults.set(vid, vault);
    return vault;
  }

  public addCredential(input: {
    vault_id: string;
    org_id: string;
    user_id: string;
    target_host: string;
    secret_value: string;
    header_name?: string;
    proxy_binding_id?: string | null;
  }): VaultCredentialRecord {
    const vault = this._requireVault(input.vault_id, input.org_id, input.user_id);
    if (vault.status !== "active") {
      throw new Error(`VAULT_ARCHIVED_READONLY:${input.vault_id}`);
    }
    const cid = `cred_${crypto.randomBytes(6).toString("hex")}`;
    const aad = `vault:${input.org_id}:${input.user_id}:${input.vault_id}:${cid}`;
    const rec: VaultCredentialRecord = {
      credential_id: cid,
      vault_id: input.vault_id,
      org_id: input.org_id,
      user_id: input.user_id,
      target_host: input.target_host.trim().toLowerCase(),
      header_name: input.header_name ?? "Authorization",
      ciphertext: this._cipher.encrypt(input.secret_value, { aad }),
      proxy_binding_id: input.proxy_binding_id ?? null,
      status: "active",
      created_at: utcNowIso(),
      archived_at: null,
    };
    vault.credentials.set(cid, rec);
    return rec;
  }

  public injectEgressAuthHeader(input: {
    vault_id: string;
    credential_id: string;
    org_id: string;
    user_id: string;
    target_host: string;
  }): Record<string, string> {
    const vault = this._requireVault(input.vault_id, input.org_id, input.user_id);
    if (vault.status !== "active") throw new Error(`VAULT_ARCHIVED:${input.vault_id}`);
    const rec = vault.credentials.get(input.credential_id);
    if (!rec || rec.status !== "active") {
      throw new Error(`VAULT_CREDENTIAL_MISSING_OR_ARCHIVED:${input.credential_id}`);
    }
    if (rec.target_host !== input.target_host.trim().toLowerCase()) {
      throw new Error(`VAULT_CREDENTIAL_HOST_MISMATCH:expected=${rec.target_host}`);
    }
    const aad = `vault:${input.org_id}:${input.user_id}:${input.vault_id}:${input.credential_id}`;
    return { [rec.header_name]: this._cipher.decrypt(rec.ciphertext, { aad }) };
  }

  private _requireVaultForOwner(
    vaultId: string,
    owner?: { org_id?: string | null; user_id?: string | null; is_admin?: boolean },
  ): UserCredentialVault {
    const vault = this._vaults.get(vaultId);
    if (!vault) throw new Error(`VAULT_NOT_FOUND:${vaultId}`);
    if (owner && !owner.is_admin) {
      if (owner.org_id != null && vault.org_id !== owner.org_id) {
        throw new Error(`VAULT_ISOLATION_VIOLATION:vault=${vaultId} caller_org=${owner.org_id}`);
      }
      if (owner.user_id != null && vault.user_id !== owner.user_id) {
        throw new Error(`VAULT_ISOLATION_VIOLATION:vault=${vaultId} caller_user=${owner.user_id}`);
      }
    }
    return vault;
  }

  public archiveCredential(input: {
    vault_id: string;
    credential_id: string;
    org_id?: string | null;
    user_id?: string | null;
    is_admin?: boolean;
  }): VaultCredentialRecord {
    const vault = this._requireVaultForOwner(input.vault_id, {
      org_id: input.org_id,
      user_id: input.user_id,
      is_admin: input.is_admin,
    });
    const rec = vault.credentials.get(input.credential_id);
    if (!rec) throw new Error(`CREDENTIAL_NOT_FOUND:${input.credential_id}`);
    if (rec.status !== "archived") {
      rec.status = "archived";
      rec.archived_at = utcNowIso();
      if (rec.proxy_binding_id && this.on_revoke_proxy_binding) {
        this.on_revoke_proxy_binding(rec.proxy_binding_id);
      }
      this._archiveOrderLog.push({
        step: "credential.archive",
        vault_id: input.vault_id,
        credential_id: input.credential_id,
        timestamp: rec.archived_at,
      });
    }
    return rec;
  }

  /** Iron Law: FAIL CLOSED if ANY active credential remains under this Vault! */
  public archiveVault(
    vaultId: string,
    owner?: { org_id?: string | null; user_id?: string | null; is_admin?: boolean },
  ): UserCredentialVault {
    const vault = this._requireVaultForOwner(vaultId, owner);
    const active = Array.from(vault.credentials.values())
      .filter((c) => c.status === "active")
      .map((c) => c.credential_id);
    if (active.length > 0) {
      throw new VaultArchiveOrderViolationError(
        `ARCHIVE_CREDENTIALS_BEFORE_VAULT:vault=${vaultId} active_credentials=${active.join(",")}`,
      );
    }
    vault.status = "archived";
    vault.archived_at = utcNowIso();
    this._archiveOrderLog.push({
      step: "vault.archive",
      vault_id: vaultId,
      timestamp: vault.archived_at,
    });
    return vault;
  }

  public safeArchiveVault(
    vaultId: string,
    owner?: { org_id?: string | null; user_id?: string | null; is_admin?: boolean },
  ): Record<string, unknown> {
    const vault = this._requireVaultForOwner(vaultId, owner);
    const archivedCreds: string[] = [];
    for (const [cid, rec] of Array.from(vault.credentials.entries())) {
      if (rec.status === "active") {
        this.archiveCredential({
          vault_id: vaultId,
          credential_id: cid,
          org_id: owner?.org_id,
          user_id: owner?.user_id,
          is_admin: owner?.is_admin,
        });
        archivedCreds.push(cid);
      }
    }
    this.archiveVault(vaultId, owner);
    return {
      vault_id: vaultId,
      archived_credentials_first: archivedCreds,
      vault_status: vault.status,
      orphaned_credentials: 0,
    };
  }

  public safeArchiveUserVaults(
    userId: string,
    options?: { org_id?: string | null },
  ): Array<Record<string, unknown>> {
    const out: Array<Record<string, unknown>> = [];
    for (const [vid, vault] of Array.from(this._vaults.entries())) {
      if (
        vault.user_id === userId &&
        vault.status === "active" &&
        (options?.org_id == null || vault.org_id === options.org_id)
      ) {
        out.push(
          this.safeArchiveVault(vid, {
            org_id: vault.org_id,
            user_id: vault.user_id,
          }),
        );
      }
    }
    return out;
  }

  private _requireVault(vaultId: string, orgId: string, userId: string): UserCredentialVault {
    const vault = this._vaults.get(vaultId);
    if (!vault) throw new Error(`VAULT_NOT_FOUND:${vaultId}`);
    if (vault.org_id !== orgId || vault.user_id !== userId) {
      throw new Error(`VAULT_ISOLATION_VIOLATION:vault=${vaultId} caller=${orgId}/${userId}`);
    }
    return vault;
  }

  public get archive_order_log(): Array<Record<string, unknown>> {
    return [...this._archiveOrderLog];
  }
}
