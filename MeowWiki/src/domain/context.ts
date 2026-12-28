/**
 * Verified authentication & tenant context via `node:async_hooks` `AsyncLocalStorage`.
 */

import { AsyncLocalStorage } from "node:async_hooks";
import crypto from "node:crypto";

import { AuthContextError, TenantAccessDeniedError } from "./errors.js";

export const SAFE_ACL_ROLE_RE = /^[a-zA-Z0-9_.:-]{1,64}$/;
// eslint-disable-next-line no-control-regex
const SAFE_PRINCIPAL_ID_RE = /^[^\x00-\x1f\x7f]+$/;

export function assertSafeAclRole(role: string): string {
  if (typeof role !== "string" || !SAFE_ACL_ROLE_RE.test(role)) {
    throw new TenantAccessDeniedError(
      `Invalid ACL role ${JSON.stringify(role)}: roles must match /^[a-zA-Z0-9_.:-]{1,64}$/ (no commas, whitespace, or control characters).`,
    );
  }
  return role;
}

export function validateAclRoles(roles: Iterable<string>): string[] {
  const validated: string[] = [];
  for (const role of roles) {
    validated.push(assertSafeAclRole(role));
  }
  return validated;
}

export interface RequestContextInput {
  tenant_id: string;
  user_id: string;
  acl_roles?: Iterable<string>;
  request_id?: string;
  run_id?: string;
  tier?: string;
  inference_geo?: string | null;
}

export class RequestContext {
  public readonly tenant_id: string;
  public readonly user_id: string;
  public readonly acl_roles: ReadonlySet<string>;
  public readonly request_id: string;
  public readonly run_id: string;
  public readonly tier: string;
  public readonly inference_geo: string | null;

  public constructor(input: RequestContextInput) {
    if (
      !input.tenant_id ||
      input.tenant_id.length > 128 ||
      !input.tenant_id.trim() ||
      !SAFE_PRINCIPAL_ID_RE.test(input.tenant_id)
    ) {
      throw new Error("RequestContext.tenant_id must be 1..128 non-control chars");
    }
    if (
      !input.user_id ||
      input.user_id.length > 128 ||
      !input.user_id.trim() ||
      !SAFE_PRINCIPAL_ID_RE.test(input.user_id)
    ) {
      throw new Error("RequestContext.user_id must be 1..128 non-control chars");
    }
    const validatedRoles = validateAclRoles(input.acl_roles ?? ["public"]);
    const roleSet = new Set(validatedRoles);
    const immutableMutationGuard = (): never => {
      throw new TypeError("RequestContext.acl_roles is immutable.");
    };
    Object.defineProperties(roleSet, {
      add: { value: immutableMutationGuard },
      delete: { value: immutableMutationGuard },
      clear: { value: immutableMutationGuard },
    });
    this.tenant_id = input.tenant_id;
    this.user_id = input.user_id;
    this.acl_roles = Object.freeze(roleSet);
    this.request_id = input.request_id ?? `req_${crypto.randomBytes(6).toString("hex")}`;
    this.run_id = input.run_id ?? `run_${crypto.randomBytes(6).toString("hex")}`;
    this.tier = input.tier ?? "standard";
    this.inference_geo = input.inference_geo ?? null;
    Object.freeze(this);
  }

  public canAccessRoles(requiredRoles: ReadonlySet<string> | Iterable<string>): boolean {
    if (this.acl_roles.has("admin")) {
      return true;
    }
    const reqSet = requiredRoles instanceof Set ? requiredRoles : new Set(requiredRoles);
    if (reqSet.size === 0) {
      return false;
    }
    if (reqSet.has("public")) {
      return true;
    }
    for (const role of this.acl_roles) {
      if (reqSet.has(role)) return true;
    }
    return false;
  }
}

const REQUEST_CTX_STORAGE = new AsyncLocalStorage<RequestContext | null>();

export function runWithRequestContext<T>(ctx: RequestContext, fn: () => T): T {
  return REQUEST_CTX_STORAGE.run(ctx, fn);
}

export function getRequestContext(): RequestContext | null {
  return REQUEST_CTX_STORAGE.getStore() ?? null;
}

export function requireRequestContext(): RequestContext {
  const ctx = REQUEST_CTX_STORAGE.getStore();
  if (!ctx) {
    throw new AuthContextError();
  }
  return ctx;
}
