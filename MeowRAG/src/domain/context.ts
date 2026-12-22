/**
 * Verified authentication & tenant context via `node:async_hooks` `AsyncLocalStorage`.
 *
 * Identity fields (`tenant_id`, `user_id`, `acl_roles`) are strictly injected from
 * verified transport auth layers (JWT / OAuth 2.1) and NEVER accepted from LLM tool arguments.
 */

import { AsyncLocalStorage } from "node:async_hooks";
import crypto from "node:crypto";

import { AuthContextError } from "./errors.js";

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
    if (!input.tenant_id || input.tenant_id.length > 128) {
      throw new Error("RequestContext.tenant_id must be 1..128 chars");
    }
    if (!input.user_id || input.user_id.length > 128) {
      throw new Error("RequestContext.user_id must be 1..128 chars");
    }
    this.tenant_id = input.tenant_id;
    this.user_id = input.user_id;
    this.acl_roles = new Set(input.acl_roles ?? ["public"]);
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
    if (reqSet.size === 0 || reqSet.has("public")) {
      return true;
    }
    for (const role of this.acl_roles) {
      if (reqSet.has(role)) return true;
    }
    return false;
  }
}

const REQUEST_CTX_STORAGE = new AsyncLocalStorage<RequestContext | null>();

/** Bind a verified RequestContext for the synchronous or async execution scope of `fn`. */
export function runWithRequestContext<T>(ctx: RequestContext, fn: () => T): T {
  return REQUEST_CTX_STORAGE.run(ctx, fn);
}

/** Return the active RequestContext if bound, otherwise null. */
export function getRequestContext(): RequestContext | null {
  return REQUEST_CTX_STORAGE.getStore() ?? null;
}

/** Fail-Closed accessor requiring a verified RequestContext. */
export function requireRequestContext(): RequestContext {
  const ctx = REQUEST_CTX_STORAGE.getStore();
  if (!ctx) {
    throw new AuthContextError();
  }
  return ctx;
}
