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

const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;

function createFrozenReadonlySet(values: Iterable<string>): ReadonlySet<string> {
  const internal = new Set<string>();
  for (const raw of values) {
    const cleaned = String(raw).trim();
    if (cleaned) {
      if (CONTROL_CHAR_RE.test(cleaned)) {
        throw new Error("RequestContext.acl_roles must not contain control characters");
      }
      internal.add(cleaned);
    }
  }
  const frozenArray = Object.freeze([...internal]);
  const readonlyView: ReadonlySet<string> = {
    get size(): number {
      return internal.size;
    },
    has(value: string): boolean {
      return internal.has(value);
    },
    forEach(
      callbackfn: (value: string, value2: string, set: ReadonlySet<string>) => void,
      thisArg?: unknown,
    ): void {
      for (const item of frozenArray) {
        callbackfn.call(thisArg, item, item, readonlyView);
      }
    },
    entries(): SetIterator<[string, string]> {
      return new Set(frozenArray).entries();
    },
    keys(): SetIterator<string> {
      return new Set(frozenArray).keys();
    },
    values(): SetIterator<string> {
      return new Set(frozenArray).values();
    },
    [Symbol.iterator](): SetIterator<string> {
      return new Set(frozenArray).values();
    },
  };
  return Object.freeze(readonlyView);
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
      typeof input.tenant_id !== "string" ||
      !input.tenant_id.trim() ||
      input.tenant_id.length > 128 ||
      CONTROL_CHAR_RE.test(input.tenant_id)
    ) {
      throw new Error(
        "RequestContext.tenant_id must be 1..128 non-blank chars without control characters",
      );
    }
    if (
      typeof input.user_id !== "string" ||
      !input.user_id.trim() ||
      input.user_id.length > 128 ||
      CONTROL_CHAR_RE.test(input.user_id)
    ) {
      throw new Error(
        "RequestContext.user_id must be 1..128 non-blank chars without control characters",
      );
    }
    this.tenant_id = input.tenant_id;
    this.user_id = input.user_id;
    this.acl_roles = createFrozenReadonlySet(input.acl_roles ?? ["public"]);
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
    const reqSet = new Set<string>();
    for (const r of requiredRoles) {
      const cleaned = String(r).trim();
      if (cleaned) reqSet.add(cleaned);
    }
    // Fail-Closed RBAC: empty required ACL set denies non-admin access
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
