/**
 * Stage 2: Unified ToolRegistry, 4-Gate Pipeline, Cache-Safe Dynamic Tool Loading & Vision Crop Primitives.
 *
 * Mirrors `MeowAI-python/MeowCore/src/meowcore/tool_registry.py` 1:1 in TypeScript Strict:
 * 1. Dispatch Map + `register`/`defineTool` + 4-gate unified security pipeline:
 *    - Gate 1: Dispatch table lookup (`UNKNOWN_TOOL` with closest-name hint)
 *    - Gate 2: Side-effect tier authz (`L3_FORBIDDEN`/`L3_MUTATE` default hard-deny `PERMISSION_DENIED`),
 *      idempotency-key guard (`IDEMPOTENCY_KEY_REQUIRED`), and runtime-fault-only 3-state circuit breaker
 *    - Gate 3: Strict JSON Schema argument validation + pluggable Read-before-Write optimistic lock (`CONFLICT`)
 *    - Gate 4: Isolated timeout execution, exception wrapping, and head+tail output truncation
 * 2. Unified self-healing `CanonicalToolEnvelope` + opaque URL-safe pagination cursors.
 * 3. Cache-Safe Dynamic Tool Loading (`CacheSafeToolCatalog` + `tool_search` returning `tool_reference` blocks).
 * 4. Multimodal Vision Crop & Server-Aligned Binary Pre-Resize Primitives (forbids `[0, 1]` floats & booleans).
 */

import crypto from "node:crypto";

import { ThreeStateCircuitBreaker } from "./resilience.js";
import { ToolArgumentValidator } from "./structured-contract.js";
import type { ToolDefinition } from "./vendor-adapters.js";

export enum SideEffectTier {
  L0_READ = "L0_READ",
  L1_REVERSIBLE_WRITE = "L1_REVERSIBLE_WRITE",
  L2_HIGH_RISK_WRITE = "L2_HIGH_RISK_WRITE",
  L3_FORBIDDEN = "L3_FORBIDDEN",
}

const TIER_ALIASES: Record<string, SideEffectTier> = {
  L0_READ: SideEffectTier.L0_READ,
  L1_READ: SideEffectTier.L0_READ,
  READ: SideEffectTier.L0_READ,
  L1_REVERSIBLE_WRITE: SideEffectTier.L1_REVERSIBLE_WRITE,
  L2_DRAFT: SideEffectTier.L1_REVERSIBLE_WRITE,
  DRAFT: SideEffectTier.L1_REVERSIBLE_WRITE,
  L2_HIGH_RISK_WRITE: SideEffectTier.L2_HIGH_RISK_WRITE,
  L3_FORBIDDEN: SideEffectTier.L3_FORBIDDEN,
  L3_MUTATE: SideEffectTier.L3_FORBIDDEN,
  MUTATE: SideEffectTier.L3_FORBIDDEN,
};

export function normalizeSideEffectTier(tier: SideEffectTier | string): SideEffectTier {
  const key = String(tier).trim().toUpperCase();
  const mapped = TIER_ALIASES[key];
  if (mapped) return mapped;
  throw new Error(
    `Unknown side-effect tier '${tier}'. Expected L0_READ/L1_READ/L2_DRAFT/L2_HIGH_RISK_WRITE/L3_FORBIDDEN/L3_MUTATE.`,
  );
}

export function isReadOnlyTier(tier: SideEffectTier | string): boolean {
  return normalizeSideEffectTier(tier) === SideEffectTier.L0_READ;
}

export function isPtcBlockedTier(tier: SideEffectTier | string): boolean {
  const norm = normalizeSideEffectTier(tier);
  return norm === SideEffectTier.L2_HIGH_RISK_WRITE || norm === SideEffectTier.L3_FORBIDDEN;
}

export const CIRCUIT_BREAKER_FAULT_CODES: ReadonlySet<string> = new Set([
  "TOOL_TIMEOUT",
  "TOOL_RUNTIME_ERROR",
  "TRANSIENT_INFRA",
  "DOWNSTREAM_5XX",
  "CONNECTION_ERROR",
  "SANDBOX_FAILURE",
  "UPSTREAM_UNAVAILABLE",
  "RPC_ERROR",
]);

export function isCircuitBreakerFault(
  errorCode: string | null | undefined,
  options: { isError?: boolean; statusCode?: number | null } = {},
): boolean {
  if (options.isError === false) return false;
  if (typeof options.statusCode === "number" && options.statusCode >= 500) return true;
  if (!errorCode) return false;
  const code = errorCode.trim().toUpperCase();
  if (CIRCUIT_BREAKER_FAULT_CODES.has(code)) return true;
  return (
    code.startsWith("HTTP_5") ||
    code.startsWith("INFRA_") ||
    code.startsWith("TIMEOUT") ||
    code.startsWith("UPSTREAM_5")
  );
}

const EPHEMERAL_CURSOR_SECRET = crypto.randomBytes(32).toString("hex");

function cursorTag(offset: number, scopeKey?: string | null, secret?: string | null): string {
  const key = secret && secret.trim() ? secret : EPHEMERAL_CURSOR_SECRET;
  return crypto
    .createHmac("sha256", key)
    .update(`${offset}:${scopeKey ?? ""}`, "utf8")
    .digest("hex")
    .slice(0, 16);
}

export function encodeCursor(
  offset: number,
  options: { scopeKey?: string | null; secret?: string | null } = {},
): string {
  const normOffset = Math.max(0, Math.trunc(offset));
  const payload: Record<string, unknown> = { o: normOffset };
  if (options.scopeKey != null || options.secret != null) {
    payload["s"] = cursorTag(normOffset, options.scopeKey, options.secret);
  }
  return Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
}

export function decodeCursor(
  cursor: string | null | undefined,
  options: { scopeKey?: string | null; secret?: string | null } = {},
): number {
  if (cursor == null || !String(cursor).trim()) return 0;
  const token = String(cursor).trim();
  const requireSig = options.scopeKey != null || options.secret != null;
  if (/^\d+$/.test(token)) {
    if (requireSig) {
      throw new Error(`Unscoped numeric cursor '${cursor}' rejected when scopeKey is enforced`);
    }
    return Math.max(0, Number.parseInt(token, 10));
  }
  try {
    const decoded = Buffer.from(token, "base64url").toString("utf8");
    const parsed = JSON.parse(decoded) as unknown;
    if (
      parsed === null ||
      typeof parsed !== "object" ||
      typeof (parsed as Record<string, unknown>)["o"] !== "number" ||
      !Number.isInteger((parsed as Record<string, unknown>)["o"]) ||
      ((parsed as Record<string, unknown>)["o"] as number) < 0
    ) {
      throw new Error("Invalid cursor payload");
    }
    const offset = (parsed as Record<string, number>)["o"]!;
    if (requireSig) {
      const sig = (parsed as Record<string, unknown>)["s"];
      const expected = cursorTag(offset, options.scopeKey, options.secret);
      const sigBuf = typeof sig === "string" ? Buffer.from(sig, "utf8") : null;
      const expectedBuf = Buffer.from(expected, "utf8");
      if (
        !sigBuf ||
        sigBuf.length !== expectedBuf.length ||
        !crypto.timingSafeEqual(sigBuf, expectedBuf)
      ) {
        throw new Error("Pagination cursor scope/signature mismatch");
      }
    }
    return offset;
  } catch (err) {
    throw new Error(`Malformed pagination cursor '${cursor}': ${(err as Error).message}`);
  }
}

export function formatHeadTailPreview(
  text: string,
  options: {
    maxChars?: number;
    headChars?: number;
    tailChars?: number;
    marker?: string;
  } = {},
): string {
  const maxChars = options.maxChars ?? 2000;
  if (maxChars <= 0) return "";
  const cps = Array.from(text);
  if (cps.length <= maxChars) return text;
  let h = options.headChars ?? Math.max(1, Math.floor(maxChars / 2));
  let t = options.tailChars ?? Math.max(1, maxChars - h);
  const omitted = Math.max(0, cps.length - h - t);
  const sep =
    options.marker ??
    `\n... [TRUNCATED ${omitted} chars; showing head ${h} + tail ${t} of ${cps.length}] ...\n`;
  if (sep.length >= maxChars) return cps.slice(0, maxChars).join("");
  const avail = maxChars - sep.length;
  if (h + t > avail) {
    h = Math.max(1, Math.floor(avail / 2));
    t = Math.max(0, avail - h);
  }
  const headPart = cps.slice(0, h).join("");
  const tailPart = t > 0 ? cps.slice(cps.length - t).join("") : "";
  return `${headPart}${sep}${tailPart}`;
}

export interface CanonicalToolEnvelope {
  readonly status: "success" | "partial" | "error";
  readonly ok: boolean;
  readonly data: unknown;
  readonly error_code: string | null;
  readonly hint: string | null;
  readonly truncated: boolean;
  readonly has_more: boolean;
  readonly next_cursor: string | null;
  readonly idempotency_key: string | null;
  readonly response_format: "concise" | "detailed" | null;
  readonly tool_references: readonly string[];
  readonly dry_run: boolean;
}

export function makeCanonicalToolSuccess(
  data: unknown = null,
  options: {
    truncated?: boolean;
    hasMore?: boolean;
    nextCursor?: string | null;
    idempotencyKey?: string | null;
    responseFormat?: "concise" | "detailed" | null;
    toolReferences?: readonly string[];
    dryRun?: boolean;
  } = {},
): CanonicalToolEnvelope {
  const truncated = Boolean(options.truncated);
  const hasMore = Boolean(options.hasMore);
  return {
    status: truncated || hasMore ? "partial" : "success",
    ok: true,
    data,
    error_code: null,
    hint: null,
    truncated,
    has_more: hasMore,
    next_cursor: options.nextCursor ?? null,
    idempotency_key: options.idempotencyKey ?? null,
    response_format: options.responseFormat ?? null,
    tool_references: options.toolReferences ? [...options.toolReferences] : [],
    dry_run: Boolean(options.dryRun),
  };
}

export function makeCanonicalToolFailure(params: {
  errorCode: string;
  hint: string;
  data?: unknown;
  idempotencyKey?: string | null;
}): CanonicalToolEnvelope {
  if (!params.errorCode.trim() || !params.hint.trim()) {
    throw new Error("CanonicalToolEnvelope failure requires non-empty errorCode and actionable hint.");
  }
  return {
    status: "error",
    ok: false,
    data: params.data ?? null,
    error_code: params.errorCode,
    hint: params.hint,
    truncated: false,
    has_more: false,
    next_cursor: null,
    idempotency_key: params.idempotencyKey ?? null,
    response_format: null,
    tool_references: [],
    dry_run: false,
  };
}

function isCanonicalEnvelope(v: unknown): v is CanonicalToolEnvelope {
  return (
    v !== null &&
    typeof v === "object" &&
    typeof (v as Record<string, unknown>)["ok"] === "boolean" &&
    typeof (v as Record<string, unknown>)["status"] === "string" &&
    "error_code" in (v as Record<string, unknown>) &&
    "hint" in (v as Record<string, unknown>)
  );
}

export interface ToolSpecMetadata {
  readonly name: string;
  readonly description: string;
  readonly input_schema: Record<string, unknown>;
  readonly strict: boolean;
  readonly tier: SideEffectTier;
  readonly mutates_workspace: boolean;
  readonly defer_loading: boolean;
  readonly is_egress: boolean;
  readonly requires_idempotency_key: boolean;
  readonly supports_dry_run: boolean;
  readonly allow_in_ptc: boolean | null;
  readonly parallel_safe: boolean | null;
  readonly timeout_seconds: number;
  readonly tags: readonly string[];
}

export interface ToolSpecMetadataInput {
  readonly name: string;
  readonly description: string;
  readonly input_schema?: Record<string, unknown>;
  readonly strict?: boolean;
  readonly tier?: SideEffectTier | string;
  readonly mutates_workspace?: boolean;
  readonly defer_loading?: boolean;
  readonly is_egress?: boolean;
  readonly requires_idempotency_key?: boolean;
  readonly supports_dry_run?: boolean;
  readonly allow_in_ptc?: boolean | null;
  readonly parallel_safe?: boolean | null;
  readonly timeout_seconds?: number;
  readonly tags?: readonly string[];
}

export function createToolSpecMetadata(input: ToolSpecMetadataInput): ToolSpecMetadata {
  if (!input.name || input.name.length > 64) {
    throw new Error(`Invalid tool name '${input.name}' (must be 1..64 chars).`);
  }
  return {
    name: input.name,
    description: input.description,
    input_schema: input.input_schema ?? {
      type: "object",
      properties: {},
      required: [],
      additionalProperties: false,
    },
    strict: input.strict ?? true,
    tier: normalizeSideEffectTier(input.tier ?? SideEffectTier.L0_READ),
    mutates_workspace: input.mutates_workspace ?? false,
    defer_loading: input.defer_loading ?? false,
    is_egress: input.is_egress ?? false,
    requires_idempotency_key: input.requires_idempotency_key ?? false,
    supports_dry_run: input.supports_dry_run ?? false,
    allow_in_ptc: input.allow_in_ptc ?? null,
    parallel_safe: input.parallel_safe ?? null,
    timeout_seconds: input.timeout_seconds ?? 30.0,
    tags: input.tags ? [...input.tags] : [],
  };
}

export function isParallelSafeSpec(spec: ToolSpecMetadata): boolean {
  if (spec.parallel_safe !== null) return spec.parallel_safe;
  return spec.tier === SideEffectTier.L0_READ && !spec.mutates_workspace;
}

export function isAllowedInPtcSpec(spec: ToolSpecMetadata): boolean {
  if (spec.tier === SideEffectTier.L3_FORBIDDEN || spec.tier === SideEffectTier.L2_HIGH_RISK_WRITE) {
    return false;
  }
  if (spec.allow_in_ptc !== null) return spec.allow_in_ptc;
  return spec.tier === SideEffectTier.L0_READ;
}

export interface ToolRuntime<DepsT = unknown> {
  readonly tenant_id: string;
  readonly user_id: string;
  readonly roles: readonly string[];
  readonly scopes: ReadonlySet<string>;
  readonly deps: DepsT;
  readonly metadata: Readonly<Record<string, unknown>>;
}

export function createToolRuntime<DepsT = unknown>(
  input: {
    tenant_id?: string;
    user_id?: string;
    roles?: readonly string[];
    scopes?: Iterable<string>;
    deps?: DepsT;
    metadata?: Record<string, unknown>;
  } = {},
): ToolRuntime<DepsT> {
  return Object.freeze({
    tenant_id: input.tenant_id ?? "default",
    user_id: input.user_id ?? "anonymous",
    roles: Object.freeze([...(input.roles ?? [])]),
    scopes: new Set(input.scopes ?? []),
    deps: input.deps as DepsT,
    metadata: Object.freeze({ ...(input.metadata ?? {}) }),
  });
}

export type ToolHandlerFn = (
  argumentsObj: Record<string, unknown>,
  runtime?: ToolRuntime,
) => Promise<unknown> | unknown;
export type OptimisticLockCheckFn = (
  spec: ToolSpecMetadata,
  argumentsObj: Record<string, unknown>,
) => Promise<readonly [boolean, string | null]> | readonly [boolean, string | null];

export interface RegisteredToolEntry {
  readonly spec: ToolSpecMetadata;
  readonly handler: ToolHandlerFn;
}

export class ToolRegistry {
  private readonly entries = new Map<string, RegisteredToolEntry>();
  private readonly failureThreshold: number;
  private readonly cooldownSeconds: number;
  private readonly clock?: () => number;
  private readonly breakers = new Map<string, ThreeStateCircuitBreaker>();
  private readonly maxOutputChars: number;

  public constructor(options: {
    failureThreshold?: number;
    cooldownSeconds?: number;
    clock?: () => number;
    maxOutputChars?: number;
  } = {}) {
    this.failureThreshold = Math.max(1, options.failureThreshold ?? 3);
    this.cooldownSeconds = Math.max(1.0, options.cooldownSeconds ?? 300.0);
    this.clock = options.clock;
    this.maxOutputChars = Math.max(512, options.maxOutputChars ?? 30_000);
  }

  private breakerFor(toolName: string, tenantId?: string | null): ThreeStateCircuitBreaker {
    const key = tenantId ? `${tenantId}::${toolName}` : toolName;
    let b = this.breakers.get(key);
    if (!b) {
      b = new ThreeStateCircuitBreaker({
        failureThreshold: this.failureThreshold,
        cooldownSeconds: this.cooldownSeconds,
        clock: this.clock,
      });
      this.breakers.set(key, b);
    }
    return b;
  }

  public register(specInput: ToolSpecMetadataInput, handler: ToolHandlerFn): RegisteredToolEntry {
    const spec = createToolSpecMetadata(specInput);
    if (this.entries.has(spec.name)) {
      throw new Error(`Duplicate tool registration '${spec.name}'`);
    }
    const entry: RegisteredToolEntry = { spec, handler };
    this.entries.set(spec.name, entry);
    return entry;
  }

  public defineTool(specInput: ToolSpecMetadataInput, handler: ToolHandlerFn): RegisteredToolEntry {
    return this.register(specInput, handler);
  }

  public has(name: string): boolean {
    return this.entries.has(name);
  }

  public get(name: string): RegisteredToolEntry | undefined {
    return this.entries.get(name);
  }

  public names(): string[] {
    return [...this.entries.keys()].sort();
  }

  public listSpecs(): ToolSpecMetadata[] {
    return this.names().map((n) => this.entries.get(n)!.spec);
  }

  public frozenToolDefinitions(): ToolDefinition[] {
    return this.listSpecs().map((s) => ({
      name: s.name,
      description: s.description,
      input_schema: { ...s.input_schema },
      strict: s.strict,
      defer_loading: s.defer_loading,
    }));
  }

  public buildCacheSafeCatalog(): CacheSafeToolCatalog {
    return new CacheSafeToolCatalog(this.listSpecs());
  }

  private closestToolHint(unknownName: string): string {
    const avail = this.names();
    if (avail.length === 0) return "No tools are currently registered.";
    const low = unknownName.toLowerCase();
    const scored = [...avail]
      .sort((a, b) => {
        const aHit = a.toLowerCase().includes(low) || low.includes(a.toLowerCase()) ? 0 : 1;
        const bHit = b.toLowerCase().includes(low) || low.includes(b.toLowerCase()) ? 0 : 1;
        if (aHit !== bHit) return aHit - bHit;
        const diff = Math.abs(a.length - unknownName.length) - Math.abs(b.length - unknownName.length);
        return diff !== 0 ? diff : a.localeCompare(b);
      })
      .slice(0, 5);
    return `Tool '${unknownName}' does not exist. Closest available tools: [${scored.join(", ")}].`;
  }

  public async dispatch(
    toolName: string,
    rawArguments: Record<string, unknown> | string,
    options: {
      idempotencyKey?: string | null;
      principalScopes?: ReadonlySet<string> | null;
      allowL3Approved?: boolean;
      optimisticLockCheck?: OptimisticLockCheckFn | null;
      maxOutputChars?: number;
      requireIdempotencyForAllWrites?: boolean;
      runtime?: ToolRuntime | null;
    } = {},
  ): Promise<CanonicalToolEnvelope> {
    // Gate 1: Dispatch Map lookup
    const entry = this.entries.get(toolName);
    if (!entry) {
      return makeCanonicalToolFailure({
        errorCode: "UNKNOWN_TOOL",
        hint: this.closestToolHint(toolName),
      });
    }
    const spec = entry.spec;

    // Gate 2: Tier authz, idempotency key guard & tenant-isolated circuit breaker
    if (spec.tier === SideEffectTier.L3_FORBIDDEN && !options.allowL3Approved) {
      return makeCanonicalToolFailure({
        errorCode: "PERMISSION_DENIED",
        hint: `Tool '${spec.name}' is L3_FORBIDDEN/L3_MUTATE and denied by default without explicit approval.`,
      });
    }
    const effScopes =
      options.principalScopes ??
      (options.runtime ? options.runtime.scopes : null);
    if (
      effScopes !== null &&
      spec.tier !== SideEffectTier.L0_READ &&
      !effScopes.has("write") &&
      !effScopes.has("admin")
    ) {
      return makeCanonicalToolFailure({
        errorCode: "PERMISSION_DENIED",
        hint: `Caller lacks 'write' scope required for '${spec.name}' (${spec.tier}).`,
      });
    }

    let effectiveIdem = options.idempotencyKey ?? null;
    if (
      !effectiveIdem &&
      typeof rawArguments === "object" &&
      rawArguments !== null &&
      rawArguments["idempotency_key"]
    ) {
      effectiveIdem = String(rawArguments["idempotency_key"]);
    }
    const mustHaveIdem =
      spec.requires_idempotency_key ||
      (Boolean(options.requireIdempotencyForAllWrites) && spec.tier !== SideEffectTier.L0_READ);
    if (mustHaveIdem && (!effectiveIdem || !effectiveIdem.trim())) {
      return makeCanonicalToolFailure({
        errorCode: "IDEMPOTENCY_KEY_REQUIRED",
        hint: `Write tool '${spec.name}' requires a unique non-empty idempotency_key before execution.`,
      });
    }

    const breaker = this.breakerFor(spec.name, options.runtime?.tenant_id ?? null);
    if (!breaker.allowRequest()) {
      return makeCanonicalToolFailure({
        errorCode: "CIRCUIT_OPEN",
        hint: `Tool '${spec.name}' circuit breaker is OPEN after consecutive runtime failures (cooldown ${this.cooldownSeconds}s). Choose an alternate path.`,
        idempotencyKey: effectiveIdem,
      });
    }

    // Gate 3: Strict JSON Schema validation + optional Read-before-Write optimistic lock
    const val = ToolArgumentValidator.validate(spec.input_schema, rawArguments);
    if (!val.ok) {
      return makeCanonicalToolFailure({
        errorCode: val.error_code ?? "INVALID_ARGUMENTS",
        hint: val.hint ?? `Fix arguments for '${spec.name}' to match its JSON Schema.`,
        idempotencyKey: effectiveIdem,
      });
    }
    const validatedArgs = { ...val.arguments };

    if (options.optimisticLockCheck && spec.tier !== SideEffectTier.L0_READ) {
      const [lockOk, lockHint] = await options.optimisticLockCheck(spec, validatedArgs);
      if (!lockOk) {
        return makeCanonicalToolFailure({
          errorCode: "CONFLICT",
          hint:
            lockHint ??
            `Optimistic lock conflict on '${spec.name}'; re-read latest state and retry.`,
          idempotencyKey: effectiveIdem,
        });
      }
    }

    // Gate 4: Isolated timeout execution, exception wrapping & head+tail truncation
    const capChars = options.maxOutputChars ?? this.maxOutputChars;
    let rawOut: unknown;
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const execPromise = Promise.resolve(
        entry.handler(validatedArgs, options.runtime ?? createToolRuntime()),
      );
      const timeoutPromise = new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => reject(new Error("TOOL_TIMEOUT_SIGNAL")), spec.timeout_seconds * 1000);
      });
      rawOut = await Promise.race([execPromise, timeoutPromise]);
    } catch (err) {
      breaker.recordFailure();
      const msg = (err as Error).message;
      if (msg === "TOOL_TIMEOUT_SIGNAL") {
        return makeCanonicalToolFailure({
          errorCode: "TOOL_TIMEOUT",
          hint: `Tool '${spec.name}' timed out after ${spec.timeout_seconds}s; narrow inputs or choose a fallback.`,
          idempotencyKey: effectiveIdem,
        });
      }
      return makeCanonicalToolFailure({
        errorCode: "TOOL_RUNTIME_ERROR",
        hint: `${(err as Error).name}: ${msg}`,
        idempotencyKey: effectiveIdem,
      });
    } finally {
      if (timer !== undefined) clearTimeout(timer);
    }

    let env: CanonicalToolEnvelope = isCanonicalEnvelope(rawOut)
      ? {
          ...rawOut,
          idempotency_key: rawOut.idempotency_key ?? effectiveIdem,
        }
      : makeCanonicalToolSuccess(rawOut, {
          idempotencyKey: effectiveIdem,
          dryRun: spec.supports_dry_run ? Boolean(validatedArgs["dry_run"]) : false,
        });

    if (env.ok) {
      breaker.recordSuccess();
    } else if (isCircuitBreakerFault(env.error_code, { isError: true })) {
      breaker.recordFailure();
    }

    const serialized = JSON.stringify(env);
    if (serialized.length > capChars) {
      const preview = formatHeadTailPreview(serialized, { maxChars: Math.min(capChars, 4000) });
      env = env.ok
        ? makeCanonicalToolSuccess(
            { truncated_preview: preview, original_chars: serialized.length },
            {
              truncated: true,
              hasMore: env.has_more,
              nextCursor: env.next_cursor,
              idempotencyKey: env.idempotency_key,
              responseFormat: env.response_format,
              toolReferences: env.tool_references,
              dryRun: env.dry_run,
            },
          )
        : {
            ...env,
            data: { truncated_preview: preview, original_chars: serialized.length },
            truncated: true,
          };
    }
    return env;
  }

  public async executeBatch(
    calls: ReadonlyArray<readonly [string, Record<string, unknown> | string]>,
    options: {
      parallelReads?: boolean;
      maxConcurrency?: number;
      principalScopes?: ReadonlySet<string> | null;
      allowL3Approved?: boolean;
      optimisticLockCheck?: OptimisticLockCheckFn | null;
      runtime?: ToolRuntime | null;
    } = {},
  ): Promise<CanonicalToolEnvelope[]> {
    const parallelReads = options.parallelReads ?? true;
    const maxConcurrency = Math.max(1, Math.trunc(options.maxConcurrency ?? 8));
    const results: CanonicalToolEnvelope[] = [];
    const readBatch: Array<readonly [string, Record<string, unknown> | string]> = [];

    const flush = async (): Promise<void> => {
      if (readBatch.length === 0) return;
      const snap = [...readBatch];
      readBatch.length = 0;
      const outs = new Array<CanonicalToolEnvelope>(snap.length);
      let cursor = 0;
      const worker = async (): Promise<void> => {
        for (;;) {
          const idx = cursor;
          if (idx >= snap.length) return;
          cursor += 1;
          const [name, args] = snap[idx]!;
          outs[idx] = await this.dispatch(name, args, options);
        }
      };
      await Promise.all(
        Array.from({ length: Math.min(maxConcurrency, snap.length) }, () => worker()),
      );
      results.push(...outs);
    };

    for (const [name, args] of calls) {
      const entry = this.entries.get(name);
      if (parallelReads && entry && isParallelSafeSpec(entry.spec)) {
        readBatch.push([name, args]);
      } else {
        await flush();
        results.push(await this.dispatch(name, args, options));
      }
    }
    await flush();
    return results;
  }
}

export class CacheSafeToolCatalog {
  public readonly specs: readonly ToolSpecMetadata[];
  public readonly frozenTools: readonly ToolDefinition[];
  public readonly prefixSha256: string;
  private readonly byName = new Map<string, ToolSpecMetadata>();

  public constructor(specs: readonly ToolSpecMetadataInput[]) {
    const ordered = specs.map((s) => createToolSpecMetadata(s)).sort((a, b) => a.name.localeCompare(b.name));
    this.specs = ordered;
    for (const s of ordered) this.byName.set(s.name, s);
    this.frozenTools = ordered.map((s) => ({
      name: s.name,
      description: s.description,
      input_schema: { ...s.input_schema },
      strict: s.strict,
      defer_loading: s.defer_loading,
    }));
    const canonical = JSON.stringify(this.frozenTools);
    this.prefixSha256 = crypto.createHash("sha256").update(canonical, "utf8").digest("hex");
  }

  public get deferredToolNames(): string[] {
    return this.specs.filter((s) => s.defer_loading).map((s) => s.name);
  }

  public get eagerToolNames(): string[] {
    return this.specs.filter((s) => !s.defer_loading).map((s) => s.name);
  }

  public narrowAllowedTools(requestedNames: readonly string[]): string[] {
    const reqSet = new Set(requestedNames);
    const unknown = [...reqSet].filter((n) => !this.byName.has(n)).sort();
    if (unknown.length > 0) {
      throw new Error(`UNKNOWN_ALLOWED_TOOLS:${JSON.stringify(unknown)}`);
    }
    return this.specs.filter((s) => reqSet.has(s.name)).map((s) => s.name);
  }

  public searchDeferredTools(
    query: string,
    options: {
      limit?: number;
      includeEager?: boolean;
      responseFormat?: "concise" | "detailed";
    } = {},
  ): CanonicalToolEnvelope {
    const q = query.trim();
    if (!q) {
      return makeCanonicalToolFailure({
        errorCode: "EMPTY_SEARCH_QUERY",
        hint: "Provide a keyword, capability phrase, or regex pattern to search deferred tools.",
      });
    }
    const lowQ = q.toLowerCase();
    const tokens = lowQ.split(/[\s,;_/.-]+/).filter(Boolean);
    let pat: RegExp | null = null;
    if (q.length <= 120) {
      try {
        pat = new RegExp(q, "i");
      } catch {
        pat = null;
      }
    }

    const scored: Array<readonly [number, ToolSpecMetadata]> = [];
    for (const spec of this.specs) {
      if (!options.includeEager && !spec.defer_loading) continue;
      const hay = `${spec.name} ${spec.description} ${spec.tags.join(" ")}`.toLowerCase();
      let score = 0;
      if (spec.name.toLowerCase().includes(lowQ)) score += 10;
      if (hay.includes(lowQ)) score += 5;
      for (const tok of tokens) {
        if (spec.name.toLowerCase().includes(tok)) score += 4;
        else if (hay.includes(tok)) score += 2;
      }
      if (pat && pat.test(hay)) score += 3;
      if (score > 0) scored.push([score, spec]);
    }

    scored.sort((a, b) => (b[0] !== a[0] ? b[0] - a[0] : a[1].name.localeCompare(b[1].name)));
    const cap = Math.max(1, Math.min(25, Math.trunc(options.limit ?? 8)));
    const top = scored.slice(0, cap).map(([, s]) => s);
    const fmt = options.responseFormat ?? "concise";
    const toolRefs = top.map((s) => ({ type: "tool_reference", tool_name: s.name }));
    const matches =
      fmt === "detailed"
        ? top.map((s) => ({
            tool_name: s.name,
            description: s.description,
            tier: s.tier,
            tags: [...s.tags],
            input_schema: s.input_schema,
          }))
        : top.map((s) => ({
            tool_name: s.name,
            description: s.description.slice(0, 140),
            tier: s.tier,
          }));

    return makeCanonicalToolSuccess(
      {
        query: q,
        matched_count: top.length,
        total_candidates: scored.length,
        tool_references: toolRefs,
        matches,
      },
      {
        hasMore: scored.length > cap,
        responseFormat: fmt,
        toolReferences: top.map((s) => s.name),
      },
    );
  }

  public static toolSearchSpec(): ToolSpecMetadata {
    return createToolSpecMetadata({
      name: "tool_search",
      description:
        "Search deferred long-tail tools by keyword or regex and return cache-safe tool_reference blocks for tail expansion without mutating the static tools prefix.",
      input_schema: {
        type: "object",
        properties: {
          query: { type: "string", minLength: 1 },
          limit: { type: "integer", minimum: 1, maximum: 25 },
          include_eager: { type: "boolean" },
          response_format: { type: "string", enum: ["concise", "detailed"] },
        },
        required: ["query"],
        additionalProperties: false,
      },
      strict: false,
      tier: SideEffectTier.L0_READ,
      defer_loading: false,
      allow_in_ptc: false,
    });
  }

  public makeToolSearchHandler(): ToolHandlerFn {
    return (args: Record<string, unknown>) => {
      const fmtRaw = String(args["response_format"] ?? "concise").trim().toLowerCase();
      return this.searchDeferredTools(String(args["query"] ?? ""), {
        limit: Number(args["limit"] ?? 8),
        includeEager: Boolean(args["include_eager"] ?? false),
        responseFormat: fmtRaw === "detailed" ? "detailed" : "concise",
      });
    };
  }
}

export class VisionCropValidationError extends Error {
  public readonly errorCode: string;
  public readonly hint: string;

  public constructor(message: string, options: { errorCode: string; hint: string }) {
    super(message);
    this.name = "VisionCropValidationError";
    this.errorCode = options.errorCode;
    this.hint = options.hint;
  }
}

export function estimateVitTokens(width: number, height: number, patchSize = 28): number {
  if (
    !Number.isInteger(width) ||
    !Number.isInteger(height) ||
    !Number.isInteger(patchSize) ||
    width <= 0 ||
    height <= 0 ||
    patchSize <= 0
  ) {
    throw new Error("width, height, and patchSize must be positive integers");
  }
  return Math.ceil(width / patchSize) * Math.ceil(height / patchSize);
}

export function computeServerResizedSize(
  width: number,
  height: number,
  options: { maxEdge?: number; maxTokens?: number; patchSize?: number } = {},
): readonly [number, number] {
  const maxEdge = options.maxEdge ?? 1568;
  const maxTokens = options.maxTokens ?? 1568;
  const patchSize = options.patchSize ?? 28;
  if (!Number.isInteger(width) || !Number.isInteger(height) || width <= 0 || height <= 0) {
    throw new Error("Image dimensions must be positive integers");
  }
  if (Math.max(width, height) <= maxEdge && estimateVitTokens(width, height, patchSize) <= maxTokens) {
    return [width, height];
  }
  let lo = 0.01;
  let hi = Math.min(1.0, maxEdge / Math.max(width, height));
  let best: readonly [number, number] = [
    Math.max(1, Math.trunc(width * lo)),
    Math.max(1, Math.trunc(height * lo)),
  ];
  for (let i = 0; i < 30; i += 1) {
    const mid = (lo + hi) / 2.0;
    const w = Math.max(1, Math.round(width * mid));
    const h = Math.max(1, Math.round(height * mid));
    if (Math.max(w, h) <= maxEdge && estimateVitTokens(w, h, patchSize) <= maxTokens) {
      best = [w, h];
      lo = mid;
    } else {
      hi = mid;
    }
  }
  return best;
}

export function validateAbsolutePixelBox(params: {
  imageWidth: number;
  imageHeight: number;
  x1: unknown;
  y1: unknown;
  x2: unknown;
  y2: unknown;
}): readonly [number, number, number, number] {
  const coords = [params.x1, params.y1, params.x2, params.y2];
  if (coords.some((v) => typeof v === "boolean")) {
    throw new VisionCropValidationError("Crop coordinates cannot be booleans.", {
      errorCode: "INVALID_CROP_COORDS",
      hint: "Pass integer absolute pixel coordinates (x1, y1, x2, y2).",
    });
  }
  if (coords.some((v) => typeof v !== "number" || !Number.isFinite(v))) {
    throw new VisionCropValidationError("Crop coordinates must be finite integers.", {
      errorCode: "INVALID_CROP_COORDS",
      hint: "Pass integer absolute pixel coordinates (x1, y1, x2, y2).",
    });
  }
  const nums = coords as number[];
  const [x1, y1, x2, y2] = nums as [number, number, number, number];
  const anyNonInt = nums.some((n) => !Number.isInteger(n));
  if (anyNonInt && nums.every((n) => n >= 0.0 && n <= 1.0) && x2 <= 1.0 && y2 <= 1.0) {
    throw new VisionCropValidationError(
      "Normalized [0,1] float crop coordinates are FORBIDDEN; use absolute integer pixels.",
      {
        errorCode: "NORMALIZED_COORDS_FORBIDDEN",
        hint: "Convert normalized ratios into absolute pixel integers aligned to resized image dimensions.",
      },
    );
  }
  if (anyNonInt) {
    throw new VisionCropValidationError(
      "Crop coordinates must be integer absolute pixels (floats are forbidden).",
      {
        errorCode: "FLOAT_COORDS_FORBIDDEN",
        hint: "Round coordinates to integer absolute pixels aligned to resized image dimensions.",
      },
    );
  }
  if (
    !Number.isInteger(params.imageWidth) ||
    !Number.isInteger(params.imageHeight) ||
    params.imageWidth <= 0 ||
    params.imageHeight <= 0
  ) {
    throw new VisionCropValidationError("Image dimensions must be strictly positive integers.", {
      errorCode: "INVALID_IMAGE_DIMS",
      hint: "Provide valid positive integer imageWidth and imageHeight.",
    });
  }
  if (!(0 <= x1 && x1 < x2 && x2 <= params.imageWidth && 0 <= y1 && y1 < y2 && y2 <= params.imageHeight)) {
    throw new VisionCropValidationError(
      `Crop box (${x1}, ${y1}, ${x2}, ${y2}) out of bounds for ${params.imageWidth}x${params.imageHeight}.`,
      {
        errorCode: "INVALID_CROP_BOX",
        hint: `Ensure 0 <= x1 < x2 <= ${params.imageWidth} and 0 <= y1 < y2 <= ${params.imageHeight}.`,
      },
    );
  }
  return [x1, y1, x2, y2];
}

export function mapCropToOriginal(params: {
  cropBoxAbs: readonly [number, number, number, number];
  resizedDims: readonly [number, number];
  originalDims: readonly [number, number];
  requireIntegerPixels?: boolean;
}): readonly [number, number, number, number] {
  const coords = params.cropBoxAbs as readonly unknown[];
  if (coords.some((v) => typeof v === "boolean")) {
    throw new VisionCropValidationError("Crop coordinates cannot be booleans.", {
      errorCode: "INVALID_CROP_COORDS",
      hint: "Pass absolute pixel coordinates.",
    });
  }
  if (coords.some((v) => typeof v !== "number" || !Number.isFinite(v))) {
    throw new VisionCropValidationError("Crop coordinates must be finite numbers.", {
      errorCode: "INVALID_CROP_COORDS",
      hint: "Pass finite absolute pixel coordinates.",
    });
  }
  const [x1, y1, x2, y2] = params.cropBoxAbs;
  const anyNonInt = params.cropBoxAbs.some((n) => !Number.isInteger(n));
  if (anyNonInt && params.cropBoxAbs.every((n) => n >= 0.0 && n <= 1.0) && x2 <= 1.0 && y2 <= 1.0) {
    throw new VisionCropValidationError(
      "Normalized [0,1] float crop coordinates are FORBIDDEN; use absolute pixels aligned to resizedDims.",
      {
        errorCode: "NORMALIZED_COORDS_FORBIDDEN",
        hint: "Use absolute pixel coordinates computed in resizedDims space.",
      },
    );
  }
  if (params.requireIntegerPixels && anyNonInt) {
    throw new VisionCropValidationError("Crop coordinates must be absolute integer pixels.", {
      errorCode: "FLOAT_COORDS_FORBIDDEN",
      hint: "Pass integer absolute pixels aligned to resizedDims.",
    });
  }
  if (x2 <= x1 || y2 <= y1) {
    throw new VisionCropValidationError("Crop box must satisfy x2 > x1 and y2 > y1.", {
      errorCode: "INVALID_CROP_BOX",
      hint: "Ensure x2 > x1 and y2 > y1.",
    });
  }
  const [rw, rh] = params.resizedDims;
  const [ow, oh] = params.originalDims;
  if (rw <= 0 || rh <= 0 || ow <= 0 || oh <= 0) {
    throw new VisionCropValidationError("Image dimensions must be strictly positive.", {
      errorCode: "INVALID_IMAGE_DIMS",
      hint: "Provide positive resizedDims and originalDims.",
    });
  }
  const sx = ow / rw;
  const sy = oh / rh;
  const ox1 = Math.max(0, Math.min(ow - 1, Math.round(x1 * sx)));
  const oy1 = Math.max(0, Math.min(oh - 1, Math.round(y1 * sy)));
  const ox2 = Math.max(ox1 + 1, Math.min(ow, Math.round(x2 * sx)));
  const oy2 = Math.max(oy1 + 1, Math.min(oh, Math.round(y2 * sy)));
  return [ox1, oy1, ox2, oy2];
}
