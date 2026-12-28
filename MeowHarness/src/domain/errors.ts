/**
 * Self-healing ACI error envelope, domain exception taxonomy, and error-chain credential scrubbing.
 */

export enum ErrorClass {
  TRANSIENT_INFRA = "transient_infra",
  TOOL_OR_PARAM = "tool_or_param",
  TERMINAL_BUSINESS = "terminal_business",
  FATAL_SECURITY = "fatal_security",
}

export type ToolResultStatus = "success" | "partial" | "error";

export interface ToolResultEnvelopeInput {
  status: ToolResultStatus;
  ok: boolean;
  data?: unknown;
  error_code?: string | null;
  hint?: string | null;
  truncated?: boolean;
  has_more?: boolean;
  next_cursor?: string | null;
  idempotency_key?: string | null;
  response_format?: "concise" | "detailed" | null;
  tool_references?: readonly string[];
  dry_run?: boolean;
  retryable?: boolean | null;
}

export class ToolResultEnvelope {
  public readonly status: ToolResultStatus;
  public readonly ok: boolean;
  public readonly data: unknown;
  public readonly error_code: string | null;
  public readonly hint: string | null;
  public readonly truncated: boolean;
  public readonly has_more: boolean;
  public readonly next_cursor: string | null;
  public readonly idempotency_key: string | null;
  public readonly response_format: "concise" | "detailed" | null;
  public readonly tool_references: readonly string[];
  public readonly dry_run: boolean;
  public readonly retryable: boolean | null;

  public constructor(input: ToolResultEnvelopeInput) {
    this.status = input.status;
    this.ok = input.ok;
    this.data = input.data ?? null;
    this.error_code = input.error_code ?? null;
    this.hint = input.hint ?? null;
    this.truncated = input.truncated ?? false;
    this.has_more = input.has_more ?? false;
    this.next_cursor = input.next_cursor ?? null;
    this.idempotency_key = input.idempotency_key ?? null;
    this.response_format = input.response_format ?? null;
    this.tool_references = input.tool_references ? [...input.tool_references] : [];
    this.dry_run = input.dry_run ?? false;
    this.retryable = input.retryable !== undefined ? input.retryable : null;

    if (this.status === "error") {
      if (this.ok) {
        throw new Error("Error envelope must have ok=false");
      }
      if (!this.error_code || !this.hint || !this.hint.trim()) {
        throw new Error("Error envelope must include non-empty error_code and self-healing hint");
      }
    } else if (!this.ok) {
      throw new Error("Non-error envelope must have ok=true");
    }
  }

  public static success(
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
  ): ToolResultEnvelope {
    const truncated = options.truncated ?? false;
    const hasMore = options.hasMore ?? false;
    return new ToolResultEnvelope({
      status: truncated || hasMore ? "partial" : "success",
      ok: true,
      data,
      truncated,
      has_more: hasMore,
      next_cursor: options.nextCursor ?? null,
      idempotency_key: options.idempotencyKey ?? null,
      response_format: options.responseFormat ?? null,
      tool_references: options.toolReferences ?? [],
      dry_run: options.dryRun ?? false,
    });
  }

  public static failure(options: {
    errorCode: string;
    hint: string;
    data?: unknown;
    idempotencyKey?: string | null;
    retryable?: boolean | null;
  }): ToolResultEnvelope {
    return new ToolResultEnvelope({
      status: "error",
      ok: false,
      data: options.data ?? null,
      error_code: options.errorCode,
      hint: options.hint,
      idempotency_key: options.idempotencyKey ?? null,
      retryable: options.retryable !== undefined ? options.retryable : null,
    });
  }

  public toJSON(): Record<string, unknown> {
    return {
      status: this.status,
      ok: this.ok,
      data: this.data,
      error_code: this.error_code,
      hint: this.hint,
      truncated: this.truncated,
      has_more: this.has_more,
      next_cursor: this.next_cursor,
      idempotency_key: this.idempotency_key,
      response_format: this.response_format,
      tool_references: [...this.tool_references],
      dry_run: this.dry_run,
      retryable: this.retryable,
    };
  }
}

export interface MeowHarnessErrorOptions {
  errorClass?: ErrorClass;
  errorCode?: string;
  hint?: string;
  retryable?: boolean;
}

export class MeowHarnessError extends Error {
  public readonly error_class: ErrorClass;
  public readonly error_code: string;
  public readonly hint: string;
  public readonly retryable: boolean;

  public constructor(message: string, options: MeowHarnessErrorOptions = {}) {
    super(message);
    this.name = new.target.name;
    this.error_class = options.errorClass ?? ErrorClass.TERMINAL_BUSINESS;
    this.error_code = options.errorCode ?? "MEOWHARNESS_ERROR";
    this.hint = options.hint ?? "Inspect structured diagnostics and adjust strategy.";
    this.retryable = options.retryable ?? false;
  }
}

export class TransientInfraError extends MeowHarnessError {
  public readonly status_code: number | null;
  public readonly retry_after_seconds: number | null;

  public constructor(
    message: string,
    options: {
      errorCode?: string;
      statusCode?: number | null;
      retryAfterSeconds?: number | null;
    } = {},
  ) {
    super(message, {
      errorClass: ErrorClass.TRANSIENT_INFRA,
      errorCode: options.errorCode ?? "TRANSIENT_INFRA",
      hint: "Retry with exponential backoff + full jitter.",
      retryable: true,
    });
    this.status_code = options.statusCode ?? null;
    this.retry_after_seconds = options.retryAfterSeconds ?? null;
  }
}

export class TerminalBusinessError extends MeowHarnessError {
  public constructor(
    message: string,
    options: { errorCode?: string; hint?: string } = {},
  ) {
    super(message, {
      errorClass: ErrorClass.TERMINAL_BUSINESS,
      errorCode: options.errorCode ?? "TERMINAL_BUSINESS",
      hint: options.hint ?? "Do not blindly retry; resolve domain precondition or escalate.",
      retryable: false,
    });
  }
}

export class RunConflictError extends MeowHarnessError {
  public readonly statusCode = 409;

  public constructor(
    message: string,
    options: { errorCode?: string; hint?: string } = {},
  ) {
    super(message, {
      errorClass: ErrorClass.TERMINAL_BUSINESS,
      errorCode: options.errorCode ?? "RUN_CONFLICT",
      hint: options.hint ?? "Start a new run instead of resuming a terminal run.",
      retryable: false,
    });
  }
}

export class BudgetExceededError extends MeowHarnessError {
  public constructor(message: string, options: { errorCode?: string } = {}) {
    super(message, {
      errorClass: ErrorClass.FATAL_SECURITY,
      errorCode: options.errorCode ?? "BUDGET_EXCEEDED",
      hint: "Stop immediately and report grounded partial state.",
      retryable: false,
    });
  }
}

export class UnpricedModelError extends MeowHarnessError {
  public constructor(modelName: string) {
    super(`Unregistered model '${modelName}' in ModelPricingRegistry (fail-closed).`, {
      errorClass: ErrorClass.FATAL_SECURITY,
      errorCode: "UNPRICED_MODEL",
      hint: "Register exact Fraction pricing before calling this model.",
      retryable: false,
    });
  }
}

export class PolicyDeniedError extends MeowHarnessError {
  public constructor(
    message: string,
    options: { ruleId?: string; hint?: string } = {},
  ) {
    super(message, {
      errorClass: ErrorClass.FATAL_SECURITY,
      errorCode: options.ruleId ?? "POLICY_DENY",
      hint: options.hint ?? "Use a permitted read-only tool or request explicit approval.",
      retryable: false,
    });
  }
}

export class ApprovalRequiredError extends MeowHarnessError {
  public readonly ticket_id: string;
  public readonly action_digest: string;

  public constructor(
    message: string,
    options: { ticketId: string; actionDigest: string },
  ) {
    super(message, {
      errorClass: ErrorClass.TERMINAL_BUSINESS,
      errorCode: "APPROVAL_REQUIRED",
      hint: "Await signed human approval receipt before retrying.",
      retryable: false,
    });
    this.ticket_id = options.ticketId;
    this.action_digest = options.actionDigest;
  }
}

export class ReceiptVerificationError extends MeowHarnessError {
  public constructor(message: string, options: { errorCode?: string } = {}) {
    super(message, {
      errorClass: ErrorClass.FATAL_SECURITY,
      errorCode: options.errorCode ?? "RECEIPT_INVALID",
      hint: "Verify against out-of-band PinnedKeyRegistry.",
      retryable: false,
    });
  }
}

/**
 * Raised when a deterministic Hook exits with code 2 (hard block feeding stderr back).
 */
export class HookBlockedError extends MeowHarnessError {
  public readonly hook_id: string;
  public readonly stderr_feedback: string;

  public constructor(hookId: string, stderrFeedback: string) {
    super(`Hook '${hookId}' blocked execution (exit 2): ${stderrFeedback}`, {
      errorClass: ErrorClass.TOOL_OR_PARAM,
      errorCode: "HOOK_EXIT_2_BLOCK",
      hint: stderrFeedback || "Fix the hook violation before retrying.",
      retryable: false,
    });
    this.hook_id = hookId;
    this.stderr_feedback = stderrFeedback;
  }
}

export class LoopDetectedError extends MeowHarnessError {
  public constructor(message: string) {
    super(message, {
      errorClass: ErrorClass.TERMINAL_BUSINESS,
      errorCode: "LOOP_DETECTED",
      hint: "Change strategy or request human guidance.",
      retryable: false,
    });
  }
}

export class CircuitOpenError extends MeowHarnessError {
  public constructor(target: string, cooldownSeconds: number) {
    super(`Circuit breaker OPEN for '${target}' (${cooldownSeconds.toFixed(0)}s remaining)`, {
      errorClass: ErrorClass.TOOL_OR_PARAM,
      errorCode: "CIRCUIT_OPEN",
      hint: `Avoid calling '${target}' until cooldown expires.`,
      retryable: false,
    });
  }
}

const SECRET_PATTERNS: readonly RegExp[] = [
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
  /(?:sk-[a-z0-9_-]{12,}|ghp_[a-z0-9]{20,}|xox[baprs]-[a-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35})/gi,
  /(?:bearer|basic)\s+[a-z0-9._~+/-]{12,}=*/gi,
  /(?:["'`]?(?:api[_-]?key|token|secret|password|passwd|access[_-]?key|client[_-]?secret)["'`]?\s*[=:]\s*)(?:["'][^"'\r\n]+["']|[^\s,;'"`}\]]+)/gi,
  /eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}/g,
];

export function scrubTextSecrets(text: string, extraSecrets: readonly string[] = []): string {
  let sanitized = text;
  for (const literal of extraSecrets) {
    if (literal && literal.length >= 4) {
      sanitized = sanitized.split(literal).join("[REDACTED]");
    }
  }
  for (const pattern of SECRET_PATTERNS) {
    sanitized = sanitized.replace(pattern, "[REDACTED]");
  }
  return sanitized;
}

/**
 * Scrub secrets and explicitly detach cause chain to avoid secret leakage across re-raises.
 * Preserves MeowHarnessError subclass identity and sanitized structured fields.
 */
export function scrubExceptionChain(
  exc: unknown,
  options: { extraSecrets?: readonly string[] } = {},
): MeowHarnessError {
  const extraSecrets = options.extraSecrets ?? [];
  const rawMessage = exc instanceof Error ? exc.message : String(exc);
  const cleanMsg = scrubTextSecrets(rawMessage, extraSecrets);
  let out: MeowHarnessError;
  if (exc instanceof ApprovalRequiredError) {
    out = new ApprovalRequiredError(cleanMsg, {
      ticketId: scrubTextSecrets(exc.ticket_id, extraSecrets),
      actionDigest: exc.action_digest,
    });
  } else if (exc instanceof TransientInfraError) {
    out = new TransientInfraError(cleanMsg, {
      errorCode: exc.error_code,
      statusCode: exc.status_code,
      retryAfterSeconds: exc.retry_after_seconds,
    });
  } else if (exc instanceof RunConflictError) {
    out = new RunConflictError(cleanMsg, {
      errorCode: exc.error_code,
      hint: scrubTextSecrets(exc.hint, extraSecrets),
    });
  } else if (exc instanceof HookBlockedError) {
    out = new HookBlockedError(
      exc.hook_id,
      scrubTextSecrets(exc.stderr_feedback, extraSecrets),
    );
  } else if (exc instanceof PolicyDeniedError) {
    out = new PolicyDeniedError(cleanMsg, {
      ruleId: exc.error_code,
      hint: scrubTextSecrets(exc.hint, extraSecrets),
    });
  } else if (exc instanceof BudgetExceededError) {
    out = new BudgetExceededError(cleanMsg, { errorCode: exc.error_code });
  } else if (exc instanceof ReceiptVerificationError) {
    out = new ReceiptVerificationError(cleanMsg, { errorCode: exc.error_code });
  } else if (exc instanceof LoopDetectedError) {
    out = new LoopDetectedError(cleanMsg);
  } else if (exc instanceof TerminalBusinessError) {
    out = new TerminalBusinessError(cleanMsg, {
      errorCode: exc.error_code,
      hint: scrubTextSecrets(exc.hint, extraSecrets),
    });
  } else if (exc instanceof MeowHarnessError) {
    out = new MeowHarnessError(cleanMsg, {
      errorClass: exc.error_class,
      errorCode: exc.error_code,
      hint: scrubTextSecrets(exc.hint, extraSecrets),
      retryable: exc.retryable,
    });
  } else {
    out = new MeowHarnessError(cleanMsg);
  }
  // Explicitly clear cause to prevent hidden secret chains
  (out as Error & { cause?: unknown }).cause = undefined;
  return out;
}
