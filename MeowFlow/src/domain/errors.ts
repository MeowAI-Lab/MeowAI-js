/**
 * Structured error taxonomy, self-healing tool envelope, and exception-chain credential scrubbing.
 */

export enum ErrorClass {
  TRANSIENT_INFRA = "transient_infra",
  TOOL_OR_PARAM = "tool_or_param",
  TERMINAL_BUSINESS = "terminal_business",
  FATAL_SECURITY = "fatal_security",
}

export interface ToolResultEnvelopeData {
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
  readonly retryable: boolean | null;
}

export class ToolResultEnvelope implements ToolResultEnvelopeData {
  public readonly status: "success" | "partial" | "error";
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

  public constructor(input: {
    status: "success" | "partial" | "error";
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
  }) {
    if (input.status === "error") {
      if (input.ok) {
        throw new Error("Error ToolResultEnvelope must set ok=false");
      }
      if (!input.error_code) {
        throw new Error("Error ToolResultEnvelope must specify error_code");
      }
      if (!input.hint || !input.hint.trim()) {
        throw new Error("Error ToolResultEnvelope must provide a self-healing hint");
      }
    } else if (!input.ok) {
      throw new Error("Non-error ToolResultEnvelope must set ok=true");
    }

    this.status = input.status;
    this.ok = input.ok;
    this.data = input.data !== undefined ? input.data : null;
    this.error_code = input.error_code ?? null;
    this.hint = input.hint ?? null;
    this.truncated = input.truncated ?? false;
    this.has_more = input.has_more ?? false;
    this.next_cursor = input.next_cursor ?? null;
    this.idempotency_key = input.idempotency_key ?? null;
    this.response_format = input.response_format ?? null;
    this.tool_references = Object.freeze([...(input.tool_references ?? [])]);
    this.dry_run = input.dry_run ?? false;
    this.retryable = input.retryable !== undefined ? input.retryable : null;
    Object.freeze(this);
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
      data: options.data !== undefined ? options.data : null,
      error_code: options.errorCode,
      hint: options.hint,
      idempotency_key: options.idempotencyKey ?? null,
      retryable: options.retryable !== undefined ? options.retryable : null,
    });
  }

  public toJSON(): ToolResultEnvelopeData {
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

export interface MeowFlowErrorOptions {
  errorClass?: ErrorClass;
  errorCode?: string;
  hint?: string;
  retryable?: boolean;
}

export class MeowFlowError extends Error {
  public readonly error_class: ErrorClass;
  public readonly error_code: string;
  public readonly hint: string;
  public readonly retryable: boolean;

  public constructor(message: string, options: MeowFlowErrorOptions = {}) {
    super(message);
    this.name = new.target.name;
    this.error_class = options.errorClass ?? ErrorClass.TERMINAL_BUSINESS;
    this.error_code = options.errorCode ?? "MEOWFLOW_ERROR";
    this.hint = options.hint ?? "Inspect the error payload and escalate or adjust inputs.";
    this.retryable = options.retryable ?? false;
  }
}

export class TransientInfraError extends MeowFlowError {
  public readonly retry_after_seconds: number | null;
  public readonly status_code: number | null;

  public constructor(
    message: string,
    options: {
      errorCode?: string;
      hint?: string;
      retryAfterSeconds?: number | null;
      statusCode?: number | null;
    } = {},
  ) {
    super(message, {
      errorClass: ErrorClass.TRANSIENT_INFRA,
      errorCode: options.errorCode ?? "TRANSIENT_INFRA",
      hint: options.hint ?? "Retry with exponential backoff + full jitter.",
      retryable: true,
    });
    this.retry_after_seconds = options.retryAfterSeconds ?? null;
    this.status_code = options.statusCode ?? null;
  }
}

export class TerminalBusinessError extends MeowFlowError {
  public constructor(
    message: string,
    options: { errorCode?: string; hint?: string } = {},
  ) {
    super(message, {
      errorClass: ErrorClass.TERMINAL_BUSINESS,
      errorCode: options.errorCode ?? "TERMINAL_BUSINESS",
      hint: options.hint ?? "Do not retry blindly; inform user or trigger Saga compensation.",
      retryable: false,
    });
  }
}

export class BudgetExceededError extends MeowFlowError {
  public constructor(message: string, options: { errorCode?: string } = {}) {
    super(message, {
      errorClass: ErrorClass.FATAL_SECURITY,
      errorCode: options.errorCode ?? "BUDGET_EXCEEDED",
      hint: "Stop execution immediately and surface partial grounded status.",
      retryable: false,
    });
  }
}

export class UnpricedModelError extends MeowFlowError {
  public constructor(modelName: string) {
    super(`Model '${modelName}' is not registered in ModelPricingRegistry`, {
      errorClass: ErrorClass.FATAL_SECURITY,
      errorCode: "UNPRICED_MODEL",
      hint: "Register exact Rational pricing for this model before invoking.",
      retryable: false,
    });
  }
}

export class PolicyDeniedError extends MeowFlowError {
  public constructor(
    message: string,
    options: { ruleId?: string; hint?: string } = {},
  ) {
    super(message, {
      errorClass: ErrorClass.FATAL_SECURITY,
      errorCode: options.ruleId ?? "POLICY_DENY",
      hint:
        options.hint ??
        "Choose a permitted read-only action or request explicit human authorization.",
      retryable: false,
    });
  }
}

export class ApprovalRequiredError extends MeowFlowError {
  public readonly ticket_id: string;
  public readonly action_digest: string;

  public constructor(
    message: string,
    options: { ticketId: string; actionDigest: string },
  ) {
    super(message, {
      errorClass: ErrorClass.TERMINAL_BUSINESS,
      errorCode: "APPROVAL_REQUIRED",
      hint: "Await signed human approval ticket and resume via zero-side-effect gate.",
      retryable: false,
    });
    this.ticket_id = options.ticketId;
    this.action_digest = options.actionDigest;
  }
}

export class ApprovalIndeterminateError extends MeowFlowError {
  public constructor(message: string) {
    super(message, {
      errorClass: ErrorClass.FATAL_SECURITY,
      errorCode: "APPROVAL_INDETERMINATE",
      hint: "Reconcile authoritative backend state manually before continuing.",
      retryable: false,
    });
  }
}

export class WorkflowBlockedError extends MeowFlowError {
  public constructor(message: string) {
    super(message, {
      errorClass: ErrorClass.FATAL_SECURITY,
      errorCode: "WORKFLOW_BLOCKED",
      hint: "Resolve blocked lineage via operator reconciliation before resuming.",
      retryable: false,
    });
  }
}

export class NonDeterminismError extends MeowFlowError {
  public constructor(message: string) {
    super(message, {
      errorClass: ErrorClass.FATAL_SECURITY,
      errorCode: "NON_DETERMINISM",
      hint: "Use ClockPort/IdGenPort/RngPort and versioned workflow patches.",
      retryable: false,
    });
  }
}

export class ReceiptVerificationError extends MeowFlowError {
  public constructor(message: string, options: { errorCode?: string } = {}) {
    super(message, {
      errorClass: ErrorClass.FATAL_SECURITY,
      errorCode: options.errorCode ?? "RECEIPT_INVALID",
      hint: "Reject execution; verify against out-of-band Pinned Key Registry.",
      retryable: false,
    });
  }
}

export class CircuitOpenError extends MeowFlowError {
  public constructor(target: string, cooldownSeconds: number) {
    super(`Circuit breaker OPEN for '${target}' (cooldown ${cooldownSeconds.toFixed(0)}s)`, {
      errorClass: ErrorClass.TOOL_OR_PARAM,
      errorCode: "CIRCUIT_OPEN",
      hint: `Use an alternate read-only path or fallback while '${target}' cools down.`,
      retryable: false,
    });
  }
}

export class LoopDetectedError extends MeowFlowError {
  public constructor(message: string) {
    super(message, {
      errorClass: ErrorClass.TERMINAL_BUSINESS,
      errorCode: "LOOP_DETECTED",
      hint: "Change strategy, request clarification, or summarize current findings.",
      retryable: false,
    });
  }
}

const DEFAULT_SECRET_PATTERNS: readonly RegExp[] = [
  /(?:sk-[a-z0-9_-]{12,}|ghp_[a-z0-9]{20,}|xox[baprs]-[a-z0-9-]{10,})/gi,
  /(?:bearer\s+)[a-z0-9._~+/-]{12,}=*/gi,
  /(?:api[_-]?key|token|secret|password)\s*[=:]\s*[^\s,;"']+/gi,
  /eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}/g,
];

export function scrubTextSecrets(
  text: string,
  extraSecrets: readonly string[] = [],
): string {
  let sanitized = text;
  for (const literal of extraSecrets) {
    if (literal && literal.length >= 4) {
      sanitized = sanitized.split(literal).join("[REDACTED]");
    }
  }
  for (const pattern of DEFAULT_SECRET_PATTERNS) {
    sanitized = sanitized.replace(pattern, "[REDACTED]");
  }
  return sanitized;
}

export function scrubExceptionChain(
  exc: unknown,
  options: {
    extraSecrets?: readonly string[];
    fallbackType?: new (message: string) => MeowFlowError;
  } = {},
): MeowFlowError {
  const extraSecrets = options.extraSecrets ?? [];
  const rawMsg = exc instanceof Error ? exc.message : String(exc);
  const cleanMessage = scrubTextSecrets(rawMsg, extraSecrets);
  let sanitized: MeowFlowError;
  if (exc instanceof MeowFlowError) {
    sanitized = new MeowFlowError(cleanMessage, {
      errorClass: exc.error_class,
      errorCode: exc.error_code,
      hint: scrubTextSecrets(exc.hint, extraSecrets),
      retryable: exc.retryable,
    });
  } else {
    const Ctor = options.fallbackType ?? MeowFlowError;
    sanitized = new Ctor(cleanMessage);
  }
  (sanitized as { cause?: unknown }).cause = undefined;
  return sanitized;
}
