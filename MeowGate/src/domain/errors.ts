/**
 * Structured error taxonomy & exception-chain scrubbing (clearing cause to prevent secret leaks).
 */

export enum ErrorClass {
  TRANSIENT_INFRA = "transient_infra",
  RETRYABLE_FORMAT = "retryable_format",
  TERMINAL_BUSINESS = "terminal_business",
  FATAL_SECURITY = "fatal_security",
}

export interface MeowGateErrorOptions {
  errorCode?: string;
  errorClass?: ErrorClass;
  retryable?: boolean;
  statusCode?: number | null;
}

export class MeowGateError extends Error {
  public readonly error_code: string;
  public readonly error_class: ErrorClass;
  public readonly retryable: boolean;
  public readonly status_code: number | null;

  public constructor(message: string, options: MeowGateErrorOptions = {}) {
    super(message);
    this.name = new.target.name;
    this.error_code = options.errorCode ?? "MEOWGATE_ERROR";
    this.error_class = options.errorClass ?? ErrorClass.TERMINAL_BUSINESS;
    this.retryable = options.retryable ?? false;
    this.status_code = options.statusCode !== undefined ? options.statusCode : null;
  }
}

export class TransientInfraError extends MeowGateError {
  public readonly retry_after_seconds: number | null;

  public constructor(
    message: string,
    options: { statusCode?: number; retryAfterSeconds?: number | null; errorCode?: string } = {},
  ) {
    super(message, {
      errorCode: options.errorCode ?? "TRANSIENT_INFRA",
      errorClass: ErrorClass.TRANSIENT_INFRA,
      retryable: true,
      statusCode: options.statusCode ?? 503,
    });
    this.retry_after_seconds = options.retryAfterSeconds ?? null;
  }
}

export class TerminalBusinessError extends MeowGateError {
  public constructor(
    message: string,
    options: { errorCode?: string; statusCode?: number | null } = {},
  ) {
    super(message, {
      errorCode: options.errorCode ?? "TERMINAL_BUSINESS",
      errorClass: ErrorClass.TERMINAL_BUSINESS,
      retryable: false,
      statusCode: options.statusCode !== undefined ? options.statusCode : 400,
    });
  }
}

export class ModelRefusalError extends MeowGateError {
  public readonly refusal_reason: string;

  public constructor(message: string, options: { refusalReason?: string } = {}) {
    super(message, {
      errorCode: "MODEL_REFUSAL",
      errorClass: ErrorClass.TERMINAL_BUSINESS,
      retryable: false,
      statusCode: 200,
    });
    this.refusal_reason = options.refusalReason ?? "safety_refusal";
  }
}

export class LengthTruncatedError extends MeowGateError {
  public readonly partial_text: string;

  public constructor(message: string, options: { partialText?: string } = {}) {
    super(message, {
      errorCode: "LENGTH_TRUNCATED",
      errorClass: ErrorClass.RETRYABLE_FORMAT,
      retryable: true,
      statusCode: 200,
    });
    this.partial_text = options.partialText ?? "";
  }
}

export class SchemaValidationError extends MeowGateError {
  public readonly violations: readonly string[];

  public constructor(message: string, options: { violations?: readonly string[] } = {}) {
    super(message, {
      errorCode: "SCHEMA_VALIDATION_FAILED",
      errorClass: ErrorClass.RETRYABLE_FORMAT,
      retryable: true,
      statusCode: 422,
    });
    this.violations = Object.freeze([...(options.violations ?? [])]);
  }
}

export class PolicyDeniedError extends MeowGateError {
  public readonly rule_id: string;

  public constructor(message: string, options: { ruleId?: string } = {}) {
    const ruleId = options.ruleId ?? "POLICY_DENY";
    super(message, {
      errorCode: ruleId,
      errorClass: ErrorClass.FATAL_SECURITY,
      retryable: false,
      statusCode: 403,
    });
    this.rule_id = ruleId;
  }
}

export class TenantAccessDeniedError extends MeowGateError {
  public constructor(message: string, options: { errorCode?: string } = {}) {
    super(message, {
      errorCode: options.errorCode ?? "TENANT_ACCESS_DENIED",
      errorClass: ErrorClass.FATAL_SECURITY,
      retryable: false,
      statusCode: 403,
    });
  }
}

export class ApprovalRequiredError extends MeowGateError {
  public readonly ticket_id: string;
  public readonly action_digest: string;

  public constructor(
    message: string,
    options: { ticketId: string; actionDigest: string },
  ) {
    super(message, {
      errorCode: "APPROVAL_REQUIRED",
      errorClass: ErrorClass.TERMINAL_BUSINESS,
      retryable: false,
      statusCode: 202,
    });
    this.ticket_id = options.ticketId;
    this.action_digest = options.actionDigest;
  }
}

export class BudgetExceededError extends MeowGateError {
  public readonly window: string;

  public constructor(message: string, options: { window?: string } = {}) {
    super(message, {
      errorCode: "BUDGET_EXCEEDED",
      errorClass: ErrorClass.TERMINAL_BUSINESS,
      retryable: false,
      statusCode: 402,
    });
    this.window = options.window ?? "run";
  }
}

export class UnpricedModelError extends MeowGateError {
  public readonly model_id: string;

  public constructor(modelId: string) {
    super(`Model '${modelId}' has no registered price card; failing closed.`, {
      errorCode: "UNPRICED_MODEL",
      errorClass: ErrorClass.FATAL_SECURITY,
      retryable: false,
      statusCode: 400,
    });
    this.model_id = modelId;
  }
}

export class CircuitOpenError extends MeowGateError {
  public readonly target: string;

  public constructor(target: string) {
    super(`Circuit breaker OPEN for '${target}'.`, {
      errorCode: "CIRCUIT_OPEN",
      errorClass: ErrorClass.TRANSIENT_INFRA,
      retryable: false,
      statusCode: 503,
    });
    this.target = target;
  }
}

export function scrubExceptionChain(
  exc: unknown,
  options: { safeMessage?: string } = {},
): MeowGateError {
  const code = exc instanceof MeowGateError ? exc.error_code : "SANITIZED_ERROR";
  const eCls = exc instanceof MeowGateError ? exc.error_class : ErrorClass.TERMINAL_BUSINESS;
  const sanitized = new MeowGateError(options.safeMessage ?? "Sanitized internal error", {
    errorCode: code,
    errorClass: eCls,
    retryable: false,
  });
  // Ensure cause is explicitly absent so raw upstream stack/secret context never leaks
  (sanitized as { cause?: unknown }).cause = undefined;
  return sanitized;
}
