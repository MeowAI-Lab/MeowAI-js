/**
 * Typed, sanitized domain exceptions for MeowRAG.
 *
 * Every exception carries `safePublicMessage` so REST/MCP layers NEVER leak
 * internal tracebacks, SQL strings, or inner exception causes.
 */

export interface MeowRAGErrorOptions {
  safePublicMessage?: string | null;
  recoverableHint?: string | null;
  retryable?: boolean;
}

export class MeowRAGError extends Error {
  public readonly code: string = "INTERNAL_ERROR";
  public readonly retryable: boolean = false;
  public readonly safePublicMessage: string;
  public readonly recoverableHint: string | null;

  public constructor(message: string, options: MeowRAGErrorOptions = {}) {
    super(message);
    this.name = new.target.name;
    this.safePublicMessage = options.safePublicMessage ?? "An internal processing error occurred.";
    this.recoverableHint = options.recoverableHint ?? null;
    if (options.retryable !== undefined) {
      this.retryable = options.retryable;
    }
  }
}

export class AuthContextError extends MeowRAGError {
  public override readonly code: string;
  public readonly statusCode: number;

  public constructor(
    message = "Verified RequestContext is required.",
    options: { statusCode?: number; code?: string } = {},
  ) {
    super(message, {
      safePublicMessage:
        options.statusCode === 403
          ? "Token audience or authorization scope is not permitted for this resource."
          : "Authentication context is missing or invalid.",
    });
    this.code = options.code ?? "AUTH_CONTEXT_MISSING";
    this.statusCode = options.statusCode ?? 401;
  }
}

export class TenantAccessDeniedError extends MeowRAGError {
  public override readonly code = "TENANT_ACCESS_DENIED";

  public constructor(message = "Access denied by tenant/ACL boundary.") {
    super(message, {
      safePublicMessage: "You do not have permission to access the requested resource.",
    });
  }
}

export class BudgetExceededError extends MeowRAGError {
  public override readonly code = "BUDGET_EXCEEDED";

  public constructor(message = "Per-run hard budget exceeded.") {
    super(message, {
      safePublicMessage: "Request cost budget has been exhausted.",
    });
  }
}

export class BudgetBlockedError extends MeowRAGError {
  public override readonly code = "BUDGET_BLOCKED_FAIL_CLOSED";

  public constructor(message = "Run budget permanently blocked (Fail-Closed).") {
    super(message, {
      safePublicMessage:
        "Run was halted due to an unrecoverable upstream failure; retry in a new run.",
    });
  }
}

export class CitationVerificationError extends MeowRAGError {
  public override readonly code = "CITATION_VERIFICATION_FAILED";

  public constructor(message: string, options: { recoverableHint?: string | null } = {}) {
    super(message, {
      safePublicMessage: "Response could not be verified against authorized knowledge sources.",
      recoverableHint: options.recoverableHint ?? null,
    });
  }
}

export class PromptInjectionBlockedError extends MeowRAGError {
  public override readonly code = "PROMPT_INJECTION_BLOCKED";

  public constructor(message = "Potential prompt injection or exfiltration detected.") {
    super(message, {
      safePublicMessage: "Request blocked by security policy.",
    });
  }
}

export class ToolLoopDetectedError extends MeowRAGError {
  public override readonly code = "TOOL_LOOP_DETECTED";

  public constructor(toolName: string) {
    super(`Repeated identical tool call detected for '${toolName}'.`, {
      safePublicMessage: "Retrieval loop terminated to prevent redundant execution.",
      recoverableHint:
        `Do not call '${toolName}' again with identical arguments. ` +
        "Try a different query, use kb_outline/kb_fetch, or synthesize an answer.",
    });
  }
}

export class ToolCircuitOpenError extends MeowRAGError {
  public override readonly code = "TOOL_CIRCUIT_OPEN";

  public constructor(toolName: string, strikes: number) {
    super(
      `Tool '${toolName}' tripped 3-strike circuit breaker after ${strikes} consecutive failures.`,
      {
        safePublicMessage: `Tool '${toolName}' is temporarily disabled for this run.`,
        recoverableHint: `Tool '${toolName}' is unavailable. Use another tool or explain the gap.`,
      },
    );
  }
}

export class EmbeddingDimensionMismatchError extends MeowRAGError {
  public override readonly code = "EMBEDDING_DIMENSION_MISMATCH";
}

export class VectorSpaceProvenanceError extends MeowRAGError {
  public override readonly code = "VECTOR_SPACE_PROVENANCE_FAILED";
}

export class OptimisticLockConflictError extends MeowRAGError {
  public override readonly code = "OPTIMISTIC_LOCK_CONFLICT";

  public constructor(message = "Resource version conflict.") {
    super(message, {
      safePublicMessage: "The resource was modified concurrently; please refresh and retry.",
    });
  }
}

export class KillSwitchActiveError extends MeowRAGError {
  public override readonly code = "KILL_SWITCH_ACTIVE";

  public constructor(message = "Service kill switch is active.") {
    super(message, {
      safePublicMessage: "Service is temporarily paused for maintenance.",
    });
  }
}

export class ToolSheddedError extends MeowRAGError {
  public override readonly code = "TOOL_SHEDDED";

  public constructor(toolName: string) {
    super(`Tool '${toolName}' is disabled by runtime capability shedding.`, {
      safePublicMessage: `Capability '${toolName}' is temporarily disabled.`,
      recoverableHint: `'${toolName}' is disabled by operations policy. Fall back to read-only retrieval.`,
    });
  }
}
