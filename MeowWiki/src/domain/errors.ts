/**
 * Typed, sanitized domain exceptions for MeowWiki.
 */

export interface MeowWikiErrorOptions {
  safePublicMessage?: string | null;
  recoverableHint?: string | null;
  retryable?: boolean;
}

export class MeowWikiError extends Error {
  public readonly code: string = "INTERNAL_ERROR";
  public readonly retryable: boolean = false;
  public readonly safePublicMessage: string;
  public readonly recoverableHint: string | null;

  public constructor(message: string, options: MeowWikiErrorOptions = {}) {
    super(message);
    this.name = new.target.name;
    this.safePublicMessage = options.safePublicMessage ?? "An internal processing error occurred.";
    this.recoverableHint = options.recoverableHint ?? null;
    if (options.retryable !== undefined) {
      this.retryable = options.retryable;
    }
  }
}

export class AuthContextError extends MeowWikiError {
  public override readonly code = "AUTH_CONTEXT_MISSING";

  public constructor(message = "Verified RequestContext is required.") {
    super(message, {
      safePublicMessage: "Authentication context is missing or invalid.",
    });
  }
}

export class TenantAccessDeniedError extends MeowWikiError {
  public override readonly code: string = "TENANT_ACCESS_DENIED";

  public constructor(
    message = "Access denied by tenant/ACL boundary.",
    options: MeowWikiErrorOptions = {},
  ) {
    super(message, {
      safePublicMessage:
        options.safePublicMessage ?? "You do not have permission to access the requested resource.",
      recoverableHint: options.recoverableHint,
      retryable: options.retryable,
    });
  }
}

export class AudienceMismatchError extends TenantAccessDeniedError {
  public override readonly code = "TOKEN_AUD_MISMATCH";
  public readonly statusCode = 403;

  public constructor(message = "Token audience (RFC 8707 aud) mismatch.") {
    super(message, {
      safePublicMessage: "Token audience (RFC 8707 aud) mismatch.",
    });
  }
}

export class WikiWriteForbiddenError extends TenantAccessDeniedError {
  public override readonly code = "WIKI_WRITE_FORBIDDEN";

  public constructor(
    message = "Wiki write requires an authorized writer/editor/engineer/maintainer/admin role.",
  ) {
    super(message, {
      safePublicMessage:
        "WIKI_WRITE_FORBIDDEN: Wiki write requires an authorized role (admin, editor, engineer, writer, or maintainer).",
    });
  }
}

export class WikiPageNotFoundError extends MeowWikiError {
  public override readonly code = "WIKI_PAGE_NOT_FOUND";

  public constructor(slug: string) {
    super(`Wiki page '${slug}' not found or access denied.`, {
      safePublicMessage: "Wiki page not found or access denied.",
    });
  }
}

export class BudgetExceededError extends MeowWikiError {
  public override readonly code = "BUDGET_EXCEEDED";

  public constructor(message = "Per-run hard budget exceeded.") {
    super(message, { safePublicMessage: "Request cost budget has been exhausted." });
  }
}

export class BudgetBlockedError extends MeowWikiError {
  public override readonly code = "BUDGET_BLOCKED_FAIL_CLOSED";

  public constructor(message = "Run budget permanently blocked (Fail-Closed).") {
    super(message, {
      safePublicMessage:
        "Run was halted due to an unrecoverable upstream failure; retry in a new run.",
    });
  }
}

export class CitationVerificationError extends MeowWikiError {
  public override readonly code = "CITATION_VERIFICATION_FAILED";

  public constructor(message: string, options: { recoverableHint?: string | null } = {}) {
    super(message, {
      safePublicMessage: "Response could not be verified against authorized knowledge sources.",
      recoverableHint: options.recoverableHint ?? null,
    });
  }
}

export class PromptInjectionBlockedError extends MeowWikiError {
  public override readonly code = "PROMPT_INJECTION_BLOCKED";

  public constructor(message = "Potential prompt injection or exfiltration detected.") {
    super(message, { safePublicMessage: "Request blocked by security policy." });
  }
}

export class ToolLoopDetectedError extends MeowWikiError {
  public override readonly code = "TOOL_LOOP_DETECTED";

  public constructor(toolName: string) {
    super(`Repeated identical tool call detected for '${toolName}'.`, {
      safePublicMessage: "Retrieval loop terminated to prevent redundant execution.",
      recoverableHint: `Do not call '${toolName}' again with identical arguments.`,
    });
  }
}

export class ToolCircuitOpenError extends MeowWikiError {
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

export class EmbeddingDimensionMismatchError extends MeowWikiError {
  public override readonly code = "EMBEDDING_DIMENSION_MISMATCH";
}

export class VectorSpaceProvenanceError extends MeowWikiError {
  public override readonly code = "VECTOR_SPACE_PROVENANCE_FAILED";
}

export class OptimisticLockConflictError extends MeowWikiError {
  public override readonly code = "OPTIMISTIC_LOCK_CONFLICT";

  public constructor(message = "Resource version conflict.") {
    super(message, {
      safePublicMessage: "The resource was modified concurrently; please refresh and retry.",
    });
  }
}

export class KillSwitchActiveError extends MeowWikiError {
  public override readonly code = "KILL_SWITCH_ACTIVE";

  public constructor(message = "Service kill switch is active.") {
    super(message, {
      safePublicMessage: "Service is temporarily paused for maintenance.",
    });
  }
}

export class ToolSheddedError extends MeowWikiError {
  public override readonly code = "TOOL_SHEDDED";

  public constructor(toolName: string) {
    super(`Tool '${toolName}' is disabled by runtime capability shedding.`, {
      safePublicMessage: `Capability '${toolName}' is temporarily disabled.`,
      recoverableHint: `'${toolName}' is disabled by operations policy. Fall back to read-only retrieval.`,
    });
  }
}
