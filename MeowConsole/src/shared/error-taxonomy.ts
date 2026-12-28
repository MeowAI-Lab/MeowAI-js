/**
 * 4-Class Frontend Error Taxonomy & Actionable Recovery Classification (Stage 5).
 *
 * Classifies every HTTP / SSE / tool failure into one of 4 actionable categories:
 * 1. `transient_retryable`: 429 / 502 / 503 / 504 / timeout -> Retry from current step keeping context
 * 2. `permission_denied`: 401 / 403 / SoD / Kill Switch -> Request permission or switch to read-only path
 * 3. `validation_failed`: 400 / 422 / verifier rejected -> Field-level highlights
 * 4. `stream_interrupted`: network drop / aborted mid-stream -> Preserve partial output & resume
 */

export type ErrorCategory =
  | "transient_retryable"
  | "permission_denied"
  | "validation_failed"
  | "stream_interrupted";

export interface FieldValidationError {
  readonly field: string;
  readonly message: string;
}

export interface ClassifiedUiError {
  readonly category: ErrorCategory;
  readonly code: string;
  readonly httpStatus?: number;
  readonly message: string;
  readonly fieldErrors?: FieldValidationError[];
  readonly partialTextPreserved: boolean;
  readonly retryable: boolean;
  readonly recommendedActionLabel: string;
}

export function classifyUiError(input: {
  readonly status?: number;
  readonly code?: string;
  readonly message: string;
  readonly fieldErrors?: FieldValidationError[];
  readonly hasPartialOutput?: boolean;
}): ClassifiedUiError {
  const code = (input.code ?? "UNKNOWN_ERROR").toUpperCase();
  const status = input.status;
  const msg = input.message || "请求执行失败";

  if (
    input.hasPartialOutput &&
    (code.includes("STREAM") ||
      code.includes("ABORT") ||
      code.includes("DISCONNECT") ||
      code.includes("INTERRUPTED"))
  ) {
    return {
      category: "stream_interrupted",
      code,
      httpStatus: status,
      message: msg,
      partialTextPreserved: true,
      retryable: true,
      recommendedActionLabel: "基于已生成半成品继续",
    };
  }

  if (
    status === 401 ||
    status === 403 ||
    code.includes("DENIED") ||
    code.includes("FORBIDDEN") ||
    code.includes("UNAUTHORIZED") ||
    code.includes("KILL_SWITCH") ||
    code.includes("REGULATED_LICENSE")
  ) {
    return {
      category: "permission_denied",
      code,
      httpStatus: status,
      message: msg,
      partialTextPreserved: Boolean(input.hasPartialOutput),
      retryable: false,
      recommendedActionLabel: "申请权限 / 切只读模式",
    };
  }

  if (
    status === 400 ||
    status === 422 ||
    (input.fieldErrors && input.fieldErrors.length > 0) ||
    code.includes("INVALID") ||
    code.includes("VALIDATION") ||
    code.includes("VERIFIER_REJECTED")
  ) {
    return {
      category: "validation_failed",
      code,
      httpStatus: status,
      message: msg,
      fieldErrors: input.fieldErrors,
      partialTextPreserved: Boolean(input.hasPartialOutput),
      retryable: false,
      recommendedActionLabel: "定位并修正错误字段",
    };
  }

  if (
    status === 408 ||
    status === 429 ||
    (status !== undefined && status >= 500) ||
    code.includes("TIMEOUT") ||
    code.includes("RATE_LIMIT") ||
    code.includes("UNREACHABLE") ||
    code.includes("TRANSIENT")
  ) {
    return {
      category: "transient_retryable",
      code,
      httpStatus: status,
      message: msg,
      partialTextPreserved: Boolean(input.hasPartialOutput),
      retryable: true,
      recommendedActionLabel: "保留上下文从当前步重试",
    };
  }

  return {
    category: input.hasPartialOutput ? "stream_interrupted" : "transient_retryable",
    code,
    httpStatus: status,
    message: msg,
    partialTextPreserved: Boolean(input.hasPartialOutput),
    retryable: true,
    recommendedActionLabel: input.hasPartialOutput ? "基于已生成半成品继续" : "保留上下文从当前步重试",
  };
}
