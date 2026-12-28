"use client";

/**
 * 4-Class Error Degradation & Recovery Surface (Stage 5).
 * Uses icon + text + accessible `role="alert"` (never color-only coding).
 */

import React from "react";
import { AlertCircle, Lock, RefreshCw, ShieldOff, WifiOff } from "lucide-react";
import type { ClassifiedUiError } from "@/shared/error-taxonomy";

interface ErrorRecoveryCardProps {
  readonly error: ClassifiedUiError;
  readonly onRetryFromStep?: () => void;
  readonly onSwitchReadOnly?: () => void;
  readonly onResumePartial?: () => void;
  readonly onDismiss?: () => void;
}

const CATEGORY_META: Record<
  ClassifiedUiError["category"],
  { readonly title: string; readonly cls: string }
> = {
  transient_retryable: {
    title: "瞬态限流 / 超时（可安全重试）",
    cls: "border-amber-500/50 bg-amber-950/40 text-amber-100",
  },
  permission_denied: {
    title: "权限不足 / 策略拦截",
    cls: "border-rose-500/50 bg-rose-950/45 text-rose-100",
  },
  validation_failed: {
    title: "参数 / 规则校验未通过",
    cls: "border-orange-500/50 bg-orange-950/45 text-orange-100",
  },
  stream_interrupted: {
    title: "流式连接中断（已保留半成品文本）",
    cls: "border-sky-500/50 bg-sky-950/40 text-sky-100",
  },
};

export function ErrorRecoveryCard({
  error,
  onRetryFromStep,
  onSwitchReadOnly,
  onResumePartial,
  onDismiss,
}: ErrorRecoveryCardProps) {
  const meta = CATEGORY_META[error.category];

  return (
    <div
      role="alert"
      data-testid={`error-recovery-${error.category}`}
      className={`border-b px-4 py-2.5 text-xs ${meta.cls}`}
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="flex items-start gap-2">
          {error.category === "transient_retryable" && (
            <RefreshCw className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />
          )}
          {error.category === "permission_denied" && (
            <Lock className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" aria-hidden="true" />
          )}
          {error.category === "validation_failed" && (
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-orange-400" aria-hidden="true" />
          )}
          {error.category === "stream_interrupted" && (
            <WifiOff className="mt-0.5 h-4 w-4 shrink-0 text-sky-400" aria-hidden="true" />
          )}
          <div className="space-y-1">
            <div className="font-semibold">
              {meta.title} · <code className="text-[11px]">{error.code}</code>
              {error.httpStatus ? ` (HTTP ${error.httpStatus})` : ""}
            </div>
            <p className="text-[11px] opacity-90">{error.message}</p>
            {error.fieldErrors && error.fieldErrors.length > 0 && (
              <ul
                data-testid="error-recovery-field-list"
                className="mt-1 list-disc space-y-0.5 pl-4 text-[11px]"
              >
                {error.fieldErrors.map((fe) => (
                  <li key={`${fe.field}:${fe.message}`}>
                    <code className="font-semibold">{fe.field}</code>：{fe.message}
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {error.category === "transient_retryable" && onRetryFromStep && (
            <button
              type="button"
              data-testid="error-action-retry"
              onClick={onRetryFromStep}
              className="inline-flex items-center gap-1 rounded-lg bg-amber-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-amber-500"
            >
              <RefreshCw className="h-3 w-3" aria-hidden="true" />
              <span>保留上下文从当前步重试</span>
            </button>
          )}
          {error.category === "permission_denied" && onSwitchReadOnly && (
            <button
              type="button"
              data-testid="error-action-readonly"
              onClick={onSwitchReadOnly}
              className="inline-flex items-center gap-1 rounded-lg bg-rose-700 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-rose-600"
            >
              <ShieldOff className="h-3 w-3" aria-hidden="true" />
              <span>切换只读查询路径</span>
            </button>
          )}
          {error.category === "stream_interrupted" && onResumePartial && (
            <button
              type="button"
              data-testid="error-action-resume-partial"
              onClick={onResumePartial}
              className="inline-flex items-center gap-1 rounded-lg bg-sky-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-sky-500"
            >
              <RefreshCw className="h-3 w-3" aria-hidden="true" />
              <span>基于半成品续写</span>
            </button>
          )}
          {onDismiss && (
            <button
              type="button"
              onClick={onDismiss}
              className="rounded border border-white/20 px-2 py-1 text-[11px] opacity-80 hover:opacity-100"
            >
              关闭
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
