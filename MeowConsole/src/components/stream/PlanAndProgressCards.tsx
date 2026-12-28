"use client";

/**
 * Semantic Streaming Cards (Stage 1):
 * - `PlanProgressStepper`: Live ordered execution steps from `plan_updated` / `node_started` / `node_completed`
 * - `McpProgressBar`: `ctx.report_progress` bar with large-file ETA & 1-click Move-to-Background (`Disconnect != Cancel`)
 * - `McpElicitCard`: Interactive `ctx.elicit` structured clarification form
 */

import React, { useState } from "react";
import {
  CheckCircle2,
  Circle,
  Clock,
  HelpCircle,
  Inbox,
  ListChecks,
  Loader2,
  Send,
  XCircle,
} from "lucide-react";
import type {
  McpElicitView,
  McpProgressView,
  PlanStepView,
} from "@/shared/protocol";

export function PlanProgressStepper({ steps }: { readonly steps: readonly PlanStepView[] }) {
  if (steps.length === 0) return null;
  const completedCount = steps.filter((s) => s.status === "completed").length;

  return (
    <div
      data-testid="plan-progress-stepper"
      className="my-2 rounded-xl border border-sky-500/30 bg-slate-950/80 p-3 text-xs"
    >
      <div className="mb-2 flex items-center justify-between text-[11px]">
        <span className="inline-flex items-center gap-1.5 font-semibold text-sky-200">
          <ListChecks className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
          <span>执行计划进度 ({completedCount}/{steps.length})</span>
        </span>
      </div>
      <ol className="space-y-1.5">
        {steps.map((step) => (
          <li
            key={step.stepId}
            data-testid={`plan-step-${step.stepId}`}
            className="flex items-start gap-2 text-[11px]"
          >
            {step.status === "completed" ? (
              <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" aria-hidden="true" />
            ) : step.status === "running" ? (
              <Loader2 className="mt-0.5 h-3.5 w-3.5 shrink-0 animate-spin text-sky-400" aria-hidden="true" />
            ) : step.status === "failed" ? (
              <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-400" aria-hidden="true" />
            ) : (
              <Circle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-slate-600" aria-hidden="true" />
            )}
            <div className="min-w-0 flex-1">
              <span
                className={
                  step.status === "completed"
                    ? "text-slate-300"
                    : step.status === "running"
                      ? "font-semibold text-white"
                      : step.status === "failed"
                        ? "text-rose-300"
                        : "text-slate-500"
                }
              >
                {step.label}
              </span>
              {step.detail && (
                <div className="text-[10px] text-slate-400">{step.detail}</div>
              )}
            </div>
          </li>
        ))}
      </ol>
    </div>
  );
}

export function McpProgressBar({
  progress,
  onMoveToBackground,
}: {
  readonly progress: McpProgressView;
  readonly onMoveToBackground?: (title: string, etaSeconds?: number) => void;
}) {
  const pct =
    progress.total && progress.total > 0
      ? Math.min(100, Math.max(0, Math.round((progress.progress / progress.total) * 100)))
      : null;

  return (
    <div
      data-testid={`mcp-progress-${progress.progressId}`}
      className="my-2 rounded-xl border border-indigo-500/35 bg-indigo-950/25 p-3 text-xs"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Loader2 className="h-3.5 w-3.5 animate-spin text-indigo-300" aria-hidden="true" />
          <span className="font-semibold text-indigo-100">
            {progress.toolName ? `MCP 进度 · ${progress.toolName}` : "任务进度上报"}
          </span>
          {pct !== null && (
            <span className="rounded bg-indigo-900/70 px-1.5 py-0.5 font-mono text-[10px] text-indigo-200">
              {pct}% ({progress.progress}/{progress.total})
            </span>
          )}
          {progress.etaSeconds !== undefined && (
            <span className="inline-flex items-center gap-1 text-[10px] text-amber-200">
              <Clock className="h-3 w-3" aria-hidden="true" />
              预计剩余 ~{Math.ceil(progress.etaSeconds)}s
            </span>
          )}
        </div>
        {progress.backgroundable && onMoveToBackground && (
          <button
            type="button"
            data-testid={`mcp-progress-bg-btn-${progress.progressId}`}
            onClick={() =>
              onMoveToBackground(
                progress.toolName ? `后台继续：${progress.toolName}` : "后台长耗时任务",
                progress.etaSeconds,
              )
            }
            className="inline-flex items-center gap-1 rounded-lg border border-sky-500/40 bg-sky-950/50 px-2 py-0.5 text-[11px] font-medium text-sky-200 hover:bg-sky-900/60"
          >
            <Inbox className="h-3 w-3" aria-hidden="true" />
            <span>切后台继续</span>
          </button>
        )}
      </div>

      {pct !== null && (
        <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
          <div
            className="h-full rounded-full bg-indigo-400 transition-all"
            style={{ width: `${pct}%` }}
          />
        </div>
      )}
      {progress.message && (
        <p className="mt-1.5 text-[11px] text-slate-300">{progress.message}</p>
      )}
    </div>
  );
}

export function McpElicitCard({
  elicit,
  runId,
  csrfToken,
  onSubmitted,
}: {
  readonly elicit: McpElicitView;
  readonly runId?: string;
  readonly csrfToken: string;
  readonly onSubmitted?: (responseText: string) => void;
}) {
  const [values, setValues] = useState<Record<string, string>>({});
  const [freeText, setFreeText] = useState("");
  const [responded, setResponded] = useState(elicit.responded);
  const [submitting, setSubmitting] = useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (submitting) return;
    const summary =
      elicit.fields.length > 0
        ? elicit.fields.map((f) => `${f.key}=${values[f.key] ?? ""}`).join("; ")
        : freeText.trim();
    if (!summary) return;
    setSubmitting(true);
    try {
      if (runId) {
        await fetch(`/api/runs/${encodeURIComponent(runId)}/steer`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "x-csrf-token": csrfToken,
          },
          body: JSON.stringify({ instruction: `[elicit:${elicit.elicitId}] ${summary}` }),
        });
      }
      setResponded(true);
      onSubmitted?.(summary);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <form
      onSubmit={(e) => void handleSubmit(e)}
      data-testid={`mcp-elicit-card-${elicit.elicitId}`}
      className="my-2 space-y-2 rounded-xl border border-amber-500/40 bg-amber-950/25 p-3 text-xs"
    >
      <div className="flex items-center justify-between gap-2">
        <span className="inline-flex items-center gap-1.5 font-semibold text-amber-200">
          <HelpCircle className="h-3.5 w-3.5 text-amber-400" aria-hidden="true" />
          <span>MCP 交互式征询 (ctx.elicit){elicit.toolName ? ` · ${elicit.toolName}` : ""}</span>
        </span>
        {responded && (
          <span className="rounded-full bg-emerald-950 px-2 py-0.5 text-[10px] font-semibold text-emerald-300">
            已提交补充
          </span>
        )}
      </div>
      <p className="text-slate-200">{elicit.prompt}</p>

      {!responded && (
        <>
          {elicit.fields.length > 0 ? (
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              {elicit.fields.map((f) => (
                <label key={f.key} className="flex flex-col gap-1 text-[11px] text-slate-300">
                  <span>
                    {f.label}
                    {f.required ? " *" : ""}
                  </span>
                  <input
                    type="text"
                    required={f.required}
                    placeholder={f.placeholder}
                    value={values[f.key] ?? ""}
                    onChange={(e) =>
                      setValues((prev) => ({ ...prev, [f.key]: e.target.value }))
                    }
                    className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-xs text-white"
                  />
                </label>
              ))}
            </div>
          ) : (
            <input
              type="text"
              required
              placeholder="输入补充参数后继续执行…"
              value={freeText}
              onChange={(e) => setFreeText(e.target.value)}
              className="w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
            />
          )}
          <button
            type="submit"
            disabled={submitting}
            data-testid={`mcp-elicit-submit-${elicit.elicitId}`}
            className="inline-flex items-center gap-1 rounded-lg bg-amber-600 px-3 py-1 font-semibold text-white hover:bg-amber-500 disabled:opacity-50"
          >
            <Send className="h-3 w-3" aria-hidden="true" />
            <span>提交并继续</span>
          </button>
        </>
      )}
    </form>
  );
}
