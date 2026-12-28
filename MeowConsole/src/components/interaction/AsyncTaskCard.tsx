"use client";

/**
 * >15s Ambient Inbox Async Task Card (`async_task_card`).
 *
 * Enforces Stage-0 / Ch18.4 invariants:
 * - Immediately hands back `run_id` / `task_id` so the user can switch away safely
 * - Explicitly forbids optimistic UI (`optimisticUpdateAllowed === false`)
 * - Links directly to `/inbox` Ambient Inbox and supports explicit cancellation
 */

import React, { useState } from "react";
import Link from "next/link";
import { CheckCircle2, Clock, ExternalLink, Loader2, XCircle } from "lucide-react";
import type { AsyncTaskStatus } from "@/shared/interaction-modes";

export interface AsyncTaskCardProps {
  readonly taskId: string;
  readonly title: string;
  readonly status?: AsyncTaskStatus;
  readonly elapsedSeconds?: number;
  readonly thresholdSeconds?: number;
  readonly statusUrl?: string;
  readonly cancellable?: boolean;
  readonly csrfToken?: string;
  readonly onCancelled?: (taskId: string) => void;
}

export function AsyncTaskCard({
  taskId,
  title,
  status: initialStatus = "running_in_background",
  elapsedSeconds = 15,
  thresholdSeconds = 15,
  statusUrl,
  cancellable = true,
  csrfToken,
  onCancelled,
}: AsyncTaskCardProps) {
  const [status, setStatus] = useState<AsyncTaskStatus>(initialStatus);
  const [busy, setBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [prevPropStatus, setPrevPropStatus] = useState(initialStatus);
  if (prevPropStatus !== initialStatus) {
    setPrevPropStatus(initialStatus);
    setStatus(initialStatus);
  }

  async function handleCancel() {
    if (!csrfToken || busy) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = await fetch("/api/inbox/tasks", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-csrf-token": csrfToken,
        },
        body: JSON.stringify({ action: "cancel", taskId }),
      });
      if (!res.ok) {
        const d = (await res.json().catch(() => ({}))) as { error?: string };
        setErrorMsg(d.error ?? `HTTP_${res.status}`);
      } else {
        setStatus("cancelled");
        onCancelled?.(taskId);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "取消失败");
    } finally {
      setBusy(false);
    }
  }

  const isRunning = status === "running_in_background";

  return (
    <div
      data-testid={`async-task-card-${taskId}`}
      className="my-2 rounded-xl border border-sky-500/40 bg-slate-900/90 p-3 text-xs shadow-sm"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          {isRunning ? (
            <Loader2 className="h-4 w-4 animate-spin text-sky-400" aria-hidden="true" />
          ) : status === "completed" ? (
            <CheckCircle2 className="h-4 w-4 text-emerald-400" aria-hidden="true" />
          ) : (
            <XCircle className="h-4 w-4 text-rose-400" aria-hidden="true" />
          )}
          <span className="font-semibold text-white">{title}</span>
          <span className="rounded-full border border-sky-500/40 bg-sky-950/60 px-2 py-0.5 font-mono text-[10px] text-sky-200">
            &gt;{thresholdSeconds}s 后台任务
          </span>
        </div>
        <span
          data-testid={`async-task-status-${taskId}`}
          className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
            isRunning
              ? "bg-amber-950 text-amber-200"
              : status === "completed"
                ? "bg-emerald-950 text-emerald-200"
                : "bg-slate-800 text-slate-300"
          }`}
        >
          {status}
        </span>
      </div>

      <div className="mt-2 flex flex-wrap items-center gap-3 font-mono text-[11px] text-slate-400">
        <span>
          run_id / task_id: <code className="text-sky-300">{taskId}</code>
        </span>
        <span className="inline-flex items-center gap-1">
          <Clock className="h-3 w-3" aria-hidden="true" />
          已耗时 {elapsedSeconds.toFixed(1)}s
        </span>
        <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-amber-300">
          严禁乐观更新 (Server-Authoritative)
        </span>
      </div>

      <p className="mt-1.5 text-[11px] text-slate-300">
        已转为异步后台执行，您可以放心切换至其他页面工作；终态与 L2 审批将自动收口至环境收件箱。
      </p>

      {errorMsg && (
        <div role="alert" className="mt-2 rounded bg-rose-950/50 px-2 py-1 text-[11px] text-rose-200">
          操作失败：{errorMsg}
        </div>
      )}

      <div className="mt-2.5 flex flex-wrap items-center gap-2">
        <Link
          href="/inbox"
          className="inline-flex items-center gap-1 rounded-lg border border-sky-500/40 bg-sky-950/50 px-2.5 py-1 text-[11px] font-medium text-sky-200 hover:bg-sky-900/60"
        >
          <ExternalLink className="h-3 w-3" aria-hidden="true" />
          <span>前往环境收件箱追踪</span>
        </Link>
        {statusUrl && (
          <code className="rounded bg-slate-950 px-2 py-1 text-[10px] text-slate-400">
            {statusUrl}
          </code>
        )}
        {isRunning && cancellable && csrfToken && (
          <button
            type="button"
            disabled={busy}
            data-testid={`async-task-cancel-${taskId}`}
            onClick={() => void handleCancel()}
            className="ml-auto rounded-lg border border-rose-500/50 bg-rose-950/40 px-2.5 py-1 text-[11px] font-medium text-rose-200 hover:bg-rose-900/60 disabled:opacity-50"
          >
            {busy ? "取消中…" : "取消后台任务"}
          </button>
        )}
      </div>
    </div>
  );
}
