"use client";

/**
 * Echo Brief Confirmation Card (Stage 0 Thinking-Out-Loud / Voice Dictation Read-Back).
 *
 * Strictly isolates:
 * 1) User Verbatim Quotes (用户原话)
 * 2) Model Inferences & Open Questions (模型推断与待核对假设)
 * Never executes spoken/unstructured oral requests before explicit user confirmation or revision!
 */

import React, { useState } from "react";
import { CheckCircle2, Edit3, HelpCircle, MessageSquareQuote, Sparkles, XCircle } from "lucide-react";

export interface EchoBriefCardProps {
  readonly runId: string;
  readonly briefId: string;
  readonly verbatimQuotes: readonly string[];
  readonly modelInferences: readonly string[];
  readonly proposedGoal: string;
  readonly constraints?: readonly string[];
  readonly openQuestions?: readonly string[];
  readonly revisionsDetected?: readonly string[];
  readonly confirmed?: boolean;
  readonly csrfToken: string;
  readonly onResolved?: (action: "confirm" | "revise" | "cancel", effectiveGoal: string) => void;
}

export function EchoBriefCard({
  runId,
  briefId,
  verbatimQuotes,
  modelInferences,
  proposedGoal,
  constraints = [],
  openQuestions = [],
  revisionsDetected = [],
  confirmed: initialConfirmed = false,
  csrfToken,
  onResolved,
}: EchoBriefCardProps) {
  const [status, setStatus] = useState<"pending" | "confirmed" | "revised" | "cancelled">(
    initialConfirmed ? "confirmed" : "pending",
  );
  const [editOpen, setEditOpen] = useState(false);
  const [revisedText, setRevisedText] = useState(proposedGoal);
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [prevConfirmed, setPrevConfirmed] = useState(initialConfirmed);
  if (prevConfirmed !== initialConfirmed) {
    setPrevConfirmed(initialConfirmed);
    if (initialConfirmed && status === "pending") {
      setStatus("confirmed");
    }
  }

  async function submitResolution(action: "confirm" | "revise" | "cancel") {
    if (submitting) return;
    if (action === "revise" && !revisedText.trim()) {
      setErrorMsg("修订后的执行目标不能为空。");
      return;
    }
    setSubmitting(true);
    setErrorMsg(null);
    try {
      const res = await fetch(`/api/runs/${encodeURIComponent(runId)}/echo-brief`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-csrf-token": csrfToken,
        },
        body: JSON.stringify({
          briefId,
          action,
          revisedInput: action === "revise" ? revisedText.trim() : undefined,
        }),
      });
      if (!res.ok) {
        const d = (await res.json().catch(() => ({}))) as { error?: string; message?: string };
        setErrorMsg(d.message ?? d.error ?? `HTTP_${res.status}`);
        return;
      }
      const nextStatus =
        action === "confirm" ? "confirmed" : action === "revise" ? "revised" : "cancelled";
      setStatus(nextStatus);
      setEditOpen(false);
      onResolved?.(action, action === "revise" ? revisedText.trim() : proposedGoal);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "提交回声确认失败");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <section
      aria-label={`Echo Brief 意图确认简报 ${briefId}`}
      data-testid={`echo-brief-card-${briefId}`}
      className="my-2.5 rounded-2xl border border-sky-500/45 bg-slate-900/90 p-3.5 text-xs shadow"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-2">
        <div className="flex items-center gap-2">
          <MessageSquareQuote className="h-4 w-4 text-sky-400" aria-hidden="true" />
          <span className="font-semibold text-sky-100">Echo Brief 回声确认简报（确认后再执行）</span>
          <code className="rounded bg-slate-950 px-1.5 py-0.5 text-[10px] text-slate-400">
            {briefId}
          </code>
        </div>
        <span
          data-testid={`echo-brief-status-${briefId}`}
          className={`rounded-full px-2 py-0.5 text-[10px] font-bold ${
            status === "confirmed" || status === "revised"
              ? "bg-emerald-950 text-emerald-200"
              : status === "cancelled"
                ? "bg-slate-800 text-slate-400"
                : "bg-amber-950 text-amber-200"
          }`}
        >
          {status === "pending"
            ? "待人工确认"
            : status === "confirmed"
              ? "已确认执行"
              : status === "revised"
                ? "已修订确认"
                : "已取消执行"}
        </span>
      </div>

      {/* Proposed Goal */}
      <div className="mt-2.5 rounded-lg border border-sky-500/30 bg-sky-950/25 px-3 py-2">
        <div className="text-[10px] font-semibold uppercase tracking-wide text-sky-300">
          拟执行目标
        </div>
        <div className="mt-0.5 text-sm font-medium text-white">
          {status === "revised" ? revisedText : proposedGoal || "（等待澄清目标）"}
        </div>
      </div>

      {/* Strict Isolation: User Verbatim Quotes vs Model Inferences */}
      <div className="mt-2.5 grid grid-cols-1 gap-2.5 sm:grid-cols-2">
        <div
          data-testid={`echo-brief-verbatim-${briefId}`}
          className="rounded-xl border border-emerald-500/35 bg-emerald-950/20 p-2.5"
        >
          <div className="mb-1.5 flex items-center gap-1.5 text-[11px] font-semibold text-emerald-300">
            <MessageSquareQuote className="h-3.5 w-3.5" aria-hidden="true" />
            <span>用户原话（Verbatim Quotes · 原始事实）</span>
          </div>
          {verbatimQuotes.length === 0 ? (
            <p className="text-[11px] text-slate-400">暂无摘录原话</p>
          ) : (
            <ul className="list-disc space-y-1 pl-4 text-[11px] text-emerald-100">
              {verbatimQuotes.map((q, i) => (
                <li key={i}>“{q}”</li>
              ))}
            </ul>
          )}
        </div>

        <div
          data-testid={`echo-brief-inferences-${briefId}`}
          className="rounded-xl border border-amber-500/35 bg-amber-950/20 p-2.5"
        >
          <div className="mb-1.5 flex items-center gap-1.5 text-[11px] font-semibold text-amber-300">
            <Sparkles className="h-3.5 w-3.5" aria-hidden="true" />
            <span>模型推断与提取字段（Model Inferences · 需核实）</span>
          </div>
          {modelInferences.length === 0 ? (
            <p className="text-[11px] text-slate-400">无额外模型推断</p>
          ) : (
            <ul className="list-disc space-y-1 pl-4 text-[11px] text-amber-100">
              {modelInferences.map((inf, i) => (
                <li key={i}>{inf}</li>
              ))}
            </ul>
          )}
        </div>
      </div>

      {/* Constraints, Revisions & Open Questions */}
      {(constraints.length > 0 || revisionsDetected.length > 0 || openQuestions.length > 0) && (
        <div className="mt-2.5 space-y-1.5 rounded-lg border border-slate-800 bg-slate-950/70 p-2.5 text-[11px]">
          {constraints.length > 0 && (
            <div className="text-slate-300">
              <strong className="text-sky-300">已锁定约束：</strong>
              {constraints.join("；")}
            </div>
          )}
          {revisionsDetected.length > 0 && (
            <div className="text-amber-200">
              <strong>检测到口述中途改口：</strong>
              {revisionsDetected.join("；")}
            </div>
          )}
          {openQuestions.length > 0 && (
            <div className="flex items-start gap-1.5 text-rose-200">
              <HelpCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-400" aria-hidden="true" />
              <span>
                <strong>未决问题：</strong>
                {openQuestions.join("；")}
              </span>
            </div>
          )}
        </div>
      )}

      {editOpen && status === "pending" && (
        <div className="mt-2.5 space-y-1.5 rounded-lg border border-sky-500/40 bg-slate-950 p-2.5">
          <label className="block text-[11px] font-medium text-sky-200">
            修订确认后的执行目标：
            <textarea
              rows={2}
              data-testid={`echo-brief-revise-input-${briefId}`}
              value={revisedText}
              onChange={(e) => setRevisedText(e.target.value)}
              className="mt-1 w-full rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
            />
          </label>
          <div className="flex justify-end gap-2">
            <button
              type="button"
              disabled={submitting}
              data-testid={`echo-brief-revise-submit-${briefId}`}
              onClick={() => void submitResolution("revise")}
              className="rounded-lg bg-sky-600 px-3 py-1 font-semibold text-white hover:bg-sky-500 disabled:opacity-50"
            >
              按修订目标执行
            </button>
          </div>
        </div>
      )}

      {errorMsg && (
        <div role="alert" className="mt-2 rounded bg-rose-950/50 px-2.5 py-1.5 text-[11px] text-rose-200">
          {errorMsg}
        </div>
      )}

      {status === "pending" && (
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={submitting}
            data-testid={`echo-brief-confirm-${briefId}`}
            onClick={() => void submitResolution("confirm")}
            className="inline-flex items-center gap-1 rounded-lg bg-emerald-600 px-3 py-1.5 font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
          >
            <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
            <span>确认无误并执行</span>
          </button>
          <button
            type="button"
            disabled={submitting}
            data-testid={`echo-brief-revise-toggle-${briefId}`}
            onClick={() => setEditOpen((v) => !v)}
            className="inline-flex items-center gap-1 rounded-lg border border-sky-500/50 bg-sky-950/40 px-3 py-1.5 font-medium text-sky-200 hover:bg-sky-900/60"
          >
            <Edit3 className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{editOpen ? "收起修订" : "修正推断后执行"}</span>
          </button>
          <button
            type="button"
            disabled={submitting}
            data-testid={`echo-brief-cancel-${briefId}`}
            onClick={() => void submitResolution("cancel")}
            className="inline-flex items-center gap-1 rounded-lg border border-rose-500/50 bg-rose-950/40 px-3 py-1.5 font-medium text-rose-200 hover:bg-rose-900/60"
          >
            <XCircle className="h-3.5 w-3.5" aria-hidden="true" />
            <span>取消不执行</span>
          </button>
        </div>
      )}
    </section>
  );
}
