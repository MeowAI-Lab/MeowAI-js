"use client";

/**
 * CUA / Browser Human Takeover Overlay (Stage 4: Take Control / Return Control).
 *
 * - Displays live viewport metadata & sensitive-path warning (`/login`, `/2fa`, `/captcha`, `/checkout`, `/pay`)
 * - Lets human operator click `Take Control` to claim exclusive browser control without exposing passwords to the model
 * - Lets human operator click `Return Control` to hand control back safely (scrubbed context only)
 */

import React, { useState } from "react";
import { Hand, Play, ShieldAlert, ShieldCheck } from "lucide-react";
import { detectSensitiveTakeoverUrl, type TakeoverState } from "@/shared/takeover-guard";

interface TakeControlOverlayProps {
  readonly runId: string;
  readonly currentUrl: string;
  readonly initialState?: TakeoverState;
  readonly csrfToken: string;
  readonly onStateChange?: (nextState: TakeoverState) => void;
}

export function TakeControlOverlay({
  runId,
  currentUrl,
  initialState,
  csrfToken,
  onStateChange,
}: TakeControlOverlayProps) {
  const urlCheck = detectSensitiveTakeoverUrl(currentUrl);
  const [state, setState] = useState<TakeoverState>(
    initialState ?? (urlCheck.sensitive ? "takeover_required" : "agent_driving"),
  );
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  async function sendTakeover(action: "take_control" | "return_control") {
    if (busy) return;
    setBusy(true);
    setStatusMsg(null);
    try {
      const res = await fetch(`/api/runs/${encodeURIComponent(runId)}/takeover`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-csrf-token": csrfToken,
        },
        body: JSON.stringify({
          action,
          currentUrl,
          note: note.trim() || undefined,
          pageContext: {
            viewportUrl: currentUrl,
            humanVerified: action === "return_control",
          },
        }),
      });
      const data = (await res.json().catch(() => ({}))) as {
        ok?: boolean;
        takeoverState?: TakeoverState;
        error?: string;
      };
      if (res.ok && data.ok && data.takeoverState) {
        setState(data.takeoverState);
        onStateChange?.(data.takeoverState);
        setStatusMsg(
          action === "take_control"
            ? "已切入人工独占接管模式：Agent 视觉/DOM 采样已暂停，明文密码与验证码不会进入模型上下文。"
            : "已安全交还控制权给 Agent（所有敏感凭证字段均已剥离清洗）。",
        );
      } else {
        setStatusMsg(`操作失败：${data.error ?? `HTTP_${res.status}`}`);
      }
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : "网络错误");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section
      aria-label="CUA 浏览器人机接管控制面"
      data-testid="take-control-overlay"
      className={`rounded-xl border p-3 text-xs ${
        state === "human_in_control"
          ? "border-emerald-500/50 bg-emerald-950/30"
          : urlCheck.sensitive || state === "takeover_required"
            ? "border-amber-500/60 bg-amber-950/35"
            : "border-slate-700 bg-slate-900/80"
      }`}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          {urlCheck.sensitive ? (
            <ShieldAlert className="h-4 w-4 text-amber-400" aria-hidden="true" />
          ) : (
            <ShieldCheck className="h-4 w-4 text-sky-400" aria-hidden="true" />
          )}
          <span className="font-semibold text-white">CUA 浏览器人机接管 (Take Control)</span>
          <span
            data-testid="takeover-state-badge"
            className="rounded-full bg-slate-900 px-2 py-0.5 font-mono text-[10px] text-amber-200"
          >
            {state}
          </span>
        </div>
        <code className="max-w-md truncate rounded bg-slate-950 px-2 py-0.5 text-[10px] text-slate-300">
          {currentUrl || "about:blank"}
        </code>
      </div>

      {urlCheck.sensitive && (
        <div
          role="alert"
          data-testid="takeover-sensitive-banner"
          className="mt-2 rounded-lg border border-amber-500/40 bg-amber-950/50 px-2.5 py-1.5 text-[11px] text-amber-100"
        >
          {urlCheck.reason}
        </div>
      )}

      <div className="mt-2 flex flex-wrap items-center gap-2">
        <input
          type="text"
          value={note}
          onChange={(e) => setNote(e.target.value)}
          placeholder="可选：交还控制权给 Agent 时的非敏感备注（禁止填写密码）"
          className="min-w-[200px] flex-1 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs text-white"
        />
        {state !== "human_in_control" ? (
          <button
            type="button"
            disabled={busy}
            data-testid="take-control-btn"
            onClick={() => void sendTakeover("take_control")}
            className="inline-flex items-center gap-1 rounded-lg bg-amber-600 px-3 py-1.5 font-semibold text-white hover:bg-amber-500 disabled:opacity-50"
          >
            <Hand className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Take Control (人工接管)</span>
          </button>
        ) : (
          <button
            type="button"
            disabled={busy}
            data-testid="return-control-btn"
            onClick={() => void sendTakeover("return_control")}
            className="inline-flex items-center gap-1 rounded-lg bg-emerald-600 px-3 py-1.5 font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
          >
            <Play className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Return Control (交还 Agent 续跑)</span>
          </button>
        )}
      </div>

      {statusMsg && (
        <div
          role="status"
          data-testid="takeover-status-msg"
          className="mt-2 text-[11px] text-slate-200"
        >
          {statusMsg}
        </div>
      )}
    </section>
  );
}
