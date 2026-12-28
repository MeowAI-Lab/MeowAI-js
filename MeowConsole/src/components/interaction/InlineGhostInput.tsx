"use client";

/**
 * <1s Inline Ghost Completion Input (Stage 0 Inline Mode).
 *
 * Silently triggers sub-second completion via `POST /api/inline/complete` after a short pause,
 * cancels superseded requests via `AbortController`, and lets users press:
 * - `Tab` to accept ghost completion
 * - `Esc` to dismiss ghost completion
 */

import React, { useEffect, useRef, useState } from "react";

interface InlineGhostInputProps {
  readonly value: string;
  readonly onChange: (next: string) => void;
  readonly csrfToken: string;
  readonly enabled: boolean;
  readonly mode?: "sql" | "reply" | "command";
  readonly debounceMs?: number;
  readonly placeholder?: string;
  readonly disabled?: boolean;
}

export function InlineGhostInput({
  value,
  onChange,
  csrfToken,
  enabled,
  mode = "command",
  debounceMs = 240,
  placeholder = "输入问题或指令，发送至已选后端服务…",
  disabled = false,
}: InlineGhostInputProps) {
  const [ghost, setGhost] = useState<{ readonly prefix: string; readonly text: string } | null>(
    null,
  );
  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    abortRef.current?.abort();
    if (!enabled || disabled || value.trim().length < 2) {
      return;
    }

    const ctrl = new AbortController();
    abortRef.current = ctrl;
    const timer = setTimeout(() => {
      void fetch("/api/inline/complete", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(csrfToken ? { "x-csrf-token": csrfToken } : {}),
        },
        body: JSON.stringify({ prefix: value, mode }),
        signal: ctrl.signal,
      })
        .then((r) => (r.ok ? r.json() : null))
        .then((d: { suggestion?: string } | null) => {
          if (!ctrl.signal.aborted) {
            const nextText = typeof d?.suggestion === "string" ? d.suggestion : "";
            setGhost(nextText ? { prefix: value, text: nextText } : null);
          }
        })
        .catch(() => {
          if (!ctrl.signal.aborted) setGhost(null);
        });
    }, debounceMs);

    return () => {
      clearTimeout(timer);
      ctrl.abort();
    };
  }, [csrfToken, debounceMs, disabled, enabled, mode, value]);

  const suggestion =
    enabled && !disabled && value.trim().length >= 2 && ghost?.prefix === value
      ? ghost.text
      : "";

  return (
    <div className="relative flex-1">
      <input
        type="text"
        value={value}
        disabled={disabled}
        data-testid="workspace-chat-input"
        onChange={(e) => {
          setGhost(null);
          onChange(e.target.value);
        }}
        onKeyDown={(e) => {
          if (e.key === "Tab" && suggestion) {
            e.preventDefault();
            onChange(value + suggestion);
            setGhost(null);
          } else if (e.key === "Escape" && suggestion) {
            e.preventDefault();
            setGhost(null);
          }
        }}
        placeholder={placeholder}
        className="w-full rounded-xl border border-slate-700 bg-slate-900 px-3.5 py-2.5 text-sm text-white placeholder:text-slate-500 focus:border-sky-500 focus:outline-none disabled:opacity-60"
      />
      {suggestion && (
        <div
          data-testid="inline-ghost-suggestion"
          className="mt-1 flex items-center justify-between gap-2 rounded-lg border border-sky-500/30 bg-slate-900/95 px-2.5 py-1 text-[11px] text-slate-400"
        >
          <span className="truncate font-mono text-sky-200/80">
            <span className="opacity-50">{value.slice(-24)}</span>
            <strong className="text-sky-300">{suggestion}</strong>
          </span>
          <span className="shrink-0 font-mono text-[10px] text-slate-400">
            <kbd className="rounded bg-slate-800 px-1 py-0.5 text-sky-200">Tab</kbd> 采纳 ·{" "}
            <kbd className="rounded bg-slate-800 px-1 py-0.5 text-slate-300">Esc</kbd> 放弃
          </span>
        </div>
      )}
    </div>
  );
}
