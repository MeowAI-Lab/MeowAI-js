"use client";

/**
 * In-Place UX Margin Conflict Advisor (Stage 0 Ripple-Style In-Place UX).
 *
 * Watches editor text changes and after a quiet ~2s pause (configurable `pauseMs`),
 * silently scans for factual/numeric contradictions, contested KB claims, TODO blockers,
 * and Trojan Source BiDi chars, surfacing Numbered Margin Markers (`[1]`, `[2]`, ...)
 * for in-place Apply / Edit / Dismiss without opening a chat window!
 */

import React, { useEffect, useState } from "react";
import { AlertTriangle, Check, Edit3, EyeOff, Sparkles } from "lucide-react";
import type { ConflictRecord } from "@/shared/citation-types";
import {
  scanInPlaceDocumentConflicts,
  type InPlaceConflictMarker,
} from "@/shared/interaction-modes";

interface InPlaceMarginAdvisorProps {
  readonly content: string;
  readonly knownConflicts?: readonly ConflictRecord[];
  /** Quiet typing pause before silent conflict scan (default ~2000ms per Stage 0 spec) */
  readonly pauseMs?: number;
  readonly onApplyLineFix: (lineNo: number, fixedLine: string) => void;
}

export function InPlaceMarginAdvisor({
  content,
  knownConflicts = [],
  pauseMs = 2000,
  onApplyLineFix,
}: InPlaceMarginAdvisorProps) {
  const [scanResult, setScanResult] = useState<{
    readonly forContent: string;
    readonly items: InPlaceConflictMarker[];
  }>({ forContent: "", items: [] });
  const [dismissedIds, setDismissedIds] = useState<ReadonlySet<string>>(new Set());
  const [activeMarkerId, setActiveMarkerId] = useState<string | null>(null);
  const [customDraft, setCustomDraft] = useState("");

  useEffect(() => {
    const timer = setTimeout(() => {
      const next = scanInPlaceDocumentConflicts(content, knownConflicts);
      setScanResult({ forContent: content, items: next });
    }, pauseMs);
    return () => clearTimeout(timer);
  }, [content, knownConflicts, pauseMs]);

  const scanning = scanResult.forContent !== content;
  const visibleMarkers = scanResult.items.filter((m) => !dismissedIds.has(m.markerId));
  const activeMarker =
    visibleMarkers.find((m) => m.markerId === activeMarkerId) ?? null;

  return (
    <div
      data-testid="inplace-margin-advisor"
      className="rounded-xl border border-slate-800 bg-slate-900/75 p-2.5 text-[11px]"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1.5 text-slate-300">
          <Sparkles className="h-3.5 w-3.5 text-amber-400" aria-hidden="true" />
          <span className="font-semibold">原位冲突提示 (In-Place Margin Markers)</span>
          <span className="text-[10px] text-slate-500">
            {scanning
              ? `停顿 ${(pauseMs / 1000).toFixed(1)}s 后静默扫描…`
              : visibleMarkers.length === 0
                ? "未发现冲突"
                : `检出 ${visibleMarkers.length} 处`}
          </span>
        </div>

        {/* Numbered Margin Markers */}
        {visibleMarkers.length > 0 && (
          <div className="flex flex-wrap items-center gap-1">
            {visibleMarkers.map((m) => (
              <button
                key={m.markerId}
                type="button"
                data-testid={`margin-marker-${m.index}`}
                onClick={() => {
                  setActiveMarkerId((prev) => (prev === m.markerId ? null : m.markerId));
                  setCustomDraft(m.suggestedFix);
                }}
                className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-mono text-[10px] font-bold ${
                  activeMarker?.markerId === m.markerId
                    ? "border-amber-400 bg-amber-500/25 text-amber-100"
                    : m.severity === "error"
                      ? "border-rose-500/60 bg-rose-950/60 text-rose-200"
                      : "border-amber-500/40 bg-amber-950/40 text-amber-200"
                }`}
              >
                <span>[{m.index}]</span>
                <span>L{m.lineNo}</span>
              </button>
            ))}
          </div>
        )}
      </div>

      {/* Selected Marker In-Place Action Popover */}
      {activeMarker && (
        <div
          data-testid={`margin-marker-popover-${activeMarker.index}`}
          className="mt-2 space-y-2 rounded-lg border border-amber-500/40 bg-slate-950 p-2.5"
        >
          <div className="flex items-start gap-1.5 text-amber-200">
            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" aria-hidden="true" />
            <div>
              <div className="font-semibold">
                [{activeMarker.index}] 第 {activeMarker.lineNo} 行冲突：{activeMarker.reason}
              </div>
              <code className="mt-0.5 block truncate text-[10px] text-slate-400">
                原文：{activeMarker.excerpt}
              </code>
            </div>
          </div>

          <label className="block text-[10px] text-slate-400">
            原位修订建议（可直接编辑后应用）：
            <input
              type="text"
              data-testid={`margin-marker-edit-${activeMarker.index}`}
              value={customDraft}
              onChange={(e) => setCustomDraft(e.target.value)}
              className="mt-1 w-full rounded border border-slate-700 bg-slate-900 px-2 py-1 font-mono text-[11px] text-white"
            />
          </label>

          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              data-testid={`margin-marker-apply-${activeMarker.index}`}
              onClick={() => {
                onApplyLineFix(activeMarker.lineNo, customDraft);
                setActiveMarkerId(null);
              }}
              className="inline-flex items-center gap-1 rounded bg-emerald-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-emerald-500"
            >
              <Check className="h-3 w-3" aria-hidden="true" />
              <span>原位应用修正</span>
            </button>
            <button
              type="button"
              onClick={() => setCustomDraft(activeMarker.excerpt)}
              className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-slate-300 hover:bg-slate-800"
            >
              <Edit3 className="h-3 w-3" aria-hidden="true" />
              <span>恢复原句微调</span>
            </button>
            <button
              type="button"
              data-testid={`margin-marker-dismiss-${activeMarker.index}`}
              onClick={() => {
                setDismissedIds((prev) => {
                  const next = new Set(prev);
                  next.add(activeMarker.markerId);
                  return next;
                });
                setActiveMarkerId(null);
              }}
              className="ml-auto inline-flex items-center gap-1 rounded border border-slate-700 px-2 py-1 text-[11px] text-slate-400 hover:text-slate-200"
            >
              <EyeOff className="h-3 w-3" aria-hidden="true" />
              <span>跳过忽略</span>
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
