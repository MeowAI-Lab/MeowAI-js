"use client";

/**
 * Side-by-Side Artifact Diff Viewer with Trojan Source / Unicode BiDi Inspection (Canvas Contract #2).
 */

import React from "react";
import { ShieldAlert } from "lucide-react";
import { inspectTrojanSourceBiDi } from "@/shared/security-guards";

interface ArtifactDiffViewProps {
  readonly leftLabel: string;
  readonly rightLabel: string;
  readonly beforeContent: string;
  readonly afterContent: string;
}

export function ArtifactDiffView({
  leftLabel,
  rightLabel,
  beforeContent,
  afterContent,
}: ArtifactDiffViewProps) {
  const beforeScan = inspectTrojanSourceBiDi(beforeContent);
  const afterScan = inspectTrojanSourceBiDi(afterContent);
  const hasDanger = beforeScan.hasDanger || afterScan.hasDanger;

  const beforeLines = beforeScan.escapedDisplay.split("\n");
  const afterLines = afterScan.escapedDisplay.split("\n");
  const maxLines = Math.max(beforeLines.length, afterLines.length);

  const changedRows: Array<{
    readonly lineNo: number;
    readonly left: string;
    readonly right: string;
    readonly changed: boolean;
  }> = [];

  for (let i = 0; i < maxLines; i += 1) {
    const left = beforeLines[i] ?? "";
    const right = afterLines[i] ?? "";
    changedRows.push({ lineNo: i + 1, left, right, changed: left !== right });
  }

  return (
    <div data-testid="artifact-diff-view" className="space-y-2 text-xs">
      {hasDanger && (
        <div
          role="alert"
          data-testid="artifact-diff-bidi-alert"
          className="flex items-center gap-2 rounded-lg border border-rose-500 bg-rose-950/60 px-2.5 py-1.5 text-[11px] text-rose-100"
        >
          <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-rose-400" aria-hidden="true" />
          <span>
            检测到 Trojan Source / Unicode BiDi 字符（
            {Array.from(
              new Set([
                ...beforeScan.findings.map((f) => f.codePoint),
                ...afterScan.findings.map((f) => f.codePoint),
              ]),
            ).join(", ")}
            ），已转义暴露真实码点！
          </span>
        </div>
      )}

      <div className="overflow-hidden rounded-xl border border-slate-700 bg-slate-950 font-mono text-[11px]">
        <div className="grid grid-cols-2 border-b border-slate-800 bg-slate-900 text-[10px] font-semibold">
          <div className="border-r border-slate-800 px-2.5 py-1.5 text-rose-300">
            - {leftLabel}
          </div>
          <div className="px-2.5 py-1.5 text-emerald-300">+ {rightLabel}</div>
        </div>
        <div className="max-h-72 overflow-y-auto divide-y divide-slate-900">
          {changedRows.map((row) => (
            <div key={row.lineNo} className="grid grid-cols-2">
              <div
                className={`overflow-x-auto whitespace-pre-wrap border-r border-slate-800 px-2 py-1 ${
                  row.changed ? "bg-rose-950/30 text-rose-200" : "text-slate-400"
                }`}
              >
                <span className="mr-2 select-none text-[10px] text-slate-600">{row.lineNo}</span>
                {row.left}
              </div>
              <div
                className={`overflow-x-auto whitespace-pre-wrap px-2 py-1 ${
                  row.changed ? "bg-emerald-950/30 text-emerald-200" : "text-slate-300"
                }`}
              >
                <span className="mr-2 select-none text-[10px] text-slate-600">{row.lineNo}</span>
                {row.right}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
