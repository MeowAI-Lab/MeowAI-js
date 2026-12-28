"use client";

/**
 * Artifact Version History, 1-Click Rollback & Pre-Approval Gate Bar (Canvas Contracts #2 & #4).
 */

import React from "react";
import { CheckCircle2, GitCompare, History, RotateCcw, Send, ShieldAlert } from "lucide-react";
import type { ArtifactRecord } from "@/shared/interaction-modes";

interface ArtifactVersionBarProps {
  readonly artifact: ArtifactRecord;
  readonly selectedVersion: number;
  readonly compareVersion: number | null;
  readonly onSelectVersion: (version: number) => void;
  readonly onToggleCompare: (baseVersion: number | null) => void;
  readonly onRollback: (targetVersion: number) => void;
  readonly onSubmitApproval: () => void;
  readonly busy: boolean;
  readonly submitDisabled?: boolean;
}

export function ArtifactVersionBar({
  artifact,
  selectedVersion,
  compareVersion,
  onSelectVersion,
  onToggleCompare,
  onRollback,
  onSubmitApproval,
  busy,
  submitDisabled = false,
}: ArtifactVersionBarProps) {
  const prevVersion = selectedVersion > 1 ? selectedVersion - 1 : null;

  return (
    <div className="space-y-2 rounded-xl border border-slate-800 bg-slate-900/70 p-2.5 text-[11px]">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1.5 text-slate-300">
          <History className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
          <span className="font-semibold">独立版本历史 ({artifact.versions.length})</span>
          {artifact.validationStatus === "valid" ? (
            <span className="inline-flex items-center gap-1 rounded-full bg-emerald-950 px-2 py-0.5 text-[10px] text-emerald-300">
              <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
              校验通过
            </span>
          ) : artifact.validationStatus === "invalid" ? (
            <span className="inline-flex items-center gap-1 rounded-full bg-rose-950 px-2 py-0.5 text-[10px] text-rose-200">
              <ShieldAlert className="h-3 w-3" aria-hidden="true" />
              校验拦截 ({artifact.validationErrors.length})
            </span>
          ) : null}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {prevVersion !== null && (
            <button
              type="button"
              data-testid="artifact-toggle-diff"
              onClick={() => onToggleCompare(compareVersion === null ? prevVersion : null)}
              className={`inline-flex items-center gap-1 rounded-lg border px-2 py-1 text-[11px] font-medium ${
                compareVersion !== null
                  ? "border-sky-400 bg-sky-950 text-sky-200"
                  : "border-slate-700 bg-slate-950 text-slate-300 hover:bg-slate-800"
              }`}
            >
              <GitCompare className="h-3 w-3" aria-hidden="true" />
              <span>{compareVersion !== null ? "关闭左右 Diff" : `对比 v${prevVersion} ↔ v${selectedVersion}`}</span>
            </button>
          )}
          {selectedVersion !== artifact.currentVersion && (
            <button
              type="button"
              disabled={busy}
              data-testid={`artifact-rollback-v${selectedVersion}`}
              onClick={() => onRollback(selectedVersion)}
              className="inline-flex items-center gap-1 rounded-lg border border-amber-500/50 bg-amber-950/50 px-2 py-1 font-medium text-amber-200 hover:bg-amber-900/60 disabled:opacity-50"
            >
              <RotateCcw className="h-3 w-3" aria-hidden="true" />
              <span>一键回退至 v{selectedVersion}</span>
            </button>
          )}
          <button
            type="button"
            disabled={busy || submitDisabled}
            data-testid="artifact-submit-approval-btn"
            onClick={onSubmitApproval}
            className="inline-flex items-center gap-1 rounded-lg bg-emerald-600 px-2.5 py-1 font-semibold text-white hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-40"
          >
            <Send className="h-3 w-3" aria-hidden="true" />
            <span>{submitDisabled ? "只读降级（已灰置）" : "校验并一键送审批"}</span>
          </button>
        </div>
      </div>

      {/* Version pills */}
      <div className="flex flex-wrap gap-1">
        {artifact.versions.map((v) => (
          <button
            key={v.version}
            type="button"
            data-testid={`artifact-version-pill-v${v.version}`}
            onClick={() => onSelectVersion(v.version)}
            title={`${v.summary} (${v.createdBy})`}
            className={`rounded-md border px-2 py-0.5 font-mono text-[10px] ${
              selectedVersion === v.version
                ? "border-sky-400 bg-sky-500/20 text-sky-100"
                : "border-slate-800 bg-slate-950 text-slate-400 hover:text-slate-200"
            }`}
          >
            v{v.version}
            {v.version === artifact.currentVersion ? " · 最新" : ""}
            {v.createdBy === "rollback" ? " ↩" : ""}
          </button>
        ))}
      </div>

      {artifact.validationErrors.length > 0 && (
        <ul
          role="alert"
          data-testid="artifact-validation-errors"
          className="list-disc space-y-0.5 rounded-lg border border-rose-500/40 bg-rose-950/40 py-1.5 pl-5 pr-2.5 text-[11px] text-rose-200"
        >
          {artifact.validationErrors.map((err, i) => (
            <li key={i}>{err}</li>
          ))}
        </ul>
      )}
    </div>
  );
}
