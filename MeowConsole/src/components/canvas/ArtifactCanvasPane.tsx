"use client";

/**
 * Dual-Column Canvas / Artifacts Workbench Pane (Stage 0 Four Canvas Invariants):
 * 1) Highlight local line range (`Lstart-Lend`) -> Targeted Partial Rewrite (without rewriting whole doc)
 * 2) Side-by-Side Diff (`ArtifactDiffView` + BiDi check) & Independent Version History 1-Click Rollback
 * 3) Decoupled Artifact Persistence via `/api/artifacts` (SQLite WAL backed, survives refresh/restart)
 * 4) Pre-Approval Validation -> 1-Click Submit to HMAC-protected HITL Approval Control Plane
 */

import React, { useState } from "react";
import Link from "next/link";
import {
  CheckCircle2,
  Edit3,
  FileCode2,
  FileSpreadsheet,
  FileText,
  Highlighter,
  Plus,
  Save,
  Sparkles,
} from "lucide-react";
import type { ConflictRecord } from "@/shared/citation-types";
import type {
  ArtifactKind,
  ArtifactRecord,
  SelectionAnchor,
} from "@/shared/interaction-modes";
import { ArtifactDiffView } from "./ArtifactDiffView";
import { ArtifactVersionBar } from "./ArtifactVersionBar";
import { InPlaceMarginAdvisor } from "@/components/interaction/InPlaceMarginAdvisor";

interface ArtifactCanvasPaneProps {
  readonly sessionId: string;
  readonly csrfToken: string;
  readonly artifacts: readonly ArtifactRecord[];
  readonly activeArtifactId: string | null;
  readonly conflicts: readonly ConflictRecord[];
  readonly onSelectArtifact: (artifactId: string) => void;
  readonly onArtifactsChanged: (updated?: ArtifactRecord) => void;
  readonly onRequestTargetedChatRewrite: (anchor: SelectionAnchor) => void;
  readonly onApprovalCreated?: () => void;
  readonly writeDisabled?: boolean;
}

const KIND_OPTIONS: Array<{ kind: ArtifactKind; label: string }> = [
  { kind: "table", label: "多字段表格" },
  { kind: "sql", label: "SQL 查询" },
  { kind: "report", label: "复盘报告" },
  { kind: "code", label: "代码补丁" },
  { kind: "markdown", label: "Markdown" },
];

export function ArtifactCanvasPane({
  sessionId,
  csrfToken,
  artifacts,
  activeArtifactId,
  conflicts,
  onSelectArtifact,
  onArtifactsChanged,
  onRequestTargetedChatRewrite,
  onApprovalCreated,
  writeDisabled = false,
}: ArtifactCanvasPaneProps) {
  const activeArtifact =
    artifacts.find((a) => a.artifactId === activeArtifactId) ?? artifacts[0] ?? null;

  const [creating, setCreating] = useState(false);
  const [newTitle, setNewTitle] = useState("");
  const [newKind, setNewKind] = useState<ArtifactKind>("table");
  const [newContent, setNewContent] = useState("");

  const [selectedVersion, setSelectedVersion] = useState<number | null>(null);
  const [compareVersion, setCompareVersion] = useState<number | null>(null);
  const [editMode, setEditMode] = useState(false);
  const [editDraft, setEditDraft] = useState("");

  // Contract #1: Line-range highlight selection (`Lstart-Lend`)
  const [selStart, setSelStart] = useState<number | null>(null);
  const [selEnd, setSelEnd] = useState<number | null>(null);
  const [inlineRewriteText, setInlineRewriteText] = useState("");
  const [showInlineRewrite, setShowInlineRewrite] = useState(false);

  const [busy, setBusy] = useState(false);
  const [statusBanner, setStatusBanner] = useState<{
    readonly ok: boolean;
    readonly text: string;
    readonly ticketId?: string;
  } | null>(null);

  const effectiveVersionNo =
    selectedVersion !== null &&
    activeArtifact?.versions.some((v) => v.version === selectedVersion)
      ? selectedVersion
      : (activeArtifact?.currentVersion ?? 1);

  const activeVerObj =
    activeArtifact?.versions.find((v) => v.version === effectiveVersionNo) ??
    activeArtifact?.versions[activeArtifact.versions.length - 1] ??
    null;

  const compareVerObj =
    compareVersion !== null
      ? (activeArtifact?.versions.find((v) => v.version === compareVersion) ?? null)
      : null;

  const currentLines = (activeVerObj?.content ?? "").split("\n");

  function handleLineClick(lineNo: number, shiftKey: boolean) {
    if (shiftKey && selStart !== null) {
      setSelStart(Math.min(selStart, lineNo));
      setSelEnd(Math.max(selStart, lineNo));
    } else if (selStart === lineNo && selEnd === lineNo) {
      setSelStart(null);
      setSelEnd(null);
      setShowInlineRewrite(false);
    } else {
      setSelStart(lineNo);
      setSelEnd(lineNo);
    }
  }

  async function handleCreateArtifact(e: React.FormEvent) {
    e.preventDefault();
    if (!newTitle.trim() || !newContent.trim() || busy) return;
    setBusy(true);
    setStatusBanner(null);
    try {
      const res = await fetch("/api/artifacts", {
        method: "POST",
        headers: { "Content-Type": "application/json", "x-csrf-token": csrfToken },
        body: JSON.stringify({
          sessionId: sessionId || "sess_canvas",
          title: newTitle.trim(),
          kind: newKind,
          content: newContent,
          summary: "手动创建初始产物",
          createdBy: "user",
        }),
      });
      const data = (await res.json()) as { ok?: boolean; artifact?: ArtifactRecord; error?: string };
      if (!res.ok || !data.artifact) {
        setStatusBanner({ ok: false, text: `创建失败：${data.error ?? `HTTP_${res.status}`}` });
      } else {
        setCreating(false);
        setNewTitle("");
        setNewContent("");
        setSelectedVersion(data.artifact.currentVersion);
        onSelectArtifact(data.artifact.artifactId);
        onArtifactsChanged(data.artifact);
        setStatusBanner({ ok: true, text: `已解耦持久化产物 ${data.artifact.title} (v1)。` });
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleSaveFullEdit() {
    if (!activeArtifact || busy) return;
    setBusy(true);
    setStatusBanner(null);
    try {
      const res = await fetch(`/api/artifacts/${encodeURIComponent(activeArtifact.artifactId)}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json", "x-csrf-token": csrfToken },
        body: JSON.stringify({
          content: editDraft,
          summary: "画布全量编辑保存",
          createdBy: "user",
        }),
      });
      const data = (await res.json()) as { ok?: boolean; artifact?: ArtifactRecord; error?: string };
      if (!res.ok || !data.artifact) {
        setStatusBanner({ ok: false, text: `保存失败：${data.error ?? `HTTP_${res.status}`}` });
      } else {
        setEditMode(false);
        setSelectedVersion(data.artifact.currentVersion);
        onArtifactsChanged(data.artifact);
        setStatusBanner({ ok: true, text: `已保存为新版本 v${data.artifact.currentVersion}。` });
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleApplyTargetedRewrite() {
    if (!activeArtifact || selStart === null || selEnd === null || busy) return;
    setBusy(true);
    setStatusBanner(null);
    try {
      const res = await fetch(`/api/artifacts/${encodeURIComponent(activeArtifact.artifactId)}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json", "x-csrf-token": csrfToken },
        body: JSON.stringify({
          targetedRewrite: {
            lineStart: selStart,
            lineEnd: selEnd,
            replacement: inlineRewriteText,
          },
          summary: `定点局部改写 L${selStart}-L${selEnd}`,
          createdBy: "user",
        }),
      });
      const data = (await res.json()) as { ok?: boolean; artifact?: ArtifactRecord; error?: string };
      if (!res.ok || !data.artifact) {
        setStatusBanner({ ok: false, text: `局部改写失败：${data.error ?? `HTTP_${res.status}`}` });
      } else {
        setShowInlineRewrite(false);
        setSelStart(null);
        setSelEnd(null);
        setSelectedVersion(data.artifact.currentVersion);
        setCompareVersion(Math.max(1, data.artifact.currentVersion - 1));
        onArtifactsChanged(data.artifact);
        setStatusBanner({
          ok: true,
          text: `已定点改写 L${selStart}-L${selEnd} 并生成 v${data.artifact.currentVersion}（已自动开启 Diff 对比）。`,
        });
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleRollback(targetVersion: number) {
    if (!activeArtifact || busy) return;
    setBusy(true);
    setStatusBanner(null);
    try {
      const res = await fetch(
        `/api/artifacts/${encodeURIComponent(activeArtifact.artifactId)}/rollback`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json", "x-csrf-token": csrfToken },
          body: JSON.stringify({ targetVersion }),
        },
      );
      const data = (await res.json()) as { ok?: boolean; artifact?: ArtifactRecord; error?: string };
      if (!res.ok || !data.artifact) {
        setStatusBanner({ ok: false, text: `回退失败：${data.error ?? `HTTP_${res.status}`}` });
      } else {
        setSelectedVersion(data.artifact.currentVersion);
        setCompareVersion(null);
        onArtifactsChanged(data.artifact);
        setStatusBanner({
          ok: true,
          text: `已一键回退至 v${targetVersion}（新审计版本 v${data.artifact.currentVersion}）。`,
        });
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleSubmitApproval() {
    if (!activeArtifact || busy) return;
    setBusy(true);
    setStatusBanner(null);
    try {
      const res = await fetch(
        `/api/artifacts/${encodeURIComponent(activeArtifact.artifactId)}/submit-approval`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json", "x-csrf-token": csrfToken },
          body: JSON.stringify({ note: `提交 v${activeArtifact.currentVersion} 至加密 HITL 审批` }),
        },
      );
      const data = (await res.json()) as {
        ok?: boolean;
        artifact?: ArtifactRecord;
        ticket?: { ticketId: string };
        error?: string;
        details?: string[];
      };
      if (!res.ok || !data.ticket) {
        setStatusBanner({
          ok: false,
          text: `送审拦截 [${data.error ?? `HTTP_${res.status}`}]：${(data.details ?? []).join("；") || "请先修正校验错误"}`,
        });
        onArtifactsChanged();
      } else {
        onArtifactsChanged(data.artifact);
        onApprovalCreated?.();
        setStatusBanner({
          ok: true,
          text: `产物校验通过并已签发加密审批单 ${data.ticket.ticketId}！`,
          ticketId: data.ticket.ticketId,
        });
      }
    } finally {
      setBusy(false);
    }
  }

  const selectedSnippet =
    selStart !== null && selEnd !== null
      ? currentLines.slice(selStart - 1, selEnd).join("\n")
      : "";

  return (
    <div data-testid="artifact-canvas-pane" className="space-y-3 text-xs">
      {/* Header & Artifact Switcher */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1.5 font-semibold text-sky-200">
          {activeArtifact?.kind === "table" ? (
            <FileSpreadsheet className="h-4 w-4 text-emerald-400" aria-hidden="true" />
          ) : activeArtifact?.kind === "sql" || activeArtifact?.kind === "code" ? (
            <FileCode2 className="h-4 w-4 text-sky-400" aria-hidden="true" />
          ) : (
            <FileText className="h-4 w-4 text-violet-400" aria-hidden="true" />
          )}
          <span>Canvas 产物画布 ({artifacts.length})</span>
        </div>
        <button
          type="button"
          data-testid="canvas-new-artifact-btn"
          onClick={() => setCreating((v) => !v)}
          className="inline-flex items-center gap-1 rounded-lg bg-sky-600 px-2 py-1 text-[11px] font-medium text-white hover:bg-sky-500"
        >
          <Plus className="h-3 w-3" aria-hidden="true" />
          <span>{creating ? "取消新建" : "新建产物"}</span>
        </button>
      </div>

      {/* Create Artifact Form */}
      {creating && (
        <form
          onSubmit={(e) => void handleCreateArtifact(e)}
          className="space-y-2 rounded-xl border border-sky-500/40 bg-slate-900/90 p-3"
        >
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <input
              type="text"
              required
              data-testid="canvas-new-title"
              placeholder="产物标题（如：调价方案表 / 订单查询 SQL）"
              value={newTitle}
              onChange={(e) => setNewTitle(e.target.value)}
              className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
            />
            <select
              aria-label="产物类型"
              data-testid="canvas-new-kind"
              value={newKind}
              onChange={(e) => setNewKind(e.target.value as ArtifactKind)}
              className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
            >
              {KIND_OPTIONS.map((o) => (
                <option key={o.kind} value={o.kind}>
                  {o.label} ({o.kind})
                </option>
              ))}
            </select>
          </div>
          <textarea
            rows={5}
            required
            data-testid="canvas-new-content"
            placeholder="输入初始表格 / SQL / 报告内容（与对话消息解耦持久化）…"
            value={newContent}
            onChange={(e) => setNewContent(e.target.value)}
            className="w-full rounded-lg border border-slate-700 bg-slate-950 p-2 font-mono text-[11px] text-slate-100"
          />
          <button
            type="submit"
            disabled={busy}
            data-testid="canvas-create-submit"
            className="rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
          >
            创建并持久化 (v1)
          </button>
        </form>
      )}

      {/* Artifact selector chips */}
      {artifacts.length > 0 && (
        <div className="flex flex-wrap gap-1.5">
          {artifacts.map((a) => (
            <button
              key={a.artifactId}
              type="button"
              onClick={() => {
                onSelectArtifact(a.artifactId);
                setSelectedVersion(a.currentVersion);
                setCompareVersion(null);
                setEditMode(false);
                setSelStart(null);
                setSelEnd(null);
              }}
              className={`rounded-lg border px-2 py-1 text-[11px] font-medium ${
                activeArtifact?.artifactId === a.artifactId
                  ? "border-sky-400 bg-sky-500/20 text-sky-100"
                  : "border-slate-800 bg-slate-900 text-slate-400 hover:text-slate-200"
              }`}
            >
              {a.title} <span className="font-mono text-[10px] opacity-70">v{a.currentVersion}</span>
            </button>
          ))}
        </div>
      )}

      {statusBanner && (
        <div
          role="status"
          data-testid="canvas-status-banner"
          className={`flex flex-wrap items-center justify-between gap-2 rounded-lg border px-2.5 py-2 text-[11px] ${
            statusBanner.ok
              ? "border-emerald-500/40 bg-emerald-950/40 text-emerald-200"
              : "border-rose-500/50 bg-rose-950/40 text-rose-200"
          }`}
        >
          <span className="flex items-center gap-1.5">
            {statusBanner.ok && <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />}
            <span>{statusBanner.text}</span>
          </span>
          {statusBanner.ticketId && (
            <Link
              href="/inbox"
              className="rounded bg-emerald-700 px-2 py-0.5 font-semibold text-white hover:bg-emerald-600"
            >
              前往收件箱审批 →
            </Link>
          )}
        </div>
      )}

      {!activeArtifact || !activeVerObj ? (
        <div className="rounded-xl border border-dashed border-slate-800 bg-slate-900/40 p-4 text-center text-slate-400">
          暂无画布产物。点击右上角「新建产物」或从左侧任意回复一键「送入 Canvas 画布」开启双栏协作。
        </div>
      ) : (
        <div className="space-y-2.5">
          {/* Contracts #2 & #4: Version Bar + Rollback + Pre-Approval Gate */}
          <ArtifactVersionBar
            artifact={activeArtifact}
            selectedVersion={effectiveVersionNo}
            compareVersion={compareVersion}
            onSelectVersion={(v) => {
              setSelectedVersion(v);
              setEditMode(false);
              setSelStart(null);
              setSelEnd(null);
            }}
            onToggleCompare={setCompareVersion}
            onRollback={(v) => void handleRollback(v)}
            onSubmitApproval={() => void handleSubmitApproval()}
            busy={busy}
            submitDisabled={writeDisabled}
          />

          {/* Side-by-Side Diff View */}
          {compareVerObj && (
            <ArtifactDiffView
              leftLabel={`v${compareVerObj.version} (${compareVerObj.summary})`}
              rightLabel={`v${activeVerObj.version} (${activeVerObj.summary})`}
              beforeContent={compareVerObj.content}
              afterContent={activeVerObj.content}
            />
          )}

          {/* Mode Toggle + Contract #1 Targeted Line Selection Toolbar */}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-[11px] text-slate-400">
              {editMode
                ? "编辑模式（停顿 ~2s 自动原位扫描冲突）"
                : "点击行号高亮局部行（按住 Shift 选区）发起定点局部改写"}
            </span>
            <button
              type="button"
              data-testid="canvas-edit-toggle"
              onClick={() => {
                if (!editMode) {
                  setEditDraft(activeVerObj.content);
                }
                setEditMode((v) => !v);
              }}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-slate-200 hover:bg-slate-800"
            >
              <Edit3 className="h-3 w-3" aria-hidden="true" />
              <span>{editMode ? "返回行选模式" : "编辑整篇产物"}</span>
            </button>
          </div>

          {selStart !== null && selEnd !== null && !editMode && (
            <div
              data-testid="canvas-line-selection-bar"
              className="space-y-2 rounded-xl border border-amber-500/40 bg-amber-950/25 p-2.5"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1 font-semibold text-amber-200">
                  <Highlighter className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>已高亮局部范围：L{selStart}–L{selEnd}</span>
                </span>
                <div className="flex flex-wrap gap-1.5">
                  <button
                    type="button"
                    data-testid="canvas-chat-targeted-rewrite"
                    onClick={() =>
                      onRequestTargetedChatRewrite({
                        artifactId: activeArtifact.artifactId,
                        version: effectiveVersionNo,
                        lineStart: selStart,
                        lineEnd: selEnd,
                        selectedText: selectedSnippet,
                      })
                    }
                    className="inline-flex items-center gap-1 rounded-lg bg-sky-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-sky-500"
                  >
                    <Sparkles className="h-3 w-3" aria-hidden="true" />
                    <span>注入左侧对话定点改写</span>
                  </button>
                  <button
                    type="button"
                    data-testid="canvas-inline-rewrite-toggle"
                    onClick={() => {
                      setInlineRewriteText(selectedSnippet);
                      setShowInlineRewrite((v) => !v);
                    }}
                    className="rounded-lg border border-amber-400/50 bg-slate-900 px-2 py-1 text-[11px] text-amber-200 hover:bg-slate-800"
                  >
                    {showInlineRewrite ? "收起原位改写" : "直接局部替换"}
                  </button>
                </div>
              </div>
              {showInlineRewrite && (
                <div className="space-y-1.5">
                  <textarea
                    rows={3}
                    data-testid="canvas-inline-rewrite-input"
                    value={inlineRewriteText}
                    onChange={(e) => setInlineRewriteText(e.target.value)}
                    className="w-full rounded border border-slate-700 bg-slate-950 p-2 font-mono text-[11px] text-white"
                  />
                  <button
                    type="button"
                    disabled={busy}
                    data-testid="canvas-inline-rewrite-apply"
                    onClick={() => void handleApplyTargetedRewrite()}
                    className="rounded-lg bg-emerald-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
                  >
                    仅替换 L{selStart}–L{selEnd} 并生成新版本
                  </button>
                </div>
              )}
            </div>
          )}

          {/* Editor Mode (with In-Place UX Margin Advisor) vs Line-Selectable Read View */}
          {editMode ? (
            <div className="space-y-2">
              <textarea
                rows={12}
                data-testid="canvas-editor-textarea"
                value={editDraft}
                onChange={(e) => setEditDraft(e.target.value)}
                className="w-full rounded-xl border border-slate-700 bg-slate-950 p-2.5 font-mono text-[11px] leading-relaxed text-slate-100 focus:border-sky-500 focus:outline-none"
              />
              <InPlaceMarginAdvisor
                content={editDraft}
                knownConflicts={conflicts}
                onApplyLineFix={(lineNo, fixedLine) => {
                  const nextLines = editDraft.split("\n");
                  if (lineNo >= 1 && lineNo <= nextLines.length) {
                    nextLines[lineNo - 1] = fixedLine;
                    setEditDraft(nextLines.join("\n"));
                  }
                }}
              />
              <div className="flex justify-end">
                <button
                  type="button"
                  disabled={busy}
                  data-testid="canvas-save-edit-btn"
                  onClick={() => void handleSaveFullEdit()}
                  className="inline-flex items-center gap-1 rounded-lg bg-sky-600 px-3 py-1.5 font-semibold text-white hover:bg-sky-500 disabled:opacity-50"
                >
                  <Save className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>保存为新版本 (v{activeArtifact.currentVersion + 1})</span>
                </button>
              </div>
            </div>
          ) : (
            <div
              data-testid="canvas-line-viewer"
              className="max-h-96 overflow-y-auto rounded-xl border border-slate-800 bg-slate-950 font-mono text-[11px]"
            >
              {currentLines.map((ln, idx) => {
                const lineNo = idx + 1;
                const isSelected =
                  selStart !== null && selEnd !== null && lineNo >= selStart && lineNo <= selEnd;
                return (
                  <button
                    key={lineNo}
                    type="button"
                    data-testid={`canvas-line-${lineNo}`}
                    onClick={(e) => handleLineClick(lineNo, e.shiftKey)}
                    className={`flex w-full items-start gap-2.5 px-2.5 py-0.5 text-left transition ${
                      isSelected
                        ? "bg-amber-500/20 text-amber-100"
                        : "text-slate-200 hover:bg-slate-900"
                    }`}
                  >
                    <span className="w-6 shrink-0 select-none text-right text-[10px] text-slate-500">
                      {lineNo}
                    </span>
                    <span className="min-w-0 flex-1 whitespace-pre-wrap break-all">
                      {ln || " "}
                    </span>
                  </button>
                );
              })}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
