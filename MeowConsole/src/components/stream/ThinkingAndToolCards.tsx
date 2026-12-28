"use client";

/**
 * Collapsible Thinking Block, Tool Invocation Card (Risk Badge + Spill-URI + MCP App slot),
 * Subagent Timeline (`executorId`/`taskId` keyed), and Validated A2UI Declarative Surface Renderer.
 */

import React, { useState } from "react";
import {
  AlertTriangle,
  Bot,
  Brain,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Download,
  FileOutput,
  ShieldAlert,
  ShieldCheck,
  Wrench,
  XCircle,
} from "lucide-react";
import {
  MAX_A2UI_DEPTH,
  MAX_RENDERED_A2UI_NODES,
  validateAndSanitizeA2UISurface,
  type A2UINode,
} from "@/shared/a2ui-validator";
import { parsePartialJsonObject } from "@/shared/partial-json";
import { parsePartialXmlObject } from "@/shared/partial-xml";
import type {
  SubagentStepView,
  ThinkingBlockView,
  ToolCallView,
} from "@/shared/protocol";
import {
  buildExportBlobPayload,
  triggerSafeBlobDownload,
  type ExportFormat,
} from "@/shared/safe-blob-export";
import {
  inspectTrojanSourceBiDi,
  isSafeUrl,
  sanitizeTerminalOutput,
} from "@/shared/security-guards";
import { buildDefaultToolCardSummary } from "@/shared/shared-state-bridge";
import { AsyncTaskCard } from "@/components/interaction/AsyncTaskCard";
import { MCPAppHost } from "@/components/mcp-apps/MCPAppHost";

const MAX_DEFAULT_COT_PREVIEW_CHARS = 800;

export function ThinkingBlockCard({ thinking }: { readonly thinking: ThinkingBlockView }) {
  const [expanded, setExpanded] = useState(false);
  const [showFullCot, setShowFullCot] = useState(false);
  const durationLabel = thinking.endedAtMs
    ? `${Math.max(1, Math.round((thinking.endedAtMs - thinking.startedAtMs) / 100) / 10)}s`
    : "深度思考中…";
  const rawText = thinking.safeDisplayText || "（正在思考，尚未生成文本摘要）";
  const isTruncated = !thinking.redacted && !showFullCot && rawText.length > MAX_DEFAULT_COT_PREVIEW_CHARS;
  const displayText = isTruncated
    ? `${rawText.slice(0, MAX_DEFAULT_COT_PREVIEW_CHARS)}…`
    : rawText;

  return (
    <div className="my-2 rounded-xl border border-indigo-500/30 bg-indigo-950/25 text-xs">
      <button
        type="button"
        onClick={() => setExpanded((v) => !v)}
        aria-expanded={expanded}
        className="flex w-full items-center justify-between gap-2 px-3 py-2 text-left text-indigo-200 hover:bg-indigo-950/40"
      >
        <span className="flex items-center gap-2 font-medium">
          <Brain className="h-3.5 w-3.5 text-indigo-400" aria-hidden="true" />
          <span>思考过程：{thinking.summary}</span>
          <span className="rounded-full bg-indigo-500/20 px-2 py-0.5 text-[10px] text-indigo-300">
            {durationLabel}
          </span>
          {thinking.opaqueSignature && (
            <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
              signature preserved
            </span>
          )}
        </span>
        {expanded ? (
          <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
        ) : (
          <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
        )}
      </button>
      {expanded && (
        <div className="border-t border-indigo-500/20 px-3 py-2 text-indigo-100/90">
          {thinking.redacted ? (
            <p className="italic text-slate-400">
              原始内部推理链已按 Harmony `analysis` 通道策略隔离，仅展示安全摘要。
            </p>
          ) : (
            <div className="space-y-1.5">
              <p data-testid={`thinking-text-${thinking.blockId}`} className="whitespace-pre-wrap leading-relaxed">
                {displayText}
              </p>
              {isTruncated && (
                <button
                  type="button"
                  data-testid={`thinking-expand-full-${thinking.blockId}`}
                  onClick={() => setShowFullCot(true)}
                  className="rounded border border-indigo-500/40 bg-indigo-950/60 px-2 py-0.5 text-[11px] text-indigo-200 hover:bg-indigo-900/60"
                >
                  展开完整推理链（共 {rawText.length} 字，默认截断防信息过载）
                </button>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

const RISK_BADGE_STYLES: Record<ToolCallView["riskTier"], { label: string; cls: string }> = {
  L0_READ: { label: "L0 只读", cls: "border-emerald-500/40 bg-emerald-950/50 text-emerald-200" },
  L1_REVERSIBLE_WRITE: { label: "L1 可逆写", cls: "border-sky-500/40 bg-sky-950/50 text-sky-200" },
  L2_HIGH_RISK_WRITE: { label: "L2 高危需批", cls: "border-amber-500/50 bg-amber-950/60 text-amber-200" },
  L3_CRITICAL_RESTRICTED: { label: "L3 受限红线", cls: "border-rose-500/50 bg-rose-950/60 text-rose-200" },
};

export function ToolCallCard({
  tool,
  sessionId,
  runId,
  theme,
  csrfToken,
  defaultExpanded,
  onInspectSpill,
  onMcpAppTicketCreated,
  onMcpAppContextUpdate,
}: {
  readonly tool: ToolCallView;
  readonly sessionId: string;
  readonly runId?: string;
  readonly theme: "dark" | "light";
  readonly csrfToken: string;
  readonly defaultExpanded?: boolean;
  readonly onInspectSpill?: (uri: string) => void;
  readonly onMcpAppTicketCreated?: () => void;
  readonly onMcpAppContextUpdate?: (update: {
    readonly resourceUri: string;
    readonly summary: string;
    readonly contextPatch: Record<string, unknown>;
  }) => void;
}) {
  const [expanded, setExpanded] = useState(Boolean(defaultExpanded ?? tool.mcpApp));
  const risk = RISK_BADGE_STYLES[tool.riskTier];
  const isError = tool.state === "output-error" || tool.state === "output-denied";
  const defaultToolSummary = buildDefaultToolCardSummary(tool.toolName, tool.argsRedacted);
  const partialPreview =
    tool.argsPartialRaw && Object.keys(tool.argsRedacted).length === 0
      ? parsePartialJsonObject(tool.argsPartialRaw)
      : null;
  const partialXmlPreview =
    tool.argsPartialRaw &&
    Object.keys(tool.argsRedacted).length === 0 &&
    !partialPreview?.parsed &&
    tool.argsPartialRaw.trimStart().startsWith("<")
      ? parsePartialXmlObject(tool.argsPartialRaw)
      : null;
  const structuredPreviewEntries = partialPreview?.parsed
    ? Object.entries(partialPreview.parsed)
    : partialXmlPreview?.fields
      ? Object.entries(partialXmlPreview.fields)
      : [];

  return (
    <div className="my-2 rounded-xl border border-slate-700/80 bg-slate-900/70 text-xs">
      <button
        type="button"
        onClick={() => setExpanded((v) => !v)}
        aria-expanded={expanded}
        className="flex w-full flex-wrap items-center justify-between gap-2 px-3 py-2 text-left hover:bg-slate-800/60"
      >
        <span className="flex flex-wrap items-center gap-2">
          <Wrench className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
          <code className="font-mono font-semibold text-slate-100">{tool.toolName}</code>
          <span className={`rounded-full border px-2 py-0.5 text-[10px] font-medium ${risk.cls}`}>
            {risk.label}
          </span>
          <span className="inline-flex items-center gap-1 text-[11px] text-slate-300">
            {isError ? (
              <XCircle className="h-3 w-3 text-rose-400" aria-hidden="true" />
            ) : tool.state === "output-available" ? (
              <CheckCircle2 className="h-3 w-3 text-emerald-400" aria-hidden="true" />
            ) : (
              <span className="inline-block h-2 w-2 animate-pulse rounded-full bg-sky-400" />
            )}
            <span>{tool.state}</span>
          </span>
          {tool.durationMs !== undefined && (
            <span className="text-[11px] text-slate-400">{tool.durationMs}ms</span>
          )}
        </span>
        {expanded ? (
          <ChevronDown className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
        ) : (
          <ChevronRight className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
        )}
      </button>

      {expanded && (
        <div className="space-y-2 border-t border-slate-800 px-3 py-2.5">
          <div>
            <div className="mb-1 text-[11px] font-medium text-slate-400">
              {tool.argsPartialRaw && Object.keys(tool.argsRedacted).length === 0
                ? partialPreview?.parsed
                  ? "入参（流式结构化只读预览 · Partial JSON）"
                  : partialXmlPreview?.fields
                    ? "入参（流式标签只读预览 · Partial XML）"
                    : "入参（流式增量预览）"
                : "入参（已脱敏）"}
            </div>
            {structuredPreviewEntries.length > 0 && (
              <div
                data-testid={`tool-args-structured-${tool.toolCallId}`}
                className="mb-1.5 grid grid-cols-1 gap-1 rounded border border-sky-500/30 bg-sky-950/20 p-2 text-[11px] sm:grid-cols-2"
              >
                {structuredPreviewEntries.map(([k, v]) => (
                  <div key={k} className="truncate font-mono">
                    <span className="text-sky-300">{k}:</span>{" "}
                    <span className="text-slate-200">{sanitizeTerminalOutput(String(v ?? ""))}</span>
                  </div>
                ))}
              </div>
            )}
            {defaultToolSummary.highlights.length > 0 && Object.keys(tool.argsRedacted).length > 0 && (
              <div
                data-testid={`tool-default-summary-${tool.toolCallId}`}
                className="mb-1.5 flex flex-wrap gap-1.5"
              >
                {defaultToolSummary.highlights.map((h) => (
                  <span
                    key={h.key}
                    className="rounded border border-slate-700 bg-slate-950 px-1.5 py-0.5 font-mono text-[10px] text-slate-300"
                  >
                    <span className="text-sky-300">{h.key}:</span>{" "}
                    {sanitizeTerminalOutput(h.preview)}
                  </span>
                ))}
              </div>
            )}
            <pre
              data-testid={`tool-args-${tool.toolCallId}`}
              className="overflow-x-auto rounded bg-slate-950 p-2 font-mono text-[11px] text-slate-300"
            >
              {tool.argsPartialRaw && Object.keys(tool.argsRedacted).length === 0
                ? sanitizeTerminalOutput(tool.argsPartialRaw)
                : JSON.stringify(tool.argsRedacted, null, 2)}
            </pre>
            {tool.argsPartialRaw && Object.keys(tool.argsRedacted).length > 0 && (
              <pre
                data-testid={`tool-args-partial-${tool.toolCallId}`}
                className="mt-1 overflow-x-auto rounded bg-slate-950/70 p-2 font-mono text-[11px] text-sky-300"
              >
                {sanitizeTerminalOutput(tool.argsPartialRaw)}
              </pre>
            )}
          </div>
          {tool.outputPreview && (
            <div>
              <div className="mb-1 flex items-center justify-between text-[11px] font-medium text-slate-400">
                <span>执行结果摘要</span>
                {tool.truncated && tool.spillUri && (
                  <button
                    type="button"
                    onClick={() => onInspectSpill?.(tool.spillUri!)}
                    className="inline-flex items-center gap-1 rounded border border-sky-500/40 bg-sky-950/50 px-2 py-0.5 text-[11px] text-sky-200 hover:bg-sky-900/60"
                  >
                    <FileOutput className="h-3 w-3" aria-hidden="true" />
                    <span>检视外溢载荷 (Spill-URI)</span>
                  </button>
                )}
              </div>
              <pre className="overflow-x-auto rounded bg-slate-950 p-2 font-mono text-[11px] text-emerald-200">
                {sanitizeTerminalOutput(tool.outputPreview)}
              </pre>
            </div>
          )}
          {tool.selfHealHint && (
            <div className="rounded border border-amber-500/40 bg-amber-950/40 p-2 text-amber-200">
              自愈提示：{tool.selfHealHint}
            </div>
          )}
          {tool.mcpApp && (
            <div className="pt-1">
              <MCPAppHost
                resourceUri={tool.mcpApp.resourceUri}
                title={tool.mcpApp.title}
                expectedSha256={tool.mcpApp.sha256Fingerprint}
                allowedTools={tool.mcpApp.allowedTools}
                sessionId={sessionId}
                runId={runId}
                theme={theme}
                csrfToken={csrfToken}
                onApprovalTicketCreated={onMcpAppTicketCreated}
                onModelContextUpdate={onMcpAppContextUpdate}
              />
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export function SubagentStatusRow({ subagent }: { readonly subagent: SubagentStepView }) {
  return (
    <div className="my-1.5 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-cyan-500/30 bg-cyan-950/25 px-3 py-2 text-xs">
      <div className="flex items-center gap-2">
        <Bot className="h-3.5 w-3.5 text-cyan-400" aria-hidden="true" />
        <span className="font-semibold text-cyan-100">{subagent.role}</span>
        <code className="rounded bg-slate-900 px-1.5 py-0.5 text-[10px] text-slate-400">
          {subagent.executorId}
        </code>
        <span className="text-slate-300">{subagent.summary}</span>
      </div>
      <div className="flex items-center gap-2">
        <span
          className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${
            subagent.status === "completed"
              ? "bg-emerald-950 text-emerald-300"
              : subagent.status === "degraded" || subagent.status === "contested"
                ? "bg-amber-950 text-amber-300"
                : "bg-slate-800 text-slate-300"
          }`}
        >
          {subagent.status.toUpperCase()}
        </span>
        <span className="text-[11px] text-slate-400">{subagent.elapsedMs}ms</span>
      </div>
    </div>
  );
}

function sanitizeA2uiText(raw: unknown): { readonly safe: string; readonly hasBidi: boolean } {
  const cleaned = sanitizeTerminalOutput(String(raw ?? ""));
  const bidi = inspectTrojanSourceBiDi(cleaned);
  return { safe: bidi.escapedDisplay, hasBidi: bidi.hasDanger };
}

interface A2UIRenderContext {
  readonly byId: Map<string, A2UINode>;
  readonly surfaceId: string;
  readonly csrfToken?: string;
  readonly onAsyncTaskCancelled?: (taskId: string) => void;
  readonly budget: { rendered: number };
}

function renderA2UINode(
  ctx: A2UIRenderContext,
  id: string,
  depth = 0,
  pathKey = "root",
): React.ReactNode {
  const node = ctx.byId.get(id);
  if (!node) return null;
  if (depth > MAX_A2UI_DEPTH || ctx.budget.rendered >= MAX_RENDERED_A2UI_NODES) {
    return (
      <div
        key={`${pathKey}:budget`}
        data-testid="a2ui-render-budget-guard"
        className="col-span-full rounded-lg border border-amber-500/40 bg-amber-950/30 p-2 text-[11px] text-amber-200"
      >
        已触发安全渲染预算保护（最大深度 {MAX_A2UI_DEPTH} / 最大节点数 {MAX_RENDERED_A2UI_NODES}），后续重复分支已截断。
      </div>
    );
  }
  ctx.budget.rendered += 1;

  if (node.type === "async_task_card") {
    const taskId = String(node.props.task_id ?? node.props.taskId ?? ctx.surfaceId);
    const rawStatus = String(node.props.status ?? "running_in_background");
    const status =
      rawStatus === "completed" || rawStatus === "failed" || rawStatus === "cancelled"
        ? rawStatus
        : "running_in_background";
    const elapsed = Number(node.props.elapsed_seconds ?? node.props.elapsedSeconds ?? 15);
    const threshold = Number(node.props.threshold_seconds ?? node.props.thresholdSeconds ?? 15);
    return (
      <div key={pathKey} className="col-span-full">
        <AsyncTaskCard
          taskId={taskId}
          title={sanitizeA2uiText(node.title ?? "后台长耗时任务").safe}
          status={status}
          elapsedSeconds={Number.isFinite(elapsed) ? elapsed : 15}
          thresholdSeconds={Number.isFinite(threshold) ? threshold : 15}
          statusUrl={
            typeof node.props.status_url === "string"
              ? node.props.status_url
              : typeof node.props.statusUrl === "string"
                ? node.props.statusUrl
                : undefined
          }
          cancellable={node.props.cancellable !== false}
          csrfToken={ctx.csrfToken}
          onCancelled={ctx.onAsyncTaskCancelled}
        />
      </div>
    );
  }
  if (node.type === "export_card") {
    const filename = String(node.props.filename ?? "export.csv");
    const rawFmt = String(node.props.format ?? "csv");
    const format: ExportFormat =
      rawFmt === "json" || rawFmt === "markdown" || rawFmt === "txt" ? rawFmt : "csv";
    const blobPayload = buildExportBlobPayload({
      filename,
      format,
      content: typeof node.props.content === "string" ? node.props.content : undefined,
      columns: Array.isArray(node.props.columns)
        ? (node.props.columns as unknown[]).map(String)
        : undefined,
      rows: Array.isArray(node.props.rows)
        ? (node.props.rows as unknown[]).filter(Array.isArray)
        : undefined,
    });
    return (
      <div
        key={pathKey}
        data-testid={`a2ui-export-card-${node.id}`}
        className="col-span-full flex flex-wrap items-center justify-between gap-2 rounded-xl border border-emerald-500/40 bg-emerald-950/25 p-3 text-xs"
      >
        <div className="space-y-0.5">
          <div className="font-semibold text-emerald-200">
            {sanitizeA2uiText(node.title ?? `导出文件：${blobPayload.filename}`).safe}
          </div>
          <div className="font-mono text-[11px] text-slate-400">
            {blobPayload.filename} · {format.toUpperCase()} · {blobPayload.byteLength} bytes
            {typeof node.props.summary === "string"
              ? ` · ${sanitizeA2uiText(node.props.summary).safe}`
              : ""}
          </div>
        </div>
        <button
          type="button"
          data-testid={`a2ui-export-btn-${node.id}`}
          onClick={() => triggerSafeBlobDownload(blobPayload)}
          className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-400/50 bg-emerald-700/80 px-3 py-1.5 text-[11px] font-medium text-white hover:bg-emerald-600"
        >
          <Download className="h-3.5 w-3.5" aria-hidden="true" />
          <span>安全下载 (Blob)</span>
        </button>
      </div>
    );
  }
  if (node.type === "stack") {
    return (
      <div key={pathKey} className="space-y-2 rounded-xl border border-slate-700 bg-slate-900/80 p-3">
        {node.title && (
          <div className="flex items-center gap-1.5 text-xs font-semibold text-sky-200">
            <ShieldCheck className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
            <span>{sanitizeA2uiText(node.title).safe}</span>
          </div>
        )}
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
          {node.children.map((cid, cIdx) =>
            renderA2UINode(ctx, cid, depth + 1, `${pathKey}>${cid}[${cIdx}]`),
          )}
        </div>
      </div>
    );
  }
  if (node.type === "card") {
    return (
      <div key={pathKey} className="rounded-xl border border-slate-700 bg-slate-950/90 p-3 text-xs">
        {node.title && (
          <div className="mb-1 font-semibold text-white">{sanitizeA2uiText(node.title).safe}</div>
        )}
        {typeof node.props.body === "string" && (
          <p className="leading-relaxed text-slate-300">{sanitizeA2uiText(node.props.body).safe}</p>
        )}
        {node.children.length > 0 && (
          <div className="mt-2 space-y-2">
            {node.children.map((cid, cIdx) =>
              renderA2UINode(ctx, cid, depth + 1, `${pathKey}>${cid}[${cIdx}]`),
            )}
          </div>
        )}
      </div>
    );
  }
  if (node.type === "badge") {
    return (
      <span
        key={pathKey}
        className="inline-flex items-center rounded-full border border-sky-500/40 bg-sky-950/50 px-2.5 py-0.5 text-[11px] font-medium text-sky-200"
      >
        {sanitizeA2uiText(node.title ?? node.props.label ?? node.props.value ?? "").safe}
      </span>
    );
  }
  if (node.type === "table") {
    const columns = Array.isArray(node.props.columns)
      ? (node.props.columns as unknown[]).map((c) => sanitizeA2uiText(c).safe)
      : [];
    const rows = Array.isArray(node.props.rows)
      ? (node.props.rows as unknown[]).filter(Array.isArray)
      : [];
    const exportName =
      typeof node.props.exportFilename === "string"
        ? node.props.exportFilename
        : `${node.title ?? ctx.surfaceId}.csv`;
    return (
      <div key={pathKey} className="col-span-full overflow-x-auto rounded-lg border border-slate-700 bg-slate-950">
        <div className="flex items-center justify-between border-b border-slate-800 px-3 py-1.5 text-xs">
          <span className="font-semibold text-slate-200">
            {sanitizeA2uiText(node.title ?? "结构化数据表").safe}
          </span>
          <button
            type="button"
            data-testid={`a2ui-table-export-${node.id}`}
            onClick={() =>
              triggerSafeBlobDownload(
                buildExportBlobPayload({
                  filename: exportName,
                  format: "csv",
                  columns,
                  rows: rows as unknown[][],
                }),
              )
            }
            className="inline-flex items-center gap-1 rounded border border-emerald-500/40 bg-emerald-950/40 px-2 py-0.5 text-[10px] text-emerald-200 hover:bg-emerald-900/50"
          >
            <Download className="h-3 w-3" aria-hidden="true" />
            <span>导出 CSV</span>
          </button>
        </div>
        <table className="w-full border-collapse text-left text-xs">
          {columns.length > 0 && (
            <thead className="bg-slate-900 text-slate-300">
              <tr>
                {columns.map((c, idx) => (
                  <th key={idx} className="border-b border-slate-800 px-2.5 py-1.5 font-semibold">
                    {c}
                  </th>
                ))}
              </tr>
            </thead>
          )}
          <tbody className="divide-y divide-slate-800 text-slate-200">
            {rows.map((row, ri) => (
              <tr key={ri}>
                {(row as unknown[]).map((cell, ci) => (
                  <td key={ci} className="px-2.5 py-1.5">
                    {sanitizeA2uiText(cell).safe}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    );
  }
  if (node.type === "action_link") {
    const href = String(node.props.href ?? "");
    if (!isSafeUrl(href)) return null;
    return (
      <a
        key={pathKey}
        href={href}
        target={href.startsWith("https://") ? "_blank" : undefined}
        rel={href.startsWith("https://") ? "noopener noreferrer nofollow" : undefined}
        className="inline-flex items-center gap-1 rounded-lg border border-sky-500/40 bg-sky-950/40 px-2.5 py-1 text-xs font-medium text-sky-200 hover:bg-sky-900/60"
      >
        {sanitizeA2uiText(node.title ?? node.props.label ?? href).safe}
      </a>
    );
  }
  if (node.type === "metric") {
    const status = String(node.props.status ?? "neutral");
    const cls =
      status === "danger"
        ? "border-rose-500/40 bg-rose-950/40 text-rose-200"
        : status === "good"
          ? "border-emerald-500/40 bg-emerald-950/40 text-emerald-200"
          : "border-slate-700 bg-slate-950 text-slate-100";
    return (
      <div key={pathKey} className={`rounded-lg border p-2.5 ${cls}`}>
        <div className="text-[11px] opacity-80">{sanitizeA2uiText(node.title).safe}</div>
        <div className="mt-1 text-sm font-bold">{sanitizeA2uiText(node.props.value).safe}</div>
        {typeof node.props.delta === "string" && (
          <div className="mt-0.5 text-[10px] opacity-80">
            {sanitizeA2uiText(node.props.delta).safe}
          </div>
        )}
      </div>
    );
  }
  if (node.type === "callout") {
    return (
      <div
        key={pathKey}
        className="col-span-full rounded-lg border border-amber-500/40 bg-amber-950/30 p-2.5 text-xs text-amber-100"
      >
        {node.title && (
          <div className="mb-1 font-semibold">{sanitizeA2uiText(node.title).safe}</div>
        )}
        <p>{sanitizeA2uiText(node.props.body).safe}</p>
      </div>
    );
  }
  return (
    <div
      key={pathKey}
      data-testid="a2ui-fallback-card"
      className="col-span-full rounded-lg border border-amber-500/40 bg-slate-950 p-2.5 text-xs text-slate-300"
    >
      <div className="mb-1 flex items-center gap-1.5 font-semibold text-amber-300">
        <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
        <span>{sanitizeA2uiText(node.title ?? "声明式组件安全降级卡片").safe}</span>
      </div>
      <pre className="overflow-x-auto font-mono text-[11px]">
        {sanitizeA2uiText(JSON.stringify(node.props, null, 2)).safe}
      </pre>
    </div>
  );
}

export function A2UISurfaceRenderer({
  payload,
  csrfToken,
  onAsyncTaskCancelled,
}: {
  readonly payload: unknown;
  readonly csrfToken?: string;
  readonly onAsyncTaskCancelled?: (taskId: string) => void;
}) {
  const result = validateAndSanitizeA2UISurface(payload);
  const byId = new Map<string, A2UINode>(result.surface.nodes.map((n) => [n.id, n]));
  const surfaceTextProbe = inspectTrojanSourceBiDi(JSON.stringify(result.surface.nodes));
  const ctx: A2UIRenderContext = {
    byId,
    surfaceId: result.surface.surfaceId,
    csrfToken,
    onAsyncTaskCancelled,
    budget: { rendered: 0 },
  };

  return (
    <div className="my-2 space-y-1.5" data-testid="a2ui-surface">
      {surfaceTextProbe.hasDanger && (
        <div
          role="alert"
          data-testid="a2ui-bidi-alert"
          className="flex items-center gap-1.5 rounded-lg border border-rose-500/50 bg-rose-950/50 px-2.5 py-1.5 text-[11px] text-rose-200"
        >
          <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-rose-400" aria-hidden="true" />
          <span>
            Trojan Source 告警：声明式卡片文本中检出不可见 BiDi/零宽字符（
            {surfaceTextProbe.findings.map((f) => f.codePoint).join(", ")}），已强制转义显示。
          </span>
        </div>
      )}
      {renderA2UINode(ctx, "root", 0, "root")}
    </div>
  );
}
