"use client";

/**
 * Interaction Mode Routing Header:
 * Displays active Stage-0 interaction mode recommendation, 8-backend switcher (dynamically filtered by MEOWCONSOLE_ENABLED_BACKENDS),
 * `HarnessMode` & `DoubleTextingStrategy` selectors, and `OutputStyleSwitcher`.
 */

import React from "react";
import { BookOpen, Columns2, Cpu, Layers, Sparkles } from "lucide-react";
import type {
  InteractionModeDecision,
  OutputStyleConfig,
} from "@/shared/interaction-modes";
import type { BackendKind, DoubleTextingStrategy, HarnessMode } from "@/shared/protocol";
import { decideTransportProtocol } from "@/shared/transport-policy";
import { OutputStyleSwitcher } from "./OutputStyleSwitcher";

export const BACKEND_OPTIONS: Array<{
  readonly kind: BackendKind;
  readonly label: string;
  readonly portHint: string;
}> = [
  { kind: "meowrag", label: "MeowRAG", portHint: ":8000" },
  { kind: "meowwiki", label: "MeowWiki", portHint: ":8020" },
  { kind: "meowflow", label: "MeowFlow", portHint: ":8010" },
  { kind: "meowharness", label: "MeowHarness", portHint: ":8090" },
  { kind: "meowgate", label: "MeowGate", portHint: ":8095" },
  { kind: "meowvoice", label: "MeowVoice 音视频", portHint: ":8030" },
  { kind: "meowhub", label: "MeowHub 多Harness", portHint: ":8040" },
];

interface InteractionModeHeaderProps {
  readonly backend: BackendKind;
  readonly onSelectBackend: (kind: BackendKind) => void;
  readonly enabledBackends?: readonly BackendKind[];
  readonly modeDecision: InteractionModeDecision;
  readonly harnessMode: HarnessMode;
  readonly onChangeHarnessMode: (m: HarnessMode) => void;
  readonly doubleTexting: DoubleTextingStrategy;
  readonly onChangeDoubleTexting: (s: DoubleTextingStrategy) => void;
  readonly outputStyle: OutputStyleConfig;
  readonly onChangeOutputStyle: (o: OutputStyleConfig) => void;
  readonly inlineEnabled: boolean;
  readonly onToggleInline: () => void;
  readonly sseStatus: string;
  readonly rightPaneMode: "closed" | "canvas" | "provenance" | "components";
  readonly onToggleRightPane: (mode: "canvas" | "provenance" | "components") => void;
}

export function InteractionModeHeader({
  backend,
  onSelectBackend,
  enabledBackends,
  modeDecision,
  harnessMode,
  onChangeHarnessMode,
  doubleTexting,
  onChangeDoubleTexting,
  outputStyle,
  onChangeOutputStyle,
  inlineEnabled,
  onToggleInline,
  sseStatus,
  rightPaneMode,
  onToggleRightPane,
}: InteractionModeHeaderProps) {
  const transportDecision = decideTransportProtocol({
    backend,
    isRealtimeVoiceOrVideo: backend === "meowvoice",
  });
  const visibleBackendOptions =
    enabledBackends && enabledBackends.length > 0
      ? BACKEND_OPTIONS.filter((opt) => enabledBackends.includes(opt.kind))
      : BACKEND_OPTIONS;

  return (
    <div className="space-y-1.5 border-b border-slate-800 bg-slate-900/50 px-4 py-2 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-[11px] text-slate-400">后端引擎：</span>
          {visibleBackendOptions.map((opt) => (
            <button
              key={opt.kind}
              type="button"
              data-testid={`backend-tab-${opt.kind}`}
              onClick={() => onSelectBackend(opt.kind)}
              className={`rounded-lg border px-2.5 py-1 text-[11px] font-medium transition ${
                backend === opt.kind
                  ? "border-sky-400 bg-sky-500/20 text-sky-200"
                  : "border-slate-800 bg-slate-900 text-slate-400 hover:text-slate-200"
              }`}
            >
              {opt.label} <span className="opacity-60">({opt.portHint})</span>
            </button>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <span
            data-testid="transport-protocol-pill"
            title={transportDecision.reason}
            className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[10px] text-sky-300"
          >
            {transportDecision.label}
          </span>
          <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[10px] text-slate-300">
            SSE: {sseStatus}
          </span>
          <button
            type="button"
            data-testid="toggle-canvas-pane"
            onClick={() => onToggleRightPane("canvas")}
            className={`inline-flex items-center gap-1 rounded-lg border px-2.5 py-1 text-[11px] ${
              rightPaneMode === "canvas"
                ? "border-sky-400 bg-sky-500/20 text-sky-100"
                : "border-slate-700 bg-slate-900 text-slate-200 hover:bg-slate-800"
            }`}
          >
            <Columns2 className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
            <span>Canvas 画布</span>
          </button>
          <button
            type="button"
            data-testid="toggle-provenance-pane"
            onClick={() => onToggleRightPane("provenance")}
            className={`inline-flex items-center gap-1 rounded-lg border px-2.5 py-1 text-[11px] ${
              rightPaneMode === "provenance"
                ? "border-emerald-400 bg-emerald-500/20 text-emerald-100"
                : "border-slate-700 bg-slate-900 text-slate-200 hover:bg-slate-800"
            }`}
          >
            <BookOpen className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
            <span>溯源抽屉</span>
          </button>
          <button
            type="button"
            data-testid="toggle-components-pane"
            onClick={() => onToggleRightPane("components")}
            className={`inline-flex items-center gap-1 rounded-lg border px-2.5 py-1 text-[11px] ${
              rightPaneMode === "components"
                ? "border-violet-400 bg-violet-500/20 text-violet-100"
                : "border-slate-700 bg-slate-900 text-slate-200 hover:bg-slate-800"
            }`}
          >
            <Layers className="h-3.5 w-3.5 text-violet-400" aria-hidden="true" />
            <span>组件 / ACP</span>
          </button>
        </div>
      </div>

      {/* Stage 0 Mode Pill + Execution Controls + Output Styles */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-800/70 pt-1.5">
        <div className="flex flex-wrap items-center gap-2 text-[11px]">
          <span
            data-testid="interaction-mode-pill"
            title={modeDecision.reason}
            className="inline-flex items-center gap-1 rounded-full border border-sky-500/40 bg-sky-950/50 px-2.5 py-0.5 text-[10px] font-semibold text-sky-200"
          >
            <Sparkles className="h-3 w-3 text-sky-400" aria-hidden="true" />
            <span>分流形态：{modeDecision.label}</span>
          </span>

          {(backend === "meowharness" || backend === "meowflow") && (
            <label className="inline-flex items-center gap-1 text-[10px] text-slate-400">
              <Cpu className="h-3 w-3" aria-hidden="true" />
              <span>模式</span>
              <select
                aria-label="Harness 运行模式"
                data-testid="harness-mode-select"
                value={harnessMode}
                onChange={(e) => onChangeHarnessMode(e.target.value as HarnessMode)}
                className="rounded border border-slate-700 bg-slate-950 px-1.5 py-0.5 text-[11px] text-slate-200"
              >
                <option value="plan">plan</option>
                <option value="default">default</option>
                <option value="acceptEdits">acceptEdits</option>
                <option value="auto">auto</option>
              </select>
            </label>
          )}

          <label className="inline-flex items-center gap-1 text-[10px] text-slate-400">
            <span>连发策略</span>
            <select
              aria-label="Double-Texting 并发策略"
              data-testid="double-texting-select"
              value={doubleTexting}
              onChange={(e) => onChangeDoubleTexting(e.target.value as DoubleTextingStrategy)}
              className="rounded border border-slate-700 bg-slate-950 px-1.5 py-0.5 text-[11px] text-slate-200"
            >
              <option value="interrupt">interrupt (打断重跑)</option>
              <option value="enqueue">enqueue (排队续接)</option>
              <option value="rollback">rollback (回滚重试)</option>
              <option value="rollback_merge">rollback_merge (撤回并合并重跑)</option>
              <option value="reject">reject (运行中拒绝)</option>
            </select>
          </label>

          <label className="inline-flex cursor-pointer items-center gap-1 text-[10px] text-slate-300">
            <input
              type="checkbox"
              data-testid="inline-ghost-toggle"
              checked={inlineEnabled}
              onChange={onToggleInline}
              className="rounded border-slate-600 bg-slate-900"
            />
            <span>&lt;1s 行内补全 (Tab)</span>
          </label>
        </div>

        <OutputStyleSwitcher value={outputStyle} onChange={onChangeOutputStyle} />
      </div>
    </div>
  );
}
