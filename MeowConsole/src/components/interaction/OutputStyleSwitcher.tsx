"use client";

/**
 * Multi-Audience Output Styles Switcher (Stage 0 `Output Styles`).
 *
 * Supports 1-click switching between:
 * - Executive View (`executive`): highlights conclusion + financial/cost/risk impact, collapses raw SQL/tools
 * - Engineering View (`engineering`): shows full SQL, tool latencies, trace IDs & citations
 * - Custom Coding Style (`custom_coding`): explicitly surfaces `keep-coding-instructions: true` toggle
 *   and warns fail-loudly if disabled so test/verification engineering habits are never silently lost!
 */

import React, { useState } from "react";
import { AlertTriangle, Briefcase, Code2, SlidersHorizontal } from "lucide-react";
import {
  auditOutputStyleConfig,
  type OutputStyleConfig,
  type OutputStylePreset,
} from "@/shared/interaction-modes";

interface OutputStyleSwitcherProps {
  readonly value: OutputStyleConfig;
  readonly onChange: (next: OutputStyleConfig) => void;
}

const PRESETS: Array<{
  readonly id: OutputStylePreset;
  readonly label: string;
  readonly desc: string;
}> = [
  { id: "executive", label: "高管视图", desc: "结论 + 金额/风险" },
  { id: "engineering", label: "工程视图", desc: "SQL + 耗时 + 工具" },
  { id: "custom_coding", label: "自定义编码", desc: "keep-coding-instructions" },
];

export function OutputStyleSwitcher({ value, onChange }: OutputStyleSwitcherProps) {
  const [customOpen, setCustomOpen] = useState(false);
  const audit = auditOutputStyleConfig(value);

  return (
    <div data-testid="output-style-switcher" className="relative flex flex-wrap items-center gap-1.5 text-[11px]">
      <span className="text-slate-400">受众视图：</span>
      {PRESETS.map((p) => {
        const active = value.preset === p.id;
        return (
          <button
            key={p.id}
            type="button"
            title={p.desc}
            data-testid={`output-style-${p.id}`}
            onClick={() => {
              onChange({
                ...value,
                preset: p.id,
                keepCodingInstructions:
                  p.id === "custom_coding" ? value.keepCodingInstructions : true,
              });
              setCustomOpen(p.id === "custom_coding");
            }}
            className={`inline-flex items-center gap-1 rounded-lg border px-2 py-0.5 font-medium transition ${
              active
                ? "border-violet-400 bg-violet-500/20 text-violet-100"
                : "border-slate-800 bg-slate-900 text-slate-400 hover:text-slate-200"
            }`}
          >
            {p.id === "executive" ? (
              <Briefcase className="h-3 w-3" aria-hidden="true" />
            ) : p.id === "engineering" ? (
              <Code2 className="h-3 w-3" aria-hidden="true" />
            ) : (
              <SlidersHorizontal className="h-3 w-3" aria-hidden="true" />
            )}
            <span>{p.label}</span>
          </button>
        );
      })}

      {value.preset === "custom_coding" && customOpen && (
        <div
          data-testid="custom-coding-style-panel"
          className="mt-1.5 w-full space-y-2 rounded-xl border border-violet-500/40 bg-slate-950 p-2.5 text-[11px]"
        >
          <label className="flex items-center gap-2 font-mono text-slate-200">
            <input
              type="checkbox"
              data-testid="keep-coding-instructions-checkbox"
              checked={value.keepCodingInstructions}
              onChange={(e) =>
                onChange({ ...value, keepCodingInstructions: e.target.checked })
              }
              className="rounded border-slate-600 bg-slate-900"
            />
            <span>keep-coding-instructions: {String(value.keepCodingInstructions)}</span>
          </label>
          <input
            type="text"
            placeholder="可选自定义编码风格指令（如：简洁函数式，优先纯函数）…"
            value={value.customInstructions ?? ""}
            onChange={(e) =>
              onChange({ ...value, customInstructions: e.target.value })
            }
            className="w-full rounded border border-slate-700 bg-slate-900 px-2 py-1 text-xs text-white"
          />
          {audit.warning && (
            <div
              role="alert"
              data-testid="keep-coding-instructions-warning"
              className="flex items-center gap-1.5 rounded border border-amber-500/50 bg-amber-950/50 px-2 py-1 text-amber-200"
            >
              <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-amber-400" aria-hidden="true" />
              <span>{audit.warning}</span>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
