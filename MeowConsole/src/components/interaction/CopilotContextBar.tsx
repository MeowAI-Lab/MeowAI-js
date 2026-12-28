"use client";

/**
 * Copilot Context Injection Bar & Low-Entropy Typed Quick Action Primitives (Stage 0 Copilot Mode).
 *
 * Eliminates repetitive manual typing:
 * - Automatically binds current route (`usePathname()`), selected entity type/ID (SKU/Order/Ticket) & filters
 * - Exposes strongly-typed Quick Action Forms (`BUILTIN_QUICK_ACTIONS`) that generate structured prompts in 1 click
 */

import React, { useState } from "react";
import { Compass, Filter, Sparkles, Tag, Zap } from "lucide-react";
import {
  BUILTIN_QUICK_ACTIONS,
  type OutputArtifactHint,
  type PageContext,
  type QuickActionTemplate,
} from "@/shared/interaction-modes";

interface CopilotContextBarProps {
  readonly context: PageContext;
  readonly onChangeContext: (next: PageContext) => void;
  readonly onRunQuickAction: (prompt: string, outputHint: OutputArtifactHint) => void;
  readonly writeDisabled?: boolean;
}

export function CopilotContextBar({
  context,
  onChangeContext,
  onRunQuickAction,
  writeDisabled = false,
}: CopilotContextBarProps) {
  const [editingContext, setEditingContext] = useState(false);
  const [activeActionId, setActiveActionId] = useState<string | null>(null);
  const [formValues, setFormValues] = useState<Record<string, string>>({});
  const [filterKey, setFilterKey] = useState("");
  const [filterVal, setFilterVal] = useState("");

  const activeTemplate: QuickActionTemplate | null =
    BUILTIN_QUICK_ACTIONS.find((a) => a.id === activeActionId) ?? null;

  function openTemplate(tpl: QuickActionTemplate) {
    if (activeActionId === tpl.id) {
      setActiveActionId(null);
      return;
    }
    const defaults: Record<string, string> = {};
    for (const f of tpl.fields) {
      defaults[f.key] = f.defaultValue ?? "";
    }
    setFormValues(defaults);
    setActiveActionId(tpl.id);
  }

  function addFilter() {
    if (!filterKey.trim() || !filterVal.trim()) return;
    onChangeContext({
      ...context,
      activeFilters: {
        ...context.activeFilters,
        [filterKey.trim()]: filterVal.trim(),
      },
    });
    setFilterKey("");
    setFilterVal("");
  }

  function removeFilter(key: string) {
    const next = { ...context.activeFilters };
    delete next[key];
    onChangeContext({ ...context, activeFilters: next });
  }

  const filterEntries = Object.entries(context.activeFilters);

  return (
    <div
      data-testid="copilot-context-bar"
      className="border-b border-slate-800 bg-slate-950/80 px-4 py-1.5 text-[11px]"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        {/* Auto-injected Route + Entity + Filters */}
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="inline-flex items-center gap-1 rounded bg-slate-900 px-2 py-0.5 font-mono text-[10px] text-sky-300">
            <Compass className="h-3 w-3" aria-hidden="true" />
            route:{context.route}
          </span>
          {context.entityId ? (
            <span
              data-testid="copilot-bound-entity"
              className="inline-flex items-center gap-1 rounded border border-emerald-500/40 bg-emerald-950/40 px-2 py-0.5 font-mono text-[10px] text-emerald-200"
            >
              <Tag className="h-3 w-3" aria-hidden="true" />
              {context.entityType || "entity"}:{context.entityId}
              {context.entityLabel ? ` (${context.entityLabel})` : ""}
            </span>
          ) : (
            <span className="text-[10px] text-slate-500">未绑定实体 ID</span>
          )}
          {filterEntries.map(([k, v]) => (
            <button
              key={k}
              type="button"
              title="点击移除筛选条件"
              onClick={() => removeFilter(k)}
              className="inline-flex items-center gap-1 rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300 hover:bg-rose-950 hover:text-rose-200"
            >
              <Filter className="h-2.5 w-2.5" aria-hidden="true" />
              {k}={v} ×
            </button>
          ))}
          <button
            type="button"
            data-testid="copilot-edit-context-btn"
            onClick={() => setEditingContext((v) => !v)}
            className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-[10px] text-slate-300 hover:bg-slate-800"
          >
            {editingContext ? "收起上下文" : "绑定 SKU/订单/筛选"}
          </button>
        </div>

        {/* One-Click Low-Entropy Quick Actions */}
        <div className="flex flex-wrap items-center gap-1">
          <Zap className="h-3 w-3 text-amber-400" aria-hidden="true" />
          {BUILTIN_QUICK_ACTIONS.map((tpl) => (
            <button
              key={tpl.id}
              type="button"
              data-testid={`quick-action-${tpl.id}`}
              onClick={() => openTemplate(tpl)}
              className={`rounded-lg border px-2 py-0.5 text-[10px] font-medium transition ${
                activeActionId === tpl.id
                  ? "border-amber-400 bg-amber-500/20 text-amber-100"
                  : "border-slate-800 bg-slate-900 text-slate-300 hover:border-slate-600"
              }`}
            >
              {tpl.label}
            </button>
          ))}
        </div>
      </div>

      {/* Entity & Filter Editor */}
      {editingContext && (
        <div
          data-testid="copilot-context-editor"
          className="mt-2 grid grid-cols-1 gap-2 rounded-xl border border-slate-800 bg-slate-900/80 p-2.5 sm:grid-cols-4"
        >
          <select
            aria-label="实体类型"
            value={context.entityType ?? "order"}
            onChange={(e) => onChangeContext({ ...context, entityType: e.target.value })}
            className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-xs text-white"
          >
            <option value="order">订单 (order)</option>
            <option value="sku">商品 (sku)</option>
            <option value="ticket">工单 (ticket)</option>
            <option value="wiki_page">知识页 (wiki_page)</option>
          </select>
          <input
            type="text"
            data-testid="copilot-entity-id-input"
            placeholder="实体 ID（如 ORD-101 / SKU-03）"
            value={context.entityId ?? ""}
            onChange={(e) => onChangeContext({ ...context, entityId: e.target.value })}
            className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-xs text-white"
          />
          <input
            type="text"
            placeholder="实体名称（可选）"
            value={context.entityLabel ?? ""}
            onChange={(e) => onChangeContext({ ...context, entityLabel: e.target.value })}
            className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-xs text-white"
          />
          <div className="flex items-center gap-1">
            <input
              type="text"
              placeholder="筛选键"
              value={filterKey}
              onChange={(e) => setFilterKey(e.target.value)}
              className="w-20 rounded border border-slate-700 bg-slate-950 px-1.5 py-1 text-xs text-white"
            />
            <input
              type="text"
              placeholder="筛选值"
              value={filterVal}
              onChange={(e) => setFilterVal(e.target.value)}
              className="min-w-0 flex-1 rounded border border-slate-700 bg-slate-950 px-1.5 py-1 text-xs text-white"
            />
            <button
              type="button"
              onClick={addFilter}
              className="rounded bg-sky-700 px-2 py-1 text-[10px] font-semibold text-white hover:bg-sky-600"
            >
              加筛选
            </button>
          </div>
        </div>
      )}

      {/* Low-Entropy Strongly Typed Form */}
      {activeTemplate && (
        <form
          data-testid={`quick-action-form-${activeTemplate.id}`}
          onSubmit={(e) => {
            e.preventDefault();
            const prompt = activeTemplate.buildPrompt(formValues, context);
            onRunQuickAction(prompt, activeTemplate.suggestedOutputKind);
            setActiveActionId(null);
          }}
          className="mt-2 space-y-2 rounded-xl border border-amber-500/40 bg-slate-900/90 p-2.5"
        >
          <div className="flex items-center justify-between">
            <span className="flex items-center gap-1.5 font-semibold text-amber-200">
              <Sparkles className="h-3.5 w-3.5" aria-hidden="true" />
              <span>降输入熵表单：{activeTemplate.label}</span>
            </span>
            <span className="text-[10px] text-slate-400">{activeTemplate.description}</span>
          </div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
            {activeTemplate.fields.map((field) => (
              <label key={field.key} className="flex flex-col gap-1 text-[10px] text-slate-300">
                <span>
                  {field.label}
                  {field.required ? " *" : ""}
                </span>
                {field.kind === "select" ? (
                  <select
                    value={formValues[field.key] ?? field.defaultValue ?? ""}
                    onChange={(e) =>
                      setFormValues((prev) => ({ ...prev, [field.key]: e.target.value }))
                    }
                    className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-xs text-white"
                  >
                    {(field.options ?? []).map((opt) => (
                      <option key={opt} value={opt}>
                        {opt}
                      </option>
                    ))}
                  </select>
                ) : (
                  <input
                    type={field.kind === "number" ? "number" : "text"}
                    required={field.required}
                    placeholder={field.placeholder}
                    value={formValues[field.key] ?? ""}
                    onChange={(e) =>
                      setFormValues((prev) => ({ ...prev, [field.key]: e.target.value }))
                    }
                    className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-xs text-white"
                  />
                )}
              </label>
            ))}
          </div>
          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={() => setActiveActionId(null)}
              className="rounded border border-slate-700 px-2.5 py-1 text-[11px] text-slate-400 hover:text-white"
            >
              取消
            </button>
            <button
              type="submit"
              disabled={writeDisabled}
              data-testid="quick-action-submit"
              className="rounded-lg bg-amber-600 px-3 py-1 text-[11px] font-semibold text-white hover:bg-amber-500 disabled:cursor-not-allowed disabled:opacity-40"
            >
              {writeDisabled ? "只读降级中（禁止写提交）" : "一键生成并发送"}
            </button>
          </div>
        </form>
      )}
    </div>
  );
}
