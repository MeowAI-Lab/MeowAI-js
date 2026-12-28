"use client";

/**
 * Notification Frequency Control & DND Quiet-Hours Center (Stage 5).
 */

import React, { useEffect, useState } from "react";
import { Bell, BellOff, Moon, ShieldAlert } from "lucide-react";
import {
  collapseAndFilterNotifications,
  type DndSchedule,
  type NotificationItem,
} from "@/shared/notification-policy";

interface NotificationCenterProps {
  readonly items: readonly NotificationItem[];
  readonly dnd: DndSchedule;
  readonly onChangeDnd: (next: DndSchedule) => void;
  readonly onClearAll?: () => void;
  readonly now?: Date;
}

const HYDRATION_EPOCH = new Date(0);

export function NotificationCenter({
  items,
  dnd,
  onChangeDnd,
  onClearAll,
  now,
}: NotificationCenterProps) {
  const [open, setOpen] = useState(false);
  // Avoid SSR/client hydration mismatch by deferring `new Date()` evaluation until after mount when `now` is omitted
  const [clientNow, setClientNow] = useState<Date | null>(null);

  useEffect(() => {
    if (now) return undefined;
    const tick = () => setClientNow(new Date());
    const initTimer = setTimeout(tick, 0);
    const interval = setInterval(tick, 60_000);
    return () => {
      clearTimeout(initTimer);
      clearInterval(interval);
    };
  }, [now]);

  const effectiveNow = now ?? clientNow;
  const summary = effectiveNow
    ? collapseAndFilterNotifications(items, dnd, effectiveNow)
    : collapseAndFilterNotifications(items, { ...dnd, enabled: false }, HYDRATION_EPOCH);
  const urgentCount = summary.visible.filter((n) => n.priority === "high").length;

  return (
    <div className="relative" data-testid="notification-center">
      <button
        type="button"
        data-testid="notification-toggle-btn"
        aria-expanded={open}
        aria-label="打开通知频控中心"
        onClick={() => setOpen((v) => !v)}
        className={`inline-flex items-center gap-1 rounded-lg border px-2 py-1 text-[11px] font-medium ${
          urgentCount > 0
            ? "border-amber-500/60 bg-amber-950/50 text-amber-200"
            : "border-slate-700 bg-slate-900 text-slate-300 hover:bg-slate-800"
        }`}
      >
        {summary.inDnd ? (
          <BellOff className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
        ) : (
          <Bell className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
        )}
        <span>通知 ({summary.visible.length})</span>
      </button>

      {open && (
        <div
          data-testid="notification-popover"
          className="absolute right-0 z-30 mt-1.5 w-80 rounded-xl border border-slate-700 bg-slate-950 p-3 text-xs shadow-2xl"
        >
          <div className="mb-2 flex items-center justify-between border-b border-slate-800 pb-2">
            <span className="font-semibold text-white">通知频控与免打扰</span>
            <label className="inline-flex cursor-pointer items-center gap-1 text-[11px] text-slate-300">
              <Moon className="h-3 w-3 text-indigo-300" aria-hidden="true" />
              <input
                type="checkbox"
                data-testid="notification-dnd-toggle"
                checked={dnd.enabled}
                onChange={(e) => onChangeDnd({ ...dnd, enabled: e.target.checked })}
              />
              <span>免打扰 ({dnd.startHour}:00–{dnd.endHour}:00)</span>
            </label>
          </div>

          {summary.suppressedCount > 0 && (
            <div
              data-testid="notification-dnd-suppressed"
              className="mb-2 rounded border border-indigo-500/30 bg-indigo-950/40 px-2 py-1 text-[10px] text-indigo-200"
            >
              免打扰已静默 {summary.suppressedCount} 条常规通知（L2 审批与严重错误仍保持穿透）。
            </div>
          )}

          {summary.visible.length === 0 ? (
            <p className="py-3 text-center text-[11px] text-slate-500">当前无待处理通知。</p>
          ) : (
            <ul className="max-h-60 space-y-1.5 overflow-y-auto">
              {summary.visible.map((n) => (
                <li
                  key={n.id}
                  data-testid={`notification-row-${n.id}`}
                  className={`rounded-lg border p-2 ${
                    n.priority === "high"
                      ? "border-amber-500/50 bg-amber-950/35 text-amber-100"
                      : "border-slate-800 bg-slate-900/70 text-slate-200"
                  }`}
                >
                  <div className="flex items-center gap-1.5 font-semibold">
                    {n.priority === "high" && (
                      <ShieldAlert className="h-3.5 w-3.5 text-amber-400" aria-hidden="true" />
                    )}
                    <span>{n.title}</span>
                  </div>
                  {n.detail && <div className="mt-0.5 text-[10px] opacity-80">{n.detail}</div>}
                </li>
              ))}
            </ul>
          )}

          {onClearAll && items.length > 0 && (
            <div className="mt-2 flex justify-end border-t border-slate-800 pt-2">
              <button
                type="button"
                onClick={onClearAll}
                className="text-[11px] text-slate-400 hover:text-white"
              >
                全部已读
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
