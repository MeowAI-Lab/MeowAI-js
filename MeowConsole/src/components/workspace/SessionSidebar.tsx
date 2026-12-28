"use client";

/**
 * Modular Session Browser Sidebar (Stage 4):
 * - Search + Tag filtering + Pagination (`Load More`)
 * - Starred pinning + Inline rename
 * - Lossless `fork_session`
 * - `__hidden` Soft-delete + Trash view with 1-click Restore
 */

import React, { useState } from "react";
import {
  Check,
  Edit2,
  GitFork,
  Plus,
  RotateCcw,
  Star,
  Trash2,
  X,
} from "lucide-react";
import type { SessionSummary } from "@/shared/protocol";

interface SessionSidebarProps {
  readonly sessions: SessionSummary[];
  readonly total: number;
  readonly hasMore: boolean;
  readonly showHidden: boolean;
  readonly activeSessionId: string;
  readonly searchQuery: string;
  readonly onChangeSearchQuery: (q: string) => void;
  readonly onToggleShowHidden: () => void;
  readonly onLoadMore: () => void;
  readonly onCreateNew: () => void;
  readonly onSelectSession: (sessionId: string) => void;
  readonly onRenameSession: (sessionId: string, newTitle: string) => Promise<void>;
  readonly onToggleStarSession: (sessionId: string, starred: boolean) => Promise<void>;
  readonly onForkSession: (sessionId: string) => Promise<void>;
  readonly onDeleteSession: (sessionId: string) => Promise<void>;
  readonly onRestoreSession: (sessionId: string) => Promise<void>;
}

export function SessionSidebar({
  sessions,
  total,
  hasMore,
  showHidden,
  activeSessionId,
  searchQuery,
  onChangeSearchQuery,
  onToggleShowHidden,
  onLoadMore,
  onCreateNew,
  onSelectSession,
  onRenameSession,
  onToggleStarSession,
  onForkSession,
  onDeleteSession,
  onRestoreSession,
}: SessionSidebarProps) {
  const [editingId, setEditingId] = useState<string | null>(null);
  const [draftTitle, setDraftTitle] = useState("");
  const [tagFilter, setTagFilter] = useState("");

  const visibleTags = Array.from(
    new Set(sessions.flatMap((s) => s.tags.filter((t) => t !== "__hidden"))),
  ).slice(0, 8);

  const displayed = sessions.filter(
    (s) => !tagFilter || s.tags.includes(tagFilter),
  );

  async function commitRename(sid: string) {
    const trimmed = draftTitle.trim();
    if (!trimmed) {
      setEditingId(null);
      return;
    }
    await onRenameSession(sid, trimmed);
    setEditingId(null);
  }

  return (
    <aside
      aria-label="会话浏览器侧边栏"
      data-testid="session-sidebar"
      className="hidden w-64 shrink-0 flex-col border-r border-slate-800 bg-slate-950/90 p-3 md:flex"
    >
      <div className="mb-2 flex items-center justify-between gap-1">
        <span className="text-xs font-semibold text-slate-300">
          {showHidden ? `已隐藏回收站 (${total})` : `会话管理 (${total})`}
        </span>
        <div className="flex items-center gap-1">
          <button
            type="button"
            data-testid="session-toggle-hidden-btn"
            onClick={onToggleShowHidden}
            className={`rounded-lg border px-2 py-1 text-[10px] font-medium ${
              showHidden
                ? "border-amber-500/60 bg-amber-950/50 text-amber-200"
                : "border-slate-700 bg-slate-900 text-slate-400 hover:text-slate-200"
            }`}
          >
            {showHidden ? "返回会话" : "回收站"}
          </button>
          <button
            type="button"
            data-testid="session-create-btn"
            onClick={onCreateNew}
            className="inline-flex items-center gap-1 rounded-lg bg-sky-600 px-2 py-1 text-[11px] font-medium text-white hover:bg-sky-500"
          >
            <Plus className="h-3 w-3" aria-hidden="true" />
            <span>新建</span>
          </button>
        </div>
      </div>

      <input
        type="search"
        data-testid="session-search-input"
        value={searchQuery}
        onChange={(e) => onChangeSearchQuery(e.target.value)}
        placeholder="搜索会话标题或标签…"
        className="mb-2 rounded-lg border border-slate-800 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-200 placeholder:text-slate-500"
      />

      {visibleTags.length > 0 && !showHidden && (
        <div className="mb-2 flex flex-wrap gap-1">
          {tagFilter && (
            <button
              type="button"
              onClick={() => setTagFilter("")}
              className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-300 hover:text-white"
            >
              全部
            </button>
          )}
          {visibleTags.map((tag) => (
            <button
              key={tag}
              type="button"
              onClick={() => setTagFilter((prev) => (prev === tag ? "" : tag))}
              className={`rounded px-1.5 py-0.5 text-[10px] ${
                tagFilter === tag
                  ? "bg-sky-600 text-white"
                  : "bg-slate-900 text-slate-400 hover:text-slate-200"
              }`}
            >
              #{tag}
            </button>
          ))}
        </div>
      )}

      <div className="flex-1 space-y-1 overflow-y-auto">
        {displayed.length === 0 ? (
          <p className="py-4 text-center text-[11px] text-slate-500">
            {showHidden ? "回收站为空。" : "暂无会话，点击上方「新建」或直接发起提问。"}
          </p>
        ) : (
          displayed.map((s) => (
            <div
              key={s.sessionId}
              data-testid={`session-item-${s.sessionId}`}
              className={`group rounded-lg border p-2 text-xs ${
                activeSessionId === s.sessionId
                  ? "border-sky-500/50 bg-sky-950/40 text-white"
                  : "border-transparent bg-slate-900/40 text-slate-300 hover:bg-slate-900"
              }`}
            >
              {editingId === s.sessionId ? (
                <div className="flex items-center gap-1">
                  <input
                    type="text"
                    aria-label="编辑会话标题"
                    data-testid={`session-rename-input-${s.sessionId}`}
                    value={draftTitle}
                    onChange={(e) => setDraftTitle(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") void commitRename(s.sessionId);
                      if (e.key === "Escape") setEditingId(null);
                    }}
                    className="min-w-0 flex-1 rounded border border-sky-500/60 bg-slate-950 px-1.5 py-0.5 text-xs text-white"
                  />
                  <button
                    type="button"
                    aria-label="确认重命名"
                    onClick={() => void commitRename(s.sessionId)}
                    className="rounded p-0.5 text-emerald-400 hover:bg-slate-800"
                  >
                    <Check className="h-3 w-3" aria-hidden="true" />
                  </button>
                  <button
                    type="button"
                    aria-label="取消重命名"
                    onClick={() => setEditingId(null)}
                    className="rounded p-0.5 text-slate-400 hover:bg-slate-800"
                  >
                    <X className="h-3 w-3" aria-hidden="true" />
                  </button>
                </div>
              ) : (
                <button
                  type="button"
                  onClick={() => onSelectSession(s.sessionId)}
                  className="block w-full truncate text-left font-medium"
                >
                  {s.starred ? "★ " : ""}
                  {s.title}
                </button>
              )}

              <div className="mt-1 flex items-center justify-between text-[10px] text-slate-500">
                <span className="truncate">
                  {s.parentSessionId ? "⎇ 分支会话" : s.backend} · {s.messageCount}条
                </span>
                <div className="flex items-center gap-0.5">
                  {showHidden ? (
                    <button
                      type="button"
                      title="恢复此会话"
                      data-testid={`session-restore-btn-${s.sessionId}`}
                      onClick={() => void onRestoreSession(s.sessionId)}
                      className="inline-flex items-center gap-0.5 rounded bg-emerald-900/60 px-1.5 py-0.5 text-[10px] text-emerald-200 hover:bg-emerald-800"
                    >
                      <RotateCcw className="h-2.5 w-2.5" aria-hidden="true" />
                      <span>恢复</span>
                    </button>
                  ) : (
                    <>
                      <button
                        type="button"
                        title={s.starred ? "取消星标" : "星标置顶"}
                        data-testid={`session-star-btn-${s.sessionId}`}
                        onClick={() => void onToggleStarSession(s.sessionId, !s.starred)}
                        className={`rounded p-0.5 hover:bg-slate-800 ${
                          s.starred ? "text-amber-400" : "text-slate-400 hover:text-amber-300"
                        }`}
                      >
                        <Star className="h-3 w-3" aria-hidden="true" />
                      </button>
                      <button
                        type="button"
                        title="行内重命名"
                        data-testid={`session-rename-btn-${s.sessionId}`}
                        onClick={() => {
                          setEditingId(s.sessionId);
                          setDraftTitle(s.title);
                        }}
                        className="rounded p-0.5 text-slate-400 hover:bg-slate-800 hover:text-sky-300"
                      >
                        <Edit2 className="h-3 w-3" aria-hidden="true" />
                      </button>
                      <button
                        type="button"
                        title="无损 Fork 分支"
                        data-testid={`session-fork-btn-${s.sessionId}`}
                        onClick={() => void onForkSession(s.sessionId)}
                        className="rounded p-0.5 text-slate-400 hover:bg-slate-800 hover:text-sky-300"
                      >
                        <GitFork className="h-3 w-3" aria-hidden="true" />
                      </button>
                      <button
                        type="button"
                        title="软删除至回收站 (__hidden)"
                        data-testid={`session-delete-btn-${s.sessionId}`}
                        onClick={() => void onDeleteSession(s.sessionId)}
                        className="rounded p-0.5 text-slate-400 hover:bg-slate-800 hover:text-rose-300"
                      >
                        <Trash2 className="h-3 w-3" aria-hidden="true" />
                      </button>
                    </>
                  )}
                </div>
              </div>
            </div>
          ))
        )}
      </div>

      {hasMore && (
        <button
          type="button"
          data-testid="session-load-more-btn"
          onClick={onLoadMore}
          className="mt-2 w-full rounded-lg border border-slate-700 bg-slate-900 py-1.5 text-[11px] font-medium text-slate-300 hover:bg-slate-800"
        >
          加载更多会话…
        </button>
      )}
    </aside>
  );
}
