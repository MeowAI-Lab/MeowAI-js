"use client";

/**
 * Lightweight Atomic Components & ACP Manifest Inspector Drawer.
 * Proxies through BFF `/api/components` to inspect MeowHarness (`/v1/components` + `/acp/manifest`)
 * and MeowFlow (`/v1/components`) with graceful offline degradation.
 */

import React, { useCallback, useEffect, useState } from "react";
import { CheckCircle2, Layers, RefreshCw, WifiOff, X } from "lucide-react";
import type { ComponentBackendSnapshot } from "@/app/api/components/route";

interface ComponentsAcpDrawerProps {
  readonly open: boolean;
  readonly onClose: () => void;
}

interface ComponentsApiResponse {
  readonly ok: boolean;
  readonly backends: {
    readonly meowharness?: ComponentBackendSnapshot;
    readonly meowflow?: ComponentBackendSnapshot;
  };
}

export function ComponentsAcpDrawer({ open, onClose }: ComponentsAcpDrawerProps) {
  const [data, setData] = useState<ComponentsApiResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadSnapshot = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch("/api/components?backend=all");
      if (!res.ok) {
        const err = (await res.json().catch(() => ({}))) as { error?: string; message?: string };
        setError(`[HTTP ${res.status}] ${err.message ?? err.error ?? "加载组件目录失败"}`);
        return;
      }
      setData((await res.json()) as ComponentsApiResponse);
    } catch (err) {
      setError(err instanceof Error ? err.message : "网络异常");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (!open) return undefined;
    let active = true;
    const run = async () => {
      try {
        const res = await fetch("/api/components?backend=all");
        if (!active) return;
        if (!res.ok) {
          const err = (await res.json().catch(() => ({}))) as { error?: string; message?: string };
          if (active) {
            setError(`[HTTP ${res.status}] ${err.message ?? err.error ?? "加载组件目录失败"}`);
          }
          return;
        }
        const json = (await res.json()) as ComponentsApiResponse;
        if (active) {
          setError(null);
          setData(json);
        }
      } catch (err) {
        if (active) {
          setError(err instanceof Error ? err.message : "网络异常");
        }
      }
    };
    void run();
    return () => {
      active = false;
    };
  }, [open]);

  if (!open) return null;

  const entries: ComponentBackendSnapshot[] = [
    data?.backends.meowharness,
    data?.backends.meowflow,
  ].filter((x): x is ComponentBackendSnapshot => Boolean(x));

  return (
    <aside
      aria-label="原子组件与 ACP 清单抽屉"
      data-testid="components-acp-drawer"
      className="flex h-full w-full flex-col border-l border-slate-800 bg-slate-950/95 lg:w-[420px] lg:shrink-0"
    >
      <div className="flex items-center justify-between border-b border-slate-800 px-3 py-2 text-xs">
        <span className="inline-flex items-center gap-1.5 font-semibold text-violet-200">
          <Layers className="h-3.5 w-3.5 text-violet-400" aria-hidden="true" />
          <span>原子组件与 ACP 清单</span>
        </span>
        <div className="flex items-center gap-1">
          <button
            type="button"
            onClick={() => void loadSnapshot()}
            disabled={loading}
            aria-label="刷新组件清单"
            className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-white disabled:opacity-40"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} aria-hidden="true" />
          </button>
          <button
            type="button"
            onClick={onClose}
            aria-label="关闭组件抽屉"
            className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
          >
            <X className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        </div>
      </div>

      <div className="flex-1 space-y-3 overflow-y-auto p-3 text-xs">
        {error && (
          <div className="rounded-lg border border-rose-500/40 bg-rose-950/50 px-3 py-2 text-rose-200">
            {error}
          </div>
        )}

        {entries.length === 0 && !loading && !error && (
          <p className="py-6 text-center text-slate-500">暂无可用组件快照。</p>
        )}

        {entries.map((entry) => (
          <section
            key={entry.backend}
            data-testid={`components-card-${entry.backend}`}
            className="space-y-2 rounded-xl border border-slate-800 bg-slate-900/60 p-3"
          >
            <div className="flex items-center justify-between">
              <span className="font-semibold text-white">
                {entry.backend === "meowharness" ? "MeowHarness" : "MeowFlow"}
              </span>
              <span
                className={`inline-flex items-center gap-1 rounded px-2 py-0.5 text-[10px] font-medium ${
                  entry.online
                    ? "bg-emerald-950/70 text-emerald-300"
                    : "bg-amber-950/60 text-amber-200"
                }`}
              >
                {entry.online ? (
                  <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
                ) : (
                  <WifiOff className="h-3 w-3" aria-hidden="true" />
                )}
                <span>{entry.status.toUpperCase()}</span>
              </span>
            </div>

            {entry.error && (
              <p className="text-[11px] text-amber-300/90">{entry.error}</p>
            )}

            {entry.components !== null && entry.components !== undefined && (
              <div>
                <div className="mb-1 text-[10px] font-medium uppercase tracking-wide text-slate-400">
                  /v1/components
                </div>
                <pre className="max-h-44 overflow-auto rounded-lg border border-slate-800 bg-slate-950 p-2 font-mono text-[10px] text-slate-200">
                  {JSON.stringify(entry.components, null, 2)}
                </pre>
              </div>
            )}

            {entry.backend === "meowharness" &&
              entry.acpManifest !== null &&
              entry.acpManifest !== undefined && (
                <div>
                  <div className="mb-1 text-[10px] font-medium uppercase tracking-wide text-slate-400">
                    /acp/manifest
                  </div>
                  <pre className="max-h-44 overflow-auto rounded-lg border border-slate-800 bg-slate-950 p-2 font-mono text-[10px] text-sky-200">
                    {JSON.stringify(entry.acpManifest, null, 2)}
                  </pre>
                </div>
              )}
          </section>
        ))}
      </div>
    </aside>
  );
}
