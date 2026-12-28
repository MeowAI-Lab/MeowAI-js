"use client";

/**
 * Read-Only MeowOntology Governance Workbench (`/ontology`).
 *
 * Reuses the `/wiki` workbench aesthetic to inspect:
 * - Ontology Version & Pack Metadata (`/v1/ontology/version`)
 * - Glossary Terms & Formulas (`/v1/ontology/glossary`)
 * - Taxonomy & Sensitivity Tree (`/v1/ontology/taxonomy`)
 * - Schema Hints (`/v1/ontology/schema-hints`)
 * - Rules & Actions Catalog (`/v1/ontology/rules`, `/v1/ontology/actions`)
 */

import React, { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  BookOpen,
  CheckCircle2,
  Database,
  Network,
  RefreshCw,
  Scale,
  Shield,
  Zap,
} from "lucide-react";
import type { OntologyWorkbenchSnapshot } from "@/app/api/ontology/route";
import { SignInGate } from "@/components/auth/SignInGate";
import { TopNavBar, type ClientPrincipal } from "@/components/workspace/TopNavBar";
import { useTheme } from "@/components/ThemeProvider";

type OntologyTab = "glossary" | "taxonomy" | "schema" | "rules" | "actions";

function formatCellValue(val: unknown): string {
  if (val === null || val === undefined) return "—";
  if (typeof val === "string") return val;
  if (typeof val === "number" || typeof val === "boolean") return String(val);
  try {
    return JSON.stringify(val);
  } catch {
    return "[complex]";
  }
}

export default function OntologyWorkbenchPage() {
  const [principal, setPrincipal] = useState<ClientPrincipal | null>(null);
  const [csrfToken, setCsrfToken] = useState("");
  const [devPersonaSwitchEnabled, setDevPersonaSwitchEnabled] = useState(false);
  const [authRequired, setAuthRequired] = useState(false);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const { theme, toggleTheme } = useTheme();
  const [data, setData] = useState<OntologyWorkbenchSnapshot | null>(null);
  const [loading, setLoading] = useState(false);
  const [activeTab, setActiveTab] = useState<OntologyTab>("glossary");

  const loadAll = useCallback(async () => {
    setLoading(true);
    setErrorBanner(null);
    try {
      const authRes = await fetch("/api/auth/persona");
      if (authRes.status === 401) {
        setPrincipal(null);
        setCsrfToken("");
        setAuthRequired(true);
        return;
      }
      if (authRes.ok) {
        const a = (await authRes.json()) as {
          principal: ClientPrincipal;
          csrfToken: string;
          devPersonaSwitchEnabled?: boolean;
        };
        setPrincipal(a.principal);
        setCsrfToken(a.csrfToken);
        setDevPersonaSwitchEnabled(Boolean(a.devPersonaSwitchEnabled));
        setAuthRequired(false);
      }
      const ontRes = await fetch("/api/ontology");
      if (ontRes.ok) {
        const snapshot = (await ontRes.json()) as OntologyWorkbenchSnapshot;
        setData(snapshot);
      } else {
        const err = (await ontRes.json().catch(() => ({}))) as { error?: string; message?: string };
        setErrorBanner(
          `[HTTP ${ontRes.status} ${err.error ?? "ONTOLOGY_FETCH_FAILED"}] ${err.message ?? "读取本体治理数据失败。"}`,
        );
      }
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : "加载本体工作台时发生网络异常。");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    let active = true;
    const run = async () => {
      if (!active) return;
      await loadAll();
    };
    void run();
    return () => {
      active = false;
    };
  }, [loadAll]);

  async function handleSwitchPersona(persona: "engineer" | "approver" | "admin") {
    setErrorBanner(null);
    try {
      const res = await fetch("/api/auth/persona", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(csrfToken ? { "x-csrf-token": csrfToken } : {}),
        },
        body: JSON.stringify({ persona }),
      });
      if (res.ok) {
        const d = (await res.json()) as {
          principal: ClientPrincipal;
          csrfToken: string;
          devPersonaSwitchEnabled?: boolean;
        };
        setPrincipal(d.principal);
        setCsrfToken(d.csrfToken);
        setDevPersonaSwitchEnabled(Boolean(d.devPersonaSwitchEnabled));
        setAuthRequired(false);
        await loadAll();
      } else {
        const err = (await res.json().catch(() => ({}))) as { error?: string; message?: string };
        setErrorBanner(
          `[HTTP ${res.status} ${err.error ?? "PERSONA_SWITCH_FAILED"}] ${err.message ?? "切换登录角色失败。"}`,
        );
      }
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : "切换登录角色时网络异常。");
    }
  }

  async function handleLogout() {
    await fetch("/api/auth/logout", {
      method: "POST",
      headers: { "x-csrf-token": csrfToken },
    });
    setPrincipal(null);
    setCsrfToken("");
    setData(null);
    setAuthRequired(true);
  }

  const versionStr =
    data?.version && typeof data.version.version === "string"
      ? data.version.version
      : data?.version && typeof data.version.ontology_version === "string"
        ? data.version.ontology_version
        : "unknown";

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <TopNavBar
        principal={principal}
        onSwitchPersona={handleSwitchPersona}
        devPersonaSwitchEnabled={devPersonaSwitchEnabled}
        onLogout={handleLogout}
        theme={theme}
        onToggleTheme={toggleTheme}
      />

      {authRequired ? (
        <SignInGate
          onAuthenticated={async ({ principal: p, csrfToken: c }) => {
            setPrincipal(p);
            setCsrfToken(c);
            setAuthRequired(false);
            await loadAll();
          }}
        />
      ) : (
        <main className="mx-auto max-w-6xl space-y-4 px-4 py-6">
          {errorBanner && (
            <div
              role="alert"
              className="rounded-xl border border-rose-500/50 bg-rose-950/60 px-4 py-2 text-xs text-rose-100"
            >
              {errorBanner}
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h1 className="flex items-center gap-2 text-lg font-bold text-white">
                <Network className="h-5 w-5 text-sky-400" aria-hidden="true" />
                <span>MeowOntology 语义本体治理工作台（只读）</span>
              </h1>
              {data && (
                <div className="mt-1 flex flex-wrap items-center gap-3 text-xs text-slate-400">
                  <span
                    data-testid="ontology-status-badge"
                    className={`inline-flex items-center gap-1 font-medium ${
                      data.online ? "text-emerald-300" : "text-amber-300"
                    }`}
                  >
                    {data.online ? (
                      <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                    ) : (
                      <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
                    )}
                    状态：{data.status.toUpperCase()}
                  </span>
                  <span>版本：{versionStr}</span>
                  <span>Glossary：{data.glossary.length}</span>
                  <span>Taxonomy：{data.taxonomy.length}</span>
                  <span>规则：{data.rules.length}</span>
                  <span>行动：{data.actions.length}</span>
                </div>
              )}
            </div>

            <button
              type="button"
              onClick={() => void loadAll()}
              disabled={loading}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-semibold text-slate-200 hover:bg-slate-800 disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} aria-hidden="true" />
              <span>刷新本体快照</span>
            </button>
          </div>

          {data && !data.online && (
            <div
              role="status"
              data-testid="ontology-offline-banner"
              className="rounded-xl border border-amber-500/40 bg-amber-950/40 px-4 py-3 text-xs text-amber-200"
            >
              <div className="font-semibold">MeowOntology 当前离线或已裁剪（只读优雅降级）</div>
              <p className="mt-1 opacity-90">{data.message}</p>
            </div>
          )}

          {data?.version && (
            <section className="rounded-2xl border border-slate-800 bg-slate-900/60 p-4 text-xs">
              <div className="mb-2 font-semibold text-sky-200">本体版本与契约元数据</div>
              <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
                {Object.entries(data.version).map(([k, v]) => (
                  <div key={k} className="rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2">
                    <div className="text-[10px] text-slate-400">{k}</div>
                    <div className="mt-0.5 truncate font-mono text-slate-100">{formatCellValue(v)}</div>
                  </div>
                ))}
              </div>
            </section>
          )}

          {/* Read-only Multi-View Tabs */}
          <div className="flex flex-wrap gap-1.5 border-b border-slate-800 pb-2">
            {(
              [
                ["glossary", "Glossary 术语与公式", BookOpen],
                ["taxonomy", "Taxonomy 密级分类树", Shield],
                ["schema", "Schema Hints 结构提示", Database],
                ["rules", "Rules 治理规则", Scale],
                ["actions", "Actions 行动目录", Zap],
              ] as const
            ).map(([tab, label, Icon]) => (
              <button
                key={tab}
                type="button"
                data-testid={`ontology-tab-${tab}`}
                onClick={() => setActiveTab(tab)}
                className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                  activeTab === tab
                    ? "bg-sky-500/20 text-sky-200"
                    : "text-slate-400 hover:bg-slate-900 hover:text-slate-100"
                }`}
              >
                <Icon className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{label}</span>
              </button>
            ))}
          </div>

          {/* Tab Panels */}
          {activeTab === "glossary" && (
            <section data-testid="ontology-panel-glossary" className="space-y-2">
              {data && data.glossary.length > 0 ? (
                <div className="grid gap-3 md:grid-cols-2">
                  {data.glossary.map((item, idx) => (
                    <article
                      key={String(item.id ?? item.term ?? idx)}
                      className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 text-xs"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <h2 className="font-semibold text-white">
                          {formatCellValue(item.term ?? item.name ?? item.id ?? `Term #${idx + 1}`)}
                        </h2>
                        {item.domain !== undefined && (
                          <span className="rounded bg-sky-950/70 px-2 py-0.5 text-[10px] text-sky-300">
                            {formatCellValue(item.domain)}
                          </span>
                        )}
                      </div>
                      {item.definition !== undefined && (
                        <p className="mt-1.5 text-slate-300">{formatCellValue(item.definition)}</p>
                      )}
                      {item.formula !== undefined && (
                        <pre className="mt-2 overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-2 font-mono text-[11px] text-emerald-300">
                          {formatCellValue(item.formula)}
                        </pre>
                      )}
                    </article>
                  ))}
                </div>
              ) : (
                <p className="rounded-xl border border-slate-800 bg-slate-900/40 p-6 text-center text-xs text-slate-500">
                  暂无 Glossary 术语或公式数据。
                </p>
              )}
            </section>
          )}

          {activeTab === "taxonomy" && (
            <section data-testid="ontology-panel-taxonomy" className="space-y-2">
              {data && data.taxonomy.length > 0 ? (
                <div className="space-y-2">
                  {data.taxonomy.map((node, idx) => (
                    <div
                      key={String(node.id ?? node.name ?? idx)}
                      className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 text-xs"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-semibold text-white">
                          {formatCellValue(node.name ?? node.label ?? node.id ?? `Node #${idx + 1}`)}
                        </span>
                        <div className="flex items-center gap-2">
                          {node.classification !== undefined && (
                            <span className="rounded border border-amber-500/40 bg-amber-950/50 px-2 py-0.5 text-[10px] text-amber-200">
                              密级：{formatCellValue(node.classification)}
                            </span>
                          )}
                          {node.parent !== undefined && (
                            <span className="font-mono text-[10px] text-slate-400">
                              parent: {formatCellValue(node.parent)}
                            </span>
                          )}
                        </div>
                      </div>
                      {node.description !== undefined && (
                        <p className="mt-1 text-slate-300">{formatCellValue(node.description)}</p>
                      )}
                    </div>
                  ))}
                </div>
              ) : (
                <p className="rounded-xl border border-slate-800 bg-slate-900/40 p-6 text-center text-xs text-slate-500">
                  暂无 Taxonomy 密级分类树数据。
                </p>
              )}
            </section>
          )}

          {activeTab === "schema" && (
            <section data-testid="ontology-panel-schema" className="space-y-2">
              {data?.schemaHints ? (
                <pre className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/60 p-4 font-mono text-[11px] text-slate-200">
                  {JSON.stringify(data.schemaHints, null, 2)}
                </pre>
              ) : (
                <p className="rounded-xl border border-slate-800 bg-slate-900/40 p-6 text-center text-xs text-slate-500">
                  暂无 Schema Hints 结构提示数据。
                </p>
              )}
            </section>
          )}

          {activeTab === "rules" && (
            <section data-testid="ontology-panel-rules" className="space-y-2">
              {data && data.rules.length > 0 ? (
                <div className="space-y-2">
                  {data.rules.map((rule, idx) => (
                    <article
                      key={String(rule.id ?? rule.name ?? idx)}
                      className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 text-xs"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <h2 className="font-semibold text-white">
                          {formatCellValue(rule.name ?? rule.id ?? `Rule #${idx + 1}`)}
                        </h2>
                        {rule.severity !== undefined && (
                          <span className="rounded bg-rose-950/60 px-2 py-0.5 text-[10px] text-rose-200">
                            {formatCellValue(rule.severity)}
                          </span>
                        )}
                      </div>
                      {rule.description !== undefined && (
                        <p className="mt-1 text-slate-300">{formatCellValue(rule.description)}</p>
                      )}
                      {rule.expression !== undefined && (
                        <pre className="mt-2 overflow-x-auto rounded-lg bg-slate-950 p-2 font-mono text-[11px] text-sky-300">
                          {formatCellValue(rule.expression)}
                        </pre>
                      )}
                    </article>
                  ))}
                </div>
              ) : (
                <p className="rounded-xl border border-slate-800 bg-slate-900/40 p-6 text-center text-xs text-slate-500">
                  暂无治理规则目录数据。
                </p>
              )}
            </section>
          )}

          {activeTab === "actions" && (
            <section data-testid="ontology-panel-actions" className="space-y-2">
              {data && data.actions.length > 0 ? (
                <div className="grid gap-3 md:grid-cols-2">
                  {data.actions.map((action, idx) => (
                    <article
                      key={String(action.id ?? action.name ?? idx)}
                      className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 text-xs"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <h2 className="font-semibold text-white">
                          {formatCellValue(action.name ?? action.id ?? `Action #${idx + 1}`)}
                        </h2>
                        {action.risk_tier !== undefined && (
                          <span className="rounded bg-amber-950/60 px-2 py-0.5 font-mono text-[10px] text-amber-200">
                            {formatCellValue(action.risk_tier)}
                          </span>
                        )}
                      </div>
                      {action.description !== undefined && (
                        <p className="mt-1 text-slate-300">{formatCellValue(action.description)}</p>
                      )}
                    </article>
                  ))}
                </div>
              ) : (
                <p className="rounded-xl border border-slate-800 bg-slate-900/40 p-6 text-center text-xs text-slate-500">
                  暂无行动目录数据。
                </p>
              )}
            </section>
          )}
        </main>
      )}
    </div>
  );
}
