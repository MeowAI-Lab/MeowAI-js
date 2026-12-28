"use client";

/**
 * Async HITL Approval Inbox & Dual-Authority Ed25519 Audit Receipt Ledger (`/inbox`).
 */

import React, { useCallback, useEffect, useState } from "react";
import { Clock, Inbox, KeyRound } from "lucide-react";
import type { ApprovalTicketView, DualAuthorityReceipt } from "@/shared/crypto-types";
import type { AsyncTaskRecord } from "@/shared/interaction-modes";
import { SignInGate } from "@/components/auth/SignInGate";
import { ApprovalCard } from "@/components/hitl/ApprovalCard";
import { AsyncTaskCard } from "@/components/interaction/AsyncTaskCard";
import { TopNavBar, type ClientPrincipal } from "@/components/workspace/TopNavBar";
import { useTheme } from "@/components/ThemeProvider";

export default function ApprovalInboxPage() {
  const [principal, setPrincipal] = useState<ClientPrincipal | null>(null);
  const [csrfToken, setCsrfToken] = useState("");
  const [devPersonaSwitchEnabled, setDevPersonaSwitchEnabled] = useState(false);
  const [authRequired, setAuthRequired] = useState(false);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const { theme, toggleTheme } = useTheme();
  const [tickets, setTickets] = useState<ApprovalTicketView[]>([]);
  const [asyncTasks, setAsyncTasks] = useState<AsyncTaskRecord[]>([]);
  const [receipts, setReceipts] = useState<DualAuthorityReceipt[]>([]);
  const [killSwitchLevel, setKillSwitchLevel] = useState("normal");
  const [inboxTab, setInboxTab] = useState<"all" | "approvals" | "tasks">("all");

  const loadAll = useCallback(async () => {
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
    const [aprRes, taskRes] = await Promise.all([
      fetch("/api/approvals"),
      fetch("/api/inbox/tasks"),
    ]);
    if (aprRes.ok) {
      const d = (await aprRes.json()) as {
        tickets: ApprovalTicketView[];
        auditReceipts: DualAuthorityReceipt[];
        ops: { killSwitchLevel: string };
      };
      setTickets(d.tickets);
      setReceipts(d.auditReceipts);
      setKillSwitchLevel(d.ops.killSwitchLevel);
    }
    if (taskRes.ok) {
      const td = (await taskRes.json()) as { tasks: AsyncTaskRecord[] };
      setAsyncTasks(td.tasks);
    }
  }, []);

  useEffect(() => {
    let active = true;
    const run = async () => {
      const authRes = await fetch("/api/auth/persona");
      if (!active) return;
      if (authRes.status === 401) {
        if (active) {
          setPrincipal(null);
          setCsrfToken("");
          setAuthRequired(true);
        }
        return;
      }
      if (authRes.ok) {
        const a = (await authRes.json()) as {
          principal: ClientPrincipal;
          csrfToken: string;
          devPersonaSwitchEnabled?: boolean;
        };
        if (active) {
          setPrincipal(a.principal);
          setCsrfToken(a.csrfToken);
          setDevPersonaSwitchEnabled(Boolean(a.devPersonaSwitchEnabled));
          setAuthRequired(false);
        }
      }
      const [aprRes, taskRes] = await Promise.all([
        fetch("/api/approvals"),
        fetch("/api/inbox/tasks"),
      ]);
      if (!active) return;
      if (aprRes.ok) {
        const d = (await aprRes.json()) as {
          tickets: ApprovalTicketView[];
          auditReceipts: DualAuthorityReceipt[];
          ops: { killSwitchLevel: string };
        };
        if (active) {
          setTickets(d.tickets);
          setReceipts(d.auditReceipts);
          setKillSwitchLevel(d.ops.killSwitchLevel);
        }
      }
      if (taskRes.ok) {
        const td = (await taskRes.json()) as { tasks: AsyncTaskRecord[] };
        if (active) setAsyncTasks(td.tasks);
      }
    };
    void run();
    return () => {
      active = false;
    };
  }, []);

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
    setTickets([]);
    setReceipts([]);
    setAuthRequired(true);
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <TopNavBar
        principal={principal}
        onSwitchPersona={handleSwitchPersona}
        devPersonaSwitchEnabled={devPersonaSwitchEnabled}
        onLogout={handleLogout}
        theme={theme}
        onToggleTheme={toggleTheme}
        pendingApprovalCount={
          tickets.filter(
            (t) => t.status === "PENDING" || t.status === "INDETERMINATE_RECONCILE_REQUIRED",
          ).length
        }
        killSwitchLevel={killSwitchLevel}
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
      <main className="mx-auto max-w-5xl space-y-6 px-4 py-6">
        {errorBanner && (
          <div
            role="alert"
            className="rounded-xl border border-rose-500/50 bg-rose-950/60 px-4 py-2 text-xs text-rose-100"
          >
            {errorBanner}
          </div>
        )}
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h1 className="flex items-center gap-2 text-lg font-bold text-white">
              <Inbox className="h-5 w-5 text-amber-400" aria-hidden="true" />
              <span>环境收件箱（Ambient Inbox）：异步任务卡片 + HITL 加密审批</span>
            </h1>
            <p className="mt-1 text-xs text-slate-400">
              集中收口 &gt;15s 后台长耗时任务（返回 run_id 允许切走工作）与小时级 L2 审批待办（SoD 防自批、HMAC-SHA256 挑战防篡改、EMILIA 对账）。
            </p>
          </div>
          <div className="flex items-center gap-1.5 text-xs">
            {(
              [
                ["all", `全部 (${tickets.length + asyncTasks.length})`],
                ["approvals", `L2 审批 (${tickets.length})`],
                ["tasks", `后台任务 (${asyncTasks.length})`],
              ] as const
            ).map(([k, lbl]) => (
              <button
                key={k}
                type="button"
                onClick={() => setInboxTab(k)}
                className={`rounded-lg px-2.5 py-1 font-medium ${
                  inboxTab === k
                    ? "bg-sky-500/20 text-sky-200 ring-1 ring-sky-500/40"
                    : "bg-slate-900 text-slate-400 hover:text-slate-200"
                }`}
              >
                {lbl}
              </button>
            ))}
          </div>
        </div>

        {(inboxTab === "all" || inboxTab === "tasks") && (
          <section className="space-y-2.5" data-testid="ambient-inbox-tasks-section">
            <h2 className="flex items-center gap-1.5 text-sm font-semibold text-sky-300">
              <Clock className="h-4 w-4" aria-hidden="true" />
              <span>&gt;15s 后台异步任务队列 ({asyncTasks.length})</span>
            </h2>
            {asyncTasks.length === 0 ? (
              <p className="rounded-xl border border-slate-800 bg-slate-900/40 p-3 text-xs text-slate-400">
                当前无运行中或近期升格的后台长耗时任务。当 MeowFlow / MeowHarness 任务耗时超过 15 秒时会自动在此生成异步卡片。
              </p>
            ) : (
              asyncTasks.map((task) => (
                <AsyncTaskCard
                  key={task.taskId}
                  taskId={task.taskId}
                  title={task.title}
                  status={task.status}
                  elapsedSeconds={task.elapsedSeconds}
                  thresholdSeconds={task.thresholdSeconds}
                  statusUrl={task.statusUrl}
                  cancellable={task.cancellable}
                  csrfToken={csrfToken}
                  onCancelled={() => void loadAll()}
                />
              ))
            )}
          </section>
        )}

        {(inboxTab === "all" || inboxTab === "approvals") && (
          <section className="space-y-3" data-testid="ambient-inbox-approvals-section">
            {tickets.map((t) => (
              <ApprovalCard
                key={t.ticketId}
                ticket={t}
                csrfToken={csrfToken}
                currentUserId={principal?.userId}
                onResolved={() => void loadAll()}
              />
            ))}
          </section>
        )}

        <section className="rounded-2xl border border-slate-800 bg-slate-900/60 p-4">
          <h2 className="mb-3 flex items-center gap-2 text-sm font-semibold text-emerald-300">
            <KeyRound className="h-4 w-4" aria-hidden="true" />
            <span>不可篡改 JCS (RFC 8785) + Ed25519 双权威审计回执链 ({receipts.length})</span>
          </h2>
          {receipts.length === 0 ? (
            <p className="text-xs text-slate-400">
              尚无已签批回执。请先在右上角切换为 <strong>陈总监 (approver)</strong> 或{" "}
              <strong>运维管理员</strong> 并批准上方任一工单，即可在此观察哈希链式双权威回执。
            </p>
          ) : (
            <div className="space-y-2">
              {receipts.map((r) => (
                <div
                  key={r.receiptId}
                  className="rounded-lg border border-slate-800 bg-slate-950 p-2.5 font-mono text-[11px] text-slate-300"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 text-emerald-300">
                    <span>
                      [{r.receiptType}] {r.receiptId} · key={r.keyId}
                    </span>
                    <span className="text-slate-500">{r.issuedAtUtc}</span>
                  </div>
                  <div className="mt-1 truncate text-slate-400">
                    action_digest={r.actionDigest} · prev={r.previousReceiptHash.slice(0, 16)}… · sig={r.signatureB64Url.slice(0, 24)}…
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      </main>
      )}
    </div>
  );
}
