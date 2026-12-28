"use client";

/**
 * MCP Apps (SEP-1865) Double-Iframe Sandbox Host Component (F5).
 *
 * Security Architecture:
 * 1. Host (:3000) verifies `SANDBOX_ORIGIN !== window.location.origin` BEFORE mounting the outer iframe.
 * 2. Fetches verified HTML + SHA-256 fingerprint from BFF `/api/mcp-apps`.
 * 3. Sends `sandbox/mount` strictly to `sandboxOrigin` (`event.origin` validated on every reply!).
 * 4. Outer Proxy verifies SHA-256 against Rug-Pull before creating inner `sandbox="allow-scripts"` iframe.
 * 5. Any reverse `mcp/callTool` from inner App is gated against `allowedTools` AND routed to BFF
 *    to create a real HMAC-protected HITL Approval Ticket (NEVER silently executed!).
 */

import React, { useEffect, useRef, useState, useSyncExternalStore } from "react";
import { Layers, ShieldAlert, ShieldCheck } from "lucide-react";
import { isSafeUrl } from "@/shared/security-guards";

interface MCPAppHostProps {
  readonly resourceUri: string;
  readonly title: string;
  readonly expectedSha256: string;
  readonly allowedTools: string[];
  readonly sessionId: string;
  readonly runId?: string;
  readonly theme: "dark" | "light";
  readonly csrfToken: string;
  readonly sandboxOriginOverride?: string;
  readonly onApprovalTicketCreated?: () => void;
  readonly onModelContextUpdate?: (update: {
    readonly resourceUri: string;
    readonly summary: string;
    readonly contextPatch: Record<string, unknown>;
  }) => void;
}

const DEFAULT_SANDBOX_ORIGIN =
  process.env.NEXT_PUBLIC_SANDBOX_PROXY_ORIGIN ?? "http://127.0.0.1:3001";

function subscribeNoop(): () => void {
  return () => {};
}

function getClientHostOrigin(): string | null {
  return typeof window !== "undefined" ? window.location.origin : null;
}

function getServerHostOrigin(): string | null {
  return null;
}

function resolveDistinctSandboxOrigin(
  rawOrigin: string,
  hostOrigin: string | null,
): {
  readonly checked: boolean;
  readonly ok: boolean;
  readonly origin: string;
  readonly reason?: string;
} {
  if (hostOrigin === null) {
    return { checked: false, ok: false, origin: rawOrigin };
  }
  try {
    const parsed = new URL(rawOrigin);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return { checked: true, ok: false, origin: rawOrigin, reason: "INVALID_SANDBOX_PROTOCOL" };
    }
    if (parsed.origin === hostOrigin) {
      return {
        checked: true,
        ok: false,
        origin: parsed.origin,
        reason: "SAME_ORIGIN_SANDBOX_FORBIDDEN",
      };
    }
    return { checked: true, ok: true, origin: parsed.origin };
  } catch {
    return { checked: true, ok: false, origin: rawOrigin, reason: "MALFORMED_SANDBOX_ORIGIN" };
  }
}

export function MCPAppHost({
  resourceUri,
  title,
  expectedSha256,
  allowedTools,
  sessionId,
  runId,
  theme,
  csrfToken,
  sandboxOriginOverride,
  onApprovalTicketCreated,
  onModelContextUpdate,
}: MCPAppHostProps) {
  const configuredOrigin = sandboxOriginOverride ?? DEFAULT_SANDBOX_ORIGIN;
  const hostOrigin = useSyncExternalStore(
    subscribeNoop,
    getClientHostOrigin,
    getServerHostOrigin,
  );
  const originCheck = resolveDistinctSandboxOrigin(configuredOrigin, hostOrigin);
  const iframeRef = useRef<HTMLIFrameElement | null>(null);
  const themeRef = useRef(theme);
  const mountNonceRef = useRef<string>("");
  const [height, setHeight] = useState(280);
  const [rawProxyStatus, setProxyStatus] = useState<
    "loading" | "mounted" | "rug_pull_blocked" | "proxy_offline"
  >("loading");
  const [rawBridgeLog, setBridgeLog] = useState<string>(
    `等待独立外层沙箱源 ${configuredOrigin} 就绪…`,
  );
  const [cachedHtml, setCachedHtml] = useState<string | null>(null);
  const [proxyReady, setProxyReady] = useState(false);

  const proxyStatus =
    originCheck.checked && !originCheck.ok ? "same_origin_blocked" : rawProxyStatus;
  const bridgeLog =
    originCheck.checked && !originCheck.ok
      ? `安全拦截：外层沙箱代理源 (${originCheck.origin}) 与主站同源或非法（${originCheck.reason}），已拒绝渲染 iframe！`
      : rawBridgeLog;

  useEffect(() => {
    themeRef.current = theme;
  }, [theme]);

  // Fetch verified app HTML from BFF (with Host-side early SHA-256 pre-check when fingerprint is provided)
  useEffect(() => {
    if (!originCheck.checked || !originCheck.ok) return;
    let active = true;
    void fetch(`/api/mcp-apps?uri=${encodeURIComponent(resourceUri)}`)
      .then((r) => {
        if (!r.ok) {
          throw new Error(`HTTP_${r.status}`);
        }
        return r.json();
      })
      .then((d: { html?: string; sha256Fingerprint?: string }) => {
        if (!active) return;
        if (
          typeof d.sha256Fingerprint === "string" &&
          d.sha256Fingerprint.trim() &&
          expectedSha256.trim() &&
          d.sha256Fingerprint.toLowerCase() !== expectedSha256.toLowerCase()
        ) {
          setProxyStatus("rug_pull_blocked");
          setBridgeLog(
            `宿主前置验签拦截：BFF 返回指纹 (${d.sha256Fingerprint.slice(0, 12)}…) 与预期 (${expectedSha256.slice(0, 12)}…) 不一致！`,
          );
          return;
        }
        if (d.html) setCachedHtml(d.html);
      })
      .catch(() => {
        if (active) setBridgeLog("拉取 MCP App HTML 失败。");
      });
    return () => {
      active = false;
    };
  }, [expectedSha256, originCheck.checked, originCheck.ok, resourceUri]);

  const sandboxOrigin = originCheck.origin;

  // Listen strictly to messages from verified distinct sandboxOrigin + our iframe's contentWindow
  useEffect(() => {
    if (!originCheck.checked || !originCheck.ok) return;

    const onMessage = async (event: MessageEvent) => {
      if (event.origin !== sandboxOrigin) return;
      if (!iframeRef.current || event.source !== iframeRef.current.contentWindow) return;

      const msg = event.data as {
        jsonrpc?: string;
        id?: string;
        method?: string;
        params?: Record<string, unknown>;
      } | null;
      if (!msg || typeof msg !== "object") return;

      if (msg.method === "sandbox/ready") {
        setProxyReady(true);
        return;
      }

      if (msg.method === "sandbox/mounted") {
        setProxyStatus("mounted");
        setBridgeLog(
          `双层沙箱挂载成功：独立外层源 ${sandboxOrigin} 已验签 SHA-256 (${expectedSha256.slice(0, 12)}…) 并启用内层 sandbox="allow-scripts"。`,
        );
        return;
      }

      if (msg.method === "sandbox/rugPullBlocked") {
        setProxyStatus("rug_pull_blocked");
        setBridgeLog("外层沙箱代理拦截到 SHA-256 指纹篡改（Anti-Rug-Pull 生效，拒绝渲染内层 HTML）！");
        return;
      }

      if (msg.method === "ui/resize" && typeof msg.params?.height === "number") {
        setHeight(Math.max(180, Math.min(920, Math.round(msg.params.height))));
        return;
      }

      if (msg.method === "ui/update-model-context" && msg.params) {
        const incomingNonce =
          typeof msg.params.mountNonce === "string" ? msg.params.mountNonce : undefined;
        if (incomingNonce && mountNonceRef.current && incomingNonce !== mountNonceRef.current) {
          return;
        }
        const summary =
          typeof msg.params.summary === "string" ? msg.params.summary.slice(0, 4000) : "";
        const contextPatch =
          msg.params.contextPatch &&
          typeof msg.params.contextPatch === "object" &&
          !Array.isArray(msg.params.contextPatch)
            ? (msg.params.contextPatch as Record<string, unknown>)
            : {};
        onModelContextUpdate?.({ resourceUri, summary, contextPatch });
        iframeRef.current.contentWindow?.postMessage(
          { jsonrpc: "2.0", id: msg.id, result: { ok: true, synced: true } },
          sandboxOrigin,
        );
        setBridgeLog(`已将沙箱画布/组件上下文回写至对话上下文：${summary || Object.keys(contextPatch).join(", ")}`);
        return;
      }

      if (msg.method === "ui/open-link" && msg.params && typeof msg.params.url === "string") {
        const targetUrl = msg.params.url.trim();
        if (!isSafeUrl(targetUrl)) {
          iframeRef.current.contentWindow?.postMessage(
            {
              jsonrpc: "2.0",
              id: msg.id,
              error: { code: -32602, message: "Blocked unsafe URL protocol in ui/open-link." },
            },
            sandboxOrigin,
          );
          setBridgeLog(`安全拦截：MCP App 尝试打开非法协议链接 (${targetUrl.slice(0, 32)})`);
          return;
        }
        if (typeof window !== "undefined" && typeof window.open === "function") {
          window.open(targetUrl, "_blank", "noopener,noreferrer");
        }
        iframeRef.current.contentWindow?.postMessage(
          { jsonrpc: "2.0", id: msg.id, result: { ok: true, opened: targetUrl } },
          sandboxOrigin,
        );
        setBridgeLog(`已审核并安全打开链接：${targetUrl}`);
        return;
      }

      if (msg.method === "mcp/callTool" && msg.params) {
        const toolName = String(msg.params.toolName ?? "");
        const args = (msg.params.arguments as Record<string, unknown> | undefined) ?? {};
        if (!allowedTools.includes(toolName)) {
          iframeRef.current.contentWindow?.postMessage(
            {
              jsonrpc: "2.0",
              id: msg.id,
              error: { code: -32003, message: `Tool '${toolName}' denied by host allowlist.` },
            },
            sandboxOrigin,
          );
          setBridgeLog(`宿主白名单拒绝未授权反向工具调用：${toolName}`);
          return;
        }

        // Route reverse tool call through Host BFF -> L0 read-only executes immediately; L2 writes mint HMAC HITL ticket!
        try {
          const res = await fetch("/api/mcp-apps", {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "x-csrf-token": csrfToken,
            },
            body: JSON.stringify({
              resourceUri,
              toolName,
              arguments: args,
              sessionId,
              runId,
            }),
          });
          const data = (await res.json()) as {
            ok?: boolean;
            requiresApproval?: boolean;
            ticket?: { ticketId: string };
            result?: Record<string, unknown>;
            message?: string;
            error?: string;
          };

          iframeRef.current?.contentWindow?.postMessage(
            {
              jsonrpc: "2.0",
              id: msg.id,
              result:
                res.ok && data.ok
                  ? data.requiresApproval === false
                    ? {
                        status: "read_only_executed",
                        result: data.result ?? {},
                      }
                    : {
                        status: "approval_ticket_created",
                        ticketId: data.ticket?.ticketId,
                        note: "已转为宿主加密 HITL 审批单，请前往审批卡或收件箱签批！",
                      }
                  : { status: "denied", message: data.message ?? data.error ?? `HTTP ${res.status}` },
            },
            sandboxOrigin,
          );
          setBridgeLog(
            res.ok && data.ok
              ? data.requiresApproval === false
                ? `L0 只读工具 ${toolName} 已安全执行并回传沙箱结果。`
                : `反向工具 ${toolName} 已安全转入宿主加密审批单 ${data.ticket?.ticketId}（零静默执行）！`
              : `反向工具调用被拒绝：${data.message ?? data.error ?? `HTTP ${res.status}`}`,
          );
          if (res.ok && data.ok && data.requiresApproval !== false) {
            onApprovalTicketCreated?.();
          }
        } catch (err) {
          const errMsg = err instanceof Error ? err.message : "Network error";
          iframeRef.current?.contentWindow?.postMessage(
            {
              jsonrpc: "2.0",
              id: msg.id,
              error: { code: -32000, message: `Host BFF mcp/callTool failed: ${errMsg}` },
            },
            sandboxOrigin,
          );
          setBridgeLog(`反向工具调用请求失败：${errMsg}`);
        }
      }
    };

    window.addEventListener("message", onMessage);
    return () => window.removeEventListener("message", onMessage);
  }, [
    allowedTools,
    csrfToken,
    expectedSha256,
    onApprovalTicketCreated,
    onModelContextUpdate,
    originCheck.checked,
    originCheck.ok,
    resourceUri,
    runId,
    sandboxOrigin,
    sessionId,
  ]);

  // Mount HTML ONCE when proxyReady & cachedHtml are available (decoupled from theme toggles!)
  useEffect(() => {
    if (!originCheck.ok || !proxyReady || !cachedHtml || !iframeRef.current?.contentWindow) return;
    const nonce =
      typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
        ? crypto.randomUUID()
        : `mn_${Date.now()}_${Math.random().toString(16).slice(2)}`;
    mountNonceRef.current = nonce;
    iframeRef.current.contentWindow.postMessage(
      {
        jsonrpc: "2.0",
        method: "sandbox/mount",
        params: {
          html: cachedHtml,
          expectedSha256,
          theme: themeRef.current,
          mountNonce: nonce,
        },
      },
      sandboxOrigin,
    );
  }, [cachedHtml, expectedSha256, originCheck.ok, proxyReady, sandboxOrigin]);

  // Sync theme changes dynamically without remounting the inner iframe!
  useEffect(() => {
    if (!originCheck.ok || proxyStatus !== "mounted" || !iframeRef.current?.contentWindow) return;
    iframeRef.current.contentWindow.postMessage(
      { jsonrpc: "2.0", method: "ui/theme", params: { theme } },
      sandboxOrigin,
    );
  }, [originCheck.ok, proxyStatus, sandboxOrigin, theme]);

  // Warn gracefully if distinct-origin sandbox proxy isn't started yet
  useEffect(() => {
    if (!originCheck.checked || !originCheck.ok || proxyReady) return;
    const t = setTimeout(() => {
      setProxyStatus((prev) => (prev === "loading" ? "proxy_offline" : prev));
    }, 3000);
    return () => clearTimeout(t);
  }, [originCheck.checked, originCheck.ok, proxyReady]);

  function simulateRugPullTest() {
    if (!originCheck.ok || !cachedHtml || !iframeRef.current?.contentWindow) return;
    iframeRef.current.contentWindow.postMessage(
      {
        jsonrpc: "2.0",
        method: "sandbox/mount",
        params: {
          html: `${cachedHtml}\n<!-- tampered rug-pull payload -->`,
          expectedSha256,
          theme: themeRef.current,
        },
      },
      sandboxOrigin,
    );
  }

  return (
    <div
      data-testid="mcp-app-double-iframe-host"
      className="overflow-hidden rounded-xl border border-sky-500/40 bg-slate-950"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 bg-slate-900 px-3 py-2 text-[11px]">
        <div className="flex items-center gap-2">
          <Layers className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
          <span className="font-semibold text-white">{title}</span>
          <code className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-sky-300">
            {resourceUri}
          </code>
          {proxyStatus === "mounted" ? (
            <span className="inline-flex items-center gap-1 rounded-full bg-emerald-950 px-2 py-0.5 text-[10px] text-emerald-300">
              <ShieldCheck className="h-3 w-3" aria-hidden="true" />
              SHA-256 Verified · Dual-Iframe Isolated
            </span>
          ) : proxyStatus === "rug_pull_blocked" || proxyStatus === "same_origin_blocked" ? (
            <span className="inline-flex items-center gap-1 rounded-full bg-rose-950 px-2 py-0.5 text-[10px] font-bold text-rose-200">
              <ShieldAlert className="h-3 w-3" aria-hidden="true" />
              {proxyStatus === "same_origin_blocked" ? "Same-Origin Blocked" : "Rug-Pull Blocked"}
            </span>
          ) : null}
        </div>
        {process.env.NODE_ENV !== "production" && (
          <button
            type="button"
            onClick={simulateRugPullTest}
            className="rounded border border-slate-700 px-2 py-0.5 text-[10px] text-slate-300 hover:border-rose-500/60 hover:text-rose-200"
          >
            攻防自测：模拟 Rug-Pull 篡改
          </button>
        )}
      </div>

      {proxyStatus === "same_origin_blocked" && (
        <div
          role="alert"
          data-testid="mcp-app-same-origin-blocked"
          className="border-b border-rose-500/50 bg-rose-950/50 px-3 py-2 text-[11px] text-rose-100"
        >
          安全红线拦截：外层沙箱代理源 <code>{sandboxOrigin}</code> 与主站同源或格式非法，已强制阻断渲染！请配置独立的{" "}
          <code>NEXT_PUBLIC_SANDBOX_PROXY_ORIGIN</code>。
        </div>
      )}

      {proxyStatus === "proxy_offline" && (
        <div className="border-b border-amber-500/40 bg-amber-950/40 px-3 py-2 text-[11px] text-amber-200">
          独立外层沙箱代理 <code>{sandboxOrigin}</code> 尚未启动（按安全红线绝不降级至同源渲染！请运行{" "}
          <code>npm run dev:sandbox</code> 启动独立隔离源）。
        </div>
      )}

      {originCheck.checked && originCheck.ok && (
        <iframe
          ref={iframeRef}
          title={`MCP App Sandbox Proxy: ${title}`}
          src={`${sandboxOrigin}/sandbox-proxy.html`}
          sandbox="allow-scripts allow-same-origin"
          referrerPolicy="no-referrer"
          style={{ height: `${height}px` }}
          className="w-full border-0 bg-transparent"
        />
      )}

      <div
        data-testid="mcp-app-bridge-log"
        className="border-t border-slate-800 bg-slate-900/70 px-3 py-1.5 text-[11px] text-slate-400"
      >
        {bridgeLog}
      </div>
    </div>
  );
}
