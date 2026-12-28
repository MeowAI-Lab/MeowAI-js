"use client";

/**
 * Main Universal Streaming & Dual-Column Canvas Workspace (80%+ Shared Shell Across All 8 Backends).
 *
 * Integrates Stage-0 Interaction Mode Routing:
 * - <1s Inline Ghost Completion (`InlineGhostInput` Tab/Esc)
 * - 2-15s Sync Chat & Copilot Context Bar (`CopilotContextBar` route/entity/filters + low-entropy forms)
 * - >15s Ambient Inbox (`AsyncTaskCard` + `/inbox`)
 * - Dual-Column Canvas / Artifacts Workbench (`ArtifactCanvasPane`: 4 Canvas Invariants + SQLite WAL)
 * - Voice/Oral Echo Brief (`EchoBriefCard`: strict verbatim vs inference isolation)
 * - Multi-Audience Output Styles (`executive` / `engineering` / `custom_coding` + `keep-coding-instructions`)
 */

import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { usePathname, useRouter } from "next/navigation";
import {
  AlertTriangle,
  Columns2,
  GitFork,
  Hand,
  Inbox,
  Maximize2,
  Minimize2,
  Play,
  RefreshCw,
  Send,
  Square,
  ThumbsDown,
  ThumbsUp,
  X,
} from "lucide-react";
import type { CitationRecord, ConflictRecord, MemoryItem } from "@/shared/citation-types";
import { classifyUiError, type ClassifiedUiError } from "@/shared/error-taxonomy";
import {
  decideInteractionMode,
  type ArtifactKind,
  type ArtifactRecord,
  type OutputArtifactHint,
  type OutputStyleConfig,
  type PageContext,
  type SelectionAnchor,
} from "@/shared/interaction-modes";
import type { DndSchedule, NotificationItem } from "@/shared/notification-policy";
import type {
  BackendKind,
  DoubleTextingStrategy,
  HarnessMode,
  SessionSummary,
  UIMessage,
} from "@/shared/protocol";
import {
  applyCanonicalStreamEvent,
  applySharedStateUpdate,
  bumpRunRevision,
  createInitialRunState,
  type StreamingRunState,
} from "@/client/store/stream-reducer";
import { createFrameBatcher, type FrameBatcher } from "@/client/transport/frame-batcher";
import {
  createFrustrationDetector,
  type FrustrationDetector,
} from "@/client/telemetry/frustration-detector";
import {
  clearActiveRunCursor,
  consumeGaplessSseStream,
  persistActiveRunCursor,
  readActiveRunCursor,
} from "@/client/transport/gapless-sse";
import { SignInGate } from "@/components/auth/SignInGate";
import { ArtifactCanvasPane } from "@/components/canvas/ArtifactCanvasPane";
import { ApprovalCard } from "@/components/hitl/ApprovalCard";
import { TakeControlOverlay } from "@/components/hitl/TakeControlOverlay";
import { CopilotContextBar } from "@/components/interaction/CopilotContextBar";
import { EchoBriefCard } from "@/components/interaction/EchoBriefCard";
import { InlineGhostInput } from "@/components/interaction/InlineGhostInput";
import { InteractionModeHeader } from "@/components/interaction/InteractionModeHeader";
import { CitationDrawer, type SpillBlobSummary } from "@/components/provenance/CitationDrawer";
import { ErrorRecoveryCard } from "@/components/stream/ErrorRecoveryCard";
import {
  McpElicitCard,
  McpProgressBar,
  PlanProgressStepper,
} from "@/components/stream/PlanAndProgressCards";
import { SafeMarkdown } from "@/components/stream/SafeMarkdown";
import {
  A2UISurfaceRenderer,
  SubagentStatusRow,
  ThinkingBlockCard,
  ToolCallCard,
} from "@/components/stream/ThinkingAndToolCards";
import { VoiceTransportBar } from "@/components/stream/VoiceTransportBar";
import { ComponentsAcpDrawer } from "@/components/workspace/ComponentsAcpDrawer";
import { NotificationCenter } from "@/components/workspace/NotificationCenter";
import { SessionSidebar } from "@/components/workspace/SessionSidebar";
import { TopNavBar, type ClientPrincipal } from "@/components/workspace/TopNavBar";
import { useTheme } from "@/components/ThemeProvider";

function inferArtifactKindFromText(text: string): ArtifactKind {
  if (/```sql\b|\bSELECT\b[\s\S]+\bFROM\b/i.test(text)) return "sql";
  if (/\|.+\|\n\|[\s:-]+\|/.test(text)) return "table";
  if (/```(ts|tsx|js|py|go|rs|json)\b/i.test(text)) return "code";
  return "report";
}

export default function WorkspacePage() {
  const router = useRouter();
  const pathname = usePathname() || "/";
  const [principal, setPrincipal] = useState<ClientPrincipal | null>(null);
  const [csrfToken, setCsrfToken] = useState("");
  const [devPersonaSwitchEnabled, setDevPersonaSwitchEnabled] = useState(false);
  const [authRequired, setAuthRequired] = useState(false);
  const { theme, toggleTheme } = useTheme();

  // Core session & streaming state
  const [backend, setBackend] = useState<BackendKind>("meowrag");
  const [enabledBackends, setEnabledBackends] = useState<BackendKind[] | undefined>(undefined);
  const [harnessMode, setHarnessMode] = useState<HarnessMode>("plan");
  const [doubleTexting, setDoubleTexting] = useState<DoubleTextingStrategy>("interrupt");
  const [sessions, setSessions] = useState<SessionSummary[]>([]);
  const [sessionsTotal, setSessionsTotal] = useState(0);
  const [sessionsHasMore, setSessionsHasMore] = useState(false);
  const [showHiddenSessions, setShowHiddenSessions] = useState(false);
  const [activeSessionId, setActiveSessionId] = useState<string>("");
  const [sessionFilter, setSessionFilter] = useState("");
  const [messages, setMessages] = useState<UIMessage[]>([]);
  const [liveRun, setLiveRun] = useState<StreamingRunState | null>(null);
  const [sseStatus, setSseStatus] = useState<string>("idle");
  const [input, setInput] = useState("");
  const [steerInput, setSteerInput] = useState("");
  const [takeoverPanelUrl, setTakeoverPanelUrl] = useState<string | null>(null);

  // Stage 0: Mode routing, Copilot context, Output Styles, Inline & Dual-Column Canvas
  const [inlineEnabled, setInlineEnabled] = useState(true);
  const [outputHint, setOutputHint] = useState<OutputArtifactHint>("text");
  const [pageContext, setPageContext] = useState<PageContext>({
    route: pathname,
    entityType: "order",
    entityId: "",
    entityLabel: "",
    activeFilters: {},
  });
  const [outputStyle, setOutputStyle] = useState<OutputStyleConfig>({
    preset: "engineering",
    keepCodingInstructions: true,
    customInstructions: "",
  });
  const [selectionAnchor, setSelectionAnchor] = useState<SelectionAnchor | null>(null);
  const [artifacts, setArtifacts] = useState<ArtifactRecord[]>([]);
  const [activeArtifactId, setActiveArtifactId] = useState<string | null>(null);
  const [rightPaneMode, setRightPaneMode] = useState<
    "closed" | "canvas" | "provenance" | "components"
  >("provenance");
  const [wideCanvas, setWideCanvas] = useState(false);

  // Governance & Provenance
  const [selectedHandle, setSelectedHandle] = useState<string | null>(null);
  const [conflicts, setConflicts] = useState<ConflictRecord[]>([]);
  const [memories, setMemories] = useState<MemoryItem[]>([]);
  const [spills, setSpills] = useState<SpillBlobSummary[]>([]);
  const [spillPreview, setSpillPreview] = useState<{ uri: string; content: string } | null>(null);
  const [pendingApprovals, setPendingApprovals] = useState(0);
  const [killSwitchLevel, setKillSwitchLevel] = useState("normal");
  const [sheddedTools, setSheddedTools] = useState<string[]>([]);
  const [quotaHardExceeded, setQuotaHardExceeded] = useState(false);
  const [totalCostMicroUsd, setTotalCostMicroUsd] = useState("0");
  const [lastCacheRatio, setLastCacheRatio] = useState<number | undefined>(undefined);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const [classifiedError, setClassifiedError] = useState<ClassifiedUiError | null>(null);
  const [srAnnouncement, setSrAnnouncement] = useState<string>("");
  const [notifications, setNotifications] = useState<NotificationItem[]>([]);
  const [dndSchedule, setDndSchedule] = useState<DndSchedule>({
    enabled: false,
    startHour: 22,
    endHour: 8,
  });
  const [mcpContextBanner, setMcpContextBanner] = useState<string | null>(null);
  const [feedbackSent, setFeedbackSent] = useState<Record<string, "up" | "down">>({});

  const abortCtrlRef = useRef<AbortController | null>(null);
  const liveRunRef = useRef<StreamingRunState | null>(null);
  const activeRunTokenRef = useRef<number>(0);
  const contextGenRef = useRef<number>(0);
  const sessionFilterRef = useRef<string>(sessionFilter);
  const showHiddenSessionsRef = useRef<boolean>(showHiddenSessions);
  const queuedPromptRef = useRef<string | null>(null);
  const lastInFlightPromptRef = useRef<{ readonly msgId: string; readonly text: string } | null>(null);
  const frameBatcherRef = useRef<FrameBatcher<StreamingRunState> | null>(null);
  const frustrationRef = useRef<FrustrationDetector | null>(null);
  const lastTraceIdRef = useRef<string>("0000000000000000");
  const lastSrAnnounceAtRef = useRef<number>(0);
  const scrollEndRef = useRef<HTMLDivElement | null>(null);
  const stickyBottomRef = useRef(true);

  const announceStatus = useCallback((message: string, forceImmediate = false) => {
    const now = Date.now();
    if (!forceImmediate && now - lastSrAnnounceAtRef.current < 1500) {
      return;
    }
    lastSrAnnounceAtRef.current = now;
    setSrAnnouncement(message);
  }, []);

  const effectivePageContext = useMemo<PageContext>(
    () => ({ ...pageContext, route: pathname }),
    [pageContext, pathname],
  );

  const modeDecision = useMemo(() => {
    const hasCtx =
      Boolean(effectivePageContext.entityId?.trim()) ||
      Object.keys(effectivePageContext.activeFilters).length > 0;
    const isVoice = backend === "meowvoice";
    const estLatency =
      backend === "meowgate"
        ? 600
        : backend === "meowflow" || backend === "meowharness"
          ? 18_000
          : 5_000;
    const effectiveOutputKind: OutputArtifactHint =
      selectionAnchor || rightPaneMode === "canvas"
        ? outputHint === "text"
          ? "report"
          : outputHint
        : outputHint;
    return decideInteractionMode({
      estimatedLatencyMs: estLatency,
      reversible: backend !== "meowflow",
      humanDensity: backend === "meowgate" ? "very_low" : "high",
      outputKind: effectiveOutputKind,
      isVoiceOrOralDictation: isVoice,
      hasPageContext: hasCtx,
    });
  }, [backend, effectivePageContext, outputHint, rightPaneMode, selectionAnchor]);

  const scheduleLiveRunRender = useCallback(() => {
    const snapshot = liveRunRef.current;
    if (!snapshot) return;
    if (!frameBatcherRef.current) {
      frameBatcherRef.current = createFrameBatcher<StreamingRunState>(
        (batch) => {
          const latest = batch[batch.length - 1];
          if (latest) {
            setLiveRun(latest);
            if (stickyBottomRef.current) {
              scrollEndRef.current?.scrollIntoView({ behavior: "auto" });
            }
          }
        },
        { sliceMs: 50 },
      );
    }
    frameBatcherRef.current.push(snapshot);
  }, []);

  useEffect(() => {
    sessionFilterRef.current = sessionFilter;
    showHiddenSessionsRef.current = showHiddenSessions;
  }, [sessionFilter, showHiddenSessions]);

  const detachActiveStreamContext = useCallback(() => {
    contextGenRef.current += 1;
    activeRunTokenRef.current += 1;
    queuedPromptRef.current = null;
    abortCtrlRef.current?.abort();
    abortCtrlRef.current = null;
    frameBatcherRef.current?.cancel();
    frameBatcherRef.current = null;
    liveRunRef.current = null;
    setLiveRun(null);
    setSseStatus("idle");
  }, []);

  const refreshMetadata = useCallback(async () => {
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
    const sessionParams = new URLSearchParams({
      limit: "20",
      offset: "0",
      ...(sessionFilterRef.current.trim() ? { q: sessionFilterRef.current.trim() } : {}),
      ...(showHiddenSessionsRef.current ? { includeHidden: "1" } : {}),
    });
    const [sessRes, provRes, aprRes, opsRes, artRes] = await Promise.all([
      fetch(`/api/sessions?${sessionParams.toString()}`),
      fetch("/api/provenance"),
      fetch("/api/approvals"),
      fetch("/api/ops/health?detail=1"),
      fetch("/api/artifacts"),
    ]);
    if (sessRes.ok) {
      const s = (await sessRes.json()) as {
        items: SessionSummary[];
        total?: number;
        hasMore?: boolean;
      };
      setSessions(s.items);
      setSessionsTotal(s.total ?? s.items.length);
      setSessionsHasMore(Boolean(s.hasMore));
    }
    if (provRes.ok) {
      const p = (await provRes.json()) as {
        conflicts: ConflictRecord[];
        memories: MemoryItem[];
        spills?: SpillBlobSummary[];
      };
      setConflicts(p.conflicts);
      setMemories(p.memories);
      setSpills(p.spills ?? []);
    }
    if (aprRes.ok) {
      const ap = (await aprRes.json()) as { tickets: Array<{ status: string }> };
      setPendingApprovals(
        ap.tickets.filter(
          (t) => t.status === "PENDING" || t.status === "INDETERMINATE_RECONCILE_REQUIRED",
        ).length,
      );
    }
    if (opsRes.ok) {
      const op = (await opsRes.json()) as {
        enabledBackends?: BackendKind[];
        ops?: {
          killSwitchLevel: string;
          sheddedTools?: string[];
          quotaHardExceeded?: boolean;
          totalServerCostMicroUsd: string;
        };
      };
      if (Array.isArray(op.enabledBackends) && op.enabledBackends.length > 0) {
        setEnabledBackends(op.enabledBackends);
      }
      if (op.ops) {
        setKillSwitchLevel(op.ops.killSwitchLevel);
        setSheddedTools(op.ops.sheddedTools ?? []);
        setQuotaHardExceeded(Boolean(op.ops.quotaHardExceeded));
        setTotalCostMicroUsd(op.ops.totalServerCostMicroUsd);
      }
    }
    if (artRes.ok) {
      const ar = (await artRes.json()) as { items: ArtifactRecord[] };
      setArtifacts(ar.items);
    }
  }, []);

  const loadSessionMessages = useCallback(async (sid: string) => {
    const res = await fetch(`/api/sessions/${encodeURIComponent(sid)}`);
    if (res.ok) {
      const d = (await res.json()) as { messages: UIMessage[] };
      setMessages(d.messages);
    }
  }, []);

  // Main mount initialization + F5 SSE auto-resume (decoupled from session search/filter so typing NEVER aborts active SSE!)
  useEffect(() => {
    let active = true;
    const run = async () => {
      const authRes = await fetch("/api/auth/persona");
      if (!active) return;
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
        if (active) {
          setPrincipal(a.principal);
          setCsrfToken(a.csrfToken);
          setDevPersonaSwitchEnabled(Boolean(a.devPersonaSwitchEnabled));
          setAuthRequired(false);
        }
      }
      const [sessRes, provRes, aprRes, opsRes, artRes] = await Promise.all([
        fetch("/api/sessions?limit=20&offset=0"),
        fetch("/api/provenance"),
        fetch("/api/approvals"),
        fetch("/api/ops/health?detail=1"),
        fetch("/api/artifacts"),
      ]);
      if (!active) return;
      if (sessRes.ok) {
        const s = (await sessRes.json()) as {
          items: SessionSummary[];
          total?: number;
          hasMore?: boolean;
        };
        if (active) {
          setSessions(s.items);
          setSessionsTotal(s.total ?? s.items.length);
          setSessionsHasMore(Boolean(s.hasMore));
        }
      }
      if (provRes.ok) {
        const p = (await provRes.json()) as {
          conflicts: ConflictRecord[];
          memories: MemoryItem[];
          spills?: SpillBlobSummary[];
        };
        if (active) {
          setConflicts(p.conflicts);
          setMemories(p.memories);
          setSpills(p.spills ?? []);
        }
      }
      if (aprRes.ok) {
        const ap = (await aprRes.json()) as { tickets: Array<{ status: string }> };
        if (active) {
          setPendingApprovals(
            ap.tickets.filter(
              (t) => t.status === "PENDING" || t.status === "INDETERMINATE_RECONCILE_REQUIRED",
            ).length,
          );
        }
      }
      if (opsRes.ok) {
        const op = (await opsRes.json()) as {
          enabledBackends?: BackendKind[];
          ops?: {
            killSwitchLevel: string;
            sheddedTools?: string[];
            quotaHardExceeded?: boolean;
            totalServerCostMicroUsd: string;
          };
        };
        if (active && Array.isArray(op.enabledBackends) && op.enabledBackends.length > 0) {
          setEnabledBackends(op.enabledBackends);
        }
        if (active && op.ops) {
          setKillSwitchLevel(op.ops.killSwitchLevel);
          setSheddedTools(op.ops.sheddedTools ?? []);
          setQuotaHardExceeded(Boolean(op.ops.quotaHardExceeded));
          setTotalCostMicroUsd(op.ops.totalServerCostMicroUsd);
        }
      }
      if (artRes.ok) {
        const ar = (await artRes.json()) as { items: ArtifactRecord[] };
        if (active) setArtifacts(ar.items);
      }

      // Stage 1 F5 Reload Auto-Resume: reconnect any in-flight SSE stream via Last-Event-ID!
      const savedCursor = readActiveRunCursor();
      if (active && savedCursor && Date.now() - savedCursor.updatedAt < 10 * 60_000) {
        setActiveSessionId(savedCursor.sessionId);
        setBackend(savedCursor.backend);
        const resumeCtrl = new AbortController();
        const resumeToken = ++activeRunTokenRef.current;
        const resumeContextGen = contextGenRef.current;
        abortCtrlRef.current = resumeCtrl;
        const resumedInit = createInitialRunState({
          runId: savedCursor.runId,
          sessionId: savedCursor.sessionId,
          backend: savedCursor.backend,
        });
        liveRunRef.current = resumedInit;
        setLiveRun(resumedInit);
        try {
          await consumeGaplessSseStream({
            url: savedCursor.streamUrl,
            signal: resumeCtrl.signal,
            initialLastEventId: savedCursor.lastEventId,
            onStatusChange: (s) => {
              if (active && activeRunTokenRef.current === resumeToken) setSseStatus(s);
            },
            onCursorAdvance: (seq) => {
              if (activeRunTokenRef.current === resumeToken) {
                persistActiveRunCursor({ ...savedCursor, lastEventId: seq, updatedAt: Date.now() });
              }
            },
            onEvent: (ev) => {
              if (activeRunTokenRef.current !== resumeToken || contextGenRef.current !== resumeContextGen) {
                return;
              }
              const base = liveRunRef.current ?? resumedInit;
              const next = applyCanonicalStreamEvent(base, ev);
              liveRunRef.current = next;
              scheduleLiveRunRender();
            },
          });
        } catch {
          // Run may have expired or been evicted cleanly
        } finally {
          const isStillOwner =
            active &&
            activeRunTokenRef.current === resumeToken &&
            abortCtrlRef.current === resumeCtrl &&
            contextGenRef.current === resumeContextGen;
          if (isStillOwner) {
            clearActiveRunCursor();
            frameBatcherRef.current?.flushNow();
            const settled = liveRunRef.current;
            liveRunRef.current = null;
            abortCtrlRef.current = null;
            if (settled && settled.runId === savedCursor.runId && settled.message.parts.length > 0) {
              setMessages((prev) => [...prev, settled.message]);
            }
            setLiveRun(null);
            void refreshMetadata();
          }
        }
      }
    };
    void run();
    return () => {
      active = false;
      abortCtrlRef.current?.abort();
      frameBatcherRef.current?.cancel();
      frameBatcherRef.current = null;
    };
  }, [refreshMetadata, scheduleLiveRunRender]);

  // Decoupled debounced session search/filter effect (NEVER aborts active SSE stream!)
  const hasMountedFilterRef = useRef(false);
  useEffect(() => {
    if (!hasMountedFilterRef.current) {
      hasMountedFilterRef.current = true;
      return undefined;
    }
    if (!principal) return undefined;
    let active = true;
    const timer = setTimeout(() => {
      const sessionParams = new URLSearchParams({
        limit: "20",
        offset: "0",
        ...(sessionFilter.trim() ? { q: sessionFilter.trim() } : {}),
        ...(showHiddenSessions ? { includeHidden: "1" } : {}),
      });
      void fetch(`/api/sessions?${sessionParams.toString()}`)
        .then(async (res) => {
          if (!active || !res.ok) return;
          const s = (await res.json()) as {
            items: SessionSummary[];
            total?: number;
            hasMore?: boolean;
          };
          if (active) {
            setSessions(s.items);
            setSessionsTotal(s.total ?? s.items.length);
            setSessionsHasMore(Boolean(s.hasMore));
          }
        })
        .catch(() => undefined);
    }, 250);
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [principal, sessionFilter, showHiddenSessions]);

  // Stage 6: Live Ops Control Plane SSE Subscription (instant Kill Switch / Shedding / Quota greying!)
  useEffect(() => {
    if (!principal || typeof window === "undefined" || typeof EventSource === "undefined") {
      return undefined;
    }
    const es = new EventSource("/api/ops/events");
    const onOpsState = (ev: MessageEvent) => {
      try {
        const parsed = JSON.parse(String(ev.data)) as {
          killSwitchLevel?: string;
          sheddedTools?: string[];
          quotaHardExceeded?: boolean;
        };
        if (parsed.killSwitchLevel) setKillSwitchLevel(parsed.killSwitchLevel);
        if (Array.isArray(parsed.sheddedTools)) setSheddedTools(parsed.sheddedTools);
        if (typeof parsed.quotaHardExceeded === "boolean") {
          setQuotaHardExceeded(parsed.quotaHardExceeded);
        }
      } catch {
        // Ignore malformed SSE frame
      }
    };
    es.addEventListener("ops_state", onOpsState as EventListener);
    return () => {
      es.removeEventListener("ops_state", onOpsState as EventListener);
      es.close();
    };
  }, [principal]);

  const emitImplicitFrustration = useCallback(
    (traceId: string, runId: string, reason: string) => {
      if (!csrfToken) return;
      void fetch("/api/telemetry/feedback", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-csrf-token": csrfToken,
        },
        body: JSON.stringify({
          traceId: traceId || lastTraceIdRef.current || "0000000000000000",
          runId: runId || activeSessionId || "run_implicit",
          kind: "implicit_frustration",
          score: 0,
          reason,
        }),
      }).catch(() => undefined);
    },
    [activeSessionId, csrfToken],
  );

  async function handleSwitchPersona(persona: "engineer" | "approver" | "admin") {
    setErrorBanner(null);
    detachActiveStreamContext();
    clearActiveRunCursor();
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
        setActiveSessionId("");
        setMessages([]);
        await refreshMetadata();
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
    detachActiveStreamContext();
    clearActiveRunCursor();
    await fetch("/api/auth/logout", {
      method: "POST",
      headers: { "x-csrf-token": csrfToken },
    });
    setPrincipal(null);
    setCsrfToken("");
    setSessions([]);
    setMessages([]);
    setArtifacts([]);
    setActiveSessionId("");
    setAuthRequired(true);
  }

  async function handleStartRun(promptText: string, overrideOutputHint?: OutputArtifactHint) {
    let effectivePrompt = promptText.trim();
    if (!effectivePrompt) return;
    if (killSwitchLevel === "global_kill" || killSwitchLevel === "human_fallback" || quotaHardExceeded) {
      setErrorBanner("当前处于运维只读降级或硬配额截断状态，新推理与高危写入口已置灰（历史与审批查看不受影响）。");
      return;
    }
    setErrorBanner(null);
    setClassifiedError(null);

    if (!frustrationRef.current) {
      frustrationRef.current = createFrustrationDetector();
    }
    const rewriteSignal = frustrationRef.current.recordPrompt(
      effectivePrompt,
      lastTraceIdRef.current,
    );
    if (rewriteSignal.triggered && rewriteSignal.reason) {
      emitImplicitFrustration(
        rewriteSignal.traceId ?? lastTraceIdRef.current,
        liveRunRef.current?.runId ?? activeSessionId ?? "run_rewrite",
        rewriteSignal.reason,
      );
    }

    if (liveRunRef.current) {
      const activeToStop = liveRunRef.current;
      if (doubleTexting === "reject") {
        setErrorBanner("当前策略为 reject：已有运行中的任务，请等待完成或切换为 interrupt / enqueue / rollback_merge。");
        return;
      }
      if (doubleTexting === "enqueue") {
        queuedPromptRef.current = effectivePrompt;
        setInput("");
        setErrorBanner("已按 enqueue 策略入队，当前流结束后将自动续发下一轮请求。");
        return;
      }
      // Stage 4 P0: `Disconnect != Cancel`! Explicitly abort upstream run BEFORE detaching client SSE!
      if (csrfToken) {
        await fetch(`/api/runs/${encodeURIComponent(activeToStop.runId)}/abort`, {
          method: "POST",
          headers: { "x-csrf-token": csrfToken },
        }).catch(() => undefined);
      }
      abortCtrlRef.current?.abort();

      const prevPrompt = lastInFlightPromptRef.current;
      if (doubleTexting === "rollback" && prevPrompt) {
        setMessages((prev) => prev.filter((m) => m.id !== prevPrompt.msgId));
      } else if (doubleTexting === "rollback_merge" && prevPrompt) {
        setMessages((prev) => prev.filter((m) => m.id !== prevPrompt.msgId));
        effectivePrompt = `${prevPrompt.text}\n[补充修正]: ${effectivePrompt}`;
      }
    }

    const ctrl = new AbortController();
    const runToken = ++activeRunTokenRef.current;
    const startContextGen = contextGenRef.current;
    abortCtrlRef.current = ctrl;

    const userMsg: UIMessage = {
      id: `local_u_${Date.now()}`,
      role: "user",
      createdAt: new Date().toISOString(),
      backend,
      parts: [{ type: "text", partId: `u_${Date.now()}`, text: effectivePrompt, phase: "final" }],
      citations: [],
      conflicts: [],
      refused: false,
      reasoningOnlyEmptyAnswer: false,
      needsHumanVerification: false,
      degradedBadges: [],
    };
    lastInFlightPromptRef.current = { msgId: userMsg.id, text: effectivePrompt };
    setMessages((prev) => [...prev, userMsg]);
    setInput("");

    if (
      overrideOutputHint === "table" ||
      overrideOutputHint === "sql" ||
      overrideOutputHint === "report" ||
      overrideOutputHint === "code"
    ) {
      setOutputHint(overrideOutputHint);
      setRightPaneMode("canvas");
    }

    const activeAnchor = selectionAnchor;
    const promptWithAppContext = mcpContextBanner
      ? `[MCP App 画布上下文同步]\n${mcpContextBanner}\n\n${effectivePrompt}`
      : effectivePrompt;
    let startRes: Response;
    try {
      startRes = await fetch("/api/stream/runs", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-csrf-token": csrfToken,
        },
        body: JSON.stringify({
          backend,
          input: promptWithAppContext,
          sessionId: activeSessionId || undefined,
          mode: harnessMode,
          strategy: doubleTexting,
          pageContext: effectivePageContext,
          outputStyle,
          selectionAnchor: activeAnchor ?? undefined,
        }),
      });
    } catch (err) {
      setMessages((prev) => prev.filter((m) => m.id !== userMsg.id));
      setInput(effectivePrompt);
      const errMsg = err instanceof Error ? err.message : "网络错误，启动流式任务失败";
      setErrorBanner(errMsg);
      setClassifiedError(
        classifyUiError({ code: "NETWORK_UNREACHABLE", message: errMsg }),
      );
      announceStatus(`任务启动失败：${errMsg}`, true);
      return;
    }

    if (!startRes.ok) {
      const errData = (await startRes.json().catch(() => ({}))) as {
        error?: string;
        message?: string;
      };
      setMessages((prev) => prev.filter((m) => m.id !== userMsg.id));
      setInput(effectivePrompt);
      const errMsg = `[HTTP ${startRes.status} ${errData.error ?? "ERROR"}] ${errData.message ?? "启动流式任务失败"}`;
      setErrorBanner(errMsg);
      setClassifiedError(
        classifyUiError({
          status: startRes.status,
          code: errData.error,
          message: errData.message ?? "启动流式任务失败",
        }),
      );
      announceStatus(`任务请求被拒绝：${errData.error ?? startRes.status}`, true);
      return;
    }

    setSelectionAnchor(null);
    setMcpContextBanner(null);
    const started = (await startRes.json()) as {
      runId: string;
      sessionId: string;
      traceId: string;
      streamUrl: string;
    };
    lastTraceIdRef.current = started.traceId;
    setActiveSessionId(started.sessionId);

    if (activeRunTokenRef.current !== runToken || contextGenRef.current !== startContextGen) {
      return;
    }

    const initialState = createInitialRunState({
      runId: started.runId,
      sessionId: started.sessionId,
      backend,
      traceId: started.traceId,
    });
    liveRunRef.current = initialState;
    setLiveRun(initialState);
    persistActiveRunCursor({
      runId: started.runId,
      sessionId: started.sessionId,
      backend,
      streamUrl: started.streamUrl,
      lastEventId: 0,
      updatedAt: Date.now(),
    });

    try {
      await consumeGaplessSseStream({
        url: started.streamUrl,
        signal: ctrl.signal,
        onStatusChange: (s) => {
          if (activeRunTokenRef.current === runToken && contextGenRef.current === startContextGen) {
            setSseStatus(s);
          }
        },
        onCursorAdvance: (seq) => {
          if (activeRunTokenRef.current === runToken && contextGenRef.current === startContextGen) {
            persistActiveRunCursor({
              runId: started.runId,
              sessionId: started.sessionId,
              backend,
              streamUrl: started.streamUrl,
              lastEventId: seq,
              updatedAt: Date.now(),
            });
          }
        },
        onEvent: (ev) => {
          if (activeRunTokenRef.current !== runToken || contextGenRef.current !== startContextGen) {
            return;
          }
          const base = liveRunRef.current ?? initialState;
          const next = applyCanonicalStreamEvent(base, ev);
          liveRunRef.current = next;
          if (next.message.usage) {
            setLastCacheRatio(next.message.usage.cacheHitRatio);
          }
          if (ev.type === "approval_required") {
            announceStatus("需要人工审批：已生成新的高危操作审批卡片。", true);
            setNotifications((prev) => [
              {
                id: `notif_apr_${ev.seq}_${Date.now()}`,
                kind: "l2_approval",
                title: "收到新的 L2 高危审批待办",
                detail: `${backend} 任务 ${started.runId} 已挂起等待签批`,
                createdAt: new Date().toISOString(),
              },
              ...prev.slice(0, 29),
            ]);
          } else if (ev.type === "run_completed") {
            announceStatus("回答生成已完成。", true);
          } else if (ev.type === "run_error") {
            const msgText = String(ev.payload.message ?? "任务执行失败");
            setClassifiedError(
              classifyUiError({
                code: String(ev.payload.errorCode ?? "RUN_ERROR"),
                message: msgText,
                hasPartialOutput: next.message.parts.some((p) => p.type === "text" && p.text.length > 0),
              }),
            );
            announceStatus(`任务执行出错：${msgText}`, true);
            setNotifications((prev) => [
              {
                id: `notif_err_${ev.seq}_${Date.now()}`,
                kind: "terminal_error",
                title: "任务执行异常终止",
                detail: msgText,
                createdAt: new Date().toISOString(),
              },
              ...prev.slice(0, 29),
            ]);
          } else if (ev.type === "text_delta") {
            announceStatus("正在流式生成回答…", false);
          }
          scheduleLiveRunRender();
        },
      });
    } catch (err) {
      if (
        !ctrl.signal.aborted &&
        activeRunTokenRef.current === runToken &&
        contextGenRef.current === startContextGen
      ) {
        const errMsg = err instanceof Error ? err.message : "SSE 连接中断";
        setErrorBanner(errMsg);
        setClassifiedError(
          classifyUiError({
            code: "STREAM_INTERRUPTED",
            message: errMsg,
            hasPartialOutput: Boolean(
              liveRunRef.current?.message.parts.some((p) => p.type === "text" && p.text.length > 0),
            ),
          }),
        );
      }
    } finally {
      // Only finalize if this run still owns the active stream & context (prevents stale `finally` clobbering Run #2 or post-logout state!)
      const isStillOwner =
        activeRunTokenRef.current === runToken &&
        abortCtrlRef.current === ctrl &&
        contextGenRef.current === startContextGen &&
        (liveRunRef.current === null || liveRunRef.current.runId === started.runId);
      if (isStillOwner) {
        clearActiveRunCursor();
        frameBatcherRef.current?.flushNow();
        const settled = liveRunRef.current;
        liveRunRef.current = null;
        abortCtrlRef.current = null;
        if (settled && settled.runId === started.runId) {
          setMessages((prev) => [...prev, settled.message]);
        }
        setLiveRun(null);
        void refreshMetadata();

        const nextQueued = queuedPromptRef.current;
        if (nextQueued) {
          queuedPromptRef.current = null;
          void handleStartRun(nextQueued);
        }
      }
    }
  }

  async function handleMcpAppContextUpdate(update: {
    readonly resourceUri: string;
    readonly summary: string;
    readonly contextPatch: Record<string, unknown>;
  }) {
    const syncText =
      update.summary ||
      `${update.resourceUri}: ${JSON.stringify(update.contextPatch).slice(0, 300)}`;
    setMcpContextBanner(syncText);
    const active = liveRunRef.current;
    if (active) {
      const merged = applySharedStateUpdate(active, update.contextPatch);
      liveRunRef.current = merged;
      setLiveRun(merged);
      if (active.turnState === "streaming" && csrfToken) {
        await fetch(`/api/runs/${encodeURIComponent(active.runId)}/steer`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "x-csrf-token": csrfToken,
          },
          body: JSON.stringify({ instruction: `[MCP App 上下文回写] ${syncText}` }),
        }).catch(() => undefined);
      }
    }
  }

  async function handleHardAbort() {
    const active = liveRunRef.current ?? liveRun;
    if (!active) return;
    if (!frustrationRef.current) {
      frustrationRef.current = createFrustrationDetector();
    }
    const abortSignal = frustrationRef.current.recordAbort(
      active.message.traceId ?? lastTraceIdRef.current,
    );
    if (abortSignal.triggered && abortSignal.reason) {
      emitImplicitFrustration(
        abortSignal.traceId ?? lastTraceIdRef.current,
        active.runId,
        abortSignal.reason,
      );
    }
    const bumped = bumpRunRevision(active);
    liveRunRef.current = bumped;
    setLiveRun(bumped);
    await fetch(`/api/runs/${encodeURIComponent(active.runId)}/abort`, {
      method: "POST",
      headers: { "x-csrf-token": csrfToken },
    });
    abortCtrlRef.current?.abort();
  }

  async function handleMoveToBackground(customTitle?: string, etaSeconds?: number) {
    const active = liveRunRef.current ?? liveRun;
    if (!active) return;
    const res = await fetch(`/api/runs/${encodeURIComponent(active.runId)}/background`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-csrf-token": csrfToken,
      },
      body: JSON.stringify({
        title: customTitle ?? `后台继续运行 (${backend})`,
        etaSeconds,
      }),
    });
    if (res.ok) {
      // Disconnect != Cancel: detach client SSE cleanly while backend keeps executing in Ambient Inbox!
      clearActiveRunCursor();
      abortCtrlRef.current?.abort();
      setErrorBanner(
        `任务 ${active.runId} 已转入后台环境收件箱继续执行（Disconnect != Cancel），可前往 /inbox 随时查看进度。`,
      );
      void refreshMetadata();
    }
  }

  async function handleSteer() {
    const active = liveRunRef.current ?? liveRun;
    if (!active || !steerInput.trim()) return;
    const bumped = bumpRunRevision(active);
    liveRunRef.current = bumped;
    setLiveRun(bumped);
    await fetch(`/api/runs/${encodeURIComponent(active.runId)}/steer`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-csrf-token": csrfToken },
      body: JSON.stringify({ instruction: steerInput.trim() }),
    });
    setSteerInput("");
  }

  async function handleForkSession(sid: string, upToMessageId?: string) {
    if (!sid) return;
    const res = await fetch(`/api/sessions/${encodeURIComponent(sid)}/fork`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-csrf-token": csrfToken },
      body: JSON.stringify(upToMessageId ? { upToMessageId } : {}),
    });
    if (res.ok) {
      const d = (await res.json()) as { session: SessionSummary };
      await refreshMetadata();
      setActiveSessionId(d.session.sessionId);
      await loadSessionMessages(d.session.sessionId);
    }
  }

  async function handleRenameSession(sid: string, newTitle: string) {
    const res = await fetch(`/api/sessions/${encodeURIComponent(sid)}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json", "x-csrf-token": csrfToken },
      body: JSON.stringify({ title: newTitle }),
    });
    if (res.ok) {
      await refreshMetadata();
    }
  }

  async function handleToggleStarSession(sid: string, starred: boolean) {
    const res = await fetch(`/api/sessions/${encodeURIComponent(sid)}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json", "x-csrf-token": csrfToken },
      body: JSON.stringify({ starred }),
    });
    if (res.ok) {
      await refreshMetadata();
    }
  }

  async function handleRestoreSession(sid: string) {
    const res = await fetch(`/api/sessions/${encodeURIComponent(sid)}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json", "x-csrf-token": csrfToken },
      body: JSON.stringify({ restore: true }),
    });
    if (res.ok) {
      await refreshMetadata();
    }
  }

  async function handleLoadMoreSessions() {
    const sp = new URLSearchParams({
      limit: "20",
      offset: String(sessions.length),
      ...(sessionFilter.trim() ? { q: sessionFilter.trim() } : {}),
      ...(showHiddenSessions ? { includeHidden: "1" } : {}),
    });
    const res = await fetch(`/api/sessions?${sp.toString()}`);
    if (res.ok) {
      const page = (await res.json()) as {
        items: SessionSummary[];
        total: number;
        hasMore: boolean;
      };
      setSessions((prev) => [...prev, ...page.items]);
      setSessionsTotal(page.total);
      setSessionsHasMore(page.hasMore);
    }
  }

  async function handleDeleteSession(sid: string) {
    const res = await fetch(`/api/sessions/${encodeURIComponent(sid)}`, {
      method: "DELETE",
      headers: { "x-csrf-token": csrfToken },
    });
    if (res.ok && activeSessionId === sid) {
      detachActiveStreamContext();
      setActiveSessionId("");
      setMessages([]);
    }
    await refreshMetadata();
  }

  async function handleInspectSpill(uri: string) {
    const res = await fetch(`/api/provenance?spillUri=${encodeURIComponent(uri)}`);
    if (res.ok) {
      const d = (await res.json()) as { spillUri: string; content: string };
      setSpillPreview({ uri: d.spillUri, content: d.content });
      setSelectedHandle(null);
      setRightPaneMode("provenance");
    }
  }

  async function handlePromoteMessageToCanvas(msg: UIMessage) {
    const fullText = msg.parts
      .filter((p): p is Extract<UIMessage["parts"][number], { type: "text" }> => p.type === "text")
      .map((p) => p.text)
      .join("\n\n")
      .trim();
    if (!fullText) return;
    const kind = inferArtifactKindFromText(fullText);
    const res = await fetch("/api/artifacts", {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-csrf-token": csrfToken },
      body: JSON.stringify({
        sessionId: activeSessionId || "sess_canvas",
        title: `${msg.backend ?? backend} 产物 (${kind})`,
        kind,
        content: fullText,
        summary: "由对话消息一键送入 Canvas 画布",
        createdBy: "agent",
      }),
    });
    if (res.ok) {
      const data = (await res.json()) as { artifact: ArtifactRecord };
      setArtifacts((prev) => [data.artifact, ...prev]);
      setActiveArtifactId(data.artifact.artifactId);
      setRightPaneMode("canvas");
    }
  }

  async function sendFeedback(msg: UIMessage, vote: "up" | "down") {
    await fetch("/api/telemetry/feedback", {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-csrf-token": csrfToken },
      body: JSON.stringify({
        traceId: msg.traceId ?? "0000000000000000",
        runId: msg.runId ?? msg.id,
        kind: "explicit_thumbs",
        score: vote === "up" ? 1 : 0,
      }),
    });
    setFeedbackSent((prev) => ({ ...prev, [msg.id]: vote }));
  }

  const allDisplayMessages: UIMessage[] =
    liveRun && (!activeSessionId || liveRun.sessionId === activeSessionId)
      ? [...messages, liveRun.message]
      : messages;
  const latestCitations: CitationRecord[] = (() => {
    for (let i = allDisplayMessages.length - 1; i >= 0; i -= 1) {
      const c = allDisplayMessages[i]!.citations;
      if (c.length > 0) return c;
    }
    return [];
  })();

  const isExecutiveView = outputStyle.preset === "executive";
  const isReadOnlyDegraded =
    killSwitchLevel === "global_kill" ||
    killSwitchLevel === "human_fallback" ||
    quotaHardExceeded;

  return (
    <div className="flex h-screen flex-col overflow-hidden bg-slate-950 text-slate-100">
      <TopNavBar
        principal={principal}
        onSwitchPersona={handleSwitchPersona}
        devPersonaSwitchEnabled={devPersonaSwitchEnabled}
        onLogout={handleLogout}
        theme={theme}
        onToggleTheme={toggleTheme}
        totalCostMicroUsd={totalCostMicroUsd}
        cacheHitRatio={lastCacheRatio}
        pendingApprovalCount={pendingApprovals}
        killSwitchLevel={killSwitchLevel}
      />

      {authRequired ? (
        <SignInGate
          onAuthenticated={async ({ principal: p, csrfToken: c }) => {
            setPrincipal(p);
            setCsrfToken(c);
            setAuthRequired(false);
            await refreshMetadata();
          }}
        />
      ) : (
        <div className="flex min-h-0 flex-1 overflow-hidden">
          {/* Left Sidebar: Modular Session Browser (Pagination, Inline Rename, Star, Fork, __hidden Restore) */}
          <SessionSidebar
            sessions={sessions}
            total={sessionsTotal}
            hasMore={sessionsHasMore}
            showHidden={showHiddenSessions}
            activeSessionId={activeSessionId}
            searchQuery={sessionFilter}
            onChangeSearchQuery={setSessionFilter}
            onToggleShowHidden={() => setShowHiddenSessions((v) => !v)}
            onLoadMore={() => void handleLoadMoreSessions()}
            onCreateNew={() => {
              detachActiveStreamContext();
              setActiveSessionId(`sess_${Date.now()}`);
              setMessages([]);
            }}
            onSelectSession={(sid) => {
              if (sid !== activeSessionId) {
                detachActiveStreamContext();
              }
              setActiveSessionId(sid);
              void loadSessionMessages(sid);
            }}
            onRenameSession={handleRenameSession}
            onToggleStarSession={handleToggleStarSession}
            onForkSession={(sid) => handleForkSession(sid)}
            onDeleteSession={handleDeleteSession}
            onRestoreSession={handleRestoreSession}
          />

          {/* Center: Streaming Conversation, Mode Routing Header & Copilot Context Bar */}
          <main className="flex min-w-0 flex-1 flex-col">
            <InteractionModeHeader
              backend={backend}
              onSelectBackend={(k) => {
                setBackend(k);
                if (k === "meowgate") setRightPaneMode("closed");
              }}
              enabledBackends={enabledBackends}
              modeDecision={modeDecision}
              harnessMode={harnessMode}
              onChangeHarnessMode={setHarnessMode}
              doubleTexting={doubleTexting}
              onChangeDoubleTexting={setDoubleTexting}
              outputStyle={outputStyle}
              onChangeOutputStyle={setOutputStyle}
              inlineEnabled={inlineEnabled}
              onToggleInline={() => setInlineEnabled((v) => !v)}
              sseStatus={sseStatus}
              rightPaneMode={rightPaneMode}
              onToggleRightPane={(target) =>
                setRightPaneMode((prev) => (prev === target ? "closed" : target))
              }
            />

            <CopilotContextBar
              context={effectivePageContext}
              onChangeContext={setPageContext}
              onRunQuickAction={(prompt, hint) => void handleStartRun(prompt, hint)}
              writeDisabled={isReadOnlyDegraded}
            />

            {(isReadOnlyDegraded || sheddedTools.length > 0) && (
              <div
                role="alert"
                data-testid="ops-degraded-readonly-banner"
                className="border-b border-rose-500/60 bg-rose-950/60 px-4 py-2 text-xs text-rose-100"
              >
                {isReadOnlyDegraded ? (
                  <span>
                    <strong>只读降级模式已激活</strong>（
                    {quotaHardExceeded ? "租户 100% 硬配额截断" : `Kill Switch: ${killSwitchLevel.toUpperCase()}`}
                    ）：聊天发送、画布送审与高危写入口已自动置灰；历史会话、引用溯源与只读检查仍完全可用。
                  </span>
                ) : (
                  <span>
                    <strong>工具热降级 (Tool Shedding)：</strong>
                    已禁用高危工具 <code>{sheddedTools.join(", ")}</code>，对应审批卡批准入口已自动置灰。
                  </span>
                )}
              </div>
            )}

            {backend === "meowvoice" && (
              <VoiceTransportBar
                sessionId={activeSessionId || "vs_workspace"}
                activeRunId={liveRun?.runId}
                csrfToken={csrfToken}
                onBargeIn={() => {
                  const active = liveRunRef.current;
                  if (active) {
                    const bumped = bumpRunRevision(active);
                    liveRunRef.current = bumped;
                    setLiveRun(bumped);
                  }
                }}
              />
            )}

            {(takeoverPanelUrl !== null ||
              typeof liveRun?.sharedState?.takeoverState === "string") && (
              <div className="border-b border-slate-800 px-4 py-2">
                <TakeControlOverlay
                  runId={liveRun?.runId ?? activeSessionId ?? "run_cua"}
                  currentUrl={
                    takeoverPanelUrl ??
                    (typeof liveRun?.sharedState?.currentUrl === "string"
                      ? liveRun.sharedState.currentUrl
                      : "https://console.local/checkout")
                  }
                  csrfToken={csrfToken}
                />
              </div>
            )}

            {liveRun?.gapDetected && (
              <div
                role="alert"
                data-testid="sse-gap-resync-banner"
                className="flex items-center justify-between gap-2 border-b border-amber-500/50 bg-amber-950/50 px-4 py-1.5 text-xs text-amber-100"
              >
                <span className="inline-flex items-center gap-1.5">
                  <AlertTriangle className="h-3.5 w-3.5 text-amber-400" aria-hidden="true" />
                  <span>检测到 SSE 文本字节水印缺口（textBytes mismatch），建议同步会话快照。</span>
                </span>
                {activeSessionId && (
                  <button
                    type="button"
                    onClick={() => void loadSessionMessages(activeSessionId)}
                    className="inline-flex items-center gap-1 rounded bg-amber-600 px-2 py-0.5 text-[11px] font-semibold text-white hover:bg-amber-500"
                  >
                    <RefreshCw className="h-3 w-3" aria-hidden="true" />
                    <span>重拉快照</span>
                  </button>
                )}
              </div>
            )}

            <div className="flex items-center justify-between border-b border-slate-800 bg-slate-950/60 px-4 py-1 text-[11px]">
              <span className="text-slate-400">
                状态通知中心 · 高频背压已启用 (50ms + rAF)
              </span>
              <NotificationCenter
                items={notifications}
                dnd={dndSchedule}
                onChangeDnd={setDndSchedule}
                onClearAll={() => setNotifications([])}
              />
            </div>

            {classifiedError ? (
              <ErrorRecoveryCard
                error={classifiedError}
                onRetryFromStep={() => {
                  if (!frustrationRef.current) {
                    frustrationRef.current = createFrustrationDetector();
                  }
                  const retrySignal = frustrationRef.current.recordRetry(lastTraceIdRef.current);
                  if (retrySignal.triggered && retrySignal.reason) {
                    emitImplicitFrustration(
                      retrySignal.traceId ?? lastTraceIdRef.current,
                      activeSessionId || "run_retry",
                      retrySignal.reason,
                    );
                  }
                  const last = lastInFlightPromptRef.current?.text || input;
                  setClassifiedError(null);
                  setErrorBanner(null);
                  if (last.trim()) {
                    void handleStartRun(last);
                  }
                }}
                onSwitchReadOnly={() => {
                  setBackend("meowrag");
                  setHarnessMode("plan");
                  setClassifiedError(null);
                  setErrorBanner("已切换至只读规划查询模式（MeowRAG / plan）。");
                }}
                onResumePartial={() => {
                  setClassifiedError(null);
                  setErrorBanner(null);
                  void handleStartRun("请基于刚才已生成的半成品内容继续完成剩余部分");
                }}
                onDismiss={() => {
                  setClassifiedError(null);
                  setErrorBanner(null);
                }}
              />
            ) : errorBanner ? (
              <div
                role="alert"
                data-testid="workspace-error-banner"
                className="border-b border-rose-500/50 bg-rose-950/60 px-4 py-2 text-xs text-rose-100"
              >
                {errorBanner}
              </div>
            ) : null}

            {/* Dedicated Throttled A11y Screen-Reader Announcer (NEVER spam per-token on timeline!) */}
            <div
              role="status"
              aria-live="polite"
              aria-atomic="true"
              data-testid="sr-throttled-announcer"
              className="sr-only"
            >
              {srAnnouncement}
            </div>

            {/* Streaming Message Timeline */}
            <div
              data-testid="message-timeline"
              onScroll={(e) => {
                const el = e.currentTarget;
                stickyBottomRef.current = el.scrollHeight - el.scrollTop - el.clientHeight < 64;
              }}
              className="flex-1 space-y-4 overflow-y-auto px-4 py-4"
            >
              {allDisplayMessages.map((msg) => (
                <article
                  key={msg.id}
                  className={`rounded-2xl border p-4 ${
                    msg.role === "user"
                      ? "ml-auto max-w-2xl border-sky-500/30 bg-sky-950/30"
                      : "border-slate-800 bg-slate-900/60"
                  }`}
                >
                  <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold text-slate-200">
                        {msg.role === "user"
                          ? principal?.displayName ?? "用户"
                          : `MeowConsole · ${msg.backend ?? backend}`}
                      </span>
                      {!isExecutiveView && msg.traceId && (
                        <code className="rounded bg-slate-950 px-1.5 py-0.5 text-[10px] text-slate-500">
                          trace:{msg.traceId.slice(0, 10)}
                        </code>
                      )}
                      {isExecutiveView && msg.role === "assistant" && (
                        <span className="rounded-full border border-violet-500/40 bg-violet-950/50 px-2 py-0.5 text-[10px] text-violet-200">
                          高管决策视图（已收起底层工具细节）
                        </span>
                      )}
                      {msg.citations.some(
                        (c) =>
                          c.staleWarning ||
                          (c.preBoostScore !== undefined && c.preBoostScore < 0.6),
                      ) && (
                        <span
                          data-testid={`message-stale-citation-badge-${msg.id}`}
                          className="rounded border border-amber-500/50 bg-amber-950/60 px-1.5 py-0.5 text-[10px] font-medium text-amber-200"
                        >
                          ⚠ 存在陈旧或低置信引用 · 待人工复核
                        </span>
                      )}
                      {msg.degradedBadges.map((b) => (
                        <span
                          key={b}
                          className="rounded bg-amber-950 px-1.5 py-0.5 text-[10px] text-amber-300"
                        >
                          {b}
                        </span>
                      ))}
                    </div>
                    <div className="flex items-center gap-1.5">
                      {activeSessionId && !msg.id.startsWith("local_") && (
                        <button
                          type="button"
                          title="从此条消息锚点无损 Fork 新分支"
                          data-testid={`message-fork-btn-${msg.id}`}
                          onClick={() => void handleForkSession(activeSessionId, msg.id)}
                          className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-950 px-1.5 py-0.5 text-[10px] text-slate-300 hover:border-sky-500/50 hover:text-sky-200"
                        >
                          <GitFork className="h-3 w-3" aria-hidden="true" />
                          <span>从此条 Fork</span>
                        </button>
                      )}
                      {msg.role === "assistant" && msg.finishReason === "user-stop" && (
                        <button
                          type="button"
                          title="从断点继续生成"
                          onClick={() => void handleStartRun("请从上次中断处继续输出剩余内容")}
                          className="inline-flex items-center gap-1 rounded border border-amber-500/50 bg-amber-950/40 px-2 py-0.5 text-[10px] text-amber-200 hover:bg-amber-900/50"
                        >
                          <Play className="h-3 w-3" aria-hidden="true" />
                          <span>继续生成</span>
                        </button>
                      )}
                      {msg.role === "assistant" && (
                        <>
                          <button
                            type="button"
                            title="将此回复送入右侧 Canvas 双栏画布"
                            onClick={() => void handlePromoteMessageToCanvas(msg)}
                            className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-950 px-2 py-0.5 text-[10px] text-sky-300 hover:border-sky-500/50 hover:bg-slate-800"
                          >
                            <Columns2 className="h-3 w-3" aria-hidden="true" />
                            <span>送入画布</span>
                          </button>
                          <button
                            type="button"
                            aria-label="点赞反馈"
                            onClick={() => void sendFeedback(msg, "up")}
                            className={`rounded p-1 hover:bg-slate-800 ${
                              feedbackSent[msg.id] === "up" ? "text-emerald-400" : "text-slate-500"
                            }`}
                          >
                            <ThumbsUp className="h-3.5 w-3.5" aria-hidden="true" />
                          </button>
                          <button
                            type="button"
                            aria-label="点踩反馈"
                            onClick={() => void sendFeedback(msg, "down")}
                            className={`rounded p-1 hover:bg-slate-800 ${
                              feedbackSent[msg.id] === "down" ? "text-rose-400" : "text-slate-500"
                            }`}
                          >
                            <ThumbsDown className="h-3.5 w-3.5" aria-hidden="true" />
                          </button>
                        </>
                      )}
                    </div>
                  </div>

                  {msg.reasoningOnlyEmptyAnswer && (
                    <div className="mb-2 rounded-lg border border-amber-500/50 bg-amber-950/40 px-3 py-2 text-xs text-amber-200">
                      诊断提示：模型仅输出了思考链而未产出最终答案（Reasoning-Only 拦截告警）。
                    </div>
                  )}

                  {msg.parts.map((part, pIdx) => {
                    switch (part.type) {
                      case "thinking":
                        return isExecutiveView ? null : (
                          <ThinkingBlockCard key={pIdx} thinking={part.thinking} />
                        );
                      case "tool":
                        return (
                          <ToolCallCard
                            key={pIdx}
                            tool={part.tool}
                            sessionId={activeSessionId}
                            runId={msg.runId}
                            theme={theme}
                            csrfToken={csrfToken}
                            defaultExpanded={!isExecutiveView && Boolean(part.tool.mcpApp)}
                            onInspectSpill={(u) => void handleInspectSpill(u)}
                            onMcpAppTicketCreated={() => void refreshMetadata()}
                            onMcpAppContextUpdate={(u) => void handleMcpAppContextUpdate(u)}
                          />
                        );
                      case "subagent":
                        return <SubagentStatusRow key={pIdx} subagent={part.subagent} />;
                      case "plan":
                        return <PlanProgressStepper key={pIdx} steps={part.steps} />;
                      case "mcp-progress":
                        return (
                          <McpProgressBar
                            key={part.progress.progressId}
                            progress={part.progress}
                            onMoveToBackground={(t, eta) => void handleMoveToBackground(t, eta)}
                          />
                        );
                      case "mcp-elicit":
                        return (
                          <McpElicitCard
                            key={part.elicit.elicitId}
                            elicit={part.elicit}
                            runId={msg.runId}
                            csrfToken={csrfToken}
                          />
                        );
                      case "approval":
                        return (
                          <ApprovalCard
                            key={part.ticket.ticketId}
                            ticket={part.ticket}
                            csrfToken={csrfToken}
                            currentUserId={principal?.userId}
                            shedded={
                              killSwitchLevel === "global_kill" ||
                              sheddedTools.includes(part.ticket.toolName)
                            }
                            autoFocusOnMount={part.ticket.status === "PENDING"}
                            onResolved={() => void refreshMetadata()}
                          />
                        );
                      case "a2ui":
                        return (
                          <A2UISurfaceRenderer
                            key={pIdx}
                            payload={part.payload}
                            csrfToken={csrfToken}
                            onAsyncTaskCancelled={() => void refreshMetadata()}
                          />
                        );
                      case "artifact-ref":
                        return (
                          <button
                            key={pIdx}
                            type="button"
                            onClick={() => {
                              setActiveArtifactId(part.artifactId);
                              setRightPaneMode("canvas");
                            }}
                            className="my-1.5 inline-flex items-center gap-1.5 rounded-lg border border-sky-500/40 bg-sky-950/40 px-2.5 py-1.5 text-xs font-medium text-sky-200 hover:bg-sky-900/60"
                          >
                            <Columns2 className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
                            <span>
                              打开画布产物：{part.title} (v{part.version} · {part.kind})
                            </span>
                          </button>
                        );
                      case "text":
                        if (part.phase === "commentary") {
                          return (
                            <details
                              key={pIdx}
                              className="my-1.5 rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-1.5 text-xs text-slate-400"
                            >
                              <summary className="cursor-pointer select-none font-medium text-slate-300">
                                过程解说 (commentary)
                              </summary>
                              <div className="mt-1.5">
                                <SafeMarkdown markdown={part.text} />
                              </div>
                            </details>
                          );
                        }
                        return (
                          <SafeMarkdown
                            key={pIdx}
                            markdown={part.text}
                            onSelectCitation={(h) => {
                              setSelectedHandle(h);
                              setSpillPreview(null);
                              setRightPaneMode("provenance");
                            }}
                            onSelectWikilink={(slug) => {
                              router.push(slug ? `/wiki?slug=${encodeURIComponent(slug)}` : "/wiki");
                            }}
                          />
                        );
                      case "notice":
                        return (
                          <div
                            key={pIdx}
                            className={`my-2 rounded-lg border px-3 py-2 text-xs ${
                              part.severity === "error"
                                ? "border-rose-500/50 bg-rose-950/40 text-rose-200"
                                : "border-amber-500/40 bg-amber-950/30 text-amber-200"
                            }`}
                          >
                            <strong>[{part.code}]</strong> {part.message}
                          </div>
                        );
                      case "echo-brief":
                        return (
                          <EchoBriefCard
                            key={part.briefId}
                            runId={msg.runId ?? activeSessionId ?? "run_local"}
                            briefId={part.briefId}
                            verbatimQuotes={part.verbatimQuotes}
                            modelInferences={part.modelInferences}
                            proposedGoal={part.proposedGoal}
                            constraints={part.constraints}
                            openQuestions={part.openQuestions}
                            revisionsDetected={part.revisionsDetected}
                            confirmed={part.confirmed}
                            csrfToken={csrfToken}
                            onResolved={() => void refreshMetadata()}
                          />
                        );
                    }
                  })}
                </article>
              ))}
              <div ref={scrollEndRef} />
            </div>

            {/* Mid-Flight Hard Abort, Move-to-Background & Interactive Steer Control Strip */}
            {liveRun && (
              <div className="flex flex-wrap items-center gap-2 border-t border-sky-500/30 bg-sky-950/30 px-4 py-2 text-xs">
                <button
                  type="button"
                  onClick={() => void handleHardAbort()}
                  className="inline-flex items-center gap-1 rounded-lg bg-rose-600 px-3 py-1.5 font-semibold text-white hover:bg-rose-500"
                >
                  <Square className="h-3 w-3 fill-current" aria-hidden="true" />
                  <span>硬中断 (保留已输出)</span>
                </button>
                <button
                  type="button"
                  data-testid="move-to-background-btn"
                  onClick={() => void handleMoveToBackground()}
                  className="inline-flex items-center gap-1 rounded-lg border border-amber-400/50 bg-amber-950/40 px-2.5 py-1.5 font-medium text-amber-200 hover:bg-amber-900/50"
                >
                  <Inbox className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>转后台继续</span>
                </button>
                <button
                  type="button"
                  data-testid="toggle-takeover-panel-btn"
                  onClick={() =>
                    setTakeoverPanelUrl((prev) =>
                      prev === null ? "https://portal.internal/login" : null,
                    )
                  }
                  className="inline-flex items-center gap-1 rounded-lg border border-emerald-400/50 bg-emerald-950/40 px-2.5 py-1.5 font-medium text-emerald-200 hover:bg-emerald-900/50"
                >
                  <Hand className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{takeoverPanelUrl === null ? "接管浏览器" : "收起接管"}</span>
                </button>
                <input
                  type="text"
                  value={steerInput}
                  onChange={(e) => setSteerInput(e.target.value)}
                  placeholder="运行中插话转向 (Mid-Flight Steer)…"
                  className="min-w-[200px] flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1 text-xs text-white"
                />
                <button
                  type="button"
                  onClick={() => void handleSteer()}
                  className="rounded-lg border border-sky-400/50 bg-sky-900/60 px-3 py-1 font-medium text-sky-100 hover:bg-sky-800"
                >
                  发送转向
                </button>
              </div>
            )}

            {/* Chat Composer (with Canvas Selection Anchor & <1s Inline Ghost Input) */}
            <div className="border-t border-slate-800 bg-slate-950 px-4 py-3">
              {mcpContextBanner && (
                <div
                  data-testid="mcp-app-context-sync-banner"
                  className="mb-2 flex items-center justify-between gap-2 rounded-lg border border-sky-500/40 bg-sky-950/30 px-3 py-1.5 text-xs text-sky-200"
                >
                  <span className="truncate">
                    已同步 MCP App 画布上下文：{mcpContextBanner}
                  </span>
                  <button
                    type="button"
                    aria-label="移除画布上下文"
                    onClick={() => setMcpContextBanner(null)}
                    className="rounded p-0.5 text-sky-300 hover:bg-sky-900/50"
                  >
                    <X className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                </div>
              )}
              {selectionAnchor && (
                <div
                  data-testid="active-selection-anchor-banner"
                  className="mb-2 flex items-center justify-between gap-2 rounded-lg border border-amber-500/40 bg-amber-950/30 px-3 py-1.5 text-xs text-amber-200"
                >
                  <span>
                    已绑定局部改写锚点：<code>{selectionAnchor.artifactId}@v{selectionAnchor.version}</code>{" "}
                    (L{selectionAnchor.lineStart}–L{selectionAnchor.lineEnd})
                  </span>
                  <button
                    type="button"
                    aria-label="移除局部改写锚点"
                    onClick={() => setSelectionAnchor(null)}
                    className="rounded p-0.5 text-amber-300 hover:bg-amber-900/50"
                  >
                    <X className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                </div>
              )}
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  void handleStartRun(input);
                }}
                className="flex items-start gap-2"
              >
                <InlineGhostInput
                  value={input}
                  onChange={setInput}
                  csrfToken={csrfToken}
                  enabled={inlineEnabled}
                  mode={outputHint === "sql" ? "sql" : "command"}
                  disabled={isReadOnlyDegraded || (Boolean(liveRun) && doubleTexting === "reject")}
                  placeholder={
                    isReadOnlyDegraded
                      ? "当前为只读降级模式（历史与溯源可继续查看，新推理入口已置灰）…"
                      : selectionAnchor
                        ? `针对 L${selectionAnchor.lineStart}-L${selectionAnchor.lineEnd} 输入局部改写指令…`
                        : "输入问题或指令（开启行内补全后可按 Tab 采纳 / Esc 放弃）…"
                  }
                />
                <button
                  type="submit"
                  data-testid="chat-send-btn"
                  disabled={
                    isReadOnlyDegraded ||
                    !input.trim() ||
                    (Boolean(liveRun) && doubleTexting === "reject")
                  }
                  className="inline-flex items-center gap-1.5 rounded-xl bg-sky-600 px-4 py-2.5 text-sm font-semibold text-white hover:bg-sky-500 disabled:cursor-not-allowed disabled:opacity-40"
                >
                  <Send className="h-4 w-4" aria-hidden="true" />
                  <span>
                    {isReadOnlyDegraded
                      ? "只读降级"
                      : liveRun && doubleTexting === "enqueue"
                        ? "排队发送"
                        : "发送"}
                  </span>
                </button>
              </form>
            </div>
          </main>

          {/* Right Column: Dual-Column Canvas Workbench OR Provenance Governance Drawer */}
          {rightPaneMode === "canvas" && (
            <aside
              aria-label="Canvas 双栏产物画布"
              className={`flex h-full w-full flex-col border-l border-slate-800 bg-slate-950/95 lg:shrink-0 ${
                wideCanvas ? "lg:w-[560px]" : "lg:w-[440px]"
              }`}
            >
              <div className="flex items-center justify-between border-b border-slate-800 px-3 py-2 text-xs">
                <span className="font-semibold text-sky-200">双栏画布 · Canvas / Artifacts</span>
                <div className="flex items-center gap-1">
                  <button
                    type="button"
                    title={wideCanvas ? "切换标准栏宽" : "切换宽屏画布"}
                    onClick={() => setWideCanvas((v) => !v)}
                    className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
                  >
                    {wideCanvas ? (
                      <Minimize2 className="h-3.5 w-3.5" aria-hidden="true" />
                    ) : (
                      <Maximize2 className="h-3.5 w-3.5" aria-hidden="true" />
                    )}
                  </button>
                  <button
                    type="button"
                    aria-label="关闭画布"
                    onClick={() => setRightPaneMode("closed")}
                    className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
                  >
                    <X className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                </div>
              </div>
              <div className="flex-1 overflow-y-auto p-3">
                <ArtifactCanvasPane
                  sessionId={activeSessionId || "sess_canvas"}
                  csrfToken={csrfToken}
                  artifacts={artifacts}
                  activeArtifactId={activeArtifactId}
                  conflicts={conflicts}
                  onSelectArtifact={setActiveArtifactId}
                  onArtifactsChanged={(updated) => {
                    if (updated) {
                      setArtifacts((prev) => {
                        const idx = prev.findIndex((a) => a.artifactId === updated.artifactId);
                        if (idx === -1) return [updated, ...prev];
                        const copy = [...prev];
                        copy[idx] = updated;
                        return copy;
                      });
                    }
                    void refreshMetadata();
                  }}
                  onRequestTargetedChatRewrite={(anchor) => {
                    setSelectionAnchor(anchor);
                    setInput((prev) =>
                      prev.trim()
                        ? prev
                        : `请仅改写第 ${anchor.lineStart}–${anchor.lineEnd} 行：`,
                    );
                  }}
                  onApprovalCreated={() => void refreshMetadata()}
                  writeDisabled={isReadOnlyDegraded}
                />
              </div>
            </aside>
          )}

          {rightPaneMode === "provenance" && (
            <CitationDrawer
              open={true}
              onClose={() => setRightPaneMode("closed")}
              citations={latestCitations}
              selectedHandle={selectedHandle}
              onSelectHandle={(h) => setSelectedHandle(h)}
              conflicts={conflicts}
              memories={memories}
              spills={spills}
              spillPreview={spillPreview}
              csrfToken={csrfToken}
              onRefreshProvenance={() => void refreshMetadata()}
            />
          )}

          {rightPaneMode === "components" && (
            <ComponentsAcpDrawer
              open={true}
              onClose={() => setRightPaneMode("closed")}
            />
          )}
        </div>
      )}
    </div>
  );
}
