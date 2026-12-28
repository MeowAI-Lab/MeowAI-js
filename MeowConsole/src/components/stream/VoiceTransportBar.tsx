"use client";

/**
 * Realtime Voice Transport Control Bar
 * (Stage 1 WebRTC Sideband + Browser AEC + H.264/AAC MSE Avatar Degradation + WS->SSE Downgrade).
 */

import React, { useEffect, useRef, useState } from "react";
import { MicOff, PhoneCall, PhoneOff, Radio, Video, VideoOff, Wifi } from "lucide-react";
import { RealtimeAudioPlayer } from "@/client/transport/audio-player";
import { ResilientBidirectionalTransport } from "@/client/transport/gapless-sse";
import {
  AvatarMseDegradationController,
  type AvatarMseState,
  hangupVoiceWebRtc,
  isBrowserWebRtcSupported,
  negotiateVoiceWebRtcOffer,
  type WebRtcNegotiationResult,
} from "@/client/transport/webrtc-voice";
import { decideTransportProtocol } from "@/shared/transport-policy";

interface VoiceTransportBarProps {
  readonly sessionId: string;
  readonly activeRunId?: string;
  readonly csrfToken: string;
  readonly wsFallbackUrl?: string;
  readonly onBargeIn?: (info: { readonly playedMs: number; readonly revision: number }) => void;
}

export function VoiceTransportBar({
  sessionId,
  activeRunId,
  csrfToken,
  wsFallbackUrl,
  onBargeIn,
}: VoiceTransportBarProps) {
  const [state, setState] = useState<
    "idle" | "connecting" | "webrtc_live" | "ws_fallback" | "sse_fallback"
  >("idle");
  const [detail, setDetail] = useState<string>("");
  const [aecEnabled, setAecEnabled] = useState<boolean>(false);
  const [bargeInRevision, setBargeInRevision] = useState<number>(0);
  const [avatarCtrl] = useState<AvatarMseDegradationController>(
    () => new AvatarMseDegradationController(),
  );
  const [audioPlayer] = useState<RealtimeAudioPlayer>(() => new RealtimeAudioPlayer());
  const [avatarState, setAvatarState] = useState<AvatarMseState>(() => avatarCtrl.getState());
  const activeRtcRef = useRef<WebRtcNegotiationResult | null>(null);
  const wsTransportRef = useRef<ResilientBidirectionalTransport | null>(null);
  const playbackAudioRef = useRef<HTMLAudioElement | null>(null);
  const sessionIdRef = useRef<string>(sessionId);
  const csrfTokenRef = useRef<string>(csrfToken);

  useEffect(() => {
    sessionIdRef.current = sessionId;
    csrfTokenRef.current = csrfToken;
  }, [sessionId, csrfToken]);

  // Unmount-only teardown: never drop live WebRTC calls on csrfToken refresh or sessionId prop updates!
  useEffect(() => {
    return () => {
      wsTransportRef.current?.close();
      wsTransportRef.current = null;
      const live = activeRtcRef.current;
      if (live) {
        activeRtcRef.current = null;
        void hangupVoiceWebRtc({
          sessionId: sessionIdRef.current || "vs_workspace",
          csrfToken: csrfTokenRef.current,
          callId: live.callId,
          peerConnection: live.peerConnection,
          dataChannel: live.dataChannel,
          mediaStream: live.mediaStream,
        });
      }
    };
  }, []);

  const decision = decideTransportProtocol({
    backend: "meowvoice",
    isRealtimeVoiceOrVideo: true,
    browserSupportsWebRtc: isBrowserWebRtcSupported(),
  });

  async function handleConnectWebRtc() {
    setState("connecting");
    setDetail("正在经零密钥 BFF 协商 WebRTC SDP Offer/Answer（启用浏览器 AEC/降噪）…");
    const effectiveSessionId = sessionId || `vs_${Date.now()}`;
    const res = await negotiateVoiceWebRtcOffer({
      sessionId: effectiveSessionId,
      csrfToken,
    });
    if (res.ok) {
      activeRtcRef.current = res;
      setAecEnabled(Boolean(res.aecEnabled));
      const dc = res.dataChannel;
      if (dc && dc.readyState === "open") {
        try {
          dc.send(JSON.stringify({ type: "client.aec_status", enabled: Boolean(res.aecEnabled) }));
        } catch {
          // Ignore closed DataChannel
        }
      }
      setState("webrtc_live");
      setDetail(
        `WebRTC 通话已就绪 (call=${res.callId ?? "live"}, channel=${res.dataChannelLabel ?? "ctrl"}, sideband=${String(res.sidebandIsolated)}, aec=${String(Boolean(res.aecEnabled))})`,
      );
      return;
    }

    if (res.fallbackToWsSse && wsFallbackUrl) {
      const wsTransport = new ResilientBidirectionalTransport(
        wsFallbackUrl,
        () => {
          setState("sse_fallback");
          setDetail(`WebRTC/WS 均不可用，已自动无损降级至音频剥离 AG-UI SSE 控制流（${res.error ?? "网关离线"}）。`);
        },
        () => {
          // Control messages are merged into main stream bus
        },
      );
      wsTransportRef.current = wsTransport;
      wsTransport.connect();
      setState(wsTransport.mode === "sse_fallback" ? "sse_fallback" : "ws_fallback");
      setDetail(
        wsTransport.mode === "sse_fallback"
          ? `已自动降级至音频剥离 AG-UI SSE 控制流（${res.error ?? "网关离线"}）。`
          : "WebRTC 不可用，已切入 WS（含离线 HeldMessage 缓冲与 SSE 兜底）。",
      );
      return;
    }

    setState("sse_fallback");
    setDetail(`已自动降级至音频剥离 AG-UI SSE 控制流（${res.error ?? "网关离线"}）。`);
  }

  async function handleHangup() {
    const live = activeRtcRef.current;
    activeRtcRef.current = null;
    audioPlayer.flushImmediate();
    wsTransportRef.current?.close();
    wsTransportRef.current = null;
    setAecEnabled(false);
    setState("idle");
    setDetail("WebRTC 通话已挂断，已释放麦克风轨并保留文本控制流。");
    await hangupVoiceWebRtc({
      sessionId: sessionId || "vs_workspace",
      csrfToken,
      callId: live?.callId,
      peerConnection: live?.peerConnection,
      dataChannel: live?.dataChannel,
      mediaStream: live?.mediaStream,
    });
  }

  function handleAvatarDegradeToggle() {
    const next =
      avatarState.mode === "avatar_h264_mse"
        ? avatarCtrl.reportDecodeError("manual_or_mse_audio_only_fallback")
        : avatarCtrl.reinitializeMse();
    setAvatarState(next);
    const dc = activeRtcRef.current?.dataChannel;
    if (dc && dc.readyState === "open") {
      try {
        dc.send(
          JSON.stringify({
            type:
              next.mode === "audio_only_fallback"
                ? "client.avatar_degraded"
                : "client.avatar_recovered",
            reason: next.reason,
          }),
        );
      } catch {
        // Ignore closed DataChannel
      }
    }
  }

  async function handleVoiceBargeIn() {
    // 4-action client Barge-in: (1) mute & clear audio playback buffer, (2) capture playedMs,
    // (3) bump local monotonic revision, (4) dispatch barge_in signal via DataChannel + BFF steer.
    const audioEl = playbackAudioRef.current;
    let playedMs = 0;
    if (audioEl) {
      playedMs = Math.max(0, Math.round((audioEl.currentTime || 0) * 1000));
      try {
        audioEl.pause();
        audioEl.currentTime = 0;
      } catch {
        // Ignore jsdom / unattached media errors
      }
    }
    const nextRev = bargeInRevision + 1;
    setBargeInRevision(nextRev);
    onBargeIn?.({ playedMs, revision: nextRev });

    const dc = activeRtcRef.current?.dataChannel;
    if (dc && dc.readyState === "open") {
      try {
        dc.send(
          JSON.stringify({
            type: "client.barge_in_hint",
            played_ms: playedMs,
            revision: nextRev,
          }),
        );
      } catch {
        // Ignore closed DataChannel
      }
    }

    if (activeRunId && csrfToken) {
      await fetch(`/api/runs/${encodeURIComponent(activeRunId)}/steer`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-csrf-token": csrfToken,
        },
        body: JSON.stringify({
          instruction: `[barge_in played_ms=${playedMs} rev=${nextRev}] 用户语音插话打断`,
        }),
      }).catch(() => undefined);
    }
    setDetail(
      `已执行语音四动作打断 (Barge-in rev=${nextRev}, played_ms=${playedMs}ms)：本地播放缓冲已清空并上报截断游标。`,
    );
  }

  return (
    <div
      data-testid="voice-transport-bar"
      className="flex flex-wrap items-center justify-between gap-2 border-b border-cyan-500/30 bg-cyan-950/25 px-4 py-1.5 text-[11px]"
    >
      <audio ref={playbackAudioRef} className="hidden" aria-hidden="true" />
      <div className="flex flex-wrap items-center gap-2">
        <span className="inline-flex items-center gap-1 rounded-full border border-cyan-500/40 bg-cyan-950/60 px-2 py-0.5 font-semibold text-cyan-200">
          <Radio className="h-3 w-3 text-cyan-400" aria-hidden="true" />
          <span>语音传输策略：{decision.label}</span>
        </span>
        <span
          data-testid="voice-avatar-mode"
          className="inline-flex items-center gap-1 rounded-full border border-slate-600/60 bg-slate-900/70 px-2 py-0.5 text-slate-200"
        >
          {avatarState.mode === "avatar_h264_mse" ? (
            <Video className="h-3 w-3 text-emerald-400" aria-hidden="true" />
          ) : (
            <VideoOff className="h-3 w-3 text-amber-400" aria-hidden="true" />
          )}
          <span>
            {avatarState.mode === "avatar_h264_mse" ? "数字人 H.264/MSE" : "纯语音平滑降级"}
            {aecEnabled ? " · AEC" : ""}
          </span>
        </span>
        {detail ? (
          <span data-testid="voice-transport-detail" className="text-slate-300">
            {detail}
          </span>
        ) : (
          <span className="text-slate-400">{decision.reason}</span>
        )}
      </div>

      <div className="flex items-center gap-1.5">
        <button
          type="button"
          data-testid="voice-barge-in-btn"
          onClick={() => void handleVoiceBargeIn()}
          className="inline-flex items-center gap-1 rounded-lg border border-amber-500/50 bg-amber-950/50 px-2 py-1 font-medium text-amber-200 hover:bg-amber-900/60"
        >
          <MicOff className="h-3 w-3" aria-hidden="true" />
          <span>语音打断 (Barge-in)</span>
        </button>
        <button
          type="button"
          data-testid="voice-avatar-fallback-toggle"
          onClick={handleAvatarDegradeToggle}
          className="inline-flex items-center gap-1 rounded-lg border border-slate-600/60 bg-slate-900/70 px-2 py-1 text-slate-200 hover:bg-slate-800"
        >
          {avatarState.mode === "avatar_h264_mse" ? "切纯语音" : "恢复数字人"}
        </button>
        {state === "webrtc_live" || state === "ws_fallback" ? (
          <button
            type="button"
            data-testid="voice-webrtc-hangup"
            onClick={() => void handleHangup()}
            className="inline-flex items-center gap-1 rounded-lg bg-rose-600 px-2.5 py-1 font-semibold text-white hover:bg-rose-500"
          >
            <PhoneOff className="h-3 w-3" aria-hidden="true" />
            <span>挂断 WebRTC</span>
          </button>
        ) : (
          <button
            type="button"
            disabled={state === "connecting"}
            data-testid="voice-webrtc-connect"
            onClick={() => void handleConnectWebRtc()}
            className="inline-flex items-center gap-1 rounded-lg border border-cyan-400/50 bg-cyan-900/60 px-2.5 py-1 font-medium text-cyan-100 hover:bg-cyan-800 disabled:opacity-50"
          >
            {state === "sse_fallback" ? (
              <Wifi className="h-3 w-3" aria-hidden="true" />
            ) : (
              <PhoneCall className="h-3 w-3" aria-hidden="true" />
            )}
            <span>{state === "connecting" ? "协商中…" : "建立 WebRTC 实时语音"}</span>
          </button>
        )}
      </div>
    </div>
  );
}
