/**
 * Stage 1 Transport Protocol Selection Policy (Ch18 §18.2 + Ch13 WebRTC/WS).
 *
 * Enforces the transport selection rule:
 * - 90% Web text/cards/HITL approvals -> HTTP SSE + REST POST
 * - Multi-backend / external standard -> AG-UI 1.0 over SSE
 * - Browser full-duplex voice/video -> WebRTC (UDP/SRTP + built-in AEC)
 * - Gateway/SIP or WebRTC-unavailable realtime -> WebSocket with automatic downgrade to SSE
 */

import { z } from "zod";
import type { BackendKind } from "./protocol";

export const TransportProtocolSchema = z.enum([
  "http_sse_rest",
  "ag_ui_sse",
  "webrtc_sideband",
  "ws_with_sse_fallback",
]);
export type TransportProtocol = z.infer<typeof TransportProtocolSchema>;

export interface TransportSelectionSignals {
  readonly backend: BackendKind;
  readonly isRealtimeVoiceOrVideo?: boolean;
  readonly isMillisecondCollaboration?: boolean;
  readonly browserSupportsWebRtc?: boolean;
}

export interface TransportProtocolDecision {
  readonly protocol: TransportProtocol;
  readonly label: string;
  readonly reason: string;
}

export function decideTransportProtocol(
  signals: TransportSelectionSignals,
): TransportProtocolDecision {
  if (signals.backend === "meowvoice" || signals.isRealtimeVoiceOrVideo) {
    if (signals.browserSupportsWebRtc !== false) {
      return {
        protocol: "webrtc_sideband",
        label: "WebRTC + AG-UI SSE",
        reason: "全双工实时语音首选 WebRTC（UDP/SRTP 抗队头阻塞 + 内置 AEC），控制面走音频剥离 AG-UI SSE。",
      };
    }
    return {
      protocol: "ws_with_sse_fallback",
      label: "WS → SSE 自动降级",
      reason: "浏览器不支持 WebRTC 时启用双向 WebSocket 并在失败时自动无损降级为 SSE。",
    };
  }

  if (signals.isMillisecondCollaboration) {
    return {
      protocol: "ws_with_sse_fallback",
      label: "WebSocket (降级 SSE)",
      reason: "毫秒级双向协同编辑采用 WebSocket，并内置离线 HeldMessage 队列与 SSE 自动降级。",
    };
  }

  if (signals.backend === "agui_external" || signals.backend === "meowhub") {
    return {
      protocol: "ag_ui_sse",
      label: "AG-UI 1.0 (SSE)",
      reason: "跨异构后端/多 Harness 托管采用 AG-UI 1.0 标准事件流解耦前后端协议。",
    };
  }

  return {
    protocol: "http_sse_rest",
    label: "HTTP SSE + REST POST",
    reason: "90% 文本/卡片/HITL 审批场景首选 HTTP SSE + REST POST，原生复用鉴权、代理穿透与 Last-Event-ID 续传。",
  };
}
