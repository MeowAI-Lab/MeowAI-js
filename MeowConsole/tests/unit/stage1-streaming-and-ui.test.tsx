// @vitest-environment jsdom
import React from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  applyCanonicalStreamEvent,
  createInitialRunState,
} from "@/client/store/stream-reducer";
import {
  clearActiveRunCursor,
  consumeGaplessSseStream,
  persistActiveRunCursor,
  readActiveRunCursor,
} from "@/client/transport/gapless-sse";
import {
  McpElicitCard,
  McpProgressBar,
  PlanProgressStepper,
} from "@/components/stream/PlanAndProgressCards";
import { ToolCallCard } from "@/components/stream/ThinkingAndToolCards";
import {
  AvatarMseDegradationController,
  BROWSER_AEC_AUDIO_CONSTRAINTS,
  hangupVoiceWebRtc,
  negotiateVoiceWebRtcOffer,
} from "@/client/transport/webrtc-voice";
import { VoiceTransportBar } from "@/components/stream/VoiceTransportBar";
import {
  parsePartialXmlObject,
  parseStrictExecutableXmlPayload,
} from "@/shared/partial-xml";
import { decideTransportProtocol } from "@/shared/transport-policy";

describe("Stage 1: Transport Policy, Partial XML, Client Resume Cursor & Plan/MCP/Voice UI", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    clearActiveRunCursor();
  });

  it("enforces Stage-1 transport protocol selection rules across SSE, AG-UI, WebRTC & WS->SSE fallback", () => {
    expect(decideTransportProtocol({ backend: "meowrag" }).protocol).toBe("http_sse_rest");
    expect(decideTransportProtocol({ backend: "agui_external" }).protocol).toBe("ag_ui_sse");
    expect(
      decideTransportProtocol({
        backend: "meowvoice",
        isRealtimeVoiceOrVideo: true,
        browserSupportsWebRtc: true,
      }).protocol,
    ).toBe("webrtc_sideband");
    expect(
      decideTransportProtocol({
        backend: "meowvoice",
        isRealtimeVoiceOrVideo: true,
        browserSupportsWebRtc: false,
      }).protocol,
    ).toBe("ws_with_sse_fallback");
    expect(
      decideTransportProtocol({
        backend: "meowflow",
        isMillisecondCollaboration: true,
      }).protocol,
    ).toBe("ws_with_sse_fallback");
  });

  it("parses code/quote-heavy streaming XML for read-only preview and fails closed on truncated executable XML", () => {
    const partialXml =
      '<card><title>SQL Fix</title><code>const msg = "hello \\"world\\"";\nSELECT "a" FROM orders</code><notes>streaming...';
    const preview = parsePartialXmlObject(partialXml);
    expect(preview.complete).toBe(false);
    expect(preview.unclosedTags).toContain("notes");
    expect(preview.fields?.title).toBe("SQL Fix");
    expect(preview.fields?.code).toContain('SELECT "a" FROM orders');

    // Executable strict validator MUST reject incomplete/unclosed or length-truncated XML!
    expect(parseStrictExecutableXmlPayload(partialXml).ok).toBe(false);
    const closedXml = '<card><sql>SELECT "id" FROM orders LIMIT 10;</sql><reason>audit</reason></card>';
    expect(parseStrictExecutableXmlPayload(closedXml, "length")).toEqual({
      ok: false,
      errorCode: "XML_PAYLOAD_TRUNCATED_BY_LENGTH",
    });
    const strictOk = parseStrictExecutableXmlPayload(closedXml, "stop");
    expect(strictOk.ok).toBe(true);
    if (strictOk.ok) {
      expect(strictOk.fields.sql).toBe('SELECT "id" FROM orders LIMIT 10;');
      expect(strictOk.fields.reason).toBe("audit");
    }
  });

  it("persists F5 reload active-run cursor & parses SSE id: lines with onCursorAdvance callback", async () => {
    persistActiveRunCursor({
      runId: "run_reload_1",
      sessionId: "sess_reload_1",
      backend: "meowflow",
      streamUrl: "/api/stream/runs/run_reload_1",
      lastEventId: 7,
      updatedAt: Date.now(),
    });
    expect(readActiveRunCursor()?.lastEventId).toBe(7);

    const enc = new TextEncoder();
    const frame = {
      seq: 8,
      epoch: 1,
      revision: 0,
      ts: Date.now(),
      runId: "run_reload_1",
      sessionId: "sess_reload_1",
      backend: "meowflow",
      textBytes: 0,
      type: "run_completed",
      payload: { finishReason: "stop" },
    };
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(enc.encode(`: ping\n\nid: 9\nevent: run_completed\ndata: ${JSON.stringify(frame)}\n\n`));
            controller.close();
          },
        }),
        { status: 200, headers: { "Content-Type": "text/event-stream" } },
      ),
    );

    const cursors: number[] = [];
    const ctrl = new AbortController();
    const res = await consumeGaplessSseStream({
      url: "/api/stream/runs/run_reload_1",
      signal: ctrl.signal,
      initialLastEventId: 7,
      onCursorAdvance: (c) => cursors.push(c),
      onEvent: () => {},
    });
    expect(res.lastEventId).toBe(9);
    expect(cursors).toEqual([9]);

    clearActiveRunCursor();
    expect(readActiveRunCursor()).toBeNull();
  });

  it("reduces plan_updated, commentary phase, mcp_progress & mcp_elicit into typed UIMessage parts", () => {
    let st = createInitialRunState({ runId: "r_s1", sessionId: "s_s1", backend: "meowflow" });
    st = applyCanonicalStreamEvent(st, {
      seq: 1,
      epoch: 1,
      revision: 0,
      ts: 1000,
      runId: "r_s1",
      sessionId: "s_s1",
      backend: "meowflow",
      textBytes: 0,
      type: "plan_updated",
      payload: {
        steps: [
          { stepId: "s1", label: "拉取库存快照", status: "completed" },
          { stepId: "s2", label: "核对异常偏差", status: "running" },
        ],
      },
    });
    st = applyCanonicalStreamEvent(st, {
      seq: 2,
      epoch: 1,
      revision: 0,
      ts: 1001,
      runId: "r_s1",
      sessionId: "s_s1",
      backend: "meowflow",
      textBytes: 0,
      type: "text_delta",
      payload: { delta: "先检查最近 7 天明细…", phase: "commentary" },
    });
    st = applyCanonicalStreamEvent(st, {
      seq: 3,
      epoch: 1,
      revision: 0,
      ts: 1002,
      runId: "r_s1",
      sessionId: "s_s1",
      backend: "meowflow",
      textBytes: 0,
      type: "text_delta",
      payload: { delta: "最终结论：无偏差。", phase: "final" },
    });
    st = applyCanonicalStreamEvent(st, {
      seq: 4,
      epoch: 1,
      revision: 0,
      ts: 1003,
      runId: "r_s1",
      sessionId: "s_s1",
      backend: "meowflow",
      textBytes: 0,
      type: "mcp_progress",
      payload: {
        progressId: "p_excel",
        toolName: "export_report",
        progress: 45,
        total: 100,
        etaSeconds: 75,
        message: "正在写入公式图表",
      },
    });
    st = applyCanonicalStreamEvent(st, {
      seq: 5,
      epoch: 1,
      revision: 0,
      ts: 1004,
      runId: "r_s1",
      sessionId: "s_s1",
      backend: "meowflow",
      textBytes: 0,
      type: "mcp_elicit",
      payload: {
        elicitId: "el_1",
        toolName: "export_report",
        prompt: "请选择导出的币种口径",
        fields: [{ key: "currency", label: "币种", required: true, placeholder: "CNY/USD" }],
      },
    });

    const planPart = st.message.parts.find((p) => p.type === "plan");
    expect(planPart?.type === "plan" ? planPart.steps : []).toHaveLength(2);
    const textParts = st.message.parts.filter((p) => p.type === "text");
    expect(textParts).toHaveLength(2);
    expect(textParts[0]?.type === "text" ? textParts[0].phase : "").toBe("commentary");
    expect(textParts[1]?.type === "text" ? textParts[1].phase : "").toBe("final");
    expect(st.message.parts.some((p) => p.type === "mcp-progress")).toBe(true);
    expect(st.message.parts.some((p) => p.type === "mcp-elicit")).toBe(true);
    expect(st.turnState).toBe("awaiting_followup");
  });

  it("renders PlanProgressStepper, McpProgressBar, McpElicitCard, VoiceTransportBar & XML ToolCallCard preview", async () => {
    const onBg = vi.fn();
    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify({ ok: true, call_id: "call_w1", data_channel_label: "ctrl" }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );

    render(
      <div>
        <PlanProgressStepper
          steps={[
            { stepId: "n1", label: "查询订单", status: "completed" },
            { stepId: "n2", label: "生成报表", status: "running" },
          ]}
        />
        <McpProgressBar
          progress={{
            progressId: "p1",
            toolName: "build_pdf",
            progress: 30,
            total: 100,
            etaSeconds: 90,
            message: "渲染第 3/10 页",
            backgroundable: true,
          }}
          onMoveToBackground={onBg}
        />
        <McpElicitCard
          elicit={{
            elicitId: "e1",
            toolName: "build_pdf",
            prompt: "请输入目标时区",
            fields: [{ key: "tz", label: "时区", required: true }],
            responded: false,
          }}
          runId="run_e1"
          csrfToken="csrf_e1"
        />
        <VoiceTransportBar sessionId="vs_ui_1" csrfToken="csrf_v1" />
        <ToolCallCard
          tool={{
            toolCallId: "tc_xml_1",
            toolName: "apply_sql",
            riskTier: "L0_READ",
            state: "partial-call",
            argsRedacted: {},
            argsPartialRaw: '<args><sql>SELECT "id" FROM orders</sql><limit>50',
            truncated: false,
          }}
          sessionId="s1"
          theme="dark"
          csrfToken="csrf_1"
        />
      </div>,
    );

    expect(screen.getByTestId("plan-progress-stepper")).toHaveTextContent("1/2");
    fireEvent.click(screen.getByTestId("mcp-progress-bg-btn-p1"));
    expect(onBg).toHaveBeenCalledWith("后台继续：build_pdf", 90);

    fireEvent.change(screen.getByLabelText(/时区/), { target: { value: "Asia/Shanghai" } });
    fireEvent.click(screen.getByTestId("mcp-elicit-submit-e1"));
    await waitFor(() => {
      expect(screen.getByText("已提交补充")).toBeInTheDocument();
    });

    fireEvent.click(screen.getByTestId("voice-webrtc-connect"));
    await waitFor(() => {
      expect(screen.getByTestId("voice-transport-detail")).toHaveTextContent("call_w1");
    });

    fireEvent.click(screen.getByRole("button", { name: /apply_sql/ }));
    expect(screen.getByTestId("tool-args-structured-tc_xml_1")).toHaveTextContent('SELECT "id" FROM orders');
    expect(fetchMock).toHaveBeenCalled();
  });

  it("negotiates WebRTC with browser AEC/NS constraints, cleans up on hangup & degrades MSE avatar smoothly", async () => {
    // 1. H.264/AAC MSE avatar degradation state machine (decode error + weak network + hysteresis)
    const avatar = new AvatarMseDegradationController({
      mseSupported: true,
      maxPacketLossPct: 5.0,
      maxJitterMs: 80.0,
      recoveryHysteresisPolls: 2,
    });
    expect(avatar.getState().mode).toBe("avatar_h264_mse");
    const degraded = avatar.evaluateNetworkTelemetry({ packetLossPct: 7.5, jitterMs: 40 });
    expect(degraded.mode).toBe("audio_only_fallback");
    expect(degraded.audioTrackPreserved).toBe(true);
    expect(avatar.evaluateNetworkTelemetry({ packetLossPct: 0.5, jitterMs: 12 }).mode).toBe(
      "audio_only_fallback",
    );
    expect(avatar.evaluateNetworkTelemetry({ packetLossPct: 0.5, jitterMs: 12 }).mode).toBe(
      "avatar_h264_mse",
    );
    const decodeErr = avatar.reportDecodeError("h264_sourcebuffer_error");
    expect(decodeErr.mode).toBe("audio_only_fallback");
    expect(avatar.evaluateNetworkTelemetry({ packetLossPct: 0, jitterMs: 5 }).mode).toBe(
      "audio_only_fallback",
    );
    expect(avatar.reinitializeMse().mode).toBe("avatar_h264_mse");

    // 2. Live WebRTC AEC track acquisition & clean hangup
    const stopTrack = vi.fn();
    const closeDc = vi.fn();
    const closePc = vi.fn();
    const fakeStream = { getTracks: () => [{ stop: stopTrack }] } as unknown as MediaStream;
    const getUserMediaMock = vi.fn().mockResolvedValue(fakeStream);
    const origMediaDevices = navigator.mediaDevices;
    const origRtc = (window as unknown as { RTCPeerConnection?: unknown }).RTCPeerConnection;

    Object.defineProperty(navigator, "mediaDevices", {
      value: { getUserMedia: getUserMediaMock },
      configurable: true,
    });
    class FakePeerConnection {
      createDataChannel = vi.fn().mockReturnValue({ close: closeDc, readyState: "open", send: vi.fn() });
      addTrack = vi.fn();
      createOffer = vi.fn().mockResolvedValue({ type: "offer", sdp: "v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\n" });
      setLocalDescription = vi.fn().mockResolvedValue(undefined);
      setRemoteDescription = vi.fn().mockResolvedValue(undefined);
      close = closePc;
    }
    (window as unknown as { RTCPeerConnection: unknown }).RTCPeerConnection = FakePeerConnection;

    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            ok: true,
            call_id: "rtc_aec_1",
            sdp: "v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\n",
            data_channel_label: "meowvoice-control-v1",
            ice_servers: [{ urls: "stun:stun.l.google.com:19302" }],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ ok: true, hung_up: true }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
      );

    try {
      const res = await negotiateVoiceWebRtcOffer({ sessionId: "vs_aec_1", csrfToken: "csrf_1" });
      expect(res.ok).toBe(true);
      expect(res.aecEnabled).toBe(true);
      expect(res.callId).toBe("rtc_aec_1");
      expect(getUserMediaMock).toHaveBeenCalledWith({
        audio: BROWSER_AEC_AUDIO_CONSTRAINTS,
        video: false,
      });

      const hangRes = await hangupVoiceWebRtc({
        sessionId: "vs_aec_1",
        csrfToken: "csrf_1",
        callId: res.callId,
        peerConnection: res.peerConnection,
        dataChannel: res.dataChannel,
        mediaStream: res.mediaStream,
      });
      expect(hangRes.ok).toBe(true);
      expect(stopTrack).toHaveBeenCalledTimes(1);
      expect(closeDc).toHaveBeenCalledTimes(1);
      expect(closePc).toHaveBeenCalledTimes(1);
    } finally {
      fetchSpy.mockRestore();
      Object.defineProperty(navigator, "mediaDevices", {
        value: origMediaDevices,
        configurable: true,
      });
      (window as unknown as { RTCPeerConnection: unknown }).RTCPeerConnection = origRtc;
    }
  });
});
