/**
 * Browser WebRTC Sideband Signaling Client & H.264/AAC MSE Avatar Degradation Controller
 * (Stage 1 Full-Duplex Voice & AV Frontend Transport).
 *
 * - Enables browser-native AEC, noise suppression, and auto-gain control via `getUserMedia`.
 * - Negotiates SDP Offer/Answer strictly through MeowConsole's zero-secret BFF
 *   (`POST /api/voice/webrtc/offer`) and cleans up media tracks via `POST /api/voice/webrtc/hangup`.
 * - Smoothly degrades H.264/AAC MSE digital avatar playback to audio-only on decode errors or
 *   lossy networks without interrupting the live voice call.
 */

export const AVATAR_H264_AAC_MSE_MIME = 'video/mp4; codecs="avc1.42E01E, mp4a.40.2"';

export const BROWSER_AEC_AUDIO_CONSTRAINTS: MediaTrackConstraints = {
  echoCancellation: true,
  noiseSuppression: true,
  autoGainControl: true,
};

export interface WebRtcIceServer {
  readonly urls: string;
  readonly username?: string;
  readonly credential?: string;
}

export interface WebRtcNegotiationResult {
  readonly ok: boolean;
  readonly callId?: string;
  readonly answerSdp?: string;
  readonly dataChannelLabel?: string;
  readonly sidebandIsolated?: boolean;
  readonly fallbackToWsSse?: boolean;
  readonly aecEnabled?: boolean;
  readonly iceServers?: readonly WebRtcIceServer[];
  readonly peerConnection?: RTCPeerConnection;
  readonly dataChannel?: RTCDataChannel;
  readonly mediaStream?: MediaStream;
  readonly error?: string;
}

export type AvatarMseMode = "avatar_h264_mse" | "audio_only_fallback";

export interface AvatarMseState {
  readonly mode: AvatarMseMode;
  readonly reason: string;
  readonly mseSupported: boolean;
  readonly audioTrackPreserved: boolean;
  readonly degradationCount: number;
}

export function isBrowserWebRtcSupported(): boolean {
  return (
    typeof window !== "undefined" &&
    typeof (window as unknown as { RTCPeerConnection?: unknown }).RTCPeerConnection === "function"
  );
}

export function isH264AacMseSupported(): boolean {
  if (typeof window === "undefined") return false;
  const ms = (window as unknown as { MediaSource?: { isTypeSupported?: (mime: string) => boolean } })
    .MediaSource;
  if (!ms || typeof ms.isTypeSupported !== "function") return false;
  try {
    return ms.isTypeSupported(AVATAR_H264_AAC_MSE_MIME);
  } catch {
    return false;
  }
}

/**
 * Browser-side H.264/AAC MSE avatar degradation state machine.
 * Automatically sheds video track to audio-only on MSE decode errors or lossy networks while
 * keeping the voice track live, with hysteresis recovery to prevent visual flapping.
 */
export class AvatarMseDegradationController {
  private mode: AvatarMseMode;
  private reason: string;
  private degradationCount = 0;
  private decodeErrorLocked = false;
  private consecutiveHealthyPolls = 0;
  private readonly mseSupported: boolean;
  private readonly maxPacketLossPct: number;
  private readonly maxJitterMs: number;
  private readonly maxDroppedFrames: number;
  private readonly recoveryHysteresisPolls: number;

  public constructor(options: {
    mseSupported?: boolean;
    maxPacketLossPct?: number;
    maxJitterMs?: number;
    maxDroppedFrames?: number;
    recoveryHysteresisPolls?: number;
  } = {}) {
    this.mseSupported = options.mseSupported ?? isH264AacMseSupported();
    this.maxPacketLossPct = options.maxPacketLossPct ?? 5.0;
    this.maxJitterMs = options.maxJitterMs ?? 80.0;
    this.maxDroppedFrames = Math.max(1, options.maxDroppedFrames ?? 5);
    this.recoveryHysteresisPolls = Math.max(1, options.recoveryHysteresisPolls ?? 3);
    this.mode = this.mseSupported ? "avatar_h264_mse" : "audio_only_fallback";
    this.reason = this.mseSupported
      ? "h264_aac_mse_ready"
      : "mse_h264_aac_unsupported_audio_only";
  }

  public reportDecodeError(reason = "mse_decode_error"): AvatarMseState {
    const prev = this.mode;
    this.decodeErrorLocked = true;
    this.consecutiveHealthyPolls = 0;
    this.mode = "audio_only_fallback";
    this.reason = reason;
    if (prev !== this.mode) {
      this.degradationCount += 1;
    }
    return this.getState();
  }

  public evaluateNetworkTelemetry(stats: {
    readonly packetLossPct: number;
    readonly jitterMs: number;
    readonly droppedFrames?: number;
  }): AvatarMseState {
    const prev = this.mode;
    const dropped = stats.droppedFrames ?? 0;
    const badNetwork =
      stats.packetLossPct > this.maxPacketLossPct ||
      stats.jitterMs > this.maxJitterMs ||
      dropped > this.maxDroppedFrames;

    if (badNetwork) {
      this.consecutiveHealthyPolls = 0;
      this.mode = "audio_only_fallback";
      this.reason = `weak_network(loss=${stats.packetLossPct.toFixed(1)}%,jitter=${stats.jitterMs.toFixed(0)}ms,dropped=${dropped})`;
      if (prev !== this.mode) {
        this.degradationCount += 1;
      }
      return this.getState();
    }

    if (this.mode === "audio_only_fallback" && this.mseSupported && !this.decodeErrorLocked) {
      this.consecutiveHealthyPolls += 1;
      if (this.consecutiveHealthyPolls >= this.recoveryHysteresisPolls) {
        this.mode = "avatar_h264_mse";
        this.reason = "network_recovered_h264_aac_mse";
      }
    }
    return this.getState();
  }

  public reinitializeMse(): AvatarMseState {
    this.decodeErrorLocked = false;
    this.consecutiveHealthyPolls = 0;
    if (this.mseSupported) {
      this.mode = "avatar_h264_mse";
      this.reason = "mse_source_buffer_reinitialized";
    }
    return this.getState();
  }

  public getState(): AvatarMseState {
    return {
      mode: this.mode,
      reason: this.reason,
      mseSupported: this.mseSupported,
      audioTrackPreserved: true,
      degradationCount: this.degradationCount,
    };
  }
}

function buildFallbackOfferSdp(): string {
  return [
    "v=0",
    "o=- 0 2 IN IP4 127.0.0.1",
    "s=MeowConsole-WebRTC",
    "t=0 0",
    "m=audio 9 UDP/TLS/RTP/SAVPF 111",
    "a=rtpmap:111 opus/48000/2",
    "a=sendrecv",
  ].join("\r\n");
}

export async function negotiateVoiceWebRtcOffer(params: {
  readonly sessionId: string;
  readonly csrfToken: string;
  readonly offerSdp?: string;
  readonly preferredCodec?: "opus_frame" | "pcm16" | "g711_ulaw";
  readonly enableMediaStream?: boolean;
}): Promise<WebRtcNegotiationResult> {
  let peerConnection: RTCPeerConnection | undefined;
  let dataChannel: RTCDataChannel | undefined;
  let mediaStream: MediaStream | undefined;
  let aecEnabled = false;
  let sdp = params.offerSdp ?? buildFallbackOfferSdp();

  const shouldAcquireLiveRtc =
    params.enableMediaStream !== false && isBrowserWebRtcSupported() && !params.offerSdp;

  if (shouldAcquireLiveRtc) {
    try {
      const RTCPeerCtor = (
        window as unknown as { RTCPeerConnection: new (cfg?: RTCConfiguration) => RTCPeerConnection }
      ).RTCPeerConnection;
      peerConnection = new RTCPeerCtor();
      if (typeof peerConnection.createDataChannel === "function") {
        dataChannel = peerConnection.createDataChannel("meowvoice-control-v1");
      }
      if (
        typeof navigator !== "undefined" &&
        navigator.mediaDevices &&
        typeof navigator.mediaDevices.getUserMedia === "function"
      ) {
        try {
          mediaStream = await navigator.mediaDevices.getUserMedia({
            audio: BROWSER_AEC_AUDIO_CONSTRAINTS,
            video: false,
          });
          aecEnabled = true;
          if (typeof peerConnection.addTrack === "function") {
            for (const track of mediaStream.getTracks()) {
              peerConnection.addTrack(track, mediaStream);
            }
          }
        } catch {
          // Graceful fallback when microphone permission or hardware is absent
          aecEnabled = false;
        }
      }
      if (typeof peerConnection.createOffer === "function") {
        const localOffer = await peerConnection.createOffer();
        if (localOffer?.sdp) {
          sdp = localOffer.sdp;
          if (typeof peerConnection.setLocalDescription === "function") {
            await peerConnection.setLocalDescription(localOffer);
          }
        }
      }
    } catch {
      // Fall back cleanly to canonical SDP signaling if browser PeerConnection init fails
      peerConnection?.close?.();
      peerConnection = undefined;
      dataChannel = undefined;
    }
  }

  try {
    const res = await fetch("/api/voice/webrtc/offer", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-csrf-token": params.csrfToken,
      },
      body: JSON.stringify({
        sessionId: params.sessionId,
        sdp,
        preferredCodec: params.preferredCodec ?? "opus_frame",
      }),
    });
    const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    if (!res.ok) {
      cleanupLocalMedia(peerConnection, dataChannel, mediaStream);
      return {
        ok: false,
        fallbackToWsSse: res.status === 502 || res.status === 503,
        error: String(data.message ?? data.detail ?? data.error ?? `HTTP_${res.status}`),
      };
    }
    const answerSdp = typeof data.sdp === "string" ? data.sdp : undefined;
    if (
      peerConnection &&
      answerSdp &&
      typeof peerConnection.setRemoteDescription === "function"
    ) {
      try {
        await peerConnection.setRemoteDescription({ type: "answer", sdp: answerSdp });
      } catch {
        // Ignore synthetic answer SDP mismatch in local-reference mode
      }
    }
    const iceServers = Array.isArray(data.ice_servers)
      ? (data.ice_servers as WebRtcIceServer[])
      : undefined;
    return {
      ok: true,
      callId: typeof data.call_id === "string" ? data.call_id : undefined,
      answerSdp,
      dataChannelLabel:
        typeof data.data_channel_label === "string" ? data.data_channel_label : "meowvoice-ctrl",
      sidebandIsolated: Boolean(data.sideband_isolated ?? true),
      fallbackToWsSse: false,
      aecEnabled,
      iceServers,
      peerConnection,
      dataChannel,
      mediaStream,
    };
  } catch (err) {
    cleanupLocalMedia(peerConnection, dataChannel, mediaStream);
    return {
      ok: false,
      fallbackToWsSse: true,
      error: err instanceof Error ? err.message : "WebRTC negotiation failed",
    };
  }
}

function cleanupLocalMedia(
  peerConnection?: RTCPeerConnection,
  dataChannel?: RTCDataChannel,
  mediaStream?: MediaStream,
): void {
  try {
    if (mediaStream && typeof mediaStream.getTracks === "function") {
      for (const track of mediaStream.getTracks()) {
        track.stop();
      }
    }
  } catch {
    // Ignore track stop errors
  }
  try {
    dataChannel?.close?.();
  } catch {
    // Ignore channel close errors
  }
  try {
    peerConnection?.close?.();
  } catch {
    // Ignore peer close errors
  }
}

export async function hangupVoiceWebRtc(params: {
  readonly sessionId: string;
  readonly csrfToken: string;
  readonly callId?: string;
  readonly peerConnection?: RTCPeerConnection;
  readonly dataChannel?: RTCDataChannel;
  readonly mediaStream?: MediaStream;
}): Promise<{ readonly ok: boolean }> {
  cleanupLocalMedia(params.peerConnection, params.dataChannel, params.mediaStream);
  try {
    const res = await fetch("/api/voice/webrtc/hangup", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-csrf-token": params.csrfToken,
      },
      body: JSON.stringify({
        sessionId: params.sessionId,
        ...(params.callId ? { callId: params.callId } : {}),
      }),
    });
    return { ok: res.ok };
  } catch {
    return { ok: false };
  }
}
