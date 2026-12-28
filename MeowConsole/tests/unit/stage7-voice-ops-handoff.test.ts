import { describe, expect, it } from "vitest";
import { normalizeBackendSseFrame } from "@/server/adapters/backend-adapters";

describe("Stage 7 MeowConsole Voice Ops & Handoff Normalization", () => {
  it("normalizes human_handoff_ready into structured voiceHandoffCard payload", () => {
    const ev = normalizeBackendSseFrame({
      backend: "meowvoice",
      eventName: "human_handoff_ready",
      rawData: {
        event_type: "human_handoff_ready",
        payload: {
          handoff_id: "ho_abc123",
          session_id: "vs_999",
          entity_id: "CASE-707",
          current_intent: "billing_dispute",
          verified_slots: { priority: "high" },
          consent_records: ["echo_ok"],
          revision: 4,
          evidence_snapshot_count: 2,
          redacted_recent_summary: "user: billing question",
          reason: "kill_switch_global_active",
        },
      },
    });
    expect(ev.type).toBe("state_delta");
    expect(ev.payload.originalEvent).toBe("human_handoff_ready");
    const card = ev.payload.voiceHandoffCard as Record<string, unknown>;
    expect(card.handoffId).toBe("ho_abc123");
    expect(card.entityId).toBe("CASE-707");
    expect(card.evidenceSnapshotCount).toBe(2);
  });

  it("normalizes engine_failover into structured voiceEngineFailover payload", () => {
    const ev = normalizeBackendSseFrame({
      backend: "meowvoice",
      eventName: "engine_failover",
      rawData: {
        event_type: "engine_failover",
        payload: {
          from_mode: "s2s_native",
          to_mode: "streaming_cascade",
          reason: "HTTP 429 upstream overloaded",
          consecutive_s2s_failures: 2,
        },
      },
    });
    expect(ev.type).toBe("state_delta");
    expect(ev.payload.originalEvent).toBe("engine_failover");
    const fo = ev.payload.voiceEngineFailover as Record<string, unknown>;
    expect(fo.fromMode).toBe("s2s_native");
    expect(fo.toMode).toBe("streaming_cascade");
    expect(fo.consecutiveFailures).toBe(2);
  });
});
