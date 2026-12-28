/**
 * Stage 4 Long-Call 32K Anti-Overflow, Silent Rotation & Voice Prompt Sanitizer Tests.
 */

import { describe, expect, it } from "vitest";

import { EngineMode, VoiceSettings } from "../src/config.js";
import { AntiMuteAudioCompactor } from "../src/context/compactor.js";
import { buildVoiceSystemPrompt, sanitizeSpokenText } from "../src/context/voice-prompt.js";
import { VoiceDomainConfig } from "../src/domain-config.js";
import { DualBrainDelegator } from "../src/engines/dual-brain.js";
import { NativeS2SEngine } from "../src/engines/s2s-adapter.js";
import { AudioFormat, createCompactionTurn } from "../src/models.js";
import { MeowVoiceRuntime } from "../src/runtime.js";

describe("Stage 4: Long-Call 32K Anti-Overflow, Silent Rotation & Voice Prompt Sanitizer", () => {
  it("compacts on 32K token budget with role=system, emits retention_ratio & sanitizes spoken text", () => {
    const compactor = new AntiMuteAudioCompactor({
      retainRawAudioTurns: 2,
      retentionRatio: 0.7,
      maxTurnsBeforeCompact: 12,
      maxContextTokens: 2000,
      triggerTokenRatio: 0.75,
      sampleRateHz: 24000,
    });
    const longTurns = Array.from({ length: 4 }, (_, i) =>
      createCompactionTurn({
        turn_id: `t_${i}`,
        role: i % 2 === 0 ? "user" : "assistant",
        text: `第 ${i} 轮详尽业务沟通内容 `.repeat(40),
        has_raw_audio: true,
        audio_bytes: 24000 * 2 * 40,
      }),
    );
    const res = compactor.compactIfNeeded(longTurns);
    expect(res.compacted).toBe(true);
    expect(res.summary_role).toBe("system");
    expect(res.active_turns[0]!.role).toBe("system");
    expect(res.estimated_tokens_after).toBeLessThan(res.estimated_tokens_before);
    expect(res.truncation_config).toEqual({ type: "retention_ratio", retention_ratio: 0.7 });

    const cfg = new NativeS2SEngine({ compactionRetentionRatio: 0.7 }).buildSessionConfigPayload({
      audioFormat: new AudioFormat(),
      systemInstructions: "voice",
    });
    expect(cfg["truncation"]).toEqual({ type: "retention_ratio", retention_ratio: 0.7 });

    const prompt = buildVoiceSystemPrompt(
      new VoiceDomainConfig({
        reference_pronunciations: { "SKU-01": "S-K-U zero one", SLA: "S-L-A" },
      }),
    );
    expect(prompt).toContain("Reference Pronunciations:");
    expect(prompt).toContain("SKU-01 -> S-K-U zero one");
    expect(prompt).toContain("NEVER output Markdown tables");

    const dirty =
      "<think>internal reasoning</think>" +
      "### 核查结论\n" +
      "请确认 **重要条款**，参考 `ERR-402`：\n" +
      "| 项目 | 金额 |\n|---|---|\n| 运费 | 20 |\n" +
      "```python\nprint('secret')\n```\n" +
      "详情见 https://example.com/very/long/policy?id=123";
    const [clean, rules] = sanitizeSpokenText(dirty);
    expect(clean).not.toContain("internal reasoning");
    expect(clean).not.toContain("**");
    expect(clean).not.toContain("```");
    expect(clean).not.toContain("https://");
    expect(clean).not.toContain("|");
    expect(rules).toContain("reasoning_tags");
    expect(rules).toContain("markdown_table");
    expect(rules).toContain("code_block");
    expect(rules).toContain("raw_url");

    expect(DualBrainDelegator.detectMessyDictation("先发两台不对改成三台送到华东仓")).toBe(true);
    expect(DualBrainDelegator.detectMessyDictation("你好")).toBe(false);
  });

  it("rotates long sessions silently, triggers messy EchoBrief & recovers mute glitches", async () => {
    const rt = new MeowVoiceRuntime(new VoiceSettings({ session_rotation_minutes: 30 }));
    try {
      const ctx = await rt.createSession({
        direction: "webrtc",
        engine_mode: EngineMode.DUAL_BRAIN_DELEGATION,
      });
      await rt.dst_store.updateSlots(ctx.session_id, {
        currentIntent: "troubleshoot",
        entityId: "ITEM-888",
        slots: { priority: "urgent" },
      });

      const tMessy = await rt.processUserTurn(ctx.session_id, {
        utterance: "先发两台 ITEM-888 不对改成三台送到华东仓，尽快安排订单",
        front_brain_delegated: true,
      });
      const events = rt.control_bus.listEvents(ctx.session_id);
      expect(events.some((ev) => ev.event_type === "echo_brief")).toBe(true);
      expect(tMessy["session_rotated"]).toBe(false);

      const tRot = await rt.processUserTurn(ctx.session_id, {
        utterance: "继续处理刚才的工单",
        rotation_elapsed_override_s: 1900.0,
      });
      expect(tRot["session_rotated"]).toBe(true);
      expect(ctx.turns[0]!.role).toBe("system");
      expect(ctx.turns[0]!.text).toContain("[SILENT_ROTATION #1]");
      expect(ctx.turns[0]!.text).toContain("ITEM-888");

      const origProcess = ctx.s2s_engine.processTurn.bind(ctx.s2s_engine);
      ctx.s2s_engine.processTurn = async (opts) => {
        const out = await origProcess(opts);
        return { ...out, audio_chunks: [] };
      };
      const tRec = await rt.processUserTurn(ctx.session_id, { utterance: "测试哑巴故障自愈" });
      expect(tRec["mute_glitch_recovered"]).toBe(true);
      expect(rt.sla_governor.muteGlitchRate()).toBeGreaterThan(0);
    } finally {
      await rt.close();
    }
  });
});
