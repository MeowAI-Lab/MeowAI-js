/**
 * Voice-Native System Prompt Builder & Spoken Output Sanitizer (Stage 4 Ch13 + Ch18).
 *
 * Guarantees:
 * 1. Voice system prompt explicitly declares `Reference Pronunciations`, target speaking rate,
 *    emotional tone, short conversational style, and Echo Brief read-back rules.
 * 2. `sanitizeSpokenText()` strips `<think>` CoT blocks AND Markdown tables, `**bold**`,
 *    code blocks, and raw long URLs so TTS NEVER reads symbols aloud.
 */

import type { VoiceDomainConfig } from "../domain-config.js";
import { stripReasoningTagsStrict } from "../governance/security.js";

export function buildVoiceSystemPrompt(
  domainConfig: VoiceDomainConfig,
  options: { extraInstructions?: string } = {},
): string {
  const pronEntries = Object.entries(domainConfig.reference_pronunciations).sort(([a], [b]) =>
    a.localeCompare(b),
  );
  const pronBlock =
    pronEntries.length > 0
      ? pronEntries.map(([term, guide]) => `- ${term} -> ${guide}`).join("\n")
      : "- (default natural pronunciation)";
  const sections = [
    `You are ${domainConfig.brand_name}, a realtime full-duplex voice assistant.`,
    `Speaking Rate: ${domainConfig.speaking_rate_hint}. Emotional Tone: ${domainConfig.emotion_tone_hint}.`,
    "Voice Output Hard Rules:\n" +
      "- Speak in concise, natural conversational sentences.\n" +
      "- NEVER output Markdown tables, asterisks (**), fenced code blocks, or raw URLs.\n" +
      "- When a caller gives a long or self-corrected spoken request, ALWAYS read back a short Echo Brief " +
      "separating verbatim facts from inferred fields before executing any write action.",
    `Reference Pronunciations:\n${pronBlock}`,
  ];
  const extra = options.extraInstructions?.trim();
  if (extra) {
    sections.push(extra);
  }
  return sections.join("\n\n");
}

export function sanitizeSpokenText(text: string): readonly [string, string[]] {
  const rules: string[] = [];
  const [initialCleaned, hadCot] = stripReasoningTagsStrict(text);
  let cleaned = initialCleaned;
  if (hadCot) rules.push("reasoning_tags");

  // Use stateless per-call regexes (no module-level stateful /g regexes)
  const fencedCodeRe = /```[\s\S]*?```/gm;
  const mdTableRe = /(?:^\|.*\|[ \t]*\r?\n^\|[ \t:|-]+\|[ \t]*(?:\r?\n^\|.*\|[ \t]*)*)/gm;
  const mdLinkRe = /\[([^\]]+)\]\((https?:\/\/[A-Za-z0-9\-._~:/?#[\]@!$&'()*+,;=%]+)\)/gi;
  // Restrict raw URL characters to RFC 3986 ASCII subset so adjacent CJK/Chinese text is NEVER swallowed
  const rawUrlRe = /https?:\/\/[A-Za-z0-9\-._~:/?#[\]@!$&'()*+,;=%]+/gi;
  const mdHeadingRe = /^\s{0,3}#{1,6}\s+/gm;
  const inlineCodeRe = /`([^`\r\n]+)`/g;
  const mdBoldItalicRe = /(\*\*|__|\*)([^*_\r\n]+)\1/g;

  const replaceWithRule = (re: RegExp, replacement: string, rule: string): void => {
    const next = cleaned.replace(re, replacement);
    if (next !== cleaned) {
      cleaned = next;
      rules.push(rule);
    }
  };

  replaceWithRule(fencedCodeRe, "详细代码已推送至您的文字界面。", "code_block");
  replaceWithRule(mdTableRe, "详细数据表格已推送至您的文字界面。", "markdown_table");
  replaceWithRule(mdLinkRe, "$1", "markdown_link");
  replaceWithRule(rawUrlRe, "相关链接已发送至您的屏幕", "raw_url");
  replaceWithRule(mdHeadingRe, "", "markdown_heading");
  replaceWithRule(inlineCodeRe, "$1", "inline_code");
  replaceWithRule(mdBoldItalicRe, "$2", "markdown_emphasis");

  if (cleaned.includes("**") || cleaned.includes("`")) {
    cleaned = cleaned.replaceAll("**", "").replaceAll("`", "");
    if (!rules.includes("markdown_emphasis")) {
      rules.push("markdown_emphasis");
    }
  }
  cleaned = cleaned.replace(/\s+/g, " ").trim();
  return [cleaned, rules];
}
