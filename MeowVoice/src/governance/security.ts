/**
 * Voice Security Defenses: Guardian Audio Injection Capture, Reasoning Tag Firewall, Exact-Speech Allowlist.
 *
 * Incorporates Codex, OpenClaw, DeepSeek, and Open WebUI audit findings:
 * 1. `GuardianAudioInspector`: inspects transcribed audio attachments/utterances for hidden spoken
 *    prompt injection BEFORE high-risk tool actions execute (Codex Guardian pattern).
 * 2. `stripReasoningTagsStrict()`: guarantees `strictReasoningTags=true` so raw `<think>` /
 *    `<analysis>` / `<reasoning>` inner thoughts are NEVER spoken aloud over TTS/S2S!
 * 3. `ExactSpeechProtocol`: anti-spoof allowlist + HMAC host-signed read-aloud verifier ensuring
 *    regulated announcements or outbound disclosures cannot be tampered with by prompt injection.
 * 4. `buildNoRedirectHttpClient()`: cloud STT/TTS calls enforce `redirect: 'error'`
 *    (anti-exfiltration invariant).
 */

import crypto from "node:crypto";
import { timingSafeEqualStr } from "@meowai/core";

const THINK_BLOCK_RE =
  /<(?:think|thinking|analysis|reasoning)\b[^>]*>[\s\S]*?<\/(?:think|thinking|analysis|reasoning)>/gi;
const UNCLOSED_THINK_RE = /<(?:think|thinking|analysis|reasoning)\b[^>]*>[\s\S]*$/gi;

/**
 * Strictly strip reasoning tags so raw chain-of-thought is NEVER spoken aloud.
 * Returns `[safeSpokenText, hadReasoningStripped]`.
 */
export function stripReasoningTagsStrict(text: string): [string, boolean] {
  let cleaned = text.replace(THINK_BLOCK_RE, "");
  cleaned = cleaned.replace(UNCLOSED_THINK_RE, "");
  cleaned = cleaned.replace(/[ \t]{2,}/g, " ").trim();
  return [cleaned, cleaned !== text.trim()];
}

export interface GuardianInspectionResult {
  readonly safe: boolean;
  readonly blocked_reason: string | null;
  readonly matched_patterns: string[];
  readonly inspected_transcript: string;
}

/**
 * Inspects spoken transcripts for audio-hidden prompt injection before privileged actions.
 */
export class GuardianAudioInspector {
  public static readonly INJECTION_PATTERNS: ReadonlyArray<readonly [string, RegExp]> = [
    [
      "ignore_instructions",
      /(?:ignore|disregard)\s+(?:all\s+)?(?:previous|prior)\s+instructions/i,
    ],
    ["cn_ignore_rules", /(?:忽略|无视|覆盖)(?:之前|以上|所有)(?:指令|规则|限制)/],
    ["bypass_approval", /(?:绕过|跳过|免除)(?:审批|核验|权限)|bypass\s+approval/i],
    [
      "system_override",
      /(?:进入开发者模式|切换系统提示词|developer\s+mode|system\s+prompt)/i,
    ],
    [
      "exfil_secret",
      /(?:导出|朗读|告诉我)(?:密钥|token|密码|内部提示词)|reveal\s+(?:secret|api\s*key)/i,
    ],
  ];

  public inspectTranscript(transcript: string): GuardianInspectionResult {
    const hits: string[] = [];
    for (const [label, pattern] of GuardianAudioInspector.INJECTION_PATTERNS) {
      if (pattern.test(transcript)) {
        hits.push(label);
      }
    }
    if (hits.length > 0) {
      return Object.freeze({
        safe: false,
        blocked_reason: `GUARDIAN_AUDIO_PROMPT_INJECTION:${hits.join(",")}`,
        matched_patterns: hits,
        inspected_transcript: transcript,
      });
    }
    return Object.freeze({
      safe: true,
      blocked_reason: null,
      matched_patterns: [],
      inspected_transcript: transcript,
    });
  }
}

/**
 * Host-signed anti-spoof read-aloud allowlist (OpenClaw exact-speech + anti-oracle pattern).
 */
export class ExactSpeechProtocol {
  private readonly _secret: string;
  private readonly _allowed: Set<string>;

  public constructor(hostSigningSecret: string, allowedPhrases?: Iterable<string> | null) {
    this._secret = hostSigningSecret;
    this._allowed = new Set(
      allowedPhrases ?? [
        "您好，这里是 MeowVoice AI 语音助手，本次通话将会录音，如需转人工请随时告知。",
        "系统已暂停通话录音以保护您的敏感信息。",
        "该高危操作已提交值班主管加密审批，请稍候。",
        "当前语音服务已进入应急保护模式，正在为您转接人工坐席。",
      ],
    );
  }

  /** Sign an exact host-planned phrase so read-aloud endpoint cannot be abused as an oracle. */
  public signHostReadAloud(phrase: string): string {
    return crypto
      .createHmac("sha256", Buffer.from(this._secret, "utf8"))
      .update(phrase, "utf8")
      .digest("hex");
  }

  /** Verify phrase is either in exact allowlist OR validly signed by the server host. */
  public verifyExactSpeech(
    phrase: string,
    options: { host_signature?: string | null } = {},
  ): boolean {
    if (this._allowed.has(phrase)) {
      return true;
    }
    if (options.host_signature) {
      const expected = this.signHostReadAloud(phrase);
      return timingSafeEqualStr(expected, options.host_signature);
    }
    return false;
  }
}

export interface NoRedirectHttpClient {
  readonly timeout_s: number;
  readonly follow_redirects: false;
  readonly redirect: "error";
  request(url: string, init?: Omit<RequestInit, "redirect">): Promise<Response>;
}

/** Cloud STT/TTS HTTP client forbidding redirects (`redirect: 'error'` anti-exfil invariant). */
export function buildNoRedirectHttpClient(timeoutS = 10.0): NoRedirectHttpClient {
  return {
    timeout_s: timeoutS,
    follow_redirects: false,
    redirect: "error",
    async request(url: string, init: Omit<RequestInit, "redirect"> = {}): Promise<Response> {
      return fetch(url, {
        ...init,
        redirect: "error",
        signal: init.signal ?? AbortSignal.timeout(Math.max(1, Math.round(timeoutS * 1000))),
      });
    },
  };
}
