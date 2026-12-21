/**
 * Registry of all 7 first-class HarnessV1 adapters.
 */

import { HarnessKind } from "../models.js";
import { AcpOpenHandsAdapter } from "./acp-openhands.js";
import type { BaseHarnessV1Adapter } from "./base.js";
import { ClaudeCodeAdapter } from "./claude-code.js";
import { CodexAdapter } from "./codex.js";
import { GeminiCliAdapter } from "./gemini-cli.js";
import { MeowFlowAdapter, MeowHarnessAdapter, ScriptedHarnessAdapter } from "./meow-native.js";

export const ADAPTER_REGISTRY: Readonly<Record<HarnessKind, BaseHarnessV1Adapter>> = Object.freeze({
  [HarnessKind.CLAUDE_CODE]: new ClaudeCodeAdapter(),
  [HarnessKind.CODEX]: new CodexAdapter(),
  [HarnessKind.GEMINI_CLI]: new GeminiCliAdapter(),
  [HarnessKind.ACP_OPENHANDS]: new AcpOpenHandsAdapter(),
  [HarnessKind.MEOW_HARNESS]: new MeowHarnessAdapter(),
  [HarnessKind.MEOW_FLOW]: new MeowFlowAdapter(),
  [HarnessKind.SCRIPTED]: new ScriptedHarnessAdapter(),
});
