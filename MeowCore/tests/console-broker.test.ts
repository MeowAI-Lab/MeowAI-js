import { describe, expect, it } from "vitest";
import {
  ConsoleBroker,
  formatAnsiPrompt,
  wrapAnsiNonPrinting,
} from "../src/index.js";

const ESC = String.fromCharCode(0x1b);
const RL_START = String.fromCharCode(0x01);
const RL_END = String.fromCharCode(0x02);

describe("Stage 5: CLI Concurrency Tear-Free ConsoleBroker", () => {
  it("wraps ANSI CSI sequences in readline ignore markers idempotently", () => {
    const raw = `${ESC}[32mmeow>${ESC}[0m `;
    const wrapped = formatAnsiPrompt(raw);
    expect(wrapped).toBe(`${RL_START}${ESC}[32m${RL_END}meow>${RL_START}${ESC}[0m${RL_END} `);
    expect(formatAnsiPrompt(wrapped)).toBe(wrapped);
    expect(wrapAnsiNonPrinting(`${ESC}[31m`)).toBe(`${RL_START}${ESC}[31m${RL_END}`);
  });

  it("clears the active line and redraws partial stdin buffer without leaking RL markers", () => {
    const chunks: string[] = [];
    const broker = new ConsoleBroker({
      stream: { write: (s) => chunks.push(s) },
      getLineBuffer: () => "deploy --env pr",
    });
    const safePrompt = broker.setPromptActive(`${ESC}[36m> ${ESC}[0m`, true);
    expect(safePrompt).toContain(`${RL_START}${ESC}[36m${RL_END}`);

    broker.printBackground("[bg] build completed");
    const rendered = chunks.join("");
    expect(rendered.startsWith(`\r${ESC}[K[bg] build completed\n`)).toBe(true);
    expect(rendered.endsWith(`${ESC}[36m> ${ESC}[0mdeploy --env pr`)).toBe(true);
    expect(rendered.includes(RL_START)).toBe(false);
    expect(rendered.includes(RL_END)).toBe(false);
  });
});
