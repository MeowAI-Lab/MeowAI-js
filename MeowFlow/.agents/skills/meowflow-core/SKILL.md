---
name: meowflow-core
description: >
  USE FOR: Developing, extending, auditing, or troubleshooting MeowFlow orchestration
  graphs, pluggable CapabilityBus middlewares, durable runtime adapters, and workspace
  sandbox backends.
  DO NOT USE FOR: Unrelated frontend styling, general non-agent CRUD apps, or bypassing
  policy/budget/approval guardrails.
---

# MeowFlow Core Engineering Skill

## Mandatory Invariants
1. Keep `src/domain/` free of external transport, durable-engine, or LLM SDK imports.
2. Never call `Date.now()`, `crypto.randomUUID()`, or `Math.random()` directly inside workflow graph nodes; always use injected `ClockPort`, `IdGenPort`, and `RngPort`.
3. Never place non-idempotent external writes before `interrupt()`; put `interrupt()` on line 1 of a zero-side-effect gate node.
4. Route every execution surface (Tool, PTC/CodeMode, Subagent, Skill, Browser) through the single `CapabilityBus`.
5. Use `@meowai/core` `Rational` for exact USD billing and never add `reasoning_tokens` on top of `output_tokens`.
6. Run `npm run ci` (`typecheck`, `lint`, `vitest run`, `build`) before finishing any change.
