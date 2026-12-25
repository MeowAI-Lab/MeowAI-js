# MeowHarness Prompt Contracts (`PROMPTS.md`)

## Static System Prefix
- Keep static instructions frozen via `SystemPromptPreset.freeze(...)`.
- Never mutate tool declaration order across turns; use `PlanModeController({ preserveStaticToolPrefix: true })` on service surfaces so KV-Cache prefix hashes remain stable across `PLAN <-> ACT` transitions.

## Continuation & Compaction
- `CONTINUATION_PROMPT`: Continue seamlessly from truncation without repeating prior output.
- `<original_question>`: Always pinned above compaction summaries so long-horizon runs preserve the root user goal.
- `[VIOLATION] ... | [FIX] ... | [DOC] ...`: Canonical Linter-as-Prompt format for Stop/Verifier feedback.
