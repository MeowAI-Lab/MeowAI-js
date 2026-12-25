# MeowHarness Engineering Goals (`GOALS.md`)

1. Keep `src/core/loop.ts` strictly minimal and zero-graph-framework, delegating session rewind, reactive recovery, and governed dispatch to `src/core/{session,recovery,dispatch}.ts`.
2. Enforce 100% single-spine governance across every surface (CLI, REST+SSE, ACP, MCP, SDK, PTC, Subagent, Skill).
3. Require external ground-truth verification (`MultiStageStopVerifier` / `HarborIsolatedVerifier`) on any workspace mutation before returning `completed`.
4. Preserve zero-Docker offline testability (`npm run ci`) while supporting optional production adapters (Docker, Cloud Sandbox, OPA HTTP, OTLP HTTP, SQLite/Redis).
