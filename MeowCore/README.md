# MeowCore (`@meowai/core`) — Enterprise AI Shared Engineering Foundation (TypeScript / Node.js 24+)

`@meowai/core` is the Layer-0 pure shared TypeScript/ESM library for the `MeowAI-js` template suite, providing standardized cryptographic contracts (`contracts/jcs_hmac_golden_vectors.json`), IMDSv6/DNS-pinned SSRF & 8-encoding streaming DLP guards, exact `BigInt` `Rational` FinOps accounting, Fastify v5 ops/governance hooks, `undici` pooled OpenAI-compatible adapters, and native `node:sqlite` WAL persistence primitives.

Subpath exports are available for tree-shaking and lightweight consumers (e.g., `@meowai/core/crypto`, `@meowai/core/security`, `@meowai/core/rational`, `@meowai/core/budget`, `@meowai/core/resilience`, `@meowai/core/cache-monitor`, `@meowai/core/fides`, `@meowai/core/shell-guard`, `@meowai/core/journal`, `@meowai/core/sandbox-protocol`, `@meowai/core/skills-kit`, `@meowai/core/verifier-kit`).

## Module Map (M1–M9 Shared Foundation)

| Layer | Modules | Capabilities |
| --- | --- | --- |
| **M1 Budget & FinOps** | `rational.ts`, `billing.ts`, `billing-store.ts`, `budget.ts` | Exact `BigInt` `Rational` accounting, `SqliteTeamFinOpsStore` two-phase reservations, 4D `RunBudgetController`, `DualBucketRateLimiter`, `LoopDetector` (incl. `A-B-A-B`) |
| **M2 Model Gateway** | `adapters.ts`, `llm-gateway.ts`, `resilience.ts` | `undici` pooled OpenAI-Compat adapter (`max_retries=0`), `validatePinnedModelId`, order-preserving cache keys, `ThreeStateCircuitBreaker`, `cleanOptionsForFallback`, `BidirectionalFallbackPolicy` |
| **M3 Context & Cache** | `compaction.ts`, `cache-monitor.ts`, `text-search.ts` | `PromptCachePolicyManager` byte-diff watch, disk `ArtifactOffloader` + TTL, `ExactContentHashCache`, `RequestCoalescer`, BFS `projectToolPairClosure`, `truncateToLastCompaction` |
| **M4 Security & Policy** | `security.ts`, `fides.ts`, `shell-guard.ts`, `governance.ts` | IMDSv6 SSRF/DNS-pinning, 8-encoding stream DLP, `FidesTaintGuard`, Markdown image & EXIF/DICOM guards, `CoreShellAstGuard` (blocks `git reset --hard` / `git checkout --` / `git clean -f`), 5-tier OPA + Kill Switch |
| **M5 Integrity & Journal** | `crypto.ts`, `tombstone-store.ts`, `journal.ts`, `schema-version.ts` | RFC 8785 JCS, HMAC/Ed25519 dual-authority receipts, SQLite tombstone replay guard, `CoreWorkflowJournal` (`fsync` + torn-tail tolerant) & TOCTOU verification |
| **M6 Sandbox Protocol** | `sandbox-protocol.ts`, `node-utils.ts` | OpenEnv `SandboxProvider` contract, `ManagedSandboxSession`, `runInIsolatedProcessGroup` (`SIGKILL` process group), `MANDATORY_DOCKER_HARDENING_FLAGS` |
| **M7 Skills & Schema** | `skills-kit.ts`, `tool-validation.ts` | Progressive `SKILL.md` L1/L2/L3 (anti-YAML-alias-bomb), `CoreIsolatedMcpHostPool` + `ToolRugPullGuard`, `JsonSchemaTransformer`, `lintStrictSchema`, `validateFieldOrdering` |
| **M8 Ops & Telemetry** | `observability.ts`, `otel-exporter.ts`, `protocol.ts`, `http-ops.ts`, `config-base.ts` | Privacy-safe OTel spans + `AsyncBatchOtlpExporter`, `TailBasedSampler`, W3C `traceparent`, `registerStreamingBodyLimitHook` (413), SSE heartbeat/headers, Fastify ops routes |
| **M9 Eval & Verifier** | `evaluation.ts`, `eval-runner.ts`, `verifier-kit.ts` | Exact `pass@k` / `pass^k` / `cohensKappa`, `GoldenEvalRunner` (`reward_valid`), 4+1 Verifier Probes, `runIsolatedScriptVerifier`, `ReleaseBundle`, `computeTrajectoryMetrics`, `bradleyTerryRankings` |

## Development & Verification

```bash
npm ci
npm run ci   # tsc --noEmit + eslint + vitest + tsc build
```
