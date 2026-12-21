# ADR-001: `MeowCore` Architectural Boundaries (`MeowAI-js`)

- **Status**: Accepted (Ported 1:1 from `MeowAI-python`)
- **Scope**: `@meowai/core` (`MeowCore`) + all 7 Node/TypeScript service templates (`MeowRAG`, `MeowWiki`, `MeowFlow`, `MeowHarness`, `MeowGate`, `MeowVoice`, `MeowHub`) + `MeowConsole` (Next.js)

## 1. Decision: Strict Layer-0 Primitives Only

`@meowai/core` is a **pure, zero-network-hop TypeScript/ESM library** (plus cross-language JSON golden contracts) strictly limited to **domain-agnostic, cross-cutting engineering primitives**:

- **Cryptography & Wire Integrity** (`crypto.ts`): RFC 8785 UTF-16 JCS, SHA-256, HMAC-SHA256 UI Challenge & injective array HMAC, AES-256-GCM, Ed25519 `PinnedKeyRegistry`, dual-authority receipts — locked byte-for-byte with `MeowAI-python/MeowCore` and `MeowConsole` via `contracts/jcs_hmac_golden_vectors.json`.
- **Security & Egress Defenses** (`security.ts`): IMDSv6/NAT64/6to4/Teredo/CGNAT/obfuscated-IPv4 SSRF guard, dial-time DNS pinning, 8-encoding streaming DLP, fail-closed PII redactor, `O_NOFOLLOW`/Windows-8.3/ADS path containment, streaming anti-ZIP-bomb extraction, safe bare-Git diff, tool rug-pull pinning.
- **Fail-Closed Config, Auth, Ops & Wire Contracts** (`config-base.ts`, `governance.ts`, `protocol.ts`, `http-ops.ts`): Zod `MeowBaseSettings`, signed HMAC Bearer tokens, Fastify v5 `/healthz`, `/readyz`, `/metrics`, `/v1/admin/kill-switch`, `/mcp` 401 Bearer guard, tenant rate limiting (local + optional Redis Lua), redacting JSON logging.
- **Exact `Rational` FinOps, OTel Privacy & Eval Math** (`rational.ts`, `billing.ts`, `billing-store.ts`, `observability.ts`, `otel-exporter.ts`, `evaluation.ts`, `eval-runner.ts`): `BigInt` exact rational USD billing, SQLite WAL FinOps persistence, `metadata_only` OTel + OTLP/HTTP JSON export, exact hypergeometric `pass@k` / `pass^k`, `GoldenEvalRunner`.
- **Unified Model Gateway, Tool Validation, CJK Search, Compaction & Schema Guards** (`llm-gateway.ts`, `adapters.ts`, `tool-validation.ts`, `text-search.ts`, `compaction.ts`, `schema-version.ts`, `tombstone-store.ts`).

## 2. Single-Repo Detachment & Isolation

Every template repo maintains its own `package.json` and depends only on `"@meowai/core": "file:../MeowCore"`. Cross-sibling imports (`@meowai/rag`, `@meowai/wiki`, `@meowai/flow`, `@meowai/harness`, `@meowai/gate`, `@meowai/voice`, `@meowai/hub`) are strictly forbidden and enforced by `scripts/check_domain_purity.mjs`.
