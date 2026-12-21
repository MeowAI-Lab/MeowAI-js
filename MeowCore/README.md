# MeowCore (`@meowai/core`) — Enterprise AI Shared Engineering Foundation (TypeScript / Node.js 24+)

`@meowai/core` is the Layer-0 pure shared TypeScript/ESM library for the `MeowAI-js` template suite, providing standardized cryptographic contracts (`contracts/jcs_hmac_golden_vectors.json`), IMDSv6/DNS-pinned SSRF & 8-encoding streaming DLP guards, exact `BigInt` `Rational` FinOps accounting, Fastify v5 ops/governance hooks, `undici` pooled OpenAI-compatible adapters, and native `node:sqlite` WAL persistence primitives.

Subpath exports are available for tree-shaking and lightweight consumers (e.g., `@meowai/core/crypto`, `@meowai/core/security`, `@meowai/core/rational`, `@meowai/core/http-ops`, `@meowai/core/governance`, `@meowai/core/node-utils`).

## Development & Verification

```bash
npm ci
npm run ci   # tsc --noEmit + eslint + vitest + tsc build
```
