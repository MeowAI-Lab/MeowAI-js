# MeowCore (`@meowai/core`) — Enterprise AI Shared Engineering Foundation (TypeScript / Node.js 24+)

`@meowai/core` is the Layer-0 pure shared TypeScript/ESM library for the `MeowAI-js` template suite, strictly 1:1 ported from `MeowAI-python/MeowCore` with byte-identical cryptographic contracts (`contracts/jcs_hmac_golden_vectors.json`), exact `BigInt` `Rational` FinOps accounting, Fastify v5 ops/governance hooks, `undici` pooled OpenAI-compatible adapters, and native `node:sqlite` WAL persistence primitives.

## Development & Verification

```bash
npm install
npm run ci   # tsc --noEmit + eslint + vitest + tsc build
```
