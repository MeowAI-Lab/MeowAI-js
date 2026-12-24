# MeowOntology (`@meowai/ontology`)

Standalone Enterprise Ontology Service (default port **`:8050`**), sibling to `MeowRAG` (`:8000`) and `MeowWiki` (`:8020`) in the MeowAI suite.

## Core 4-Tuple Capabilities

1. **Object Types & Instances**: Strict tenant + ACL pre-filtered enterprise entities with optional Text2SQL table/column mappings.
2. **Directed Typed Links**: Multi-hop BFS graph traversal honoring tenant & ACL pre-filtering at every hop.
3. **Deterministic Causal & Compliance Rules**: Zero-`eval()` declarative rule evaluator (`eq`/`neq`/`gt`/`gte`/`lt`/`lte`/`in`/`contains`).
4. **Action Bindings (L1/L2 Gate)**: Pre-flight parameter, type, role, and HITL approval gate before any business write action.

## Quick Start

```bash
npm install
npm run ci
npm start   # listens on 127.0.0.1:8050
```
