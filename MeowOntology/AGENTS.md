# MeowOntology Engineering Guardrails

1. **Service Isolation**: `MeowOntology` is a standalone sibling service (`:8050`). Never couple it directly to `MeowRAG` or `MeowWiki` internals; downstream consumers talk to it via HTTP REST (`/v1/ontology/*`) with Bearer JWT.
2. **Strict Tenant & ACL Pre-Filtering**: Every read, traversal, search, rule evaluation, and action validation must filter by verified JWT `tenant_id` and `acl_roles` BEFORE returning or traversing neighbors.
3. **Zero `eval()` / Zero Arbitrary Code Execution**: Causal rules use declarative operators only.
4. **Zero Heavy Core Dependencies**: Uses Node 24 built-in `node:sqlite`, Fastify v5, Zod v4, and `@meowai/core`.
5. **Fail-Closed Action Validation**: Unknown actions, missing parameters, mismatched target types, or missing ACL roles always return `allowed: false`.
