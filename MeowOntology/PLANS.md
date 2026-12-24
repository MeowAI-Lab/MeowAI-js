# MeowOntology Execution Plan

- [x] Standalone `@meowai/ontology` service scaffold (`:8050`, Node >=24, `node:sqlite` WAL, Fastify v5, Zod v4)
- [x] Core 4-tuple domain models (ObjectType/ObjectInstance, LinkType/ObjectLink, CausalRule, ActionBinding)
- [x] `OntologyEngine` with strict tenant/ACL pre-filtering, BFS traversal, causal rule evaluation, action validation, search, and Text2SQL schema hints export
- [x] Fastify REST API with HS256 JWT authentication + CLI (`meowontology serve | version | info`)
- [x] Offline unit & integration test suite (`npm run ci`)
