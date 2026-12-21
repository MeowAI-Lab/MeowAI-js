# MeowRAG 实施计划活文档（ExecPlans）

## 目标与架构基线

构建企业级知识检索 / Agentic RAG 通用服务模板 `MeowRAG`（Node.js 24+ / TypeScript Strict ESM）：
- 零重型框架锁定（Zod v4 领域内核 + Fastify v5 REST/SSE + `@modelcontextprotocol/sdk` Streamable HTTP & Stdio）
- 双档存储（生产 PG16+Redis8+MinIO；本地零 Docker 内存 / 原生 `node:sqlite` WAL+FTS5 替身）
- 4 个可选增强模块同时提供标准 Protocol 接口、插件骨架与可运行实现（外部 MeowWiki 热脑 / GraphRAG+PageIndex / Hybrid·Docling·MinerU 解析 / Track 0 只读 SQL 守卫）
- 纯净零业务示例通用模板：默认空库冷启动，外部业务包通过 `ServiceContainer.createLocalOffline({ initialDocuments, initialSkuRows })` 或 REST/MCP 摄取 API 注入自有语料与只读表

## Progress

- [x] **核心里程碑**：完成 TypeScript Strict + Fastify v5 + `node:sqlite` / PG16 + `@modelcontextprotocol/sdk` 领域内核与全套单元/安全/集成测试落地，全面通过 `npm run ci`、域纯净度门禁与 Eval 门禁。
