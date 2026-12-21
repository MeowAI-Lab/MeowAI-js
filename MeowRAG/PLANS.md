# MeowRAG 实施计划活文档（ExecPlans）

## 目标与架构基线

构建企业级知识检索 / Agentic RAG 通用服务模板 `MeowRAG`（Node.js 24+ / TypeScript Strict ESM）：
- 零重型框架锁定（Zod v3 领域内核 + Fastify v5 REST/SSE + `@modelcontextprotocol/sdk` Streamable HTTP & Stdio）
- 双档存储（生产 PG16+Redis8+MinIO；本地零 Docker 内存 / 原生 `node:sqlite` WAL+FTS5 替身）
- 4 个可选增强模块同时提供标准 Protocol 接口、插件骨架与可运行实现（外部 MeowWiki 热脑 / GraphRAG+PageIndex / Hybrid·Docling·MinerU 解析 / Track 0 只读 SQL 守卫）
- 纯净零业务示例通用模板：默认空库冷启动，外部业务包通过 `ServiceContainer.createLocalOffline({ initialDocuments, initialSkuRows })` 或 REST/MCP 摄取 API 注入自有语料与只读表

## Progress

- [x] **M2 (JS/TS 1:1 完整重写)**：严格参照 `MeowAI-python/MeowRAG` 全量源码与 22 套测试迁移至 TypeScript Strict + Fastify v5 + `node:sqlite` + `@modelcontextprotocol/sdk`，100% 保持协议/安全/预算/精排/引用/MCP 契约一致。
