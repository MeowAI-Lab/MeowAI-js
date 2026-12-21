# MeowRAG

企业级知识检索 / Agentic RAG 通用服务模板（Node.js 24+ / TypeScript Strict / Fastify v5 / `@modelcontextprotocol/sdk`）：通过同一套零重型框架领域内核，同时对外提供 **REST API（+ SSE/AG-UI）** 与 **标准 MCP Server（Stateless Streamable HTTP `/mcp` + `Stdio`）**。

> [!NOTE]
> 独立企业级 LLM Wiki 位于同级仓库 **[MeowWiki](../MeowWiki)**（端口 `:8020`）。`MeowRAG` 通过轻量解耦的 [wiki-client.ts](src/integrations/wiki-client.ts)（`RemoteWikiHotBrainClient`）按需调用外部 `MeowWiki` 实现“上层 Wiki 热脑 + 下层 Hybrid RAG”双轨融合（保留 WeKnora `pre_boost_score` 拒答底线不变量，且外部 Wiki 宕机时自动降级跳过）。

## 能力就绪度矩阵（Capability Readiness Matrix）

| 能力模块 | 当前状态 | 说明 |
| --- | --- | --- |
| 租户/ACL 预过滤、JWT/RBAC、SQL 隔离、3 级 Kill Switch、Dial-Time DNS Pinning SSRF 防护 | `Production-Ready` | 通过 HTTP 负向安全门禁、SQL 视图/静态守卫与零域泄漏校验；非 dev 环境强制要求高熵 JWT/HMAC 密钥。 |
| OpenAI-Compat 多轮 Tool Calling / 引用解析 / 不可变维度 Embedding / Rerank 适配、PDF/DOCX/Docling/远端 MinerU 解析插件 (`MEOWRAG_PARSER_MODE`)、`MeowRAG ↔ MeowWiki` 独立受众 JWT 桥、GraphRAG 社区摘要与 PageIndex 嵌套树束搜索 | `Production-Ready` | 可选依赖按需安装（`pg`、`ioredis`、`pdf-parse`、`mammoth`）；缺解析库与私有地址访问均严格 Fail-Closed。 |
| PG16 (`pgvector` 可配维度 + FTS + `FORCE ROW LEVEL SECURITY`) + Redis 8 Streams (`pipeline` + `MAXLEN`) 生产装配 (`ServiceContainer.createFromSettings`) & `node:sqlite` WAL 本地持久化 | `Production-Ready` / `Local-Reference` | 配置 `DATABASE_URL`/`REDIS_URL` 自动切 PG16+Redis8；零配置默认本地 `node:sqlite` WAL/Memory。 |

## 核心特性

- **零框架领域内核**：TypeScript Strict (ESM) + Zod v4 纯异步单一实现，Fastify v5 与 MCP SDK 仅作最薄协议适配层。
- **双档存储**：生产环境 `PostgreSQL 16 (pgvector + FTS + RLS) + Redis 8 + MinIO`（[docker-compose.yml](docker-compose.yml)）；本地开发与 CI 内置零 Docker `InMemoryKnowledgeStore` 与原生 `node:sqlite` WAL+FTS5 `SQLiteKnowledgeStore`。
- **双引擎检索 + 6 步精排 + 逐字引用门禁**：Hybrid Search（索引层 Pre-Filtering）→ RRF(`k=60`) → Cross-Encoder（带超时与熔断降级）→ 截断前时效衰减 → Score Floor（严格校验 `pre_boost_score`）→ MMR → `LongContextReorder`；搭配防 ReDoS 只读文档探索器与 `VerbatimCitationGate`。
- **4 个可选增强模块**：外部 MeowWiki 热脑客户端、`LightweightGraphRAGRetriever` + `PageIndexTreeRetriever`、`HybridDocumentParser` / `DoclingDocumentParser` / `RemoteMinerUHttpParser`、Track 0 `SafeReadOnlySQLTrack`（8 项静态 SQL 守卫 + 租户强制隔离）。
- **纵深安全与硬预算**：Per-Run `Rational` (`BigInt`) Fail-Closed 硬预算、双端 Fail-Closed PII 脱敏、FIDES 污点围栏、JCS+Ed25519 双权威审批回执、OAuth 2.1/RFC 9728·8707 + DNS Rebinding 防护、外部 MCP Host SHA-256 防 Rug-Pull、3 级 Kill Switch/Capability Shedding。

## 快速开始

```bash
# 1. 安装依赖并运行完整 CI（typecheck + lint + vitest + build）
npm install
npm run ci

# 2. 启动 HTTP 服务（可选 --wiki-url 连接独立 MeowWiki :8020）
node dist/cli.js serve 127.0.0.1 8000
node dist/cli.js serve --wiki-url http://127.0.0.1:8020 127.0.0.1 8000

# 3. 以标准 MCP Stdio 模式接入外部 Agent（日志纯走 stderr）
node dist/cli.js mcp-stdio
```

研发宪法与实施记录详见 [AGENTS.md](AGENTS.md)、[PLANS.md](PLANS.md) 与 [incident_response.md](deploy/runbooks/incident_response.md)。
