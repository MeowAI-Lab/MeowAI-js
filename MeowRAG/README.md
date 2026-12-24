# MeowRAG

企业级知识检索 / Agentic RAG 通用服务模板（Node.js 24+ / TypeScript Strict / Fastify v5 / `@modelcontextprotocol/sdk`）：通过同一套零重型框架领域内核，覆盖 **Stages 1–9 全链路生产级 RAG 工程能力与原子中台 API**，同时对外提供 **REST API（+ SSE/AG-UI）**、**标准 MCP Server（Stateless Streamable HTTP `/mcp` + `Stdio`）** 与 **离线运维 CLI**。

> [!NOTE]
> - 独立企业级 LLM Wiki 位于同级仓库 **[MeowWiki](../MeowWiki)**（端口 `:8020`），通过轻量解耦的 [wiki-client.ts](src/integrations/wiki-client.ts)（`RemoteWikiHotBrainClient`）按需调用（保留 WeKnora `pre_boost_score` 拒答底线不变量，故障自动降级）。
> - 独立企业业务本体底座位于同级仓库 **[MeowOntology](../MeowOntology)**（端口 `:8050`），通过轻量解耦的 [ontology-client.ts](src/integrations/ontology-client.ts)（`RemoteOntologyClient`）按需对接对象检索、多跳遍历、因果规则、L1/L2 动作门禁与 Text2SQL Schema Hints（零共享表、逐请求 JWT、Fail-Closed 动作校验）。

## 能力就绪度矩阵（Capability Readiness Matrix）

| 阶段 / 能力模块 | 当前状态 | 核心模块与说明 |
| --- | --- | --- |
| **阶段 1 · 文档解析、清洗与异构分库** | `Production-Ready` | [hybrid-parser.ts](src/ingestion/parsers/hybrid-parser.ts)（双指标页级探针、版面与保序解析、流式防 OOM）、[cleaner.ts](src/ingestion/cleaner.ts)、[table-extractors.ts](src/ingestion/parsers/table-extractors.ts)、[tabular-ingestor.ts](src/ingestion/tabular-ingestor.ts)（FAQ 仅索引问题列 + 目录双写）、[image-ingestor.ts](src/ingestion/image-ingestor.ts)（冷热图片库 + 路线①/②）、`POST /v1/documents/upload` 二进制/ZIP 安全上传与 [external-kb.ts](src/integrations/external-kb.ts) 标准 `POST /retrieval` 联邦接入。 |
| **阶段 2 · 切块策略与索引增强** | `Production-Ready` | [chunking.ts](src/ingestion/chunking.ts)（CJK 递归切块、代码/LaTeX `overlap=0`、标题路径注入、表头与单位复制、步骤防腰斩）、[hierarchical-chunker.ts](src/ingestion/hierarchical-chunker.ts)（Parent-Child / Sentence-Window / Doc Tree）、[semantic-chunker.ts](src/ingestion/semantic-chunker.ts)、[enricher.ts](src/ingestion/enricher.ts)（Contextual Retrieval / Q2P / Summary / Multi-Vector / NSP 合并）。 |
| **阶段 3 · Embedding 治理、存储与增量同步** | `Production-Ready` / `Local-Reference` | [embedding-guard.ts](src/ingestion/embedding-guard.ts)（非对称 `document`/`query` 角色约束、启动 `"ping"` 维度探活、8 探针血统校验）、[reindex.ts](src/ingestion/reindex.ts)（双写重刷与 CDC/DLQ 回放）、[sqlite-store.ts](src/storage/sqlite-store.ts)（`node:sqlite` WAL+FTS5）、[postgres/store.ts](src/storage/postgres/store.ts)（PG16 `pgvector`+FTS+RLS）与 [redis/streams.ts](src/storage/redis/streams.ts)。 |
| **阶段 4 · 在线查询理解、路由与安全预过滤** | `Production-Ready` | [query-transform.ts](src/retrieval/query-transform.ts)（Rewrite / Expand / Self-Query 单调收紧 / 受控 HyDE）、[query-intelligence.ts](src/retrieval/query-intelligence.ts)（Multi-Query / Decomposition / 参数化过滤 AST）、[router.ts](src/harness/router.ts)（实体/否定词/写意图免疫的高优 FAQ 短路）、强制 JWT 提取租户与索引层 Pre-Filtering。 |
| **阶段 5 · 多路混合召回、精排与后检索提纯** | `Production-Ready` | [bm25.ts](src/retrieval/bm25.ts)（独立纯算法 `OkapiBM25Index`）、[advanced-scoring.ts](src/retrieval/advanced-scoring.ts)（SPLADE/ColBERT 扩展协议）、[rerank.ts](src/retrieval/rerank.ts) & [post-retrieval.ts](src/retrieval/post-retrieval.ts)（去重 → Cross-Encoder 精排 → 截断前时效衰减 → MMR / RSE 二选一 → 上下文压缩 → `LongContextReorder` → Score Floor）。 |
| **阶段 6 · 上下文编排、接地生成与护栏** | `Production-Ready` | 固定前置 System Prompt + 静态工具数组保证 Prompt Cache 命中、[injection.ts](src/security/injection.ts)（FIDES 128-bit 幂等 Nonce 围栏）、前置零 LLM 拒答门、[citation-gate.ts](src/retrieval/citation-gate.ts)（逐字引用 + PII 占位等价 + 外链防外泄）、[nli-gate.ts](src/retrieval/nli-gate.ts)（轻量化 NLI 数值/极性核验）与 [synthesizer.ts](src/harness/synthesizer.ts)（Stuff / Refine / Compact / Tree Summarize）。 |
| **阶段 7 · 量化评测、排障与运营飞轮** | `Production-Ready` | [metrics.ts](src/evals/metrics.ts)（Recall@K / Precision@K / MRR / NDCG@K / RAG Triad / RGB 抗噪拒答）、[diagnostics.ts](src/evals/diagnostics.ts)（三步低召回排障漏斗 + P01–P12 故障矩阵）、[flywheel.ts](src/observability/flywheel.ts)（反馈与盲区聚类）与 [runner.ts](src/evals/runner.ts)（黄金集批量跑分 + RAGAS 导出 + Keep/Revert 棘轮 + `meowrag eval` CLI）。 |
| **阶段 8 · 高阶范式、GraphRAG、Text2SQL 与本体对接** | `Production-Ready` | [graph-rag.ts](src/storage/adapters/graph-rag.ts)（路径剪枝 + 社区摘要 + `kb_graph_global` 工具）、[text2sql-rag.ts](src/retrieval/text2sql-rag.ts) & [sql-track.ts](src/retrieval/sql-track.ts)（ER/公式库 RAG + 零 `eval` Chain-of-Table + 多表 8 项静态 SQL 守卫）、[agentic-paradigms.ts](src/harness/agentic-paradigms.ts)（CRAG / Self-RAG / 双触发 FLARE / TC-RAG 异常出栈）、[ontology-client.ts](src/integrations/ontology-client.ts) 与 [training-export.ts](src/evals/training-export.ts)（RAFT / Search-R1 离线数据集构造器）。 |
| **阶段 9 · 跨进程原子中台 API、条件 MCP 与运维 CLI** | `Production-Ready` | [router.ts](src/transports/rest/router.ts)（纯检索 `POST /v1/retrieval` + External Knowledge `POST /retrieval`、文档探索 `GET /v1/documents/:id`/`/outline`/`/content`、`POST /v1/documents/grep`、`POST /v1/tabular/ingest`、可开关原子 API `/v1/parse`·`/chunk`·`/rerank`·`/verify`·`/sql/query`·`/graph/global-search`）、[mcp/server.ts](src/transports/mcp/server.ts)（条件注册 `kb_sql_query`/`kb_graph_global`）与 [cli.ts](src/cli.ts)（`ingest`/`query`/`doctor`/`reindex`/`eval`/`export-training` + `--ontology-url`/`--aux-retriever`）。 |

## 核心设计红线

- **零框架领域内核**：TypeScript Strict (ESM) + Zod v4 纯异步单一实现，Fastify v5 与 MCP SDK 仅作最薄协议适配层；可选 peer 依赖（`pg`、`ioredis`、`pdf-parse`、`mammoth`）按需安装，缺库严格 Fail-Closed。
- **纵深安全与硬预算**：Per-Run `Rational` (`BigInt`) Fail-Closed 硬预算、双端 Fail-Closed PII 脱敏、FIDES 污点围栏、JCS+Ed25519 双权威审批回执、OAuth 2.1/RFC 9728·8707 + DNS Rebinding 防护、Dial-Time DNS Pinning SSRF、外部 MCP Host SHA-256 防 Rug-Pull、3 级 Kill Switch。
- **零内置示例的纯净通用模板**：默认启动完全空白的租户实例；业务语料与结构化只读表统一由外部业务包通过 `ServiceContainer.createLocalOffline(...)` 或 REST/MCP 摄取 API 注入。

## 快速开始

```bash
# 1. 安装依赖并运行完整 CI（typecheck + lint + 36 套 / 156 项离线 vitest + build）
npm install
npm run ci

# 2. 启动 HTTP 服务（可按需连接独立 MeowWiki :8020、MeowOntology :8050 或挂载 GraphRAG）
node dist/cli.js serve 127.0.0.1 8000
node dist/cli.js serve --wiki-url http://127.0.0.1:8020 --ontology-url http://127.0.0.1:8050 --aux-retriever graph_rag 127.0.0.1 8000

# 3. 离线运维 CLI（批量入库 / 纯检索排障 / 一键体检 / 黄金集评测 / 训练数据导出）与 MCP Stdio
node dist/cli.js doctor
node dist/cli.js ingest --path ./docs --sqlite-path .meowrag_state.db
node dist/cli.js query "故障码排查" --search-only --sqlite-path .meowrag_state.db
node dist/cli.js eval --dataset ./golden.jsonl
node dist/cli.js export-training --mode search_r1 --sqlite-path .meowrag_state.db --output ./sr1.jsonl
node dist/cli.js mcp-stdio
```

研发宪法与实施记录详见 [AGENTS.md](AGENTS.md)、[PLANS.md](PLANS.md) 与 [incident_response.md](deploy/runbooks/incident_response.md)。
