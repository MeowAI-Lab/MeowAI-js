# MeowRAG 实施计划活文档（ExecPlans）

## 目标与架构基线

构建企业级知识检索 / Agentic RAG 通用服务模板 `MeowRAG`（Node.js 24+ / TypeScript Strict ESM）：
- 零重型框架锁定（Zod v4 领域内核 + Fastify v5 REST/SSE + `@modelcontextprotocol/sdk` Streamable HTTP & Stdio）
- 双档存储（生产 PG16+Redis8+MinIO；本地零 Docker 内存 / 原生 `node:sqlite` WAL+FTS5 替身）
- 4 个可选增强模块同时提供标准 Protocol 接口、插件骨架与可运行实现（外部 MeowWiki 热脑 / GraphRAG+PageIndex / Hybrid·Docling·MinerU 解析 / Track 0 只读 SQL 守卫）
- 纯净零业务示例通用模板：默认空库冷启动，外部业务包通过 `ServiceContainer.createLocalOffline({ initialDocuments, initialSkuRows })` 或 REST/MCP 摄取 API 注入自有语料与只读表

## Progress

- [x] **核心里程碑**：完成 TypeScript Strict + Fastify v5 + `node:sqlite` / PG16 + `@modelcontextprotocol/sdk` 领域内核与全套单元/安全/集成测试落地，全面通过 `npm run ci`、域纯净度门禁与 Eval 门禁。
- [x] **文档解析、清洗、异构分库与多模态全量增强（Phase A–D）**：
  - Phase A：DOCX/HTML 结构化交错解析与无样式标题锚点、PDF 表格 bbox 去重与顺序还原、Chunk `page_no`/单位行/HTML 表格/步骤防腰斩、Fastify 原生 `POST /v1/documents/upload`（单文件/413/ZIP 安全解压）、入库零宽字符清洗与自动 `UNTRUSTED` 污点降级、PDF hex/XMP 等长擦除。
  - Phase B：独立 `cleaner.ts`（跨页页眉/页脚/页码/水印/目录版权页清洗、HTML→Markdown、LaTeX 解析）、PDF 双指标探针（字符数+大图占比）+ 双栏重排 + 字号标题聚类 + `.tex`/`.pptx` 分支、`table-extractors.ts`（lattice/stream 与合并单元格 HTML `<table>`）、单文件 `iterParsePages` 流式解析、重启可复用的持久化 Chunk Embedding 缓存与 `ServiceContainer.startup()` 向量血统门禁。
  - Phase C：`tabular-ingestor.ts`（FAQ 仅索引问题列 + `System1Router` 热缓存同步、目录结构化标量入库）、`FilterPredicateSchema` `attr.<key>` 数值预过滤（含 PG JSONB / SQLite `json_extract`）、`kb_sql_query` Track 0 工具接入 `AgenticRAGHarness`、标准 External Knowledge API（`POST /retrieval`）与多源并发联邦召回。
  - Phase D：`media-store.ts`（内存/本地原子落盘防路径穿越）、`image-ingestor.ts`（路线 ① EXIF 擦除+VLM 描述向量化+结构化 `Citation.image_assets` 防外泄；路线 ② `MultimodalEmbeddingProvider` 跨模态检索与 `TieredImageLibrary` 冷热分层图片库）。
- [x] **切块策略与索引增强全量落地（Stage 2: Phase 2A–2D）**：
  - Phase 2A：统一 `seeding.ts`/`memory-store.ts`/`postgres/store.ts` 三端 `index_text`；修复 PG `plainto_tsquery` 全 AND 坑为安全 OR `to_tsquery` 并新增 `ensureHnswIndex`；标量 `metadataFilter` 下推三套存储 `searchHybrid` 索引层预过滤；`OpenAICompatibleRAGEmbedding` 启用非对称 `role` 指令前缀/分批/截断；双语 8 探针 + `query` 角色血统门禁；`chunking.ts` 补齐代码顶层函数/类边界切分、LaTeX 原子保护（强设 `overlap=0`）、块间 prose 重叠、中文逗号次级拆分与跨页续段选项。
  - Phase 2B：新增 `hierarchical-chunker.ts`（Parent-Child 父子块、Sentence-Window 句子窗口与 `expandRetrievedContext` 自动去重折叠展开），接入 `IngestionWorker` 与 `AgenticRAGHarness`。
  - Phase 2C：新增 `enricher.ts`（带 `prompt_cache_key` 复用的 `ContextualRetrievalEnricher`、`SummaryIndexingEnricher`、`Q2PMultiVectorEnricher` 1:N Multi-Vector 与 `CompositeChunkEnricher`）；`IngestionWorker` 自动联动图/树辅助索引器；`PageIndexTreeRetriever`/`LightweightGraphRAGRetriever` 新增 `rebuildFromStore` 重启重建与安全跨角色社区分桶。
  - Phase 2D：新增 `semantic-chunker.ts`（`SemanticChunker` 句向量谷值切分与 `CoherenceSegmentMerger` 可插拔 NSP 跨段合并）及 `SQLiteKnowledgeStore` `full_authorized` 全授权稠密扫描模式。
- [x] **Embedding 门禁、存储选型与增量同步全量落地（Stage 3: Phase 3A–3D）**：
  - Phase 3A：`embedding-guard.ts` 新增生成式推理模型拒用守卫（`assertNotGenerativeEmbeddingModel`）、`validateEmbeddingProvider` 与各向异性坍缩检测（`maxOffdiagMeanCosine`）；`ServiceContainer.startup()` 无条件执行启动 `"ping"` 维度探活；`OpenAICompatibleRAGEmbedding` 完整支持 `prefix` / `gemini_task_type` / `input_type` 三种非对称协议；`RAGSettings` 新增 Embedding 维度/指令/模式与外溢路径配置。
  - Phase 3B：`PostgresKnowledgeStore` 支持 `hnsw.ef_search` / `hnsw.iterative_scan` 会话级调优与 `raw_rrf_score` 透出；`SQLiteKnowledgeStore` 默认紧凑 `float32` 二进制 BLOB 存储（无缝兼容旧 JSON 字符串）并与 `InMemoryKnowledgeStore` 一同在检索结果中保留 `raw_dense_cosine` / `raw_lexical_score`；新增 `RedisStreamIngestionQueue`（`XREADGROUP`/`XAUTOCLAIM`/DLQ）、`S3BlobSpillStore`/`S3MediaAssetStore` 与 `LocalFileBlobSpillStore` 随机 nonce 原子落盘；`System1Router` 新增 Redis FAQ 同步与异步失效钩子。
  - Phase 3C：`IngestionWorker` 补齐 DLQ 原始字节外溢（`raw_blob_uri`）、告警回调（`onDlqAlert`）与 `listDlq`/`replayDlqJob`；REST `POST /v1/documents` 支持 `?async_mode=true`、移除重复辅助索引写入、`DELETE /v1/documents/:doc_id` 联动清理 `vector_index`/FAQ 缓存与全部辅助索引器，并新增管理员 DLQ 查询与重放接口。
  - Phase 3D：新增蓝绿全量重刷器 `reindex.ts`（`reindexCorpus`）、`meowrag reindex` CLI 子命令及 `evals/metrics.ts` 中 SimANS 过渡环难负例挖掘器（`mineSimansHardNegatives`）。
- [x] **在线查询理解、路由与安全前置过滤全量落地（Stage 4: Phase 4A–4D）**：
  - Phase 4A：补齐 `FilterPredicateSchema` `updated_at` ISO-8601 预校验；GraphRAG / PageIndex / ExternalKnowledgeAPIClient 与 `loop.ts` 全面支持 `category`、`metadataFilter`、`X-Meow-Acl-Roles` 与 `metadata_condition` 前置过滤下推；`buildRetrievalQueries()` 强制锚定原始/改写问句首分支并改用 `Promise.all` 并行 RAG-Fusion；打通 `System1Router` 6 路路由至 `ServiceContainer` 与 `AgenticRAGHarness`。
  - Phase 4B：新增独立模块 `retrieval/query-transform.ts`（`QueryRewriter` 口语纠偏与多轮指代消解、`QueryExpander` 领域同义词扩展、`SelfQueryExtractor` + `mergeFilterGroups` 严格 `AND` 单调收紧、`HyDEGenerator` 精确编码/微调检索器防误触发门禁），全面集成至 `QueryPlanner` 与 `RetrievalLedger`。
  - Phase 4C：加固 `System1Router` 语义缓存全部红线（`isFaqCacheEligible` 拦截否定词/写意图/订单流水号/实时态/个性化/过滤请求、本地短 TTL、向量余弦 `≥ 0.93` 与 Redis 8 `routeAsync` 双向回源），并在 `executeQuery()` 短路前强制执行直接提示注入校验。
  - Phase 4D：MCP `kb_search`/`kb_ask` 对齐 `metadata_filter` 与并行多子查询；`SessionStore.getAuthorizedHistory()` 挂接 `scrubRevokedEvidence` 实现跨轮次权限撤销自动擦除，REST `/v1/query` 与 `/v1/query/stream` 自动透传 `session_id`；`config.ts` 新增 Stage 4 配置项。
- [x] **多路混合召回、精排与后检索提纯全量落地（Stage 5: Phase 5A–5D）**：
  - Phase 5A：修复 `SixStepRerankPipeline` 降级回退 RRF 时批内归一化导致 `scoreFloor` 失效的隐患（检查 `raw_dense_cosine`/`raw_lexical_score` 真实信号），支持可配置送排池上限与 `maxChunksPerDoc`；修复 `HttpRAGReranker` 喂完整正文（防 FAQ/Q2P 丢失答案语义）+ 非法分保护与 Sigmoid logit 归一化；`applyRecencyDecay` 支持 `recency_exempt` 经典文档豁免；增强 `MockRerankerProvider` 精确符号与否定极性冲突感知。
  - Phase 5B：新增独立模块 `retrieval/post-retrieval.ts`，完整闭环 6 步后检索提纯严格协作顺序：① 前置去重 `deduplicateCandidates`（含数值事实护栏防版本条款误合并）→ ② Cross-Encoder 精排 → ③ 截断前时效衰减 → ④ 向量融合 MMR（`mmrSelectHybrid`）或长文档 RSE 连续段动态缝合（`extractRelevantSegments`）→ ⑤ 按需引用保真抽取式压缩（`compressEvidenceContext`，100% 兼容 `VerbatimCitationGate`）→ ⑥ `longContextReorder`。
  - Phase 5C：新增独立模块 `retrieval/advanced-scoring.ts`，提供零重依赖的 `SparseVectorProvider`/`LearnedSparseRetriever`（SPLADE / BGE-M3 稀疏词权通道，含严格前置过滤）与 `TokenVectorProvider`/`colbertMaxsimScore`/`ColBERTLateInteractionReranker`（ColBERT Token 级 MaxSim 晚交互精排器）。
  - Phase 5D：新增 Stage 5 `RAGSettings` 配置项并贯通 `ServiceContainer`、`AgenticRAGHarness` 与 `ChunkHandleRegistry`。
- **2026-12-24（Stage 6 上下文编排、接地生成与防幻觉/防注入护栏 Phase 6A–6D）**：
  - Phase 6A：`UnicodeAndInjectionProcessor` 按 `tool_call_id` 缓存稳定 128-bit Nonce 幂等围栏（消除多轮 Prompt Cache 击穿）+ 全量零信任边界声明 + 闭合标签逃逸与注入正则加固；`VerbatimCitationGate` 修复 PII 占位符引用误杀、新增陌生外链与危险 URI 拦截及 `page_no`/`line_range`/`image_assets` 回填。
  - Phase 6B：新增前置零 LLM 拒答门（`enablePreLlmRefusalGate`，精排低于 `scoreFloor` 零调用直接短路拒答）；新增独立轻量 NLI 忠实度门禁 `src/retrieval/nli-gate.ts`（数字/代码篡改检测、否定极性翻转拦截 + 可插拔 `NLIEntailmentProvider`）。
  - Phase 6C：新增独立多模式长证据响应合成器 `src/harness/synthesizer.ts`（`stuff` / `refine` / `compact` / `tree_summarize` / `auto`），全流程守恒 Prompt Cache、硬预算与逐字+NLI 双门禁。
  - Phase 6D：补齐 `compaction.ts` Step 3 `microCompactToolHistory` 与中英混排精确 Token 估算（含 `thinking_blocks`），贯通多轮历史注入、控制面 Tier-3 开关（`forced_fallback_model` / `force_human_escalation`）与 Stage 6 `RAGSettings`。
- **2026-12-24（Stage 7 量化评测、故障排障与持续运维飞轮 Phase 7A–7D）**：
  - Phase 7A：扩展 `src/evals/metrics.ts` 支持分级 `ndcgAtK`、Judge 防标签逃逸、生成侧 **RAG Triad**、**RGB 四维鲁棒性** 与 **ARES 95% 统计置信区间**；统一 `audit.ts` PII 扫描并补全 `telemetry.ts` `kb_sql_query`、`p95/p99` 与 `summary()`。
  - Phase 7B：增强 `RetrievalLedger`（原始分、丢弃统计、Prompt 摘要）；新增 `src/evals/diagnostics.ts`（低召回三步排障漏斗 + 12 类故障矩阵 `P01–P12`）并升级 `src/evals/macro-evals.ts`。
  - Phase 7C：新增 `src/observability/flywheel.ts`（持久化 `FeedbackStore`、盲区聚类与黄金集导出），将 `telemetry` 与 `flywheel` 接入 `ServiceContainer.executeQuery()` 并新增 5 个薄运维/反馈 REST 端点。
  - Phase 7D：新增 `src/evals/runner.ts` 统一黄金集批量跑分器（含 RAGAS 导出与 Keep/Revert 棘轮）与 `meowrag eval` CLI。
- [x] **阶段 8：高阶 RAG 范式、独立算法模块与平级 MeowOntology 解耦对接（Phase 8A–8E 全量同步）**：
  - 独立平级服务 `MeowAI-js/MeowOntology`（`@meowai/ontology`，`:8050`）实现四元组（对象/有向关系/因果规则/L1-L2 动作门禁）、租户/ACL 前置过滤与 `node:sqlite` WAL 持久化。
  - Phase 8A：新增内部纯算法模块 `src/retrieval/bm25.ts`（`OkapiBM25Index`）并接入 `InMemoryKnowledgeStore`；升级 `LightweightGraphRAGRetriever` 路径剪枝（`DefaultGraphPathPruner` + 扇出上限）与 `kb_graph_global` 社区综述工具。
  - Phase 8B：新增 `src/retrieval/text2sql-rag.ts`（`SchemaFormulaRegistry` + 零 `eval()` `ChainOfTableExecutor`），并在 `SafeReadOnlySQLTrack` 新增多表 `registerReadonlyTable()`。
  - Phase 8C：新增 `src/harness/agentic-paradigms.ts`（`CRAGController`、`SelfRAGReflector`、双触发 `ActiveFLARERetriever`、`TCRAGExecutionStack` 接入 `AgenticRAGHarness`）。
  - Phase 8D：新增 `src/integrations/ontology-client.ts`（`RemoteOntologyClient`）、`OntologyClientProtocol` 与 `OptionalPluginRegistry.ontology_client` 槽位。
  - Phase 8E：新增 `src/evals/training-export.ts`（RAFT 抗噪开卷 SFT 与 Search-R1 RL 轨迹离线构造器）。
- [x] **阶段 9：跨进程原子 REST API、条件 MCP 扩展与运维 CLI 补全（Phase 9A–9C 双端对齐落地）**：
  - Phase 9A：新增 `ServiceContainer.retrieveEvidence()` 与 REST 纯检索（`POST /v1/retrieval` + External Knowledge 兼容 `POST /retrieval`）、文档只读探索（`GET /v1/documents/:doc_id`、`/outline`、`/content`、`POST /v1/documents/grep`）及表格/FAQ 专用入库（`POST /v1/tabular/ingest`）。
  - Phase 9B：新增可开关原子能力 API（`POST /v1/parse`、`/v1/chunk`、`/v1/rerank`、`/v1/verify`、`/v1/sql/query`、`/v1/graph/global-search`，由 `enable_atomic_apis` 控制）与条件注册 MCP 工具（`kb_sql_query`、`kb_graph_global`）。
  - Phase 9C：升级 `src/cli.ts`（补齐 `eval` 子命令；为 `serve`/`mcp-stdio` 增补 `--ontology-url` 与 `--aux-retriever`；新增 `ingest`、`query`、`doctor`、`export-training` 离线运维子命令）。
