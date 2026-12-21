# MeowWiki 实施计划活文档（ExecPlans）

## 架构基线
`@meowai/wiki` 是从 `MeowAI-python/MeowWiki` 1:1 严格迁移至 TypeScript Strict / Node.js 24+ 的独立企业级 LLM Wiki 服务模板（`:8020`）：
- **核心引擎**：`node:sqlite` WAL+FTS5 / PG16+Redis 8 + Obsidian 双向 Vault + 3 层防缩水合并 + WeKnora 表格行/质量守卫 + SurfSense 绝对尺度混合融合 + QMD 0-LLM `/probe` & `BEGIN EXCLUSIVE` 锁 + `IngestCommitCoordinator` + 游标分批 2 阶 Lint + 五视图/Mermaid 修复编译 + `SKILL.md` ZIP 反向导出 + Codex `thread_polluted` 门禁。
- **跨模板契约**：零共享库表、零进程内兄弟包依赖（仅依赖 `@meowai/core`）、零 Token Passthrough、W3C `traceparent` 透传、独立 `aud` 服务凭证。

## Progress

- [x] **M3.1**：包脚手架、核心领域/错误/上下文、安全原语、YAML 防御与 `raw/` 守卫。
- [x] **M3.2**：`SQLiteWikiStore` (`node:sqlite` WAL+FTS5 + CJK + ACL 预过滤)、`PostgresWikiStore` (PG16 FTS+RLS+Advisory Lock)、`ObsidianVaultSync`。
- [x] **M3.3**：`KnowledgeWikiCompiler`、`WikiIngestEngine`、`WikiSearchEngine`、`WikiQueryEngine`、`WikiLinter`、`WikiDreamingEngine`、`WikiMultiViewCompiler`、`exportWikiSkillZip`、`evaluateWikiFiveKpis`。
- [x] **M3.4**：`WikiService`、Fastify v5 `/v1/wiki/*` REST、Stateless MCP Server (`/mcp` & `mcp-stdio`)、`MeowWikiClient` SDK、`RemoteRagFallbackClient`、CLI 与生产部署资产。
- [x] **M3.5**：10 套单元/集成/安全回归测试（20 用例）全量通过与 `verify_all.sh kb` 跨仓门禁验收。
