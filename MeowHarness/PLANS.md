# MeowHarness (`@meowai/harness`) 实施计划活文档（ExecPlans）

## 目标与架构基线
与 Python 版 `MeowHarness` 保持 1:1 零遗漏功能与安全等价的 TypeScript Strict (Node.js 24+) 服务模板：
- **极简内核**：0 图编排框架原生异步 `while` 主循环（`PureHarnessLoop` + 唯一治理主脊 `executeGovernedTool` + `LiveTurnControl`）+ 不可变 JSONL & `node:sqlite` FTS5 Transcript 存储 + 可选常驻 `AlwaysOnDaemon`。
- **八大重型外围载具**：安全工作区与 5 档零密钥沙箱、分层上下文压缩与缓存监控、10 事件 Hooks/6 权限模式 PlanMode、Shell 7 级 AST + OPA + Ed25519 双权威回执 + FIDES/PII、Skills/MCP/MeowRAG/MeowWiki/双时间轴记忆、子代理隔离与 Worktree/TaskDAG、强制外部真值 Verifier 与 Harbor 4 探针、精准有理数预算与跨厂商容灾、OTel GenAI 7 铁律可观测性。
- **多协议服务面**：`MeowHarnessService`（SQLite WAL 持久化）+ Fastify v5 REST/SSE-AG-UI/ACP + `@modelcontextprotocol/sdk` Streamable HTTP & Stdio + CLI（`info`/`run -p`/`serve`/`mcp-stdio`）。

## Progress
- [x] **M6-1**: 源码全量审计与 `@meowai/harness` 脚手架初始化。
- [x] **M6-2**: 领域内核、测试替身、事件溯源 Transcript 与工作区/沙箱全量移植。
- [x] **M6-3**: 上下文压缩、预算网关、Hooks/PlanMode、安全策略、FIDES/PII、扩展槽、子代理与 OTel 全量移植。
- [x] **M6-4**: 强制 Verifier、原生 `while` 主循环、Daemon、评测飞轮、多协议服务面、CLI 与生产部署资产全量移植。
- [x] **M6-5**: 13 个测试套（30 条用例）1:1 移植并通过 `npm run ci` + 域纯净度门禁与 Eval 门禁。
