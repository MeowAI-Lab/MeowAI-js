# MeowFlow (`@meowai/flow`) 实施计划活文档（ExecPlans）

## 目标与架构基线
与 Python 版 `MeowFlow` 保持 1:1 零遗漏功能与安全等价的 TypeScript Strict (Node.js 24+) 服务模板：
- **外层**：Pregel `StateGraph` + `workflow()`/`step()` + `DeltaChannel` + `Send` + `Subgraph` + `Double Texting` 原子准入锁 + 3 档持久化引擎（`node:sqlite` `SQLiteCheckpointer + WorkflowJournal` / `DBOSPostgresRuntime` + `PostgresDbosStore` / `TemporalDurableRuntime` + `TemporalLiveRuntimeBridge`）+ 零副作用 `interrupt()` + `EffectLedger` + `IdempotencyOutbox` + LIFO `SagaOrchestrator` + `SlaTimerEvaluator`。
- **中层**：拓扑排序 10 阶段 `CapabilityBus` + 有界 `BoundedAgentLoop` + 6 大核心零件（`ContextCompactionCapability`、`ExactBudgetAndLoopGuardCapability`、`ResilienceAndGatewayCapability`、`PolicyAuthzCapability`、`SecurityGuardrailCapability`、`ObservabilityCapability`）+ 5 大可选扩展槽（`MeowRAG`、`MeowWiki`、`DualTimelineMemoryStore`、多智能体与长程任务、Skills/MCP Host 防 Rug-Pull）。
- **底层**：`LocalWorkspaceFilesystem` (`O_NOFOLLOW` + Read-before-Write) / `VirtualStateFilesystem` / `WorkspaceCheckpointer` + 5 档沙箱（`NoSandbox` / `LocalOS` / `HardenedDocker` + `DockerCliSandboxRunner` / `MicroVM` / `InProcessPTCSandbox`）+ `DnsPinningSsrfGuard` / `ZeroCredentialEgressProxy` / `SafeArchiveGuard`。
- **传输层 & 评测飞轮**：`MeowFlowService` (SQLite WAL 持久化) + Fastify v5 REST/SSE-AG-UI + A2A v1.0 + `@modelcontextprotocol/sdk` Streamable HTTP/Stdio + Webhook HMAC 防重放/DurableStreamQueue/Cron Guard + 反作弊评测飞轮。

## Progress
- [x] **M5-1**: 源码全量审计与 `@meowai/flow` 脚手架初始化。
- [x] **M5-2**: 领域内核、Pregel 状态图引擎与 3 档持久化存储全量移植。
- [x] **M5-3**: `CapabilityBus`、6 大核心中间件、5 大扩展槽与底层安全工作区/沙箱全量移植。
- [x] **M5-4**: 评测飞轮、Fastify REST/SSE/A2A、MCP Server、触发器、CLI 与生产部署资产全量移植。
- [x] **M5-5**: 18 个测试套（72 条用例）1:1 移植并通过 `npm run ci` + 域纯净度门禁与 Eval 门禁。
