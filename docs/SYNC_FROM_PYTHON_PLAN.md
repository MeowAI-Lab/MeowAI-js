# MeowAI-js 同步改造计划清单（对齐 MeowAI-python Wave 1–5 + 双模式三面升级）

> **目标仓库**：`/Users/miumiu/Desktop/AgentProjects/MeowAI-js`（TypeScript 5.8 / Node.js 24+ / Fastify v5 / Zod v4 / `@modelcontextprotocol/sdk` / Vitest 3）
> **拍板基线**：
> 1. `MeowCore` 严格保持 Layer-0 纯库（无独立 CLI、无 HTTP/MCP 端口）；
> 2. `MeowFlow` 外层坚持 **选项 B**（零 `@langchain/*` / `@langchain/langgraph`，纯自研生产级状态图 + 真 PG16/Redis Streams 适配器）；
> 3. `MeowHarness` 纳入交互式终端 `meowharness chat` REPL，**不暴露** HTTP/MCP `codeact`（仅保留进程内 SDK）；
> 4. 外部重基建（`pg` / `ioredis` / 云沙箱 / OPA HTTP）均保留可选 peer 依赖 + 零 Docker 离线全绿测试路径。

---

## Wave 1 · `MeowCore`（Layer-0 共用基座 M1–M9 抽沉 + P0 修复）

- [x] **P0 既有模块修复与补强**：
  - `src/governance.ts`：`KILL_SWITCH_ALIASES` 增补 `"tool_disabled" -> TOOL_SHEDDING`；补 `TrustLadderTier`、`CanonicalPolicyAction`、`toCanonicalPolicyAction()`、`FiveTierOpaPolicyEngine.fromDeclarativeRules()`；清理默认规则中的硬编码示例字面量。
  - `src/adapters.ts`：`NormalizedStopReason` 增补 `"pause_turn"` 与 `"requires_action"`；汇总 `usage.iterations`；新增 `validatePinnedModelId()`（拦截 `:latest` / `-latest`）。
  - `src/llm-gateway.ts`：`buildPromptCacheKey()` 取消对 `frozenToolNames` 的隐式 `sort()`，保留原始工具声明顺序以暴露 KV-Cache 漂移。
  - `src/evaluation.ts` & `src/eval-runner.ts`：向后兼容扩展 `runFourVerifierProbes` 支持可选 `shortcutScore` 与 `rewardValid`，分离基建异常与模型失败口径。
  - `src/billing-store.ts`：基于 `node:sqlite` 为 `SqliteTeamFinOpsStore` 补齐两阶段持久化 `reserve` / `commit` / `lockFailClosed`（`finops_reservations` 表）。
  - `src/observability.ts` & `src/otel-exporter.ts`：补 `parent_span_id`、`GenAIOperationName`、`TailBasedSampler`、`sanitizeMetricLabel()`、W3C `parseW3cTraceparent()` / `formatW3cTraceparent()`、`computeUnitEconomics()` 与异步批量 `AsyncBatchOtlpExporter`。
  - `src/protocol.ts`：新增 Fastify 流式请求体上限防线 `registerStreamingBodyLimitHook()`（兼顾 `Content-Length` 预检与 chunked 413 兜底）、`sseResponseHeaders()`、`formatSseHeartbeat()`。
  - `src/tool-validation.ts`：补 `JsonSchemaTransformer`、`lintStrictSchema()`、`validateFieldOrdering()`。
- [x] **P1 新增 9 个 M1–M9 共用原语模块**：
  - `src/budget.ts`（M1：`RunBudgetController` 4D + `Rational` 硬顶 + 90% Wrap-Up、`LoopDetector` 含 `A-B-A-B` 交替循环检测、`DualBucketRateLimiter`、`ServiceTier` 折扣因子）；
  - `src/resilience.ts`（M2：`ThreeStateCircuitBreaker`、`TimeoutPolicy`、`ModelSlotRegistry`、`cleanOptionsForFallback()`、`validateToolCallPairing()`、`BidirectionalFallbackPolicy`）；
  - `src/cache-monitor.ts`（M3：`PromptCachePolicyManager` 逐轮字节 Diff、`ArtifactOffloader` 磁盘 `.task_outputs/` + TTL 回收、`ExactContentHashCache`、`RequestCoalescer`、`HysteresisCompactionController`、`projectToolPairClosure()`、`truncateToLastCompaction()`、`computeRealContextWatermark()`）；
  - `src/fides.ts`（M4：`FidesTaintGuard` 双轴污点格、`checkEgressMarkdownImages()`、`wrapUntrustedData()`、`anonymizeForHumanReviewer()`、`stripEgressFileMetadata()`）；
  - `src/shell-guard.ts`（M4：`ShellAstGuard` 复合命令拆解、wrapper 解包、空格边界前缀、默认硬禁 `git reset --hard` / `git checkout --(?:\s|$)` / `git clean -f`）；
  - `src/journal.ts`（M5：`WorkflowJournal` 原子创建 + 抗尾行撕裂 JSONL + SHA-256 语义键、`makeIdempotencyKey()`、`verifyToctouState()` / `ToctouDriftError`）；
  - `src/sandbox-protocol.ts`（M6：`SandboxProvider` OpenEnv 四原语 + `exportArtifact`、`ManagedSandboxSession` `try...finally` 必毁、`runInIsolatedProcessGroup()`、`MANDATORY_DOCKER_HARDENING_FLAGS`、`buildMinimalSandboxEnv()`、`PendingStartJournal`）；
  - `src/skills-kit.ts`（M7：`parseSkillMarkdown()` YAML Alias-Bomb 防护、`SkillCatalog` L1/L2/L3、`IsolatedMcpHostPool` + `ToolRugPullGuard`、`ToolResultEnvelope`）；
  - `src/verifier-kit.ts`（M9：`ReleaseBundle`、`formatLinterPrompt()`、`extractSentinelJson()`、`runIsolatedNodeOrPythonVerifier()` 缺失报告判失败、`executeVerifierProbes()`、`computeTrajectoryMetrics()`、`bradleyTerryRankings()`、`TemperatureScaler`、`FaultInjectingMockLLM`）。
- [x] **导出、文档与验收**：更新 `MeowCore/src/index.ts`、`package.json`、`README.md`；新增 `tests/wave5_shared_foundation.test.ts`；通过 `(cd MeowCore && npm run ci) && make eval-gate`。

---

## Wave 2 · `MeowGate`（去重委派 + P0–P2 + 三面双模式 & 全套 CLI）

- [x] **P0 修复与 `@meowai/core` 深度去重**：清理浮动模型别名并接入 `validatePinnedModelId()`；将熔断器、缓存、CJK 分词、`WorkflowJournal`、8-Encoding 脱敏、Markdown 外链拦截、Schema 校验、`bradleyTerryRankings`、OTLP 导出与 `TailBasedSampler` 委派 `@meowai/core`；`ThreeTierKillSwitch` 改建于 `StandardKillSwitchController` 并暴露 `release_bundle`；接入 `registerStreamingBodyLimitHook`。
- [x] **P2 补强**：`CalibratedCheapJudge.judge()` 补 `reward_valid` 与 `failSoftOnJudgeError`；升级 `MeowGate/evals/promptfooconfig.yaml`。
- [x] **三面双模式 + CLI**：
  - SDK：新增端到端 `runPipeline()`、原子 `decideSystem1()`、`getOfflineBatchResults()` 及 `src/index.ts` 顶层导出；
  - REST：新增 `POST /v1/pipeline`、`POST /v1/decide`、`POST /v1/batches/online`、`POST /v1/batches/advise`；
  - MCP：新增 `meowgate_run_pipeline`、`meowgate_guard_ingress`、`meowgate_decide`、`meowgate_submit_batch`、`meowgate_get_batch_results`（共 10 工具）；
  - CLI：新增 `pipeline`、`extract`、`guard ingress|action`、`judge`、`decide`、`batch advise`（拒绝/失败返回非零退出码）。
- [x] **测试与验收**：新增 `tests/integration/wave5_sidecar_contracts.test.ts` 与 `tests/integration/dual_mode_surfaces_and_cli.test.ts`；通过 `make verify-gate`。

---

## Wave 3 · `MeowFlow`（选项 B 外层增强 + 7 槽洋葱栈 + 去重 + 双模式 & CLI）

- [x] **P0 & P1**：`CapabilityBus.executeToolCall` 不吞 `InterruptSignal`；锁定 7 槽严格洋葱顺序并新增 Slot 7 `src/harness/capabilities/verifier-gate.ts`；打通真实结算美元到 OTel `chat` Span 与 `exportToOtlp()`；修复 `SevenTierModelRouter` 与 `REFUSAL` 双向 Fallback；全面委派 `@meowai/core`；`OpaHttpPolicyAdapter` 接真 `fetch`。
- [x] **P2（选项 B 外层内核 + 真持久化 + 事件流 + 故障演练）**：`StateGraph` 补 `RuntimeContext<ContextT>`、`heartbeat()`、`defer: true`、`bindTemporalBridge()`；`PostgresDbosStore` 完整实现 `DurableExecutionBackend` + `PostgresVectorStore`；乐观锁 `OptimisticVersionedRecord`、`exportArtifact()` + `CloudSandboxBackendAdapter`；默认装配 7 槽 `CapabilityBus`、pub-sub 真流式 SSE（`stream_mode` + 心跳）、`/api/workflows/:workflowName/runs`、`double_texting`、Webhook/Cron、SLA T+24h 自动取消、`DurableStreamQueue` 真 Redis Streams + DLQ、`releaseBundle()` / 粘性金丝雀 / 只读影子流；升级 `MeowFlow/evals/promptfooconfig.yaml`。
- [x] **三面双模式 + CLI**：
  - SDK：新增 `listCapabilities`、`componentGuard`、`componentPolicyCheck`、`componentCompact`、`componentRoute`、`componentBudgetEstimate`、`componentVerify` 及 `src/index.ts` 顶层导出；
  - REST：新增 `GET /v1/workflows`、`GET /v1/runs/:runId`、`GET /v1/components`、`POST /v1/components/{guard,policy-check,compact,route,budget-estimate,verify}`；
  - MCP：`flow_start_run` 支持 `workflow_name`，新增 `flow_list_workflows`、`flow_resume_run`、`flow_steer_run`、`flow_abort_run` 与 5 个 `flow_component_*`（共 12 工具）；
  - CLI：新增 `run -p [--workflow] [--session-id] [--output-format] [--json-sentinel]`、`workflows`、`resume`、`sessions`、`component *`。
- [x] **测试与验收**：新增 `tests/unit/wave5_p2_and_fault_drills.test.ts` 与 `tests/integration/dual_mode_surfaces_and_cli.test.ts`；通过 `make verify-sop`。

---

## Wave 4 · `MeowHarness`（1120 行主循环瘦身 + 8 大载具打实 + 去重 + 双模式 & `chat` REPL）

- [x] **P0 & P1**：拆分 1,120 行 `src/core/loop.ts` 为 `core/session.ts`、`core/recovery.ts`、`core/dispatch.ts` 与极简 `core/loop.ts`；同步 `maxSteps` 最后一步/90% 优雅收尾、`prompt_too_long` 应急压缩重试、二阶 `CONTINUATION_PROMPT`、5xx 切模、`A-B-A-B` 交替循环与 Hook `additional_context` 注入；全面委派 `@meowai/core`（SQLite 持久化防重放 `DualAuthorityReceiptVerifier`、危险 git 硬禁、OTLP 导出）；`PlanModeController` 支持 `preserveStaticToolPrefix` 双档策略并更新 `AGENTS.md`；`surfaces/app.ts` 接入 `registerStreamingBodyLimitHook`。
- [x] **P2（8 大自治载具）**：新增 `vehicles/workspace/aci-tools.ts`（`ReadFile`/`EditFile`/`ApplyPatch`/`Glob`/`Grep`/`ShellExec`/`TodoWrite` + `buildBuiltinAciTools`）；进程内受限 CodeAct + `CloudSandboxAdapter`；`GSSCContextBuilder` 6 抽屉 + 磁盘 TTL `SpillStore` + 独占 `"wx"` 归档 + `<original_question>` + 字节级 KV-Cache 监测；12 事件 + `HookEngine.loadFromJson()` 双引擎；Skills L2/L3 + `vehicles/extensibility/scaffolding.ts`（`LongHorizonScaffolder` + `runEntropyDocGardeningCheck`）+ `GOALS.md` & `PROMPTS.md`；`FourPartSubagentBrief` + `SubagentRunner` + 真 `git worktree` + `DynamicWorkflowRunner` + `DispatcherStateController`；新增 `vehicles/verifier/harbor-runner.ts`（`HarborIsolatedVerifier` + 默认挂载 `MultiStageStopVerifier`）；`LessonPatternInstinctPromoter`；收紧 `deploy/k8s.yaml` 53 端口；升级 `evals/promptfooconfig.yaml`。
- [x] **三面双模式 + CLI（含 `chat` REPL，不暴露 HTTP/MCP `codeact`）**：
  - SDK：补 `getRun`、`arewindSession`（4 模式）、`skillsRoot`、`listComponents`、`componentPolicyCheck`、`componentVerify`、`componentCompact`、`componentListSkills`、`componentActivateSkill`、`componentRepoMap`、`componentDocGardening`、`releaseBundle()` 及 `src/index.ts` 顶层导出；
  - REST：新增 `GET /v1/runs/:runId`、`POST /v1/sessions/:sessionId/rewind`、`GET /v1/components`、`POST /v1/components/{policy-check,verify,compact}`、`GET /v1/components/skills`、`POST /v1/components/skills/:name/activate`、`GET /v1/components/{repomap,garden}`；
  - MCP：补全 14 工具（控制面 + 载具单调），静态测试断言绝不暴露 `check_inbox` / `remove_worktree` / `codeact`；
  - CLI：修复失败非零退出码，`run`/`serve`/`mcp-stdio` 增补 `--workspace` / `--skills-dir` / `--config-dir` / `--json-sentinel` / `--session-id` / `--max-steps`，新增 `chat` REPL 与 `verify` / `policy-check` / `skills` / `repomap` / `scaffold` / `garden` / `sessions`。
- [x] **测试与验收**：新增 `tests/unit/wave5_p2_vehicles.test.ts` 与 `tests/integration/dual_mode_surfaces_and_cli.test.ts`；通过 `make verify-harness`。

---

## Wave 5 · 全仓门禁加固与文档同步

- [x] 更新 `scripts/check_domain_purity.mjs` 新增 `checkSharedFoundationAntiDrift()`（禁 `MeowCore`/`MeowHarness` 引入第三方编排框架；禁子仓重复定义 `@meowai/core` 核心基础设施样板）。
- [x] 同步设计清单与更新本清单全部状态。

---

## Wave 6 · 全 9 仓端到端终检

- [x] 执行 `make verify`，确认输出 `ALL_9_OF_9_MEOWAI_JS_REPOS_PASSED_100PCT_CI` 且工作区无临时垃圾文件。
