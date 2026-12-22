# MeowFlow (`@meowai/flow`)

**「编排框架 + 可插拔 Harness 零件」企业级通用服务模板（TypeScript / Node.js 24+）**：宏观流程写死，局部能力插拔。

- **外层（Deterministic State Graph + Durable Execution）**：确定性状态图 + 持久化引擎（默认零 Docker Node 原生 `node:sqlite` `SQLiteCheckpointer + SHA-256 WorkflowJournal` 单进程持久层；`DBOSPostgresRuntime` / `PostgresDbosStore` 与 `TemporalDurableRuntime` / `TemporalLiveRuntimeBridge` 为 **Adapter / Experimental** 适配层），内建零副作用 `interrupt()`、Time-Travel / Fork、Outbox 幂等与 LIFO Saga 补偿。
- **中层（Orthogonal `CapabilityBus` / Middleware Slots）**：声明式拓扑排序的 10 阶段洋葱拦截总线，内置 6 大核心 Harness 零件（上下文压缩、精准 `Rational` 美元硬预算与防死循环、OPA/规则权限与 JCS+Ed25519 双权威审批、FIDES 污点与双端 PII 护栏、OTel GenAI 可观测、重试容灾与 7 层模型网关）及 5 大可选业务扩展槽（无耦合外挂 `MeowRAG` / `MeowWiki` 证据槽、双时间轴记忆、多智能体与长程任务、Skills/MCP/A2A）。
- **底层（Optional Unified Workspace / Sandbox）**：按需启用的零密钥计算面接口（全异步 `node:fs/promises` `LocalWorkspaceFilesystem` + OpenEnv `SandboxRuntimeProtocol`），支持 `NoSandbox` / `LocalOS` / `Docker (6旗标)` / `MicroVM` / `InProcessPTC` 5 档后端与出网凭据注入代理。
- **纯净零示例通用模板**：不预置任何行业示范流程或虚构目录；业务工作流由外部业务包直接装配 `StateGraph`、`CapabilityBus` 与可选 `SandboxRuntimeProtocol`。
- **生产鉴权与探针契约**：非开发态（`NODE_ENV=production` 等严格环境判定，不可被 `MEOW_ENV=dev` 降级）强制启用 32+ 字节 `MEOWFLOW_HMAC_SECRET` / `MEOW_HMAC_SECRET` 验签 `v1.*` Bearer Token 并禁用一切静态 Dev Token；`GET /healthz` 与 `GET /readyz` 豁免 Host DNS-Rebinding 校验以兼容 K8s kubelet Pod-IP 探针，`/readyz` 在 `GLOBAL_KILL` 时返回 HTTP 503。

## 快速开始

```bash
# 1. 安装依赖（Node.js 24+，零 Docker，内置 node:sqlite）
npm install

# 2. 运行全量静态检查、离线单测、跨引擎/跨沙箱契约测试、安全回归与构建
npm run ci

# 3. 查看模板架构元信息
node dist/cli.js info

# 4. 启动统一双协议 HTTP 服务（Fastify REST/SSE-AG-UI + A2A v1.0 + MCP Streamable HTTP /mcp）
node dist/cli.js serve 127.0.0.1 8010

# 5. 以标准 MCP Stdio 模式接入外部 Agent（日志纯走 stderr，零 stdout 污染）
node dist/cli.js mcp-stdio
```

详见研发宪法 [AGENTS.md](AGENTS.md)、实施活文档 [PLANS.md](PLANS.md) 与应急响应手册 [incident_response.md](deploy/runbooks/incident_response.md)。
