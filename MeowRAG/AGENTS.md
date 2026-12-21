# MeowRAG 仓库研发宪法（AGENTS.md）

> 以磁盘源码与自动化测试实测为准；本文件若与代码冲突，优先以代码与测试为准并同步修订本文。

## 1. 项目定位与不可违背的架构边界

- **项目名称**：`MeowRAG` — 企业级知识检索 / Agentic RAG 通用服务模板，通过同一零重型框架领域内核同时对外暴露 **REST API（+ SSE）** 与 **标准 MCP Server（Streamable HTTP + Stdio）**。
- **零锁定分层原则**：
  - `src/domain/`：**严禁引入 Fastify、MCP SDK、数据库驱动等外部框架依赖**（仅允许 Node 标准库与 `zod`）。
  - `src/transports/`：仅作最薄协议适配，禁止在路由或 MCP Tool 内写检索算法、预算逻辑或安全裁剪。
  - **纯异步单一实现**：核心 I/O 与编排只维护一套 `async` 实现，杜绝双轨漂移。
- **双档存储策略**：
  - 生产权威源：PostgreSQL 16（`pgvector` + FTS + RLS）+ Redis 8 + MinIO/S3。
  - 本地离线开发与 CI 档位：零 Docker 内存 / 原生 `node:sqlite` WAL+FTS5 替身 + `MockLLMProvider`。

## 2. 安全、预算与正确性零容忍红线

1. **绝不信任 LLM 传入身份参数**：`tenant_id`、`user_id`、`acl_roles` 只能由验签认证上下文经 `AsyncLocalStorage` 注入，且强制在**索引层 Pre-Filtering** 过滤，严禁 Post-Filtering。
2. **硬预算铁律（`src/gateway/budget.ts`）**：金额统一用 `@meowai/core` 精确 `Rational` (`BigInt`)；调用前互斥锁内 Worst-Case 预扣；底层客户端强设 `max_retries=0`；**严禁将 `reasoning_tokens` 加到 `output_tokens` 重复计费**；超时/异常/未完成立即 `budget.block()` 永锁且绝不退款。
3. **Prompt Cache 守恒**：静态 `tools` 数组逐字节不变，通过 `allowed_tools` 收窄可用工具；严禁把毫秒时间戳、随机 UUID 或动态检索切片塞进 System Prompt 前缀。
4. **压缩绝不拆散工具对**：`sawtoothSnipCompact` 必须按 `(assistant tool_calls, tool results)` 原子对裁剪；上下文占比按 `input_tokens + cache_read_input_tokens` 核算。
5. **抗幻觉逐字引用门禁**：所有对外知识回答必须经 `VerbatimCitationGate` 校验 `doc_id`、`chunk_id` 与原文逐字片段，伪造直接拒答。
6. **Fail-Closed 安全默认**：PII 脱敏故障、Pinned Key 缺失、SQL 守卫异常均**直接阻断**，绝不降级放行；严禁将任何 API Key 或明文凭证写入仓库。

## 3. 常用研发与验证命令

```bash
npm run ci         # typecheck + eslint + vitest + tsc build
npm test           # 运行全部 Vitest 离线单测与回归门禁
npm run typecheck  # TypeScript strict 校验
npm run lint       # ESLint 静态检查
```
