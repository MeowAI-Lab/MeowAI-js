# MeowGate (`@meowai/gate`)

**企业级「轻量无循环 / System-1 决策与批处理 + 前置路由器 / 守门员 / 低成本裁判」TypeScript 通用服务模板**。

承接企业 60%–70% 不应进入 Agent Loop 的高频 AI 需求（工单分类、意图路由、合同/票据多模态结构化抽取、0-LLM 合规初审、百万条离线清洗），同时通过 **TypeScript Sidecar SDK / Fastify v5 REST+NDJSON / Stateless MCP（2026-07-28）/ A2A v1.0** 充当 `MeowFlow` 与 `MeowHarness` 的前置路由器、盲输出安全守门员与低成本去偏裁判。

## 能力就绪度矩阵（Capability Readiness Matrix）

| 能力模块 | 当前状态 | 说明 |
| --- | --- | --- |
| 签名 Bearer 鉴权（拒绝伪造头）、Kill Switch 鉴权与 Fail-Closed 枚举、出站文件元数据剥离 | `Production-Ready` | 全量覆盖 HTTP 安全负向测试、K8s `/healthz`/`/readyz` 探针豁免与 `/metrics` 生产鉴权。 |
| OpenAI-Compatible 路由/裁判传输层 + OpenAI / Anthropic / Gemini 真实 50% 折扣异步 Batch HTTP 适配器 | `Production-Ready` | 默认确定性零 500 本地模式；配置 `MEOW_LLM_PROVIDER=openai_compat`（自动映射逻辑别名与推理模型参数）及 `MEOWGATE_BATCH_PROVIDER_MODE=http` 可直接对接云端模型与 50% Batch。 |
| 磁盘 `node:sqlite` WAL 离线批处理持久化、`WorkflowJournal`/DLQ 与 0-LLM 合规引擎 | `Local-Reference` | 通过 `MEOWGATE_SQLITE_PATH` / `--sqlite-path` 持久化并自动回填 `remote_batch_id`、状态与结果（含 `error_file_id` 合并）。 |

## 六大无循环核心引擎（`src/engines/`）

1. `extraction/`：确定性优先 MIME/页探针路由、Path A 绝对像素 Crop（严禁 `0–1` 浮点）、JPEG EXIF / PDF / DICOM 元数据硬剥离、发票精确 `Rational` 算术对账、离线 Policy Compiler + 0-LLM 合规规则引擎。
2. `structured/`：原生 System-1 决策原语（首 Token `logprobs` / `NOUL` / `CHOICE` / Temperature Scaling）、跨厂商 `JsonSchemaTransformer`、启动期 `lintStrictSchema`、`<think>` 剥离、`!hasUnterminatedString` 门控修复、最多 1–2 次有界重试、SchemaFlow 4 门禁与 NDJSON/JSONL 流。
3. `gateway/`：三层缓存（L1 深拷贝内容哈希 / L2 `_cache_off` + 15-RPM 哈希分桶 / L3 实体+否定词+租户守卫语义缓存 + 3s 请求合并）、5 槽位隔离、双桶原子限流（RPM+TPM）、`Rational` 5 窗硬预算（`UnpricedModelError` 与超时 Fail-Closed 锁）及不可变快照跨厂商 429/529/Refusal 容灾。
4. `routing/`：7 阶强弱路由漏斗（L0 规则/MIME → L1 `node:sqlite` FTS5 强信号短路 → L1b MeowWiki 0-LLM Probe → L2 原型 → L3 System-1 校准+冲突门禁 → Verifier 级联升级）、无循环微管道（Cascade / Parallel Sectioning / Voting / Fresh-Context Skeptic / 0-Loop 单次 RAG）。
5. `batch/`：Online Micro-Batch（优先级队列 + 保序返回 + TOON 合批自动二分回退）+ 50% 折扣 Offline Batch API（OpenAI/Anthropic/Gemini）+ 零依赖崩溃可恢复 `WorkflowJournal`（`O_CREAT|O_EXCL` + 排他锁 + DLQ + `IngestCommitCoordinator` + Batch vs Cached 成本顾问）。
6. `sidecar/`：安全守门员（8 编码 128 字符重叠流式脱敏 + 流尾 flush + Fail-Closed PII + 盲工具输出审批器 + 并行输入护栏 AbortController 强杀 + 合规话术兜底）+ 低成本去偏裁判（128-bit Nonce + 宿主重算总分 + A/B 翻转 + Cache-First + `stop_hook_block_cap` + Cohen's Kappa + 修正 `pass@k` + Bradley-Terry + 4 探针）。

## 快速开始与常用命令

```bash
# 1. 安装依赖
npm install

# 2. 全量质量门禁（typecheck + eslint + vitest + tsc build）
npm run ci

# 3. 查看模板信息与单条路由测试（纯零示例模板，规则通过 customFaqs/customRules 注入）
node dist/cli.js info
node dist/cli.js route "示例工单文本"

# 4. 启动多协议无状态服务（REST + NDJSON + A2A + Stateless MCP HTTP）
node dist/cli.js serve --host 127.0.0.1 --port 8095

# 5. 启动零 stdout 污染的本地 MCP Stdio Server
node dist/cli.js mcp-stdio
```

详见研发宪法 [AGENTS.md](AGENTS.md)、实施活文档 [PLANS.md](PLANS.md) 与应急手册 [incident_response.md](deploy/runbooks/incident_response.md)。
