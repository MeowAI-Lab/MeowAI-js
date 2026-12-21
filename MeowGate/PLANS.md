# MeowGate (`@meowai/gate`) 实施计划活文档（ExecPlans）

## 架构基线
构建企业级「轻量无循环 / System-1 决策与批处理 + 前置路由器 / 守门员 / 低成本裁判」TypeScript 通用服务模板 `MeowGate`：
- **核心骨架**：单次/极简无循环管道 + 原生 System-1 决策原语 + Strict JSON Schema 校验修复 + 7 阶强弱路由校准 + 50% 折扣 Batch API 与 `WorkflowJournal` + 三层缓存/双桶限流/`Rational` 硬预算/跨厂商容灾。
- **侧车形态**：原生 TypeScript Sidecar SDK + Fastify v5 无状态 REST/NDJSON + Stateless MCP Server（2026-07-28 HTTP & Stdio）+ A2A Card。
- **纯净零示例模板**：`buildDefaultSidecar()` 默认空白冷启动；行业 FAQ、正则规则与原型词典由外部业务包显式注入（`customFaqs` / `customRules` / `customPrototypes` / `customCategoryMap`）。

## Progress

- [x] **M4-S0**：`@meowai/gate` 包脚手架、零框架领域内核（`domain/`）、脚本化离网测试替身（`testing/`）。
- [x] **M4-S1**：System-1 非生成决策原语（首 Token `logprobs` / `NOUL` / `CHOICE` / Temperature Scaling）+ 跨厂商 Strict Schema 转换器 + `<think>` 剥离 + `!hasUnterminatedString` 有界修复自愈闸门 + SchemaFlow 4 门禁 + JSONL 流。
- [x] **M4-S2**：确定性优先 MIME/页探针路由 + Path A 绝对像素 Crop（严禁 `0–1` 浮点）+ EXIF/PDF/DICOM 硬剥离 + 发票精确 `Rational` 算术对账 + 离线 Policy Compiler 与 0-LLM 合规规则引擎。
- [x] **M4-S3**：三层缓存（L1 深拷贝内容哈希 / L2 `_cache_off` + 15-RPM 分桶 / L3 实体+否定词+租户守卫语义缓存 + 3s 合并）+ 5 槽位隔离 + 双桶原子限流 + `Rational` 5 窗硬预算 + 不可变快照跨厂商 429/529/Refusal 容灾网关。
- [x] **M4-S4**：7 阶强弱路由（含 `node:sqlite` FTS5 `>=0.85/gap>=0.15` 强信号短路 & MeowWiki 0-LLM Probe & 冲突门禁 `margin<0.15`）+ 无循环微管道（Cascade/Parallel/Voting/Skeptic/Single-Shot RAG）+ 双轨批处理（Online Micro-Batch + 50% Batch API + `WorkflowJournal`/DLQ + TOON 二分回退 + `IngestCommitCoordinator` + Batch vs Cached 成本顾问 + 三家 HTTP Batch 适配器）。
- [x] **M4-S5**：安全守门员 + 低成本去偏裁判 + OTel `traceparent` 单边记账与尾部采样 + Fastify v5 REST/NDJSON + Stateless MCP（2026-07-28）+ A2A + Sidecar SDK + CLI。
- [x] **M4-S6**：Promptfoo 模板 + 探索→固化编译器 + 6 类噪声测试集 + 生产部署包（Docker/Nginx/K8s/Runbook/双 Job CI）+ 全量 10 套 Vitest 与纯度门禁。
