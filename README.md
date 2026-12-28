# MeowAI-js — 企业级 AI 智能体通用服务模板全家桶（TypeScript / Node.js 24+）

`MeowAI-js` 是一套面向生产环境的 **全栈 TypeScript Strict / Node.js 24+ 企业级 AI 服务模板套件**（9 大独立模板 + 1 个共享工程底座，共 10 仓），覆盖 **前端交互控制面、实时音视频网关、多 Harness 统一托管平台、编排与纯 Harness 执行层、System-1 高频网关、独立知识与本体层（RAG + LLM Wiki + Ontology）以及共享工程底座**。

所有模板均遵循以下核心架构原则：
- **全栈同构 TypeScript Strict → 标准 ESM 子路径懒加载 SDK**：全部 10 仓统一采用 TypeScript 严格模式（`strict: true`, `noUncheckedIndexedAccess: true`）、`eslint --max-warnings=0` + `@typescript-eslint/no-explicit-any: "error"` 与 **Zod v4** 契约校验；全部 8 个业务仓通过 `package.json` `"exports"` 提供 `"."` / `"./sdk"` / `"./server"` / `"./mcp"`（`MeowHarness` 另含 `"./browser"`）标准子路径与异步懒加载 `loadServer()`/`loadMcpServer()`，引用原子组件零拉起 `fastify` / `@modelcontextprotocol/sdk`；HTTP/SSE/WS 统一采用 **Fastify v5**，MCP 采用官方 **`@modelcontextprotocol/sdk`**（`MeowOntology` 另含零重依赖纯 Node `mcp-stdio`），零 Docker 本地持久化采用 **Node.js 24+ 内置 `node:sqlite` (`DatabaseSync` WAL + FTS5)**，生产无缝切换 PostgreSQL 16（`MeowRAG` / `MeowWiki` / `MeowOntology` / `MeowFlow`，全表 `FORCE ROW LEVEL SECURITY`）与 Redis 8。
- **单仓独立可用与 4 层级自由组合（ADR-001）**：全部 10 个目录均保持独立 `package.json` + `package-lock.json`，业务仓之间 **0 行跨兄弟包 import**（仅依赖 `@meowai/core`）；支持 **整体 10 仓套件 → 任意子集（`docker compose --profile <svc>` / `dev_up.sh a,b,c` + `MEOWCONSOLE_ENABLED_BACKENDS`）→ 一键拆仓（`scripts/export_template.mjs`）→ 原子组件 ESM 子路径 SDK（`@meowai/<pkg>/sdk`）** 四级自由组合。详见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) 与 [docs/TEMPLATE_COMPOSITION_GUIDE.md](docs/TEMPLATE_COMPOSITION_GUIDE.md)。
- **统一密码学黄金契约、5 大标准访问面与 11 进程真机联调**：`MeowCore` 与 `MeowConsole` 双端加载校验 [jcs_hmac_golden_vectors.json](MeowCore/contracts/jcs_hmac_golden_vectors.json)（含 RFC 8785 ES2015 浮点、无状态 HMAC 挑战字与 Ed25519 双权威回执）及 [agui_wire.schema.json](MeowCore/contracts/agui_wire.schema.json)；全套件对齐 5 大访问面（CLI/REPL/`-p`、REST+SSE/ACP 1.0、MCP HTTP `/mcp` + `mcp-stdio`、可选 `browser-slot`、5 页 35 路由前端控制面）与 `GET /healthz`/`/readyz`/`/metrics`/`POST /v1/admin/kill-switch`。

---

## 1. 一分钟快速上手

```bash
# 1. 初始化并构建全部 10 仓环境（需要 Node.js >= 24）
make bootstrap

# 2. 一键全量 10 仓 CI 与 11 进程真机跨仓验证（Purity Gate + Eval Gate + tsc + eslint --max-warnings=0 + vitest + build）
make verify
make smoke-live      # 11 进程真机冒烟（8 CLI + 8/8 后端 + 8/8 MCP + 8/8 Kill-Switch）
make test-live-mesh  # 11 进程零 Mock 跨仓契约网状联调（29/29 全绿）

# 3. 按业务场景或任意自定义子集一键本地联调（零 Docker）
make up-kb        # 知识库套件：MeowRAG (:8000) + MeowWiki (:8020) + MeowOntology (:8050) + MeowConsole (:3000/:3001)
make up-sop       # 严肃审批套件：Gate + Flow + RAG + Wiki + Ontology + Console (:3000/:3001)
make up-gate      # System-1 套件：MeowGate (:8095) + MeowConsole (:3000/:3001)
make up-harness   # 纯 Harness 套件：Harness (:8090) + Gate + Wiki + Console (:3000/:3001)
make up-voice     # 实时音视频套件：Voice (:8030) + Gate + RAG + Wiki + Flow + Console (:3000/:3001)
make up-hub       # 多 Harness 平台套件：Hub (:8040/:8041) + Harness (:8090) + Console (:3000/:3001)
./scripts/dev_up.sh meowwiki,meowontology,meowconsole  # 任意逗号子集组合（自动推导 MEOWCONSOLE_ENABLED_BACKENDS）
make status       # 查看全部端口 /healthz 状态
make down         # 一键优雅停机

# 4. 生产容器化按需组合启动（全部非必需兄弟依赖均为 required: false，支持 8 个单服务 profile 自由拼装）
cp .env.example .env
docker compose --profile rag --profile harness up --build
# 若启用 `--profile infra`，请在 `.env` 中取消注释 `COMPOSE_DATABASE_URL` 与 `COMPOSE_REDIS_URL`
docker compose --profile infra --profile kb up --build
```

---

## 2. 全景分层架构图

```mermaid
flowchart TB
    subgraph L1["Layer 1 · 交互与接入面（Interaction & Access）"]
        Console["MeowConsole (:3000 / :3001)<br/>全栈流式前端 + 加密 HITL 审批控制面 + MCP Apps"]
        Voice["MeowVoice (:8030)<br/>实时全双工语音/音视频网关 (WebRTC/SIP/S2S/Cascade)"]
    end

    subgraph L2["Layer 2 · 平台托管网关（Platform Hosting · 可选内部研发平台）"]
        Hub["MeowHub (:8040 / :8041)<br/>多 Harness 统一托管 + 零凭据沙箱代理 + 团队 FinOps/SCIM"]
    end

    subgraph L3["Layer 3 · 决策分流与执行层（Routing & Execution）"]
        Gate["MeowGate (:8095)<br/>System-1 轻量无循环：前置路由 / 抽取 / 50% 批处理 / 低成本裁判"]
        Flow["MeowFlow (:8010)<br/>编排框架 + 可插拔 Harness（宏观状态图 + 持久化 + HITL）"]
        Harness["MeowHarness (:8090)<br/>纯 Harness（极简 while 循环 + 8 大重型外围载具 + Daemon）"]
    end

    subgraph L4["Layer 4 · 独立知识与本体层（Knowledge & Ontology Plane · REST + Stateless MCP）"]
        RAG["MeowRAG (:8000)<br/>企业级混合检索 / Agentic RAG（Stages 1-9 完整闭环 + 原子中台 API）"]
        Wiki["MeowWiki (:8020)<br/>零 RAG 依赖企业 LLM Wiki（Obsidian Vault + SKILL.md 导出）"]
        Ontology["MeowOntology (:8050)<br/>独立企业业务本体底座（对象/有向关系/因果规则/L1-L2 动作门禁）"]
    end

    subgraph L0["Layer 0 · 共享工程底座（Pure Library · 非独立微服务）"]
        Core["@meowai/core (TypeScript 共享库 + JCS/HMAC 黄金契约)<br/>JCS/HMAC/Ed25519/AES-GCM · IMDSv6 SSRF & 8-Enc DLP · Rational FinOps<br/>OTel 隐私/ReattachedTrace · 5-Tier OPA & 3 级 Kill Switch · AG-UI · pass^k"]
    end

    Console -->|"AG-UI SSE / REST / 加密 HITL"| Gate & Flow & Harness & RAG & Wiki & Ontology & Voice & Hub
    Voice -->|"热路径并发槽"| RAG & Wiki
    Voice -->|"高危写操作 / L2 审批"| Flow & Gate
    Hub -->|"HarnessV1 / ACP 托管"| Harness & Flow
    Hub -.->|"外部 CLI 适配器"| ExtCLI["Claude Code / Codex / Gemini CLI / OpenHands"]
    Gate -->|"System-1 → System-2 升级"| Flow & Harness
    Flow & Harness -->|"前置守门/裁判"| Gate
    Flow & Harness -->|"标准 Stateless MCP / REST"| RAG & Wiki & Ontology
    RAG -.->|"松耦合 HTTP/JWT 桥"| Wiki & Ontology

    Gate & Flow & Harness & RAG & Wiki & Ontology & Voice & Hub -.->|"file:../MeowCore (零网络跳)"| Core
    Console -.->|"JCS/HMAC 黄金向量验签"| Core
```

---

## 3. 十仓端口、包名与标准化协议矩阵

| 仓库 | NPM 包名 | 默认端口 | 核心定位 | 统一健康探针 | 统一 Kill Switch |
| --- | --- | --- | --- | --- | --- |
| [`MeowCore`](./MeowCore) | `@meowai/core` | —（库） | 跨仓加密/SSRF/DLP/FinOps/OTel/OPA/协议/Eval 底座 | — | 提供 `StandardKillSwitchController` |
| [`MeowConsole`](./MeowConsole) | `meowconsole` | `:3000` / `:3001` | 5 页（`/` `/inbox` `/wiki` `/ontology` `/ops`）8 后端 35 路由控制面 + 加密 HITL + `/api/components` + `MEOWCONSOLE_ENABLED_BACKENDS` 子集裁剪 | `/api/ops/health` | 统一向后端下发 `{level, reason}` |
| [`MeowRAG`](./MeowRAG) | `@meowai/rag` | `:8000` | 企业级文档解析、混合检索（BM25+向量+精排+GraphRAG+Text2SQL 公式同步）、原子中台 API、Agentic RAG + MCP + CLI（`query -p`/`info`/`search`/`grep`） | `GET /healthz` | `POST /v1/admin/kill-switch`（兼容 `{level}` 与 `{active}`） |
| [`MeowWiki`](./MeowWiki) | `@meowai/wiki` | `:8020` | 独立零 RAG 企业 LLM Wiki（>500 页二级 `sub-index/`、L2 语义巡检 + `NotDuplicatesAllowlist`、`supersedePage`、5 拆分技能 + `.agent/hooks/`、Obsidian `_dashboard.md` + `SKILL.md`） | `GET /healthz` | `POST /v1/admin/kill-switch` |
| [`MeowOntology`](./MeowOntology) | `@meowai/ontology` | `:8050` | Ontology-as-Code 5 文件 YAML 静态编译器、Glossary/Taxonomy、双时序 KG（`as_of`/`InvalidationAgent`）、Medoid 实体解析、Hub-Damping、OBO/Ed25519 双签动作、PG16 `FORCE RLS` + CDC/DLQ + HTTP `/mcp` & 纯 Node `mcp-stdio` | `GET /healthz` | `POST /v1/admin/kill-switch` + 动作层 Fail-Closed HITL 预检门禁 |
| [`MeowFlow`](./MeowFlow) | `@meowai/flow` | `:8010` | 确定性状态图编排 + 持久化检查点 + 跨 Agent `SharedOntologyRegistry` + `chat` REPL + 原子组件 REST/MCP | `GET /healthz`（兼容 `/health`） | `POST /v1/admin/kill-switch` |
| [`MeowHarness`](./MeowHarness) | `@meowai/harness` | `:8090` | 极简 `while` 循环 + 8 大载具全对称 + ACP 1.0 双模闭环（`/acp/sessions*`/`/acp/rpc`）+ `browser-slot.ts` 端到端接线 + `chat` REPL | `GET /healthz`（兼容 `/health`） | `POST /v1/admin/kill-switch` |
| [`MeowGate`](./MeowGate) | `@meowai/gate` | `:8095` | 零循环路由、Strict JSON 抽取、50% 批处理与低成本裁判 | `GET /healthz`（兼容 `/v1/health`） | `POST /v1/admin/kill-switch` |
| [`MeowVoice`](./MeowVoice) | `@meowai/voice` | `:8030` | WebRTC/SIP-PSTN、S2S/Cascade/双脑、VAD 抢断与 PCI 合规 | `GET /healthz` | `POST /v1/admin/kill-switch` |
| [`MeowHub`](./MeowHub) | `@meowai/hub` | `:8040` / `:8041` | 7 种 HarnessV1 适配器 + 零凭据代理 + 团队账单/SCIM | `GET /healthz` | `POST /v1/admin/kill-switch` |

---

## 4. 业务按需拼装清单（切勿默认全仓全上）

| 目标业务场景 | 必选模板组合 | 一键本地启动 | 不需要启动 |
| --- | --- | --- | --- |
| **A. 企业知识库 / 客服问答** | `MeowCore` + `MeowRAG` + `MeowWiki`（按需加 `MeowOntology`）+ `MeowConsole` | `make up-kb` | `MeowHub`、`MeowVoice`、`MeowHarness` |
| **B. 严肃审批 / 业务自动化 SOP** | `MeowCore` + `MeowGate` + `MeowFlow` + `MeowRAG`/`MeowWiki` + `MeowOntology`（按需）+ `MeowConsole` | `make up-sop` | `MeowHub`、`MeowVoice` |
| **C. 高频分类 / 票据抽取 / 百万级批清洗** | `MeowCore` + `MeowGate`（可单独立项） | `make up-gate` | 其余所有重型 Agent 模板 |
| **D. 研发代码自治 / 深度调研交付** | `MeowCore` + `MeowHarness` + `MeowGate` + `MeowWiki` + `MeowConsole` | `make up-harness` | `MeowVoice`、`MeowHub` |
| **E. 语音客服 / 智能外呼 / 实时音视频陪练** | `MeowCore` + `MeowVoice` + `MeowGate` + `MeowRAG`/`MeowWiki` + `MeowFlow` + `MeowConsole` | `make up-voice` | `MeowHub`、`MeowHarness` |
| **F. 内部研发多 Harness 托管平台** | `MeowCore` + `MeowHub` + `MeowHarness` + `MeowConsole` | `make up-hub` | `MeowVoice`（除非同时做语音研发助手） |

---

## 5. 单仓独立抽离与自由组合指南

推荐使用纯 Node 标准库一键抽离脚本直接导出任意单模板或子集组合（自动打包所选模板 + `MeowCore` + 精简 `docker-compose.yml` + 自动写入 `MEOWCONSOLE_ENABLED_BACKENDS` 的 `.env.example`）：

```bash
node scripts/export_template.mjs \
  --templates MeowHarness,MeowOntology,MeowConsole \
  --out ../my-agent-repo
```

如需手动抽离，将 `package.json` 中的 `"@meowai/core": "file:../MeowCore"` 替换为私有 npm Registry 版本或 Git Tag 后执行 `npm install && npm run build` 即可。完整四层级组合与 ESM 子路径懒加载 SDK 说明见 [docs/TEMPLATE_COMPOSITION_GUIDE.md](docs/TEMPLATE_COMPOSITION_GUIDE.md)。
