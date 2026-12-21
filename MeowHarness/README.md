# MeowHarness (`@meowai/harness`)

**「纯 Harness（极简原生异步 `while` 循环，八大重型外围载具）」企业级通用服务模板（TypeScript Strict / Node.js 24+）**：0 图编排框架，原生异步事件溯源主循环 + 八大重型外围载具，支持**交互式会话**（CLI / 无头 `-p` / Fastify v5 REST+SSE·AG-UI / ACP+MCP Streamable HTTP & Stdio）与**可选常驻守护 Daemon**（Heartbeat / Cron `dry_run=true` / 慢工具后台卸载 `<task_notification>`）双形态。

## 架构总览

- **极简内核**：`src/core/loop.ts`（`PureHarnessLoop` + 唯一治理主脊 `executeGovernedTool` + `LiveTurnControl` Hard Abort / Steer）与 `src/core/transcript.ts`（不可变 `session.v1.jsonl` + Node 原生 `node:sqlite` FTS5 BM25 + `fork` / `rewind` / 孤儿调用修复 / Tombstone）。
- **八大重型外围载具**（`src/vehicles/`）：
  1. `workspace/`：零 Docker `LocalWorkspaceFS`（`O_NOFOLLOW` + Read-before-Write）+ Symbol PageRank `RepoMapBuilder` + 3-Parent Git Stash + 5 档零密钥可插拔沙箱（含 Bus 门控 PTC + 真实 `DockerCliSandboxRunner`）+ DNS-Pinning SSRF 与零凭据出网代理。
  2. `context/`：分层微/会话/自动压缩 + Prompt Cache 稳定性监控 + 4 厂商缓存提示 + Sawtooth + `SpillStore` + 4 阶段 BFS Tool 闭包 + TOON。
  3. `governance/`：10 事件 Hooks + 6 权限模式含 PlanMode 物理剥离写工具 + Shell 7 级 AST / Local+OPA Shadow / ConSecA + 0–1000 信任阶梯 + JCS/Ed25519 双权威回执 + 3 级 Kill Switch + FIDES / Fail-Closed PII / 8 变体脱敏。
  4. `extensibility/`：`SKILL.md` L1→L3 懒加载（防 YAML Alias-Bomb）+ `.agents/rules` + 防 Rug-Pull 64 字符 MCP Host + 外挂 `MeowRAG` 证据槽（`chunk://N` 与向量空间谱系校验）+ 独立 `MeowWiki` 知识/Skill拉取/反 ASI06 复盘写回槽 + SQLite WAL 双时间轴记忆。
  5. `subagents/`：Isolated（`disallowedTools`）/ KV-`fork` 双模子代理 + TaskDAG + 宿主独占 Worktree + 宿主邮箱 + 盲审 `CONTESTED`。
  6. `verifier/`：强制外部真值 Verifier + 7 态 Stop 门禁 + `[VIOLATION] | [FIX] | [DOC]` 契约 + 128-bit Nonce Rubric + Harbor 4 探针。
  7. `resilience/`：`Rational` 五窗精准美元预算 + Fail-Closed Hold 锁 + Doom-Loop + 5 模型槽位 + 安全 JSON 修复 + 4 层跨厂商容灾 + 7 层路由。
  8. `observability/`：OTel GenAI 7 大反陷阱铁律（基于 `AsyncLocalStorage`）+ 尾部采样 + `$/completed task`。

## 快速开始与常用命令

```bash
# 1. 安装依赖并运行全部质量门禁（typecheck + eslint + vitest + build）
npm install
npm run ci

# 2. 查看模板架构元信息（零内置业务示例）
node dist/cli.js info

# 3. 无头脚本模式（CI / 管道接入）
node dist/cli.js run -p "Check workspace health" --output-format json --permission-mode dontAsk

# 4. 启动生产多协议服务面（REST + SSE/AG-UI + ACP + MCP Streamable HTTP :8090）
node dist/cli.js serve --host 127.0.0.1 --port 8090

# 5. 以本地 MCP Stdio Server 模式接入外部 Agent / IDE
node dist/cli.js mcp-stdio
```

详见研发宪法 [AGENTS.md](AGENTS.md)、实施活文档 [PLANS.md](PLANS.md) 与应急手册 [incident_response.md](deploy/runbooks/incident_response.md)。
