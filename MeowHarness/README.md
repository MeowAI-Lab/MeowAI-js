# MeowHarness (`@meowai/harness`)

**「纯 Harness（极简原生异步 `while` 循环，八大重型外围载具）」企业级通用服务模板（TypeScript Strict / Node.js 24+）**：0 图编排框架，原生异步事件溯源主循环 + 八大重型外围载具，支持**交互式会话**（CLI / 无头 `-p` / Fastify v5 REST+SSE·AG-UI / ACP+MCP Streamable HTTP & Stdio）与**可选常驻守护 Daemon**（Heartbeat / Cron `dry_run=true` / 慢工具后台卸载 `<task_notification>`）双形态。

## 架构总览

- **极简内核**：`src/core/loop.ts`（`PureHarnessLoop` 极简 `while` 主循环）+ `src/core/session.ts`（`LiveTurnControl` `interrupt|queue` 双轨控制与 `FourModeRewindController` 四模式回滚）+ `src/core/recovery.ts`（`prompt_too_long` 应急压缩与二阶 `CONTINUATION_PROMPT`）+ `src/core/dispatch.ts`（唯一治理主脊 `dispatchGovernedTool` 与读写屏障并发）+ `src/core/transcript.ts`（不可变 `session.v1.jsonl` + Node 原生 `node:sqlite` FTS5 BM25）。
- **八大重型外围载具**（`src/vehicles/`）：
  1. `workspace/`：零 Docker `LocalWorkspaceFS`（`O_NOFOLLOW` + Read-before-Write）+ 内置 ACI 工具包（`aci-tools.ts`：`ReadFile`/`EditFile`/`ApplyPatch`/`Glob`/`Grep`/`ShellExec`/`TodoWrite` + 互斥路由）+ Symbol PageRank `RepoMapBuilder` + 3-Parent Git Stash + 5 档零密钥沙箱（含进程内受限 `RestrictedCodeActRunner`、真实 `DockerCliSandboxRunner`、`CloudSandboxAdapter`）+ DNS-Pinning SSRF 与零凭据出网代理。
  2. `context/`：GSSC 6 抽屉上下文组装 + 分层微/会话/自动压缩 + `<original_question>` 置顶 + 磁盘 TTL `SpillStore` + 独占 `"wx"` 归档 + 字节级 Prompt Cache 稳定性监控 + 4 厂商缓存提示 + 4 阶段 BFS Tool 闭包 + TOON。
  3. `governance/`：12 事件 Hooks（含 `loadFromJson` 命令/提示双引擎）+ 6 权限模式含双档 `PlanMode`（可选 `preserveStaticToolPrefix` 锁定 KV-Cache）+ Shell 7 级 AST（联防 `git reset --hard` / `git checkout --` / `git clean -f`）/ Local+OPA Shadow / ConSecA + 0–1000 信任阶梯 + JCS/Ed25519 双权威回执（含 SQLite 持久化防重放）+ 3 级 Kill Switch + FIDES / Fail-Closed PII / 8 变体脱敏。
  4. `extensibility/`：`SKILL.md` L1→L3 懒加载（防 YAML Alias-Bomb、`SkillActivateTool`）+ `scaffolding.ts`（长程工程脚手架 `init.sh`/`features.json`/`progress.txt` + 熵增文档巡检 `AGENTS.md`/`GOALS.md`/`PROMPTS.md`）+ `.agents/rules` + 防 Rug-Pull 64 字符 MCP Host + 外挂 `MeowRAG` / `MeowWiki` + SQLite WAL 双时间轴记忆。
  5. `subagents/`：Isolated / KV-`fork` 双模子代理 + `FourPartSubagentBrief` + `SubagentRunner` + TaskDAG + 宿主独占 Worktree（支持真 `git worktree`）+ `DynamicWorkflowRunner` + `DispatcherStateController` + 宿主邮箱 + 盲审 `CONTESTED`。
  6. `verifier/`：强制外部真值 Verifier + `HarborIsolatedVerifier`（缺报即判失败）+ 默认挂载 `MultiStageStopVerifier` + 7 态 Stop 门禁 + `[VIOLATION] | [FIX] | [DOC]` 契约 + 128-bit Nonce Rubric + Harbor 4 探针。
  7. `resilience/`：`Rational` 五窗精准美元预算 + 最后一步/90% 收尾窗口 + `A-B-A-B` 交替 Doom-Loop + 5 模型槽位 + 安全 JSON 修复 + 4 层跨厂商容灾（5xx/529/可选 REFUSAL 双向切模）+ 7 层路由。
  8. `observability/`：OTel GenAI 7 大反陷阱铁律（基于 `AsyncLocalStorage`）+ `OtlpHttpSpanExporter` 导出 + 尾部采样 + `$/completed task`。

## 快速开始与常用命令

```bash
# 1. 安装依赖并运行全部质量门禁（typecheck + eslint + vitest + build）
npm install
npm run ci

# 2. 查看模板架构元信息（零内置业务示例）
node dist/cli.js info

# 3. 无头脚本模式（CI / 管道接入，支持 --json-sentinel 哨兵包裹与失败非零退出码）
node dist/cli.js run -p "Check workspace health" --output-format json --json-sentinel --permission-mode dontAsk

# 4. 交互式零依赖终端 chat REPL（支持 /plan /act /verify /skills /rewind /fork /status /help /exit）
node dist/cli.js chat --workspace .

# 5. 按组件原子调用（策略校验 / 外部真值验收 / 技能检索 / RepoMap / 脚手架 / 文档巡检）
node dist/cli.js policy-check --tool shell_exec --command "git reset --hard"
node dist/cli.js verify --workspace . --doc-gardening
node dist/cli.js repomap --workspace .
node dist/cli.js garden --workspace .

# 6. 启动生产多协议服务面（REST + SSE/AG-UI + ACP + 14 工具 MCP Streamable HTTP :8090；不暴露 HTTP/MCP codeact）
node dist/cli.js serve --host 127.0.0.1 --port 8090

# 7. 以本地 MCP Stdio Server 模式接入外部 Agent / IDE
node dist/cli.js mcp-stdio
```

详见研发宪法 [AGENTS.md](AGENTS.md)、实施活文档 [PLANS.md](PLANS.md) 与应急手册 [incident_response.md](deploy/runbooks/incident_response.md)。
