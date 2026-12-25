# MeowHarness 研发宪法（AGENTS.md）

> 严格 ≤ 100 行；若文档与磁盘源码或测试冲突，以源码与测试为准。参见 [GOALS.md](GOALS.md) 与 [PROMPTS.md](PROMPTS.md)。

## 1. 架构灵魂（Pure Harness）
- **0 图编排框架**：极简原生异步 `while` 主循环（`src/core/loop.ts` + `session.ts`/`recovery.ts`/`dispatch.ts`）+ 八大重型外围载具。
- **零框架锁定**：`src/domain/` 严禁引入 Fastify、MCP SDK 或外部模型 SDK。
- **外部真值法则**：凡涉及文件/代码/状态修改，严禁模型口头宣称完工，必须过强制外部 Verifier `Stop` 门禁。

## 2. 10 条不可违背的工程铁律
1. **唯一续跑真值**：必须以 `hasToolUse(response)` 驱动循环，绝不单凭 `stop_reason === "tool_use"`。
2. **单一安全总闸**：Tool、CodeAct/PTC、Subagent、Skill、Browser 100% 穿透统一 Hooks/Policy/HITL/Budget/FIDES 总闸。
3. **PlanMode 双档隔离**：默认物理移除写工具；开启 `preserveStaticToolPrefix` 时保持静态工具前缀锁定 KV-Cache，同时执行期硬拦写工具并锁定 `plan_hash`。
4. **Prompt Cache 前缀锁**：静态 System + 固定排序 `tools` 不可突变；动态提醒/TeamClock 仅追加至尾部；实时监测命中骤降。
5. **压缩 4 不变量**：全口径水位（`input + cache_read + cache_write`）、BFS 工具对闭包、防 413 边界截断、反安全遗忘锁。
6. **精准 `Rational` 美元硬预算**：预扣 + `inner_llm_max_retries === 0` + **严禁重算 `reasoning_tokens`** + 异常 Fail-Closed 保留挂起预扣。
7. **双权威密码学审批**：JCS+Ed25519 只认带外 `PinnedKeyRegistry`，拒绝内联公钥与 Confused Deputy，且支持 SQLite 持久化防重放。
8. **真沙箱与零密钥计算面**：`git worktree` 非安全边界；`O_NOFOLLOW` + 6 旗标 Docker + 出网凭据代理；CodeAct 仅限进程内 SDK，严禁暴露 HTTP/MCP。
9. **OTel GenAI 7 铁律**：重放去重、`unknown_hallucinated`、流式 `UNSET` 正常态、单侧计费、`AsyncLocalStorage` 每步 span 上下文、`metadata_only` ZDR、尾采样。
10. **最小权限 CI**：不可信 PR CI 严禁同 Job 混放 `API_KEY` 与 `contents: write`。

## 3. 必跑门禁
```bash
npm run ci && node dist/cli.js info
```
