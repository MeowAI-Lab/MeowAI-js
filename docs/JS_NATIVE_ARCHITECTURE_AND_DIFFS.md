# MeowAI-js 原生架构设计与相对 MeowAI-python 的演进说明

`MeowAI-js` 是基于 `MeowAI-python` 构建的全栈 TypeScript Strict / Node.js 24+ 企业级 AI 服务模板套件。在保证**跨语言密码学、协议与安全红线 100% 互通**的前提下，`MeowAI-js` 在 Node.js 生态下采取了更符合 JavaScript/TypeScript 工程实践的原生实现，避免把 Python 同步阻塞或历史语法包袱带入 Node 事件循环。

---

## 1. 严格保持跨语言逐字节一致的黄金契约

以下契约与 `MeowAI-python` 逐字节对齐，任何改动均由自动化门禁守护：

- **密码学黄金向量**：共享 [jcs_hmac_golden_vectors.json](../MeowCore/contracts/jcs_hmac_golden_vectors.json)——RFC 8785 UTF-16 键序 JCS、ES2015 浮点格式、SHA-256、无状态 HMAC-SHA256 UI Challenge（支持 camelCase + snake_case 双字段）、防 `\n` 碰撞 JSON 数组 HMAC、AES-256-GCM 线格式（`v1.<nonce>.<ct||tag>` + AAD）与 Ed25519 双权威 `PinnedKeyRegistry`。
- **精确金融/评测数学**：`@meowai/core` 的 `BigInt` 任意精度 `Rational`（等价 Python `fractions.Fraction`，含科学计数法解析与 `BigInt` 银行家舍入）及无溢出超几何 `pass@k` / `pass^k`。
- **零信任与安全红线**：IPv4/IPv6 `2000::/3` 白名单 SSRF + 8 编码 RFC 3986 DLP + Fail-Closed PII + 符号链接/路径逃逸 containment + 流式 ZIP/TAR 炸弹校验 + 5 级 OPA + 3 级 Kill Switch + FIDES 污点 + OTel `metadata_only` / 单侧 `SERVER` 计费。
- **统一外部接口**：全部 7 个后端统一端口与标准运维路由（`/healthz`、`/readyz`、`/metrics`、`/v1/admin/kill-switch`、Bearer 保护 `/mcp`）。

---

## 2. `MeowAI-js` 主动优于 Python 的原生工程增强点

以下差异为**有意保留的 JS/Node 24+ 最佳实践升级**：

| 领域 | 涉及仓库 | Python 原版局限 | `MeowAI-js` 原生改进 |
| :--- | :--- | :--- | :--- |
| **原生异步 DNS SSRF** | `MeowCore`, `MeowFlow`, `MeowHarness`, `MeowHub`, `MeowRAG` | 同步 `socket.getaddrinfo` | 全链路提供原生异步 `dns.promises.lookup`（彻底消除 `execFileSync("node", ...)` 阻塞子进程）。 |
| **异步 Redis Webhook 去重** | `MeowFlow` | 同步 `redis-py` `set(..., nx=True, ex=...)` | 新增 `verifyAndDedupAsync` 原生支持 `ioredis` `SET ... EX ttl NX`，同步路径遇 Promise 强制 Fail-Closed 报错防静默失效。 |
| **`node:worker_threads` 媒体卸载** | `MeowVoice` | `ThreadPoolExecutor` | `IsolatedMediaWorker` 内置可选零依赖 `node:worker_threads` 离主线程音频编解码/重采样与真实 `recycleIfIdle()` 线程重建。 |
| **异步 Git Checkpointer & 原生 `fs.globSync`** | `MeowFlow`, `MeowHarness` | 同步 `subprocess` / 手写遍历 | `WorkspaceCheckpointer` 使用 `promisify(execFile)` 异步执行 `git`；`MeowFlow` 使用 Node 24 原生 `fs.globSync` + 符号链接/受保护路径守卫。 |
| **Node 24 原生 `node:util` `parseArgs` & 共享原语** | `MeowCore` + 7 后端 | 7 仓各自手写参数/工具解析 | 7 仓统一采用 `node:util` `parseArgs({ strict: true })`，并将 `splitLines`、`truncateUtf8Safe`、`isMainCliEntry`、`fnmatch`、`rfc3986EncodeAll`、`resolveWithExistingRealpath`、`parseTarEntriesSafe` 收敛至 `@meowai/core`。 |
| **MCP Streamable HTTP `Accept: */*` 兼容** | `MeowCore` + 7 后端 | 需客户端显式双 MIME | 统一 `buildWebRequestFromFastify` / `normalizeMcpStreamableAccept`，使 `curl`、`fetch` 默认 `Accept: */*` 与 `application/json` 均可直接返回 200。 |
| **中英混排错误码路由 & 实体正则泛化** | `MeowRAG`, `MeowWiki` | Python 3 `\b` 含中文导致 `"查询ERR-SYS-402的原因"` 漏匹配；Wiki Linter 仅匹配 `ML-` | `MeowRAG` 使用 ASCII 词边界正确命中中英混排故障码；`MeowWiki` 泛化为 `[A-Z]{2,5}-[A-Z0-9-]+`。 |
| **空工具列表严格过滤** | `MeowRAG` | `if request.allowed_tools` 对 `[]` 误放行全部工具 | `MeowRAG` `openai-compat` 对 `allowed_tools: []` 严格过滤全部工具（与 `MockLLMProvider` 一致）。 |
| **统一 `MeowHub` 计费底座** | `MeowHub` | 独立维护 6 模型定价表 | 复用 `@meowai/core` `TeamFinOpsLedger`（含 `gemini-2.5-flash`、完整 `user_id` 归因与 `effectiveCommittedAndReserved` 在途预扣统计）。 |
| **Console ↔ 7 后端实连与 Compose 闭环** | `MeowConsole`, `MeowVoice`, `MeowRAG`, `MeowFlow`, `MeowHarness`, `MeowWiki`, `docker-compose.yml` | 原版存在 Gate 401、Voice Kill Switch 403、SSE 事件名/断流错配、HITL 密钥断层、Sibling 路由失配及 Compose 缺口 | 全部打通并通过 `scripts/smoke_live.mjs` 10 进程真机全栈活体冒烟、`docker compose --profile all config` 校验及 8 份双阶段 `Dockerfile` 审查（启动本地 Docker Desktop 后可直接执行 `docker compose --profile all build`）。 |
