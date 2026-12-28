# MeowAI-js 企业级架构规范与 Node.js 24+ 工程标准

`MeowAI-js` 是面向生产环境的**全栈 TypeScript Strict / Node.js 24+ 企业级 AI 服务模板套件**（9 大独立模板 + 1 个共享工程底座 `@meowai/core`）。全仓围绕 Node.js 24+ 异步事件循环、零拷贝二进制原语、严格类型安全与零信任边界构建。

---

## 1. 统一黄金契约与安全红线

全部 10 个子仓库共享以下不可妥协的工程不变量，并由自动化 CI 门禁强制守护：

- **密码学黄金向量**：共享 [jcs_hmac_golden_vectors.json](../MeowCore/contracts/jcs_hmac_golden_vectors.json)——RFC 8785 UTF-16 键序 JCS、ES2015 浮点格式、SHA-256、无状态 HMAC-SHA256 UI Challenge（同时兼容 camelCase 与 snake_case）、防 `\n` 碰撞 JSON 数组 HMAC、AES-256-GCM 线格式（`v1.<nonce>.<ct||tag>` + AAD）与 Ed25519 双权威 `PinnedKeyRegistry`。
- **精确金融与评测数学**：`@meowai/core/rational` 基于 `BigInt` 实现零浮点漂移的任意精度 `Rational`（含科学计数法有界指数解析与 `BigInt` 银行家舍入）及无溢出超几何 `pass@k` / `pass^k`。
- **零信任与出站安全**：IPv4/IPv6 `2000::/3` 白名单 SSRF + 拨号期 `undici` IP 固定（防 DNS Rebinding）+ 8 编码 RFC 3986 流式 DLP + Fail-Closed PII + 符号链接/悬空软链/路径逃逸 containment + 流式 ZIP/TAR 炸弹校验 + 5 级 OPA + 3 级 Kill Switch + FIDES 污点 + OTel `metadata_only` / 单侧 `SERVER` 计费。
- **统一外部接口**：全部 8 个后端统一端口与标准运维路由（`GET /healthz`、`GET /readyz`、`GET /metrics`、`POST /v1/admin/kill-switch`、Bearer 保护且透传已验签 `Principal` 的 Stateless Streamable HTTP `/mcp`）。

---

## 2. Node.js 24+ / TypeScript 原生工程设计

| 领域 | 工程实现 | 核心收益 |
| :--- | :--- | :--- |
| **原生异步 DNS 与拨号期 IP 固定** | `@meowai/core/security` 提供 `dns.promises.lookup` + `createPinnedUndiciAgent()` | 零子进程阻塞，真正消除校验与真实 HTTP 建连之间的 DNS Rebinding TOCTOU 窗口。 |
| **原生 `node:sqlite` + PG16/Redis 8 双档** | 本地零 Docker 采用 Node 24 内置 `DatabaseSync`（WAL + FTS5 + `busy_timeout` + `BEGIN IMMEDIATE`）；生产按服务支持切换 PG16（`MeowRAG`/`MeowWiki`/`MeowOntology`/`MeowFlow`/`MeowHub`，含 `FORCE ROW LEVEL SECURITY`）与 Redis 8（全 8 后端）；使用 `--profile infra` 时需在 `.env` 中取消注释 `COMPOSE_DATABASE_URL` 与 `COMPOSE_REDIS_URL` | 本地零外部依赖秒启，生产强租户隔离与跨副本一致。 |
| **`node:worker_threads` 媒体离主线程卸载** | `MeowVoice` `IsolatedMediaWorker` 通过独立编译 ESM Worker 执行 PCM 编解码/重采样与 `recycleIfIdle()` 回收 | 避免实时音视频重采样阻塞 Fastify/WebSocket 控制面事件循环。 |
| **原生异步 I/O 与二进制加速** | 全链路采用 `node:fs/promises`、Node 24 原生 `zlib.crc32()`、`fs.globSync` / `fs.promises.glob`、`promisify(execFile)` 与 `Symbol.asyncDispose` | 无热路径事件循环阻塞、零手写低效位循环、资源确定性释放。 |
| **原生 `node:util` `parseArgs` 与共享原语** | 全部 8 后端 CLI 统一 `parseArgs({ strict: true })`，共享原语与 MCP HTTP 适配收敛至 `@meowai/core` 子路径导出 | 零第三方 CLI 框架膨胀、严格拒绝未知参数、默认 `Accept: */*` 直通 `/mcp`。 |
| **全链路验证与活体冒烟** | `make verify`（Purity Gate + Eval Gate + 10 仓 `tsc`/`eslint`/`vitest`/`build`）+ `npm audit` + `make smoke-live`（真机全栈联调） | 同时守护静态类型、供应链安全与跨进程真实 TCP/SSE/MCP/Kill Switch 契约。 |
