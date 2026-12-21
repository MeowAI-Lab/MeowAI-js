# MeowHub — 企业级「多 Harness 统一托管网关」通用服务模板（TypeScript/Node.js，`:8040` / `:8041`）

`MeowHub`（`@meowai/hub`）是 `MeowAI-js` 企业级 AI 模板矩阵的第 8 根（终极平台层）支柱，参考 **Vercel AI SDK `HarnessV1`** 与 **OpenHands Agent Canvas**，面向企业内部研发平台统一托管 **Claude Code、Codex、Gemini CLI、OpenHands / ACP 生态代理、以及自研 `MeowHarness` / `MeowFlow`**。

## 能力就绪度矩阵（Capability Readiness Matrix）

| 能力模块 | 当前状态 | 说明 |
| --- | --- | --- |
| Fail-Closed 启动密钥/CORS 红线、SCIM 离职鉴权、Kill Switch 鉴权/Fail-Closed、Managed Hard Locks、Docker 环境变量对齐 | `Production-Ready` | 全量通过安全与默认启动门禁（默认项目名保持中性 `default-project`）。 |
| `:8041` 真实 HTTP 零凭据出站转发代理（`MEOWHUB_PROXY_FORWARD_MODE=live`，含 3xx 重定向阻断与 8 编码响应 DLP）与真实外部 CLI 子进程流式桥（`SubprocessCliHarnessBridge`） | `Production-Ready` | 自动隔离 `$HOME`、清洗宿主机密钥、64 KiB `stderr` 封顶、超时 `SIGKILL` 进程组。 |
| `HarnessV1` 本地参考适配器、FinOps/SOC2 审计、本地隔离沙箱与代理策略评估引擎 | `Local-Reference` | 双端口 `:8040`/`:8041` 零 Docker 可跑。 |

## 快速上手（零 Docker / 零付费 API）

```bash
npm install
npm run build
node dist/cli.js info
node dist/cli.js eval --trials 3
node dist/cli.js serve --port 8040        # 控制面
node dist/cli.js serve-proxy --port 8041  # 零凭据出站代理网闸
```

## CI 验证门禁

```bash
npm run ci
```
