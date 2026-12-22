# MeowHub — 企业级「多 Harness 统一托管网关」通用服务模板（TypeScript/Node.js，`:8040` / `:8041`）

`MeowHub`（`@meowai/hub`）是 `MeowAI-js` 企业级 AI 模板矩阵的第 8 根（终极平台层）支柱，参考 **Vercel AI SDK `HarnessV1`** 与 **OpenHands Agent Canvas**，面向企业内部研发平台统一托管 **Claude Code、Codex、Gemini CLI、OpenHands / ACP 生态代理、以及自研 `MeowHarness` / `MeowFlow`**。

## 能力就绪度矩阵（Capability Readiness Matrix）

| 能力模块 | 当前状态 | 说明 |
| --- | --- | --- |
| Fail-Closed 启动密钥/CORS 红线、独立 `MEOWHUB_HMAC_SIGNING_SECRET` 与 `MEOWHUB_HITL_HMAC_SECRET` 分离校验、SCIM 离职鉴权、Kill Switch 鉴权/Fail-Closed、Managed Hard Locks | `Production-Ready` | 严格区分 Bearer JWT 签发密钥与 HITL 审批 HMAC 密钥（生产环境禁止复用）；`/readyz` 在 `GLOBAL_KILL` 下返回 `503`，`/healthz` 与 `/readyz` 对 K8s kubelet 探针免 Host 拦截。 |
| `:8041` 零凭据出站 REST 代理网闸（`POST /proxy/forward`，含 3xx 重定向阻断、AWS SigV4 重签名与可回收 8 编码响应 DLP）与 `:8040` 会话绑定/隧道令牌生命周期同步 | `Production-Ready` | `:8041` 为 JSON REST 出站网闸（通过 `MEOWHUB_EGRESS_PROXY_URL` + `MEOWHUB_TUNNEL_TOKEN` 调用 `POST /proxy/forward`），**并非** HTTP `CONNECT` 隧道代理；控制面启动时自动向 `:8041` 推送与回收凭据绑定和隧道令牌。 |
| 真实外部 CLI 子进程流式桥（`SubprocessCliHarnessBridge`） | `Production-Ready` | 自动隔离 `$HOME`、清洗宿主机密钥、64 KiB `stderr` 封顶、超时 `SIGKILL` 进程组。 |
| `HarnessV1` 本地参考适配器、FinOps/SOC2 审计、本地隔离沙箱与代理策略评估引擎 | `Local-Reference` | 双端口 `:8040`/`:8041` 零 Docker 可跑；生产持久化 Ed25519 回执验签请配置 `MEOWHUB_APPROVER_PRIVATE_KEY_PEM` 与 `MEOWHUB_AGENT_PRIVATE_KEY_PEM`。 |

## 快速上手（零 Docker / 零付费 API）

```bash
npm install
npm run build
node dist/cli.js info
node dist/cli.js eval --trials 3
node dist/cli.js serve-proxy --port 8041  # 零凭据出站 REST 代理网闸
node dist/cli.js serve --port 8040        # 控制面（自动向 :8041 同步绑定与隧道令牌）
```

## CI 验证门禁

```bash
npm run ci
```
