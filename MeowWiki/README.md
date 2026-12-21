# MeowWiki (`@meowai/wiki`)

**独立企业级复利型 LLM Wiki & Knowledge-as-Code 通用服务模板**（TypeScript Strict / Node.js 24+ / Fastify v5 / `@modelcontextprotocol/sdk`，默认端口 `:8020`）。

零向量库强依赖，开箱支持 **Node.js 原生 `node:sqlite` WAL+FTS5** / **PG16+Redis 8** 与 **Obsidian 双向 Markdown Vault** 同步，通过 **REST+SSE / Stateless Streamable HTTP & Stdio MCP / A2A v1.0 / 轻量 `MeowWikiClient` SDK** 为其他模板提供统一的知识图谱与 `SKILL.md` 编译底座。

## 能力就绪度矩阵（Capability Readiness Matrix）

| 能力模块 | 当前状态 | 说明 |
| --- | --- | --- |
| 租户/ACL SQL 预过滤（含日志/评审队列）、事务内 ACL 覆写防护、Vault 租户隔离与路径穿越防护、YAML AST Alias-Bomb 防护、生产 Fail-Closed JWT/HMAC 与 3-Tier Kill Switch | `Production-Ready` | 已通过安全与 HTTP/MCP 负向门禁；支持 Fastify v5 + Zod v4 `.strict()` 校验。 |
| 非 ASCII/中文防碰撞 Slug、`retract` 严格 ACL 交集重建、防缩水/表格行守卫、Ed25519 双签回执验签、`PostgresWikiStore` (PG16 FTS + `FORCE ROW LEVEL SECURITY` + `WITH CHECK`) | `Production-Ready` | 零向量库即可稳定编译与撤回溯源；配置 `DATABASE_URL` + 可选依赖 `pg` 可直连 PG16。 |
| `node:sqlite` WAL + FTS5 权威存储、异步 `node:fs/promises` Obsidian 双向 Vault、五视图编译、Node 24 原生 `zlib.crc32()` `SKILL.md` ZIP 导出 | `Local-Reference` | 单机零 Docker、零 C++ 原生编译开箱持久化。 |

## 快速开始

```bash
# 1. 安装依赖（确保上级 MeowCore 已 build）
npm install --no-audit --no-fund

# 2. 全量本地离线验收（零 Docker、零 API 费用）
npm run ci

# 3. CLI 信息与服务启动（纯零示例模板，默认空白实例）
node dist/cli.js info
node dist/cli.js version
node dist/cli.js serve --host 127.0.0.1 --port 8020
node dist/cli.js mcp-stdio --allow-wiki-write
```

详见研发宪法 [AGENTS.md](AGENTS.md)、实施活文档 [PLANS.md](PLANS.md) 与应急手册 [incident_response.md](deploy/runbooks/incident_response.md)。
