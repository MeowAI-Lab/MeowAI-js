# MeowWiki (`@meowai/wiki`)

**独立企业级复利型 LLM Wiki & Knowledge-as-Code 通用服务模板**（TypeScript Strict / Node.js 24+ / Fastify v5 / `@modelcontextprotocol/sdk`，默认端口 `:8020`）。

零向量库强依赖，独立运行时默认采用 **Node.js 原生 `node:sqlite` WAL+FTS5（单进程）** 与 **Obsidian 双向 Markdown Vault** 同步（并附带实验性 `PostgresWikiStore` PG16 RLS 适配器），通过 **REST+SSE / Stateless Streamable HTTP & Stdio MCP / A2A v1.0 / 轻量 `MeowWikiClient` SDK** 为其他模板提供统一的知识图谱与 `SKILL.md` 编译底座。

## 能力就绪度矩阵（Capability Readiness Matrix）

| 能力模块 | 当前状态 | 说明 |
| --- | --- | --- |
| 租户/ACL SQL 预过滤（含日志/评审队列）、写接口 RBAC（`WIKI_WRITE_FORBIDDEN`）、事务内 ACL 覆写防护、Vault 租户隔离与路径穿越防护、YAML AST Alias-Bomb 防护、生产 Fail-Closed JWT/HMAC 与 3-Tier Kill Switch | `Production-Ready` | 已通过安全与 HTTP/MCP 负向门禁；支持 Fastify v5 + Zod v4 `.strict()` 校验；`/healthz` & `/readyz` 支持 K8s Pod-IP 探针并在 `GLOBAL_KILL` 返回 503。 |
| 非 ASCII/中文防碰撞 Slug、多角色 ACL Hash 防碰撞、`retract` 基于 `wiki_contributions` 的精确重建与 ACL 交集守卫、防缩水/表格行/`<!-- human-locked -->` 守卫、Ed25519 双签回执验签 | `Production-Ready` | 零向量库即可稳定编译、提案审批与撤回溯源。 |
| `node:sqlite` WAL + FTS5 权威存储、异步 `node:fs/promises` Obsidian 双向 Vault、五视图编译、Node 24 原生 `zlib.crc32()` `SKILL.md` ZIP 导出 | `Local-Reference` | 独立 `WikiService` 运行时默认采用 `SQLiteWikiStore` 单 Worker WAL 模式（零 Docker、零 C++ 原生编译开箱持久化）。 |
| `PostgresWikiStore`（PG16 CJK FTS + `FORCE ROW LEVEL SECURITY` + `WITH CHECK` + Advisory Lock） | `Adapter / Experimental` | 提供 PG16 RLS DDL Schema 及 `upsertPage` / `searchPagesPrefiltered` 适配器；完整独立 `WikiService` 运行时默认使用 `SQLiteWikiStore` 单 Worker WAL 模式（即使配置 `DATABASE_URL` 仍强制单 Worker 保护）。 |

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
