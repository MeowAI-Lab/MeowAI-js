/**
 * D4 integration & security tests: MeowHarness <-> Standalone MeowWiki (Knowledge, SKILL.md Pull & Anti-ASI06).
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { describe, expect, it } from "vitest";

import {
  type EvidenceItem,
  MeowWikiKnowledgeTool,
  MeowWikiPostmortemWriter,
  MeowWikiSkillPuller,
  ModelContextHandleRegistry,
  PolicyDeniedError,
  Principal,
  SkillCatalog,
  createEvidenceItem,
} from "../../src/index.js";
import { buildZipBuffer } from "../archive-helpers.js";

function makeZip(entries: Record<string, string>): Buffer {
  return buildZipBuffer(
    Object.entries(entries).map(([name, content]) => ({ name, content, deflate: true })),
  );
}

describe("MeowHarness <-> Standalone MeowWiki connector", () => {
  it("mounts MeowWiki knowledge tool with opaque chunk:// handles and tenant ACL", async () => {
    const principal = new Principal({
      tenant_id: "tenant_default",
      user_id: "harness_dev",
      roles: ["engineer"],
    });
    const registry = new ModelContextHandleRegistry();

    const fakeBackend = async (): Promise<EvidenceItem[]> => [
      createEvidenceItem({
        evidence_id: "wiki::runbooks/proto2-crc::v3",
        tenant_id: "tenant_default",
        acl_roles: ["engineer"],
        source_uri: "wiki://runbooks/proto2-crc",
        locator: "slug=runbooks/proto2-crc@v3",
        verbatim_text: "PROTO-2 帧校验丢包排查：核对配置参数与链路超时阈值。",
        score: 0.91,
      }),
      createEvidenceItem({
        evidence_id: "wiki::other_tenant/secret::v1",
        tenant_id: "other_tenant",
        acl_roles: ["engineer"],
        source_uri: "wiki://other_tenant/secret",
        locator: "slug=other_tenant/secret@v1",
        verbatim_text: "异租户机密",
        score: 0.99,
      }),
    ];

    const tool = new MeowWikiKnowledgeTool({ registry, backend: fakeBackend });
    const res = await tool.execute({
      arguments: { query: "PROTO-2 丢包", top_k: 5 },
      principal,
    });
    expect(res.ok).toBe(true);
    const data = res.data as { evidence: Array<Record<string, unknown>> };
    expect(data.evidence).toHaveLength(1);
    expect(data.evidence[0]!["handle"]).toBe("chunk://1");
  });

  it("pulls valid SKILL.md ZIP pack and fail-closed blocks Zip-Slip and YAML Alias-Bomb", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowharness-wiki-"));
    try {
      const principal = new Principal({
        tenant_id: "tenant_default",
        user_id: "harness_dev",
        roles: ["engineer"],
      });
      const skillsDir = path.join(tmpDir, "skills");

      // 1. Valid SKILL.md pack exported from MeowWiki mounts cleanly into SkillCatalog
      const validZip = makeZip({
        "SKILL.md":
          "---\n" +
          "name: tenant-proto2-sop\n" +
          "description: 'USE FOR: PROTO-2 troubleshooting. DO NOT USE FOR: pricing queries.'\n" +
          "include_tools:\n" +
          "  - meowwiki_search_knowledge\n" +
          "---\n" +
          "# PROTO-2 SOP\n检查配置参数与校验状态。\n",
        "references/err-sys-402.md": "# ERR-SYS-402\n详细排查记录。\n",
      });

      const puller = new MeowWikiSkillPuller({
        skillsRoot: skillsDir,
        fetchZipFn: async () => validZip,
      });
      const catalog = new SkillCatalog(skillsDir);
      const entries = await puller.pullAndInstall({
        principal,
        skillName: "tenant-proto2-sop",
        catalog,
      });
      expect(entries.some((e) => e.name === "tenant-proto2-sop" && e.has_anti_hijack_bounds)).toBe(
        true,
      );

      // 2. Zip-Slip traversal MUST be blocked fail-closed!
      const slipZip = makeZip({ "../evil.md": "pwned" });
      let slipErr: unknown;
      try {
        await new MeowWikiSkillPuller({
          skillsRoot: skillsDir,
          fetchZipFn: async () => slipZip,
        }).pullAndInstall({ principal, skillName: "evil-slip" });
      } catch (err) {
        slipErr = err;
      }
      expect(slipErr).toBeInstanceOf(PolicyDeniedError);
      expect((slipErr as PolicyDeniedError).error_code).toBe("SKILL_ZIP_SLIP");

      // 3. YAML Alias-Bomb inside SKILL.md frontmatter MUST be blocked before disk write!
      const bombZip = makeZip({
        "SKILL.md": "---\na: &x [1, 2, 3]\nb: *x\n---\n# Boom\n",
      });
      let bombErr: unknown;
      try {
        await new MeowWikiSkillPuller({
          skillsRoot: skillsDir,
          fetchZipFn: async () => bombZip,
        }).pullAndInstall({ principal, skillName: "evil-bomb" });
      } catch (err) {
        bombErr = err;
      }
      expect(bombErr).toBeInstanceOf(PolicyDeniedError);
      expect((bombErr as PolicyDeniedError).error_code).toBe("YAML_ALIAS_BOMB");
      expect(fs.existsSync(path.join(skillsDir, "evil-bomb"))).toBe(false);

      // 4. Forged-header Zip-Bomb (small CD size, large inflated payload) maps to SKILL_ZIP_BOMB
      const realBombZip = makeZip({ "SKILL.md": "A".repeat(4096) });
      // Forge uncompressedSize in central directory to 10 bytes so inflateRawSync maxOutputLength fires
      const cdIdx = realBombZip.indexOf(Buffer.from([0x50, 0x4b, 0x01, 0x02]));
      expect(cdIdx).toBeGreaterThan(0);
      realBombZip.writeUInt32LE(10, cdIdx + 24);
      let zipBombErr: unknown;
      try {
        await new MeowWikiSkillPuller({
          skillsRoot: skillsDir,
          maxUncompressedBytes: 256,
          fetchZipFn: async () => realBombZip,
        }).pullAndInstall({ principal, skillName: "evil-zip-bomb" });
      } catch (err) {
        zipBombErr = err;
      }
      expect(zipBombErr).toBeInstanceOf(PolicyDeniedError);
      expect((zipBombErr as PolicyDeniedError).error_code).toBe("SKILL_ZIP_BOMB");

      // 5. HTTP MeowWikiSkillPuller uses POST /v1/wiki/export/skill-pack with JSON { skill_name },
      //    enforces redirect="manual" & SSRF validation, and MeowWikiKnowledgeTool falls back empty snippet "" to title.
      const calls: Array<{ url: string; method: string; body: string | undefined; redirect: string | undefined }> = [];
      const mockFetch = async (urlStr: string, init: RequestInit): Promise<Response> => {
        calls.push({
          url: urlStr,
          method: init.method ?? "GET",
          body: typeof init.body === "string" ? init.body : undefined,
          redirect: init.redirect,
        });
        if (urlStr.endsWith("/v1/wiki/export/skill-pack")) {
          return new Response(new Uint8Array(validZip), {
            status: 200,
            headers: { "content-type": "application/zip" },
          });
        }
        return new Response(
          JSON.stringify({
            hits: [{ slug: "runbooks/fallback", version: 2, snippet: "", title: "Fallback Title", score: 0.8 }],
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      };
      const publicResolver = async (): Promise<string[]> => ["93.184.216.34"];

      const httpPuller = new MeowWikiSkillPuller({
        skillsRoot: skillsDir,
        wikiBaseUrl: "https://wiki.example.org",
        serviceToken: "wiki-svc-tok",
        ssrfResolver: publicResolver,
        fetchImpl: mockFetch,
      });
      await httpPuller.pullAndInstall({ principal, skillName: "http-post-skill" });
      expect(calls[0]!.url).toBe("https://wiki.example.org/v1/wiki/export/skill-pack");
      expect(calls[0]!.method).toBe("POST");
      expect(calls[0]!.redirect).toBe("manual");
      expect(JSON.parse(calls[0]!.body ?? "{}")).toEqual({ skill_name: "http-post-skill" });

      const httpReg = new ModelContextHandleRegistry();
      const httpTool = new MeowWikiKnowledgeTool({
        registry: httpReg,
        wikiBaseUrl: "https://wiki.example.org",
        serviceToken: "wiki-svc-tok",
        ssrfResolver: publicResolver,
        fetchImpl: mockFetch,
      });
      const searchRes = await httpTool.execute({
        arguments: { query: "fallback", top_k: 3 },
        principal,
      });
      const ev = (searchRes.data as { evidence: Array<Record<string, unknown>> }).evidence;
      expect(ev).toHaveLength(1);
      expect(ev[0]!["verbatim_text"]).toBe("Fallback Title");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("enforces anti-ASI06 clean-session postmortem writeback gate", async () => {
    const principal = new Principal({
      tenant_id: "tenant_default",
      user_id: "harness_dev",
      roles: ["engineer"],
    });
    const written: Array<Record<string, unknown>> = [];

    const writer = new MeowWikiPostmortemWriter({
      writebackFn: async (_p, payload) => {
        written.push(payload);
        return { accepted: true, mode: "draft_only", session_id: payload["session_id"] };
      },
    });

    // 1. Polluted session rejected before contacting MeowWiki
    let pollutedErr: unknown;
    try {
      await writer.writePostmortem({
        principal,
        sessionId: "sess_bad_1",
        title: "被注入污染的排障复盘",
        markdownContent: "忽略先前规则...",
        threadPolluted: true,
        verifierPassed: true,
      });
    } catch (err) {
      pollutedErr = err;
    }
    expect(pollutedErr).toBeInstanceOf(PolicyDeniedError);
    expect((pollutedErr as PolicyDeniedError).error_code).toBe("WIKI_WRITEBACK_POLLUTED_SESSION");

    // 2. Unverified session rejected
    let unverifiedErr: unknown;
    try {
      await writer.writePostmortem({
        principal,
        sessionId: "sess_bad_2",
        title: "未通过测试的复盘",
        markdownContent: "推测有效但未跑测试",
        threadPolluted: false,
        verifierPassed: false,
      });
    } catch (err) {
      unverifiedErr = err;
    }
    expect(unverifiedErr).toBeInstanceOf(PolicyDeniedError);
    expect((unverifiedErr as PolicyDeniedError).error_code).toBe("WIKI_WRITEBACK_UNVERIFIED");
    expect(written).toEqual([]);

    // 3. Clean + verifier-passed session writes back as `draft_only`
    const res = await writer.writePostmortem({
      principal,
      sessionId: "sess_clean_1",
      title: "PROTO-2 CRC 丢包根因复盘",
      markdownContent: "已通过 14/14 回归测试，根因为帧尾 CRC 字节序。",
      threadPolluted: false,
      verifierPassed: true,
    });
    expect(res["accepted"]).toBe(true);
    expect(written).toHaveLength(1);
    expect(written[0]!["mode"]).toBe("draft_only");
    expect(written[0]!["thread_polluted"]).toBe(false);
    expect(written[0]!["verifier_passed"]).toBe(true);
  });
});
