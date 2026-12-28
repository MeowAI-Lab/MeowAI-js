import { describe, expect, it } from "vitest";
import { NextRequest } from "next/server";
import { DoubleTextingStrategySchema } from "@/shared/protocol";
import { detectSensitiveTakeoverUrl, scrubCredentialsForModel } from "@/shared/takeover-guard";
import { createSignedSessionToken } from "@/server/auth/session";
import { getConsoleRuntime } from "@/server/runtime";
import { GET as listSessionsGet } from "@/app/api/sessions/route";
import { PATCH as patchSession, DELETE as deleteSession } from "@/app/api/sessions/[sessionId]/route";
import { POST as forkSessionPost } from "@/app/api/sessions/[sessionId]/fork/route";
import { POST as takeoverPost } from "@/app/api/runs/[runId]/takeover/route";
import { POST as provenancePost } from "@/app/api/provenance/route";

function makeAuthedHeaders(persona: "engineer" | "approver" | "admin" = "engineer") {
  const issued = createSignedSessionToken(persona);
  return {
    principal: issued.principal,
    headers: {
      cookie: `meowconsole_session=${issued.token}; meowconsole_csrf=${issued.principal.csrfToken}`,
      "x-csrf-token": issued.principal.csrfToken,
      origin: "http://localhost:3000",
      "content-type": "application/json",
    },
  };
}

describe("Stage 4 Security & Concurrency: Pagination, __hidden Restore, Anchor Fork, Takeover Guard & Cascade RTBF", () => {
  it("supports all 5 Double-Texting strategies including rollback_merge", () => {
    expect(DoubleTextingStrategySchema.parse("rollback_merge")).toBe("rollback_merge");
    expect(DoubleTextingStrategySchema.parse("interrupt")).toBe("interrupt");
    expect(DoubleTextingStrategySchema.parse("enqueue")).toBe("enqueue");
    expect(DoubleTextingStrategySchema.parse("rollback")).toBe("rollback");
    expect(DoubleTextingStrategySchema.parse("reject")).toBe("reject");
  });

  it("paginates sessions, tags soft-deleted sessions __hidden, restores them, and forks losslessly from message anchor", async () => {
    const rt = getConsoleRuntime();
    const { principal, headers } = makeAuthedHeaders("engineer");

    const createdIds: string[] = [];
    for (let i = 0; i < 4; i += 1) {
      const s = rt.getOrCreateSession(principal, `sess_s4_pg_${i}_${Date.now()}`, "meowrag", `分页测试 ${i}`);
      createdIds.push(s.sessionId);
      rt.appendSessionMessage(principal, s.sessionId, {
        id: `msg_a_${i}`,
        role: "user",
        createdAt: new Date().toISOString(),
        parts: [{ type: "text", partId: "p1", text: `Q${i}`, phase: "final" }],
        citations: [],
        conflicts: [],
        refused: false,
        reasoningOnlyEmptyAnswer: false,
        needsHumanVerification: false,
        degradedBadges: [],
      });
      rt.appendSessionMessage(principal, s.sessionId, {
        id: `msg_b_${i}`,
        role: "assistant",
        createdAt: new Date().toISOString(),
        parts: [{ type: "text", partId: "p2", text: `A${i}`, phase: "final" }],
        citations: [],
        conflicts: [],
        refused: false,
        reasoningOnlyEmptyAnswer: false,
        needsHumanVerification: false,
        degradedBadges: [],
      });
    }

    // Paginated GET
    const pageRes = await listSessionsGet(
      new NextRequest("http://localhost:3000/api/sessions?q=%E5%88%86%E9%A1%B5%E6%B5%8B%E8%AF%95&limit=2&offset=0", {
        headers,
      }),
    );
    expect(pageRes.status).toBe(200);
    const pageJson = (await pageRes.json()) as {
      items: Array<{ sessionId: string }>;
      total: number;
      hasMore: boolean;
    };
    expect(pageJson.items).toHaveLength(2);
    expect(pageJson.total).toBeGreaterThanOrEqual(4);
    expect(pageJson.hasMore).toBe(true);

    // Soft delete marks __hidden and moves out of default list
    const targetId = createdIds[0]!;
    const delRes = await deleteSession(
      new NextRequest(`http://localhost:3000/api/sessions/${targetId}`, {
        method: "DELETE",
        headers,
      }),
      { params: Promise.resolve({ sessionId: targetId }) },
    );
    expect(delRes.status).toBe(200);

    const hiddenRes = await listSessionsGet(
      new NextRequest("http://localhost:3000/api/sessions?includeHidden=1&limit=50", { headers }),
    );
    const hiddenJson = (await hiddenRes.json()) as {
      items: Array<{ sessionId: string; tags: string[] }>;
    };
    const foundHidden = hiddenJson.items.find((x) => x.sessionId === targetId);
    expect(foundHidden).toBeTruthy();
    expect(foundHidden?.tags).toContain("__hidden");

    // Restore removes __hidden cleanly
    const restoreRes = await patchSession(
      new NextRequest(`http://localhost:3000/api/sessions/${targetId}`, {
        method: "PATCH",
        headers,
        body: JSON.stringify({ restore: true }),
      }),
      { params: Promise.resolve({ sessionId: targetId }) },
    );
    expect(restoreRes.status).toBe(200);
    const restoreJson = (await restoreRes.json()) as { session: { tags: string[]; deleted: boolean } };
    expect(restoreJson.session.deleted).toBe(false);
    expect(restoreJson.session.tags).not.toContain("__hidden");

    // Lossless fork from specific message anchor (`msg_a_0`) copies ONLY up to msg_a_0 with fresh UUIDs!
    const forkRes = await forkSessionPost(
      new NextRequest(`http://localhost:3000/api/sessions/${targetId}/fork`, {
        method: "POST",
        headers,
        body: JSON.stringify({ upToMessageId: "msg_a_0" }),
      }),
      { params: Promise.resolve({ sessionId: targetId }) },
    );
    expect(forkRes.status).toBe(201);
    const forkJson = (await forkRes.json()) as {
      session: { sessionId: string; messageCount: number; forkedFromMessageId: string };
    };
    expect(forkJson.session.messageCount).toBe(1);
    expect(forkJson.session.forkedFromMessageId).toBe("msg_a_0");
    const forkedMsgs = rt.getSessionMessages(principal, forkJson.session.sessionId);
    expect(forkedMsgs).toHaveLength(1);
    expect(forkedMsgs?.[0]?.id).not.toBe("msg_a_0");
    // Original parent session remains untouched (2 messages)
    expect(rt.getSessionMessages(principal, targetId)).toHaveLength(2);
  });

  it("detects sensitive login/payment/captcha URLs and scrubs all credentials on Return Control", async () => {
    expect(detectSensitiveTakeoverUrl("https://sso.example.com/oauth2/authorize").sensitive).toBe(true);
    expect(detectSensitiveTakeoverUrl("https://shop.example.com/checkout/pay").category).toBe("payment");
    expect(detectSensitiveTakeoverUrl("https://docs.example.com/api/reference").sensitive).toBe(false);

    const scrubbed = scrubCredentialsForModel({
      pageTitle: "Billing",
      password: "super-secret-password",
      nested: { cvv: "999", cookie: "sid=abc", safeFlag: true },
    });
    expect(scrubbed.safeContext.password).toBe("[SCRUBBED_HUMAN_CREDENTIAL]");
    expect((scrubbed.safeContext.nested as Record<string, unknown>).cvv).toBe(
      "[SCRUBBED_HUMAN_CREDENTIAL]",
    );
    expect((scrubbed.safeContext.nested as Record<string, unknown>).safeFlag).toBe(true);
    expect(scrubbed.scrubbedKeys).toContain("password");

    const rt = getConsoleRuntime();
    const { principal, headers } = makeAuthedHeaders("engineer");
    const runId = `run_takeover_${Date.now()}`;
    rt.registerActiveRun({
      runId,
      sessionId: "sess_cua_1",
      tenantId: principal.tenantId,
      ownerId: principal.userId,
      backend: "meowharness",
    });

    const res = await takeoverPost(
      new NextRequest(`http://localhost:3000/api/runs/${runId}/takeover`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          action: "return_control",
          currentUrl: "https://portal.example.com/login",
          pageContext: { loggedIn: true, password: "raw-password-must-not-leak" },
        }),
      }),
      { params: Promise.resolve({ runId }) },
    );
    expect(res.status).toBe(200);
    const json = (await res.json()) as {
      ok: boolean;
      takeoverState: string;
      safeContext: Record<string, unknown>;
      scrubbedCredentialFields: string[];
    };
    expect(json.ok).toBe(true);
    expect(json.takeoverState).toBe("agent_driving");
    expect(json.safeContext.password).toBe("[SCRUBBED_HUMAN_CREDENTIAL]");
    expect(json.scrubbedCredentialFields).toContain("password");
    rt.finishActiveRun(runId);
  });

  it("performs cascade RTBF erasure across memories and spill blobs", async () => {
    const rt = getConsoleRuntime();
    const { principal, headers } = makeAuthedHeaders("engineer");
    const memId = `mem_s4_${Date.now()}`;
    const spillUri = `spill://stage4/${Date.now()}/upload.txt`;

    rt.upsertMemory(
      principal.tenantId,
      {
        memoryId: memId,
        scope: "user",
        key: "pref",
        content: "prefers concise SQL",
        sourceSessionId: "sess_rtbf",
        humanLocked: false,
        updatedAt: new Date().toISOString(),
      },
      principal.userId,
    );
    rt.putSpillBlob(principal.tenantId, spillUri, "large uploaded csv", principal.userId);

    const res = await provenancePost(
      new NextRequest("http://localhost:3000/api/provenance", {
        method: "POST",
        headers,
        body: JSON.stringify({ action: "forget_all_memories", includeSpills: true }),
      }),
    );
    expect(res.status).toBe(200);
    const json = (await res.json()) as {
      deletedCount: number;
      deletedSpillCount: number;
      purgedTargets: string[];
      receiptId: string;
    };
    expect(json.deletedCount).toBeGreaterThanOrEqual(1);
    expect(json.deletedSpillCount).toBeGreaterThanOrEqual(1);
    expect(json.purgedTargets.some((t) => t.includes(spillUri))).toBe(true);
    expect(json.receiptId).toMatch(/^rtbf_all_/);
  });
});
