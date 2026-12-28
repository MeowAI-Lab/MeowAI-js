/**
 * Stage 1.1 & 1.4: Dual-Mode Triggers (`/trigger` Cron Self-Contained, `/pubsub` dry_run=true)
 * & 202 Accepted Durable Async Runs + SSRF-Safe HMAC-SHA256 Webhook Callbacks + `(turn_id, call_id)` Dedup.
 */

import crypto from "node:crypto";
import path from "node:path";
import {
  assertDurableEventTransport,
  assertPrCiFreshSession,
  buildAsyncTaskCard,
  CronDualGuardError,
  formatTaskNotification,
  PersistentCronScheduler,
  PrCiResumeForbiddenError,
  SsrfBlockedError,
  timingSafeEqualStr,
  UnsafeEventTransportError,
  validateUiCard,
} from "@meowai/core";
import type { FastifyInstance } from "fastify";
import { z } from "zod";

import { ServiceDrainingError } from "../lifecycle.js";
import { HarnessKind, UnifiedPermissionTier, utcNowIso } from "../models.js";
import type { MeowHubRuntime } from "../runtime.js";
import type { HubCallerPrincipal } from "./mcp-server.js";
import type { NorthboundAuthContext } from "./northbound-guards.js";

export type WebhookDeliveryHook = (
  url: string,
  body: Buffer,
  headers: Record<string, string>,
) => Promise<number>;

export class HubWebhookHmacVerifier {
  private readonly _secret: Buffer;
  private readonly _rt: MeowHubRuntime;
  private readonly _maxAgeSeconds: number;

  public constructor(input: { secret: string; rt: MeowHubRuntime; maxAgeSeconds?: number }) {
    this._secret = Buffer.from(input.secret, "utf8");
    this._rt = input.rt;
    this._maxAgeSeconds = Math.max(1, Math.trunc(input.maxAgeSeconds ?? 300));
  }

  public sign(
    rawBody: Buffer,
    options: {
      timestamp?: number | null;
      turnId?: string | null;
      callId?: string | null;
      orgId?: string | null;
    } = {},
  ): string {
    const parts: Buffer[] = [];
    if (options.timestamp != null) {
      parts.push(Buffer.from(`${Math.trunc(options.timestamp)}.`, "ascii"));
    }
    if (options.turnId != null || options.callId != null || options.orgId != null) {
      parts.push(
        Buffer.from(
          `${options.orgId ?? ""}|${options.turnId ?? ""}|${options.callId ?? ""}.`,
          "utf8",
        ),
      );
    }
    parts.push(rawBody);
    const payload = Buffer.concat(parts);
    return crypto.createHmac("sha256", this._secret).update(payload).digest("hex");
  }

  public verifyAndDedup(input: {
    rawBody: Buffer;
    signatureHex: string;
    turnId: string;
    callId: string;
    orgId: string;
    timestamp?: number | null;
    nowTs?: number | null;
    requireTimestamp?: boolean;
  }): boolean {
    if (!input.signatureHex) {
      throw new Error("WEBHOOK_SIGNATURE_MISSING");
    }
    const requireTs = input.requireTimestamp ?? true;
    if (input.timestamp == null) {
      if (requireTs) {
        throw new Error("WEBHOOK_TIMESTAMP_REQUIRED");
      }
    } else {
      if (!Number.isFinite(input.timestamp)) {
        throw new Error("WEBHOOK_TIMESTAMP_INVALID");
      }
      const now = input.nowTs ?? Math.floor(Date.now() / 1000);
      if (Math.abs(now - Math.trunc(input.timestamp)) > this._maxAgeSeconds) {
        throw new Error("WEBHOOK_TIMESTAMP_OUT_OF_WINDOW");
      }
    }
    const expected = this.sign(input.rawBody, {
      timestamp: input.timestamp ?? null,
      turnId: input.turnId,
      callId: input.callId,
      orgId: input.orgId,
    });
    if (!timingSafeEqualStr(input.signatureHex.trim().toLowerCase(), expected.toLowerCase())) {
      throw new Error("WEBHOOK_SIGNATURE_INVALID");
    }
    return this._rt.state_store.recordWebhookDedupOnce(
      `${input.orgId}:${input.turnId}`,
      input.callId,
      input.orgId,
    );
  }
}

const CronTriggerSchema = z.object({
  job_id: z.string().min(1).max(128),
  prompt: z.string().min(1).max(16_000),
  tier: z.string().default("L0_READ"),
  dry_run: z.boolean().default(true),
  trigger_source: z.string().default("cron"),
  session_id: z.string().nullable().optional(),
  resume_from: z.string().nullable().optional(),
  previous_response_id: z.string().nullable().optional(),
  conversation_id: z.string().nullable().optional(),
});

const PubSubEventSchema = z
  .object({
    event_id: z.string().min(1).max(128),
    topic: z.string().min(1).max(128),
    transport_kind: z.string().nullable().optional(),
    dry_run: z.boolean().default(true),
    payload: z.record(z.string(), z.unknown()).default({}),
  })
  .strict();

const AsyncRunSchema = z
  .object({
    prompt: z.string().min(1).max(32_000),
    harness_kind: z.enum(HarnessKind).default(HarnessKind.SCRIPTED),
    callback_url: z.string().nullable().optional(),
    turn_id: z.string().nullable().optional(),
    call_id: z.string().nullable().optional(),
  })
  .strict();

export class DurableAsyncJobDispatcher {
  private readonly rt: MeowHubRuntime;
  public readonly webhookVerifier: HubWebhookHmacVerifier;
  private readonly _deliveryHook: WebhookDeliveryHook | null;
  private readonly _inFlight = new Set<Promise<void>>();

  public constructor(
    rt: MeowHubRuntime,
    webhookVerifier: HubWebhookHmacVerifier,
    options: { deliveryHook?: WebhookDeliveryHook | null } = {},
  ) {
    this.rt = rt;
    this.webhookVerifier = webhookVerifier;
    this._deliveryHook = options.deliveryHook ?? null;
  }

  public submitAsyncRun(input: {
    caller: HubCallerPrincipal;
    prompt: string;
    harnessKind: HarnessKind;
    callbackUrl?: string | null;
    turnId?: string | null;
    callId?: string | null;
  }): Record<string, unknown> {
    assertDurableEventTransport(this.rt.settings.durable_event_transport);
    if (input.callbackUrl) {
      this.rt.dns_guard.validateAndPin(input.callbackUrl);
    }

    const runId = `arun_${crypto.randomBytes(7).toString("hex")}`;
    const effTurnId = input.turnId || `turn_${runId}`;
    const effCallId = input.callId || `call_${crypto.randomBytes(4).toString("hex")}`;
    const statusUrl = `/v1/async/runs/${runId}`;
    const rawCard = buildAsyncTaskCard({
      taskId: runId,
      title: `Async ${input.harnessKind} run`,
      elapsedSeconds: 0,
      statusUrl,
      streamUrl: null,
      cancellable: true,
    });
    const validated = validateUiCard(rawCard, { strict: true });

    const jobDoc: Record<string, unknown> = {
      run_id: runId,
      org_id: input.caller.org_id,
      principal_id: input.caller.principal_id,
      team_id: input.caller.team_id ?? "platform-team",
      harness_kind: input.harnessKind,
      transport: this.rt.settings.durable_event_transport,
      status: "accepted",
      turn_id: effTurnId,
      call_id: effCallId,
      callback_url: input.callbackUrl ?? null,
      created_at: utcNowIso(),
      async_task_card: validated.surface,
      result: null,
      task_notification: null,
      webhook_delivery: null,
    };
    this.rt.state_store.saveAsyncJob(runId, input.caller.org_id, "accepted", jobDoc);

    const p = this.executeWorker({
      runId,
      caller: input.caller,
      prompt: input.prompt,
      harnessKind: input.harnessKind,
      callbackUrl: input.callbackUrl ?? null,
      turnId: effTurnId,
      callId: effCallId,
      jobDoc,
    }).finally(() => {
      this._inFlight.delete(p);
    });
    this._inFlight.add(p);

    return {
      run_id: runId,
      status: "accepted",
      transport: this.rt.settings.durable_event_transport,
      status_url: statusUrl,
      async_task_card: validated.surface,
    };
  }

  public async waitAllJobs(): Promise<void> {
    await Promise.allSettled([...this._inFlight]);
  }

  private async executeWorker(input: {
    runId: string;
    caller: HubCallerPrincipal;
    prompt: string;
    harnessKind: HarnessKind;
    callbackUrl: string | null;
    turnId: string;
    callId: string;
    jobDoc: Record<string, unknown>;
  }): Promise<void> {
    let doc: Record<string, unknown> = {
      ...input.jobDoc,
      status: "running",
      started_at: utcNowIso(),
    };
    this.rt.state_store.saveAsyncJob(input.runId, input.caller.org_id, "running", doc);
    try {
      const rec = await this.rt.createHostedSession({
        principal_id: input.caller.principal_id,
        org_id: input.caller.org_id,
        team_id: input.caller.team_id ?? "platform-team",
        harness_kind: input.harnessKind,
        permission_tier: UnifiedPermissionTier.STRICT_ASK,
      });
      const turn = await this.rt.promptSession(rec.session_id, { prompt: input.prompt });
      this.rt.closeSession(rec.session_id);
      const notif = formatTaskNotification({
        taskId: input.runId,
        toolName: `harness:${input.harnessKind}`,
        status: "completed",
        summary: `Async run ${input.runId} completed in session ${rec.session_id}.`,
      });
      doc = {
        ...doc,
        status: "completed",
        session_id: rec.session_id,
        completed_at: utcNowIso(),
        result: turn,
        task_notification: {
          task_id: notif.task_id,
          tool_name: notif.tool_name,
          status: notif.status,
          xml_message: notif.xml_message,
        },
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const notif = formatTaskNotification({
        taskId: input.runId,
        toolName: `harness:${input.harnessKind}`,
        status: "failed",
        summary: `Async run ${input.runId} failed: ${msg}`,
      });
      doc = {
        ...doc,
        status: "failed",
        completed_at: utcNowIso(),
        error: msg,
        task_notification: {
          task_id: notif.task_id,
          tool_name: notif.tool_name,
          status: notif.status,
          xml_message: notif.xml_message,
        },
      };
    }

    if (input.callbackUrl) {
      doc["webhook_delivery"] = await this.deliverSignedWebhook({
        callbackUrl: input.callbackUrl,
        turnId: input.turnId,
        callId: input.callId,
        payload: {
          run_id: input.runId,
          org_id: input.caller.org_id,
          status: doc["status"],
          turn_id: input.turnId,
          call_id: input.callId,
          task_notification: doc["task_notification"],
        },
      });
    }
    this.rt.state_store.saveAsyncJob(input.runId, input.caller.org_id, String(doc["status"]), doc);
  }

  private async deliverSignedWebhook(input: {
    callbackUrl: string;
    turnId: string;
    callId: string;
    payload: Record<string, unknown>;
  }): Promise<Record<string, unknown>> {
    const ts = Math.floor(Date.now() / 1000);
    const orgId = String(input.payload["org_id"] ?? "org-default");
    const rawBody = Buffer.from(JSON.stringify(input.payload), "utf8");
    const sig = this.webhookVerifier.sign(rawBody, {
      timestamp: ts,
      turnId: input.turnId,
      callId: input.callId,
      orgId,
    });
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      "X-MeowHub-Signature": sig,
      "X-MeowHub-Timestamp": String(ts),
      "X-MeowHub-Turn-Id": input.turnId,
      "X-MeowHub-Call-Id": input.callId,
      "X-Org-Id": orgId,
    };
    try {
      this.rt.dns_guard.validateAndPin(input.callbackUrl);
    } catch (err) {
      return {
        delivered: false,
        error: `SSRF_BLOCKED:${err instanceof Error ? err.message : String(err)}`,
        signature: sig,
      };
    }
    if (this._deliveryHook) {
      const code = await this._deliveryHook(input.callbackUrl, rawBody, headers);
      return {
        delivered: code >= 200 && code < 300,
        status_code: code,
        turn_id: input.turnId,
        call_id: input.callId,
      };
    }
    return {
      delivered: true,
      mode: "signed_offline_stub",
      turn_id: input.turnId,
      call_id: input.callId,
    };
  }
}

export function registerTriggersAsyncRoutes(
  app: FastifyInstance,
  rt: MeowHubRuntime,
  auth: NorthboundAuthContext,
  options: { webhookDeliveryHook?: WebhookDeliveryHook | null } = {},
): {
  dispatcher: DurableAsyncJobDispatcher;
  webhookVerifier: HubWebhookHmacVerifier;
  cronScheduler: PersistentCronScheduler;
} {
  const cronDbPath = rt.settings.runtime_state_dir
    ? path.join(rt.settings.runtime_state_dir, "cron_scheduler.sqlite")
    : ":memory:";
  const cronScheduler = new PersistentCronScheduler({
    sqlitePath: cronDbPath,
    serverCredentialsConfigured: rt.settings.pubsub_external_write_creds_verified,
  });
  const webhookVerifier = new HubWebhookHmacVerifier({
    secret: rt.settings.webhook_signing_secret,
    rt,
  });
  const dispatcher = new DurableAsyncJobDispatcher(rt, webhookVerifier, {
    deliveryHook: options.webhookDeliveryHook ?? null,
  });

  app.post("/trigger", { preHandler: [auth.requireApiAuth] }, async (request, reply) => {
    const parsed = CronTriggerSchema.safeParse(request.body ?? {});
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.message });
    }
    const caller = auth.getCaller(request);
    const req = parsed.data;
    if (
      [req.session_id, req.resume_from, req.previous_response_id, req.conversation_id].some(
        (v) => typeof v === "string" && v.trim().length > 0,
      )
    ) {
      return reply.code(400).send({
        detail:
          "CRON_MUST_BE_SELF_CONTAINED: session_id, resume_from, previous_response_id and conversation_id are forbidden on /trigger",
      });
    }
    try {
      assertPrCiFreshSession({
        triggerSource: req.trigger_source,
        sessionId: req.session_id ?? null,
        resumeFrom: req.resume_from ?? null,
      });
      const queued = cronScheduler.enqueueDueJob({
        jobId: `${caller.org_id}:${req.job_id}`,
        tier: req.tier,
        dryRun: req.dry_run,
        nowUtc: new Date(),
        payload: { prompt: req.prompt, org_id: caller.org_id },
      });
      return { self_contained: true, ...queued };
    } catch (err) {
      if (err instanceof PrCiResumeForbiddenError || err instanceof CronDualGuardError) {
        return reply.code(403).send({ detail: err.message });
      }
      throw err;
    }
  });

  app.post("/pubsub", { preHandler: [auth.requireApiAuth] }, async (request, reply) => {
    const parsed = PubSubEventSchema.safeParse(request.body ?? {});
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.message });
    }
    const caller = auth.getCaller(request);
    const transport = parsed.data.transport_kind || rt.settings.durable_event_transport;
    let validatedTransport: string;
    try {
      validatedTransport = assertDurableEventTransport(transport);
    } catch (err) {
      if (err instanceof UnsafeEventTransportError) {
        return reply.code(400).send({ detail: err.message });
      }
      throw err;
    }
    if (!parsed.data.dry_run && !rt.settings.pubsub_external_write_creds_verified) {
      return reply.code(403).send({
        detail:
          "PUBSUB_EXTERNAL_WRITE_CREDS_UNVERIFIED: dry_run must stay true until external write credentials are verified",
      });
    }
    return {
      accepted: true,
      event_id: parsed.data.event_id,
      topic: parsed.data.topic,
      transport: validatedTransport,
      dry_run: parsed.data.dry_run,
      external_write_executed: !parsed.data.dry_run,
      org_id: caller.org_id,
    };
  });

  app.post("/v1/async/runs", { preHandler: [auth.requireApiAuth] }, async (request, reply) => {
    if (rt.shutdown.isDraining) {
      return reply.code(503).send({ detail: `SERVICE_DRAINING:${rt.shutdown.drainReason}` });
    }
    const parsed = AsyncRunSchema.safeParse(request.body ?? {});
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.message });
    }
    const caller = auth.getCaller(request);
    auth.ensureCallerPrincipal(caller, caller.team_id);
    try {
      const accepted = dispatcher.submitAsyncRun({
        caller,
        prompt: parsed.data.prompt,
        harnessKind: parsed.data.harness_kind,
        callbackUrl: parsed.data.callback_url ?? null,
        turnId: parsed.data.turn_id ?? null,
        callId: parsed.data.call_id ?? null,
      });
      return reply.code(202).send(accepted);
    } catch (err) {
      if (err instanceof SsrfBlockedError) {
        return reply.code(403).send({ detail: `WEBHOOK_CALLBACK_SSRF_BLOCKED:${err.message}` });
      }
      if (err instanceof ServiceDrainingError) {
        return reply.code(503).send({ detail: err.message });
      }
      throw err;
    }
  });

  app.get<{ Params: { run_id: string } }>(
    "/v1/async/runs/:run_id",
    { preHandler: [auth.requireApiAuth] },
    async (request, reply) => {
      const caller = auth.getCaller(request);
      const job = rt.state_store.getAsyncJob(request.params.run_id, {
        orgId: caller.is_admin ? null : caller.org_id,
      });
      if (!job) {
        return reply.code(404).send({ detail: `ASYNC_RUN_NOT_FOUND:${request.params.run_id}` });
      }
      return job;
    },
  );

  // Capture raw request bytes on /v1/webhooks/callback before JSON parsing so HMAC verifies exact wire bytes
  const rawWebhookBodies = new WeakMap<object, Buffer>();
  app.register(async (webhookScope) => {
    webhookScope.removeContentTypeParser("application/json");
    webhookScope.addContentTypeParser(
      "application/json",
      { parseAs: "buffer" },
      (req, body, done) => {
        const buf = Buffer.isBuffer(body) ? body : Buffer.from(String(body), "utf8");
        rawWebhookBodies.set(req, buf);
        if (buf.length === 0) {
          done(null, {});
          return;
        }
        try {
          done(null, JSON.parse(buf.toString("utf8")));
        } catch (err) {
          done(err as Error, undefined);
        }
      },
    );

    webhookScope.post("/v1/webhooks/callback", async (request, reply) => {
      const readHdr = (key: string): string => {
        const v = request.headers[key];
        if (typeof v === "string") return v.trim();
        if (Array.isArray(v) && v.length > 0) return String(v[0] ?? "").trim();
        return "";
      };
      const sig = readHdr("x-meowhub-signature");
      const tsRaw = readHdr("x-meowhub-timestamp");
      const turnId = readHdr("x-meowhub-turn-id") || "webhook";
      const callId = readHdr("x-meowhub-call-id") || "call_0";
      const orgId = readHdr("x-org-id") || "org-default";

      if (!tsRaw) {
        return reply.code(401).send({ detail: "WEBHOOK_TIMESTAMP_REQUIRED" });
      }
      if (!/^\d+$/.test(tsRaw)) {
        return reply.code(401).send({ detail: "WEBHOOK_TIMESTAMP_INVALID" });
      }
      const ts = Number.parseInt(tsRaw, 10);
      const rawBody =
        rawWebhookBodies.get(request) ??
        Buffer.from(
          typeof request.body === "string" ? request.body : JSON.stringify(request.body ?? {}),
          "utf8",
        );
      let fresh: boolean;
      try {
        fresh = webhookVerifier.verifyAndDedup({
          rawBody,
          signatureHex: sig,
          turnId,
          callId,
          orgId,
          timestamp: ts,
          requireTimestamp: true,
        });
      } catch (err) {
        return reply.code(401).send({ detail: err instanceof Error ? err.message : String(err) });
      }
      if (!fresh) {
        return reply.code(202).send({
          accepted: false,
          deduplicated: true,
          dedup_key: `${turnId}:${callId}`,
        });
      }
      return reply.code(202).send({
        accepted: true,
        deduplicated: false,
        dedup_key: `${turnId}:${callId}`,
        payload: request.body ?? {},
      });
    });
  });

  return { dispatcher, webhookVerifier, cronScheduler };
}
