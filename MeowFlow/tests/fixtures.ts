/**
 * Abstract domain-neutral test fixtures for MeowFlow unit and E2E workflow tests.
 */

import type { KeyObject } from "node:crypto";

import { Rational } from "@meowai/core";

import {
  ApprovalDecisionType,
  BoundedAgentLoop,
  CapabilityBus,
  Command,
  type CompiledGraph,
  ContextCompactionCapability,
  DeltaChannel,
  DeterministicEnv,
  DualAuthorityReceiptVerifier,
  type DurableExecutionBackend,
  END,
  EffectLedger,
  type EvidenceItem,
  ExactBudgetAndLoopGuardCapability,
  IdempotencyOutbox,
  KnowledgeEvidenceCapability,
  LastValue,
  LocalRulePolicyEngine,
  MeowRagEvidenceConnector,
  MeowRagSearchTool,
  ModelContextHandleRegistry,
  NoSandboxBackend,
  type NodeContext,
  ObservabilityCapability,
  PerRunBudgetController,
  PermissionTier,
  PinnedKeyRegistry,
  PolicyAuthzCapability,
  Principal,
  ResilienceAndGatewayCapability,
  RuntimeControlPlane,
  SQLiteCheckpointer,
  START,
  SagaOrchestrator,
  type SandboxRuntimeProtocol,
  ScriptedLLM,
  SecurityGuardrailCapability,
  SignedReceipt,
  StateGraph,
  StateSchema,
  StopReason,
  UsageMetrics,
  createEvidenceItem,
  createMessage,
  createModelResponse,
  createResolvedRunOptions,
  createResumeCommand,
  createToolCall,
  generateEd25519KeyPair,
  sha256Hex,
  signReceipt,
  RunContext,
} from "../src/index.js";

export interface FixtureCatalogItem {
  readonly item_id: string;
  readonly name: string;
  readonly unit_list_price: string;
  readonly min_floor_price: string;
  readonly stock_qty: number;
}

export interface FixtureOrderRequest {
  readonly request_id: string;
  readonly tenant_id: string;
  readonly account_name: string;
  readonly item_id: string;
  readonly quantity: number;
}

export interface FixtureDiscountDecision {
  readonly discount_pct: string;
  readonly verdict: "auto_approve_l1" | "require_dual_approval_l2" | "hard_reject_margin";
  readonly reason: string;
}

export function buildTestCatalog(): Record<string, FixtureCatalogItem> {
  const items: FixtureCatalogItem[] = [
    {
      item_id: "ITEM-100",
      name: "Standard Unit 100",
      unit_list_price: "260.00",
      min_floor_price: "182.00",
      stock_qty: 1200,
    },
    {
      item_id: "ITEM-200",
      name: "Standard Unit 200",
      unit_list_price: "320.00",
      min_floor_price: "224.00",
      stock_qty: 640,
    },
  ];
  return Object.fromEntries(items.map((it) => [it.item_id, Object.freeze(it)]));
}

function roundHalfUp2(r: Rational): string {
  // Multiply by 100, add 1/2, floor -> integer hundredths
  const scaled = r.mul(Rational.of(100, 1));
  const scaledNum = Math.floor(scaled.toNumber() + 0.5 + 1e-12);
  return (scaledNum / 100).toFixed(2);
}

export function evaluateTestDiscountGuardrail(options: {
  item: FixtureCatalogItem;
  requestedUnitPrice: string;
}): FixtureDiscountDecision {
  const listPrice = Rational.fromString(options.item.unit_list_price);
  const floorPrice = Rational.fromString(options.item.min_floor_price);
  const reqPrice = Rational.fromString(options.requestedUnitPrice);

  if (reqPrice.gt(listPrice)) {
    return Object.freeze({
      discount_pct: "0.00",
      verdict: "auto_approve_l1",
      reason: "Requested price is at or above list price.",
    });
  }

  const discountRatio = listPrice.sub(reqPrice).div(listPrice).mul(Rational.of(100, 1));
  const discountPctStr = roundHalfUp2(discountRatio);
  const discountPct = Rational.fromString(discountPctStr);

  if (discountPct.gt(Rational.of(30, 1)) || reqPrice.lt(floorPrice)) {
    return Object.freeze({
      discount_pct: discountPctStr,
      verdict: "hard_reject_margin",
      reason: `Discount ${discountPctStr}% breaches policy floor ${options.item.min_floor_price}.`,
    });
  }
  if (discountPct.gt(Rational.of(10, 1))) {
    return Object.freeze({
      discount_pct: discountPctStr,
      verdict: "require_dual_approval_l2",
      reason: `Discount ${discountPctStr}% exceeds 10% L1 band; L2 dual-authority required.`,
    });
  }
  return Object.freeze({
    discount_pct: discountPctStr,
    verdict: "auto_approve_l1",
    reason: `Discount ${discountPctStr}% is within L1 autonomous band.`,
  });
}

export class FixtureWorkflowHarness {
  public readonly compiled_graph: CompiledGraph;
  public readonly runtime: DurableExecutionBackend;
  public readonly outbox: IdempotencyOutbox;
  public readonly effect_ledger: EffectLedger;
  public readonly control_plane: RuntimeControlPlane;
  public readonly budget_controller: PerRunBudgetController;
  public readonly observability: ObservabilityCapability;
  public readonly receipt_verifier: DualAuthorityReceiptVerifier;
  public readonly approver_private_key: KeyObject;
  public readonly agent_private_key: KeyObject;
  public readonly env: DeterministicEnv;
  public readonly catalog: Record<string, FixtureCatalogItem>;
  public readonly reserved_stock: Record<string, number>;
  public readonly committed_orders: Record<string, Record<string, unknown>>;
  public readonly saga_history: string[][];

  public constructor(params: {
    compiledGraph: CompiledGraph;
    runtime: DurableExecutionBackend;
    outbox: IdempotencyOutbox;
    effectLedger: EffectLedger;
    controlPlane: RuntimeControlPlane;
    budgetController: PerRunBudgetController;
    observability: ObservabilityCapability;
    receiptVerifier: DualAuthorityReceiptVerifier;
    approverPrivateKey: KeyObject;
    agentPrivateKey: KeyObject;
    env: DeterministicEnv;
    catalog: Record<string, FixtureCatalogItem>;
    reservedStock: Record<string, number>;
    committedOrders: Record<string, Record<string, unknown>>;
    sagaHistory: string[][];
  }) {
    this.compiled_graph = params.compiledGraph;
    this.runtime = params.runtime;
    this.outbox = params.outbox;
    this.effect_ledger = params.effectLedger;
    this.control_plane = params.controlPlane;
    this.budget_controller = params.budgetController;
    this.observability = params.observability;
    this.receipt_verifier = params.receiptVerifier;
    this.approver_private_key = params.approverPrivateKey;
    this.agent_private_key = params.agentPrivateKey;
    this.env = params.env;
    this.catalog = params.catalog;
    this.reserved_stock = params.reservedStock;
    this.committed_orders = params.committedOrders;
    this.saga_history = params.sagaHistory;
  }

  public signL2ReceiptPair(options: {
    requestId: string;
    itemId: string;
    unitPrice: string;
    idempotencyKey: string;
    tenantId?: string;
  }): readonly [SignedReceipt, SignedReceipt] {
    const tenantId = options.tenantId ?? "tenant_default";
    const toolName = "approve_order_discount";
    const args = {
      request_id: options.requestId,
      item_id: options.itemId,
      unit_price: options.unitPrice,
    };
    const digest = sha256Hex({ tool_name: toolName, arguments: args });
    const approval = signReceipt({
      privateKey: this.approver_private_key,
      receiptType: "human.approval.v1",
      receiptId: this.env.id_gen.nextId("apv"),
      keyId: "test_director_key",
      policyVersion: "1.0",
      actionDigest: digest,
      idempotencyKey: options.idempotencyKey,
      issuedAtUtc: this.env.clock.nowUtc(),
      tenantId,
    });
    const action = signReceipt({
      privateKey: this.agent_private_key,
      receiptType: "agent.action.v1",
      receiptId: this.env.id_gen.nextId("act"),
      keyId: "test_agent_key",
      policyVersion: "1.0",
      actionDigest: digest,
      idempotencyKey: options.idempotencyKey,
      issuedAtUtc: this.env.clock.nowUtc(),
      parentApprovalRef: approval.receipt_id,
      previousReceiptHash: approval.receiptHash(),
      tenantId,
    });
    return [approval, action];
  }
}

function parseFixtureOrderRequest(raw: unknown): FixtureOrderRequest {
  const obj = raw as Record<string, unknown>;
  const qty = Number(obj["quantity"]);
  if (!obj["request_id"] || !obj["tenant_id"] || !obj["account_name"] || !obj["item_id"] || !(qty > 0)) {
    throw new Error("Invalid FixtureOrderRequest");
  }
  return {
    request_id: String(obj["request_id"]),
    tenant_id: String(obj["tenant_id"]),
    account_name: String(obj["account_name"]),
    item_id: String(obj["item_id"]),
    quantity: Math.trunc(qty),
  };
}

function hydrateReceipt(raw: unknown): SignedReceipt {
  if (raw instanceof SignedReceipt) return raw;
  const obj = raw as Record<string, unknown>;
  return new SignedReceipt({
    receipt_type: obj["receipt_type"] as "human.approval.v1" | "agent.action.v1",
    receipt_id: String(obj["receipt_id"]),
    key_id: String(obj["key_id"]),
    policy_version: String(obj["policy_version"]),
    action_digest: String(obj["action_digest"]),
    idempotency_key: String(obj["idempotency_key"]),
    issued_at_utc: new Date(String(obj["issued_at_utc"])),
    expires_at_utc: new Date(String(obj["expires_at_utc"])),
    parent_approval_ref: obj["parent_approval_ref"] ? String(obj["parent_approval_ref"]) : null,
    previous_receipt_hash: String(obj["previous_receipt_hash"] ?? ""),
    signature_b64: String(obj["signature_b64"]),
  });
}

export function buildTestApprovalWorkflow(
  options: {
    runtime?: DurableExecutionBackend | null;
    sandbox?: SandboxRuntimeProtocol | null;
    simulateDownstreamFailure?: boolean;
    env?: DeterministicEnv | null;
  } = {},
): FixtureWorkflowHarness {
  const detEnv = options.env ?? DeterministicEnv.deterministic({ namespace: "test_flow" });
  const durable = options.runtime ?? new SQLiteCheckpointer(":memory:", { clock: detEnv.clock });
  const outbox = new IdempotencyOutbox({ clock: detEnv.clock });
  const effectLedger = new EffectLedger({ clock: detEnv.clock });
  const controlPlane = new RuntimeControlPlane();
  const catalog = buildTestCatalog();
  const reservedStock: Record<string, number> = {};
  const committedOrders: Record<string, Record<string, unknown>> = {};
  const sagaHistory: string[][] = [];

  const approverKeys = generateEd25519KeyPair();
  const agentKeys = generateEd25519KeyPair();
  const keyRegistry = new PinnedKeyRegistry();
  keyRegistry.registerApproverKey("test_director_key", approverKeys.publicKey);
  keyRegistry.registerAgentKey("test_agent_key", agentKeys.publicKey);
  const receiptVerifier = new DualAuthorityReceiptVerifier({
    registry: keyRegistry,
    expectedPolicyVersion: "1.0",
    clock: detEnv.clock,
  });

  const budgetController = new PerRunBudgetController({
    clock: detEnv.clock,
    maxSteps: 5,
    maxCostUsd: Rational.of(5, 1),
  });
  const observability = new ObservabilityCapability({
    allowedTools: ["kb_search_evidence"],
    billingSide: "SERVER",
    contentMode: "metadata_only",
  });
  const evidenceRegistry = new ModelContextHandleRegistry();

  const kbEvidence = async (
    _query: string,
    principal: Principal,
    _topK: number,
  ): Promise<EvidenceItem[]> => [
    createEvidenceItem({
      evidence_id: "kb-doc-item-100",
      tenant_id: principal.tenant_id,
      acl_roles: ["public"],
      source_uri: "raw/item_100_policy.md",
      locator: "L1-L5",
      verbatim_text: "ITEM-100 standard unit conforms to PROTO-2 SLA policy.",
      score: 0.96,
    }),
  ];

  const kbTool = new MeowRagSearchTool({
    connector: new MeowRagEvidenceConnector({ backendFn: kbEvidence }),
    registry: evidenceRegistry,
  });

  const bus = new CapabilityBus([
    new SecurityGuardrailCapability(),
    new PolicyAuthzCapability({
      controlPlane,
      localEngine: new LocalRulePolicyEngine({ interactive: true }),
      receiptVerifier,
    }),
    new ContextCompactionCapability(),
    new ExactBudgetAndLoopGuardCapability({ controller: budgetController }),
    observability,
    new ResilienceAndGatewayCapability({ baseBackoffSeconds: 0.0, rng: detEnv.rng }),
    new KnowledgeEvidenceCapability({ registry: evidenceRegistry }),
  ]);

  const activeSandbox = options.sandbox ?? new NoSandboxBackend();
  const simulateFailure = options.simulateDownstreamFailure ?? false;

  const schema = new StateSchema([
    new LastValue("request", {}),
    new LastValue("requested_unit_price", "240.00"),
    new LastValue("idempotency_key", ""),
    new LastValue("discount_verdict", ""),
    new LastValue("discount_pct", "0.00"),
    new LastValue("research_brief", ""),
    new LastValue("approval_status", "pending"),
    new LastValue("approved_unit_price", ""),
    new LastValue("order_result", {}),
    new DeltaChannel("audit_trail", { snapshotFrequency: 5 }),
  ]);

  const validateAndGuardrail = (state: Record<string, unknown>, _ctx: NodeContext): Command => {
    const req = parseFixtureOrderRequest(state["request"]);
    const item = catalog[req.item_id]!;
    const reqPrice = String(state["requested_unit_price"]);
    const decision = evaluateTestDiscountGuardrail({ item, requestedUnitPrice: reqPrice });
    if (decision.verdict === "hard_reject_margin") {
      return new Command({
        update: {
          discount_verdict: decision.verdict,
          discount_pct: decision.discount_pct,
          approval_status: "hard_rejected",
          order_result: { committed: false, reason: decision.reason },
          audit_trail: [`hard_rejected:${decision.discount_pct}%`],
        },
        goto: END,
      });
    }
    return new Command({
      update: {
        discount_verdict: decision.verdict,
        discount_pct: decision.discount_pct,
        approved_unit_price: reqPrice,
        audit_trail: [`guardrail:${decision.verdict}:${decision.discount_pct}%`],
      },
      goto: "research_and_verify",
    });
  };

  const researchAndVerify = async (
    state: Record<string, unknown>,
    ctx: NodeContext,
  ): Promise<Command> => {
    const req = parseFixtureOrderRequest(state["request"]);
    await activeSandbox.reset();
    try {
      await activeSandbox.step({ type: "verify_request", item_id: req.item_id });
    } finally {
      await activeSandbox.close();
    }

    const principal = new Principal({
      tenant_id: req.tenant_id,
      user_id: "operator_alice",
      roles: ["operator"],
      scopes: ["read", "write"],
    });
    const llm = new ScriptedLLM([
      createModelResponse({
        response_id: ctx.env.id_gen.nextId("r"),
        model: "frontier-default",
        provider: "scripted",
        message: createMessage({
          message_id: ctx.env.id_gen.nextId("m"),
          role: "assistant",
          tool_calls: [
            createToolCall({
              call_id: ctx.env.id_gen.nextId("tc"),
              name: "kb_search_evidence",
              arguments: { query: req.item_id, top_k: 3 },
            }),
          ],
        }),
        stop_reason: StopReason.TOOL_USE,
        usage: new UsageMetrics({
          input_tokens: 120,
          output_tokens: 30,
          reasoning_tokens: 10,
        }),
      }),
      createModelResponse({
        response_id: ctx.env.id_gen.nextId("r"),
        model: "frontier-default",
        provider: "scripted",
        message: createMessage({
          message_id: ctx.env.id_gen.nextId("m"),
          role: "assistant",
          content: `Account ${req.account_name} verified ${req.item_id} [chunk://1].`,
        }),
        stop_reason: StopReason.COMPLETED,
        usage: new UsageMetrics({
          input_tokens: 180,
          output_tokens: 45,
          cache_read_tokens: 100,
        }),
      }),
    ]);

    const inner = new BoundedAgentLoop({ llm, tools: [kbTool], bus });
    const runCtx = new RunContext({
      runId: ctx.run_id,
      threadId: ctx.thread_id,
      principal,
      deps: { catalog },
      options: createResolvedRunOptions({ model: "frontier-default", max_steps: 3 }),
      env: detEnv,
    });
    const outcome = await inner.arun({
      userInput: `Verify policy evidence for ${req.item_id} on ${req.request_id}`,
      ctx: runCtx,
    });
    observability.completed_tasks += 1;
    const nextNode =
      state["discount_verdict"] === "require_dual_approval_l2"
        ? "l2_approval_gate"
        : "commit_and_reconcile";
    return new Command({
      update: {
        research_brief: outcome.final_message ? outcome.final_message.content : "",
        approval_status:
          nextNode === "l2_approval_gate" ? "awaiting_l2" : "auto_approved_l1",
        audit_trail: ["verified"],
      },
      goto: nextNode,
    });
  };

  const l2ApprovalGate = (state: Record<string, unknown>, ctx: NodeContext): Command => {
    const req = parseFixtureOrderRequest(state["request"]);
    const cmd = ctx.interrupt({
      request_id: req.request_id,
      item_id: req.item_id,
      requested_unit_price: state["approved_unit_price"],
      discount_pct: state["discount_pct"],
    });
    if (cmd.decision === ApprovalDecisionType.REJECT) {
      return new Command({
        update: {
          approval_status: "rejected_by_human",
          order_result: { committed: false, reason: cmd.reason || "Rejected" },
          audit_trail: ["l2_rejected"],
        },
        goto: END,
      });
    }

    const finalPrice = String(
      cmd.decision === ApprovalDecisionType.EDIT && cmd.edited_arguments
        ? cmd.edited_arguments["unit_price"]
        : state["approved_unit_price"],
    );
    if (cmd.edited_arguments && "approval_receipt" in cmd.edited_arguments) {
      const approvalR = hydrateReceipt(cmd.edited_arguments["approval_receipt"]);
      const actionR = hydrateReceipt(cmd.edited_arguments["action_receipt"]);
      receiptVerifier.verifyAndConsumePair({
        approvalReceipt: approvalR,
        actionReceipt: actionR,
        toolName: "approve_order_discount",
        arguments: {
          request_id: req.request_id,
          item_id: req.item_id,
          unit_price: finalPrice,
        },
        expectedTenantId: req.tenant_id,
      });
    }
    return new Command({
      update: {
        approval_status: "approved_l2",
        approved_unit_price: finalPrice,
        audit_trail: [`l2_approved:${finalPrice}`],
      },
      goto: "commit_and_reconcile",
    });
  };

  const commitAndReconcile = async (
    state: Record<string, unknown>,
    ctx: NodeContext,
  ): Promise<Command> => {
    controlPlane.assertToolAllowed("commit_order", PermissionTier.L2_HIGH_RISK_WRITE);
    const req = parseFixtureOrderRequest(state["request"]);
    const idemKey = String(state["idempotency_key"] || `order:${req.request_id}`);
    const unitPrice = String(state["approved_unit_price"]);
    const payload = {
      request_id: req.request_id,
      item_id: req.item_id,
      quantity: req.quantity,
      unit_price: unitPrice,
    };
    const digest = sha256Hex(payload);
    const effect = ctx.recordSideEffect({
      toolName: "commit_order",
      idempotencyKey: idemKey,
      arguments: payload,
    });
    const saga = new SagaOrchestrator({ runId: ctx.run_id, clock: detEnv.clock });

    const commitWithSaga = (): Record<string, unknown> => {
      reservedStock[req.item_id] = (reservedStock[req.item_id] ?? 0) + req.quantity;
      saga.register("release_stock_reservation", () => {
        reservedStock[req.item_id] = Math.max(
          0,
          (reservedStock[req.item_id] ?? 0) - req.quantity,
        );
      });
      if (simulateFailure) {
        throw new Error("Downstream booking timeout");
      }
      const orderId = ctx.env.id_gen.nextId("ord");
      const order: Record<string, unknown> = {
        order_id: orderId,
        committed: true,
        ...payload,
      };
      committedOrders[idemKey] = order;
      return order;
    };

    try {
      const [orderRes, wasDuplicate] = await outbox.executeOnce({
        idempotencyKey: idemKey,
        actionDigest: digest,
        fn: commitWithSaga,
      });
      effectLedger.markCommitted(effect.effect_id, { resultSummary: orderRes });
      return new Command({
        update: {
          order_result: { ...orderRes, idempotent_replay: wasDuplicate },
          audit_trail: [`committed:${String(orderRes["order_id"])}:dup=${wasDuplicate}`],
        },
        goto: END,
      });
    } catch (err) {
      const compensated = await saga.compensateAll();
      sagaHistory.push(compensated);
      effectLedger.markCompensated(effect.effect_id);
      return new Command({
        update: {
          order_result: {
            committed: false,
            compensated_steps: compensated,
            error: err instanceof Error ? err.message : String(err),
          },
          audit_trail: [`saga_compensated:${compensated.join(",")}`],
        },
        goto: END,
      });
    }
  };

  const graph = new StateGraph(schema);
  graph.addNode("validate_and_guardrail", validateAndGuardrail);
  graph.addNode("research_and_verify", researchAndVerify);
  graph.addNode("l2_approval_gate", l2ApprovalGate);
  graph.addNode("commit_and_reconcile", commitAndReconcile);
  graph.addEdge(START, "validate_and_guardrail");
  const compiled = graph.compile({
    runtime: durable,
    env: detEnv,
    effectLedger,
  });

  return new FixtureWorkflowHarness({
    compiledGraph: compiled,
    runtime: durable,
    outbox,
    effectLedger,
    controlPlane,
    budgetController,
    observability,
    receiptVerifier,
    approverPrivateKey: approverKeys.privateKey,
    agentPrivateKey: agentKeys.privateKey,
    env: detEnv,
    catalog,
    reservedStock,
    committedOrders,
    sagaHistory,
  });
}

export async function runTestL2ApprovalRoundtrip(): Promise<Record<string, unknown>> {
  const harness = buildTestApprovalWorkflow();
  const req: FixtureOrderRequest = {
    request_id: "req_test_001",
    tenant_id: "tenant_default",
    account_name: "Tenant Alpha",
    item_id: "ITEM-100",
    quantity: 400,
  };
  const paused = await harness.compiled_graph.ainvoke(
    {
      request: req,
      requested_unit_price: "210.00",
      idempotency_key: "idem_test_l2_001",
    },
    { threadId: "test_thread_1" },
  );
  if (paused.pending_interrupt === null) {
    throw new Error("Expected paused interrupt");
  }
  const ticketId = String(paused.pending_interrupt["ticket_id"]);
  const [approvalR, actionR] = harness.signL2ReceiptPair({
    requestId: req.request_id,
    itemId: req.item_id,
    unitPrice: "210.00",
    idempotencyKey: "idem_test_l2_001",
  });
  const completed = await harness.compiled_graph.aresume(
    createResumeCommand({
      ticket_id: ticketId,
      decision: ApprovalDecisionType.APPROVE,
      approver_id: "approver_1",
      edited_arguments: {
        unit_price: "210.00",
        approval_receipt: approvalR,
        action_receipt: actionR,
      },
    }),
    { threadId: "test_thread_1" },
  );
  return {
    status: completed.status,
    discount_pct: completed.state["discount_pct"],
    research_brief: completed.state["research_brief"],
    order_result: completed.state["order_result"],
    exact_usd_spent: harness.budget_controller.settled_usd.toString(),
    audit_trail: completed.state["audit_trail"],
  };
}
