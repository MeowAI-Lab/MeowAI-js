/**
 * Graph-level Node Middleware: `GraphObserverHook` (read-only) & `GraphPolicyGate` (fail-closed).
 */

import { timingSafeEqualStr } from "@meowai/core";

import { MeowFlowError, PolicyDeniedError } from "../domain/errors.js";
import { ApprovalDecisionType } from "../domain/models.js";
import { sha256Hex } from "../domain/ports.js";
import { GateAction, type GateDecision, createGateDecision } from "../domain/protocols.js";
import { InterruptSignal } from "./hitl.js";
import type { NodeContext } from "./runtime.js";

export type GraphNodeNext = (
  state: Record<string, unknown>,
  ctx: NodeContext,
) => Promise<unknown>;

export class GraphNodeMiddleware {
  public readonly middleware_id: string = "graph_middleware";
  public readonly role: "middleware" | "observer" | "guardrail" = "middleware";

  public async beforeNode(
    state: Record<string, unknown>,
    _ctx: NodeContext,
  ): Promise<Record<string, unknown>> {
    return state;
  }

  public async wrapNode(
    state: Record<string, unknown>,
    ctx: NodeContext,
    callNext: GraphNodeNext,
  ): Promise<unknown> {
    return callNext(state, ctx);
  }

  public async afterNode(
    _state: Record<string, unknown>,
    _ctx: NodeContext,
    result: unknown,
  ): Promise<unknown> {
    return result;
  }
}

export class GraphObserverHook extends GraphNodeMiddleware {
  public override readonly middleware_id: string = "graph_observer";
  public override readonly role: "middleware" | "observer" | "guardrail" = "observer";

  public async observeBeforeNode(
    _state: Record<string, unknown>,
    _ctx: NodeContext,
  ): Promise<void> {}

  public async observeAfterNode(
    _state: Record<string, unknown>,
    _ctx: NodeContext,
    _result: unknown,
  ): Promise<void> {}

  public async observeNodeError(
    _state: Record<string, unknown>,
    _ctx: NodeContext,
    _err: unknown,
  ): Promise<void> {}

  public override async wrapNode(
    state: Record<string, unknown>,
    ctx: NodeContext,
    callNext: GraphNodeNext,
  ): Promise<unknown> {
    try {
      await this.observeBeforeNode(structuredClone(state), ctx);
    } catch (obsErr) {
      ctx.emitEvent("graph_observer_error", {
        middleware_id: this.middleware_id,
        hook: "observe_before_node",
        error: obsErr instanceof Error ? obsErr.message : String(obsErr),
      });
    }
    let result: unknown;
    try {
      result = await callNext(state, ctx);
    } catch (err) {
      try {
        await this.observeNodeError(structuredClone(state), ctx, err);
      } catch (obsErr) {
        ctx.emitEvent("graph_observer_error", {
          middleware_id: this.middleware_id,
          hook: "observe_node_error",
          error: obsErr instanceof Error ? obsErr.message : String(obsErr),
        });
      }
      throw err;
    }
    try {
      await this.observeAfterNode(structuredClone(state), ctx, result);
    } catch (obsErr) {
      ctx.emitEvent("graph_observer_error", {
        middleware_id: this.middleware_id,
        hook: "observe_after_node",
        error: obsErr instanceof Error ? obsErr.message : String(obsErr),
      });
    }
    return result;
  }
}

export class GraphPolicyGate extends GraphNodeMiddleware {
  public override readonly middleware_id: string = "graph_policy_gate";
  public override readonly role: "middleware" | "observer" | "guardrail" = "guardrail";

  public async evaluateNodeGate(
    _state: Record<string, unknown>,
    _ctx: NodeContext,
  ): Promise<GateDecision> {
    return createGateDecision({ action: GateAction.ALLOW });
  }

  public override async beforeNode(
    state: Record<string, unknown>,
    ctx: NodeContext,
  ): Promise<Record<string, unknown>> {
    let decision: GateDecision;
    try {
      decision = await this.evaluateNodeGate(state, ctx);
    } catch (err) {
      if (err instanceof MeowFlowError || err instanceof InterruptSignal) throw err;
      throw new PolicyDeniedError(
        `GraphPolicyGate '${this.middleware_id}' failed closed on node '${ctx.node_name}': ${err instanceof Error ? err.message : String(err)}`,
        { ruleId: `GRAPH_GATE_FAIL_CLOSED:${this.middleware_id}` },
      );
    }

    if (decision.action === GateAction.DENY) {
      ctx.emitEvent("graph_policy_denied", {
        middleware_id: this.middleware_id,
        node: ctx.node_name,
        rule_id: decision.rule_id,
      });
      throw new PolicyDeniedError(
        decision.reason || `Node '${ctx.node_name}' denied by gate '${this.middleware_id}'`,
        { ruleId: decision.rule_id },
      );
    }

    if (decision.action === GateAction.REQUIRE_APPROVAL) {
      const digest = sha256Hex({
        node: ctx.node_name,
        step: ctx.step,
        rule_id: decision.rule_id,
        state,
      });
      if (ctx.resume_command !== null) {
        const cmd = ctx.resume_command;
        ctx.resume_command = null;
        const rawCmdDigest = (cmd as unknown as Record<string, unknown>)["action_digest"];
        const cmdActionDigest = typeof rawCmdDigest === "string" ? rawCmdDigest : "";
        if (cmd.decision === ApprovalDecisionType.REJECT) {
          ctx.emitEvent("graph_policy_denied", {
            middleware_id: this.middleware_id,
            node: ctx.node_name,
            rule_id: "GRAPH_GATE_REJECTED",
            reason: cmd.reason,
          });
          throw new PolicyDeniedError(
            cmd.reason || `Node '${ctx.node_name}' rejected by human reviewer.`,
            { ruleId: "GRAPH_GATE_REJECTED" },
          );
        }
        if (cmd.decision === ApprovalDecisionType.RESPOND) {
          ctx.emitEvent("graph_policy_denied", {
            middleware_id: this.middleware_id,
            node: ctx.node_name,
            rule_id: "GRAPH_GATE_RESPOND_BLOCKED",
            response_text: cmd.response_text || cmd.reason,
          });
          throw new PolicyDeniedError(
            cmd.response_text ||
              cmd.reason ||
              `Node '${ctx.node_name}' paused: reviewer responded for clarification instead of approving.`,
            { ruleId: "GRAPH_GATE_RESPOND_BLOCKED" },
          );
        }
        if (cmd.decision === ApprovalDecisionType.EDIT) {
          if (
            cmdActionDigest.length > 0 &&
            !timingSafeEqualStr(cmdActionDigest, digest)
          ) {
            const editedMerged =
              cmd.edited_arguments && typeof cmd.edited_arguments === "object"
                ? { ...state, ...structuredClone(cmd.edited_arguments) }
                : state;
            const editedDigest = sha256Hex({
              node: ctx.node_name,
              step: ctx.step,
              rule_id: decision.rule_id,
              state: editedMerged,
            });
            if (!timingSafeEqualStr(cmdActionDigest, editedDigest)) {
              throw new PolicyDeniedError(
                `GraphPolicyGate action_digest mismatch on EDIT for node '${ctx.node_name}' (TOCTOU guard).`,
                { ruleId: "GRAPH_GATE_DIGEST_MISMATCH" },
              );
            }
          }
          const nextState =
            cmd.edited_arguments && typeof cmd.edited_arguments === "object"
              ? { ...state, ...structuredClone(cmd.edited_arguments) }
              : state;
          ctx.emitEvent("graph_policy_modified_input", {
            middleware_id: this.middleware_id,
            node: ctx.node_name,
            rule_id: decision.rule_id,
            changed_keys:
              cmd.edited_arguments && typeof cmd.edited_arguments === "object"
                ? Object.keys(cmd.edited_arguments).sort()
                : [],
          });
          return nextState;
        }
        if (cmd.decision === ApprovalDecisionType.APPROVE) {
          if (
            cmdActionDigest.length > 0 &&
            !timingSafeEqualStr(cmdActionDigest, digest)
          ) {
            throw new PolicyDeniedError(
              `GraphPolicyGate action_digest mismatch on APPROVE for node '${ctx.node_name}' (TOCTOU guard).`,
              { ruleId: "GRAPH_GATE_DIGEST_MISMATCH" },
            );
          }
          return state;
        }
        throw new PolicyDeniedError(
          `GraphPolicyGate received unsupported approval decision '${String(cmd.decision)}'.`,
          { ruleId: "GRAPH_GATE_UNKNOWN_DECISION" },
        );
      }
      const ticketId = ctx.env.id_gen.nextId("apv");
      ctx.emitEvent("graph_approval_requested", {
        middleware_id: this.middleware_id,
        node: ctx.node_name,
        ticket_id: ticketId,
      });
      throw new InterruptSignal({
        ticketId,
        actionDigest: digest,
        payload: {
          kind: "graph_policy_gate",
          middleware_id: this.middleware_id,
          node_name: ctx.node_name,
          rule_id: decision.rule_id,
          reason: decision.reason,
        },
      });
    }

    if (decision.action === GateAction.MODIFY_INPUT && decision.modified_arguments !== null) {
      const nextState = { ...state, ...structuredClone(decision.modified_arguments) };
      ctx.emitEvent("graph_policy_modified_input", {
        middleware_id: this.middleware_id,
        node: ctx.node_name,
        rule_id: decision.rule_id,
        changed_keys: Object.keys(decision.modified_arguments).sort(),
      });
      return nextState;
    }

    return state;
  }
}

export async function runNodeWithMiddlewares(
  middlewares: readonly GraphNodeMiddleware[],
  state: Record<string, unknown>,
  ctx: NodeContext,
  terminalFn: GraphNodeNext,
): Promise<unknown> {
  let curState = state;
  for (const mw of middlewares) {
    if (mw.role === "observer") {
      try {
        await mw.beforeNode(structuredClone(curState), ctx);
      } catch (err) {
        ctx.emitEvent("graph_observer_error", {
          middleware_id: mw.middleware_id,
          hook: "before_node",
          error: err instanceof Error ? err.message : String(err),
        });
      }
    } else {
      curState = await mw.beforeNode(curState, ctx);
    }
  }

  let chain: GraphNodeNext = terminalFn;
  for (let i = middlewares.length - 1; i >= 0; i -= 1) {
    const mw = middlewares[i]!;
    const prevChain = chain;
    chain = async (st: Record<string, unknown>, c: NodeContext): Promise<unknown> => {
      if (mw.role === "observer") {
        let called = false;
        let downstreamRes: unknown = undefined;
        let hasDownstreamExc = false;
        let downstreamExc: unknown = undefined;

        const guardedNext: GraphNodeNext = async () => {
          called = true;
          try {
            downstreamRes = await prevChain(st, c);
            return downstreamRes;
          } catch (err) {
            hasDownstreamExc = true;
            downstreamExc = err;
            throw err;
          }
        };

        try {
          await mw.wrapNode(st, c, guardedNext);
        } catch (err) {
          if (hasDownstreamExc && err === downstreamExc) {
            throw err;
          }
          c.emitEvent("graph_observer_error", {
            middleware_id: mw.middleware_id,
            hook: "wrap_node",
            error: err instanceof Error ? err.message : String(err),
          });
          if (hasDownstreamExc) throw downstreamExc;
          if (called) return downstreamRes;
          return prevChain(st, c);
        }
        if (hasDownstreamExc) throw downstreamExc;
        if (!called) {
          c.emitEvent("graph_observer_error", {
            middleware_id: mw.middleware_id,
            hook: "wrap_node",
            error: "GraphObserverHook attempted to short-circuit call_next",
          });
          return prevChain(st, c);
        }
        return downstreamRes;
      }
      return mw.wrapNode(st, c, prevChain);
    };
  }

  let result = await chain(curState, ctx);

  for (let i = middlewares.length - 1; i >= 0; i -= 1) {
    const mw = middlewares[i]!;
    if (mw.role === "observer") {
      try {
        await mw.afterNode(structuredClone(curState), ctx, result);
      } catch (err) {
        ctx.emitEvent("graph_observer_error", {
          middleware_id: mw.middleware_id,
          hook: "after_node",
          error: err instanceof Error ? err.message : String(err),
        });
      }
    } else {
      result = await mw.afterNode(curState, ctx, result);
    }
  }
  return result;
}
