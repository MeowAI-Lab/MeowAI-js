/**
 * MeowFlow (@meowai/flow/sdk): Pure domain models, StateGraph, CapabilityBus, Harness,
 * Workspace Sandbox, and MeowFlowService facade — zero eager imports of fastify,
 * @modelcontextprotocol/sdk, or CLI modules.
 */

export { MEOWFLOW_VERSION } from "./version.js";
export { FlowSettings, type FlowSettingsInput } from "./config.js";

// Domain
export * from "./domain/errors.js";
export * from "./domain/models.js";
export * from "./domain/ports.js";
export * from "./domain/protocols.js";

// Outer Deterministic StateGraph & 3-Tier Durable Persistence
export * from "./graph/state.js";
export * from "./graph/fencing.js";
export * from "./graph/hitl.js";
export * from "./graph/durable/base.js";
export * from "./graph/durable/sqlite-journal.js";
export * from "./graph/durable/dbos-pg.js";
export * from "./graph/durable/temporal-adapter.js";
export * from "./graph/engine.js";
export * from "./graph/middleware.js";
export {
  FunctionalContext,
  FunctionalWorkflow,
  type FunctionalRunResult,
  entrypoint,
  task,
} from "./graph/functional.js";
export * from "./graph/patterns.js";

// Middle-Layer CapabilityBus, Bounded AgentLoop & 7 Core Harness Capabilities
export * from "./harness/auth-exchange.js";
export * from "./harness/context.js";
export * from "./harness/context-guard.js";
export * from "./harness/bus.js";
export * from "./harness/protocols.js";
export * from "./harness/pre-router.js";
export * from "./harness/dispatcher.js";
export * from "./harness/tool-adapters.js";
export * from "./harness/loop.js";
export * from "./harness/capabilities/compaction.js";
export * from "./harness/capabilities/budget-and-loop.js";
export * from "./harness/capabilities/gateway-resilience.js";
export * from "./harness/capabilities/policy-and-authz.js";
export * from "./harness/capabilities/security-guardrails.js";
export * from "./harness/capabilities/observability.js";
export * from "./harness/capabilities/verifier-gate.js";

// 5 Optional Business Extension Slots
export * from "./harness/extensions/knowledge-mcp-slot.js";
export * from "./harness/extensions/wiki-slot.js";
export * from "./harness/extensions/memory-slot.js";
export * from "./harness/extensions/multi-agent-slot.js";
export * from "./harness/extensions/customization-slot.js";

// Bottom-Layer Optional Workspace / 5-Tier Zero-Secret Sandbox
export * from "./workspace/fs-local.js";
export * from "./workspace/aci-tools.js";
export * from "./workspace/proxy.js";
export * from "./workspace/backends.js";

// Evals, Pure Service Facade, Triggers & Testing Doubles
export * from "./evals/flywheel.js";
export * from "./transports/event-store.js";
export * from "./transports/ui-security.js";
export * from "./transports/service.js";
export * from "./transports/triggers.js";
export * from "./testing/scripted.js";
