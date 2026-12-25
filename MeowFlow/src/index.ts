/**
 * MeowFlow (@meowai/flow): Enterprise Orchestration Framework + Pluggable Harness Universal Service Template.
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

// Middle-Layer CapabilityBus, Bounded AgentLoop & 7 Core Harness Capabilities
export * from "./harness/context.js";
export * from "./harness/bus.js";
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
export * from "./workspace/proxy.js";
export * from "./workspace/backends.js";

// Evals, Transports & Testing Doubles
export * from "./evals/flywheel.js";
export * from "./transports/service.js";
export * from "./transports/rest-sse.js";
export * from "./transports/mcp-server.js";
export * from "./transports/app.js";
export * from "./transports/triggers.js";
export * from "./testing/scripted.js";
export { main as runFlowCli } from "./cli.js";
