/**
 * @meowai/harness/sdk — Pure domain models, 8 Heavy Outer Vehicles, Core Loop & Service facade.
 * Zero static imports of `fastify`, `@modelcontextprotocol/sdk`, or `cli.ts`.
 */

export * from "./version.js";
export * from "./config.js";
export * from "./domain/errors.js";
export * from "./domain/models.js";
export * from "./domain/ports.js";
export * from "./domain/protocols.js";
export * from "./testing/scripted.js";
export * from "./core/transcript.js";
export * from "./core/session.js";
export * from "./core/recovery.js";
export * from "./core/dispatch.js";
export {
  PureHarnessLoop,
  type HarnessRunResult,
  type PureHarnessLoopOptions,
} from "./core/loop.js";
export * from "./core/daemon.js";
export * from "./vehicles/workspace/fs-and-repomap.js";
export * from "./vehicles/workspace/aci-tools.js";
export * from "./vehicles/workspace/sandbox-and-proxy.js";
export * from "./vehicles/context/compaction.js";
export * from "./vehicles/resilience/budget-and-gateway.js";
export * from "./vehicles/governance/hooks-and-plan.js";
export * from "./vehicles/governance/policy-and-receipts.js";
export * from "./vehicles/governance/fides-and-pii.js";
export * from "./vehicles/extensibility/skills-mcp-rag.js";
export * from "./vehicles/extensibility/scaffolding.js";
export * from "./vehicles/extensibility/wiki-connector.js";
export * from "./vehicles/subagents/team-and-worktree.js";
export * from "./vehicles/verifier/mandatory-verifier.js";
export * from "./vehicles/verifier/harbor-runner.js";
export * from "./vehicles/observability/otel.js";
export * from "./evals/flywheel.js";
export * from "./surfaces/browser-slot.js";
export * from "./surfaces/service.js";
