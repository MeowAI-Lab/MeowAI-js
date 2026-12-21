/**
 * OTel GenAI Privacy-Safe Telemetry & `ReattachedTrace` backed by `@meowai/core`.
 */

import {
  MeowSpanRecord,
  MeowTelemetryCollector,
  type SpanKind,
  type SpanStatus,
  type TraceStateSnapshot,
} from "@meowai/core";

export { MeowSpanRecord as HubSpanRecord, type SpanKind, type SpanStatus, type TraceStateSnapshot };

/** MeowHub telemetry collector inheriting shared MeowCore privacy-safe OTel invariants. */
export class HubTelemetryCollector extends MeowTelemetryCollector {
  public constructor(privacyMode = "metadata_only") {
    super(privacyMode, { attrPrefix: "meowhub" });
  }
}
