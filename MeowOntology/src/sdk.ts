/**
 * Pure SDK Barrel for `@meowai/ontology/sdk` and `@meowai/ontology`.
 * Zero static imports of `fastify`, `@modelcontextprotocol/sdk`, `server.ts`, or `cli.ts`.
 */

export {
  computeEffectiveOboRoles,
  createOboContext,
  evaluateConditionDeterministic,
  evaluateRuleDeterministic,
  OntologyActionRuntime,
  type ActionApprovalTicket,
  type ActionRuntimeHost,
  type ActionTicketStatus,
  type ProposeActionInput,
  type ResumeApprovalInput,
} from "./actions-runtime.js";
export {
  OntologyCdcSyncEngine,
  SchemaConstrainedExtractor,
  type CdcApplyResult,
  type CdcEvent,
  type CdcSink,
  type DlqEntry,
  type ExtractionResult,
} from "./cdc-sync.js";
export {
  OntologyCompiler,
  type PackDiagnostic,
  type PackValidationReport,
  type PromptBundle,
} from "./compiler.js";
export { OntologyContext, type OntologyContextInput } from "./domain/context.js";
export {
  ActionBindingSchema,
  ActionPermissionLevelSchema,
  CausalRuleSchema,
  LinkTemporalitySchema,
  LinkTypeSchema,
  ObjectInstanceSchema,
  ObjectLinkSchema,
  ObjectTypeSchema,
  RuleConditionSchema,
  RuleOpSchema,
  type ActionBinding,
  type ActionPermissionLevel,
  type ActionValidationResult,
  type CausalRule,
  type GraphTraversalResult,
  type LinkTemporality,
  type LinkType,
  type ObjectInstance,
  type ObjectLink,
  type ObjectType,
  type OntologySearchHit,
  type RuleCondition,
  type RuleEvaluationResult,
  type RuleEvaluationStatus,
  type RuleOp,
  type SqlSchemaHints,
} from "./domain/models.js";
export {
  GlossaryTermSchema,
  loadOntologyPackFromDir,
  MetricFormulaSchema,
  OntologyManifestSchema,
  OntologyPackSchema,
  TaxonomyNodeSchema,
  type GlossaryTerm,
  type MetricFormula,
  type OntologyManifest,
  type OntologyPack,
  type TaxonomyNode,
} from "./domain/specs.js";
export {
  loadRawOntologyPackDir,
  parseStrictYaml,
  YamlParseError,
  YamlSecurityError,
  type RawOntologyPackFiles,
} from "./domain/yaml-loader.js";
export {
  OntologyEngine,
  OntologyPermissionError,
  OntologyValidationError,
  type GetObjectOptions,
  type ListObjectsOptions,
  type SearchOptions,
  type TraverseOptions,
} from "./engine.js";
export {
  runOntologyEvalGate,
  type EvalDimensionResult,
  type OntologyEvalReport,
  type OntologyEvalThresholds,
} from "./evals.js";
export {
  loadPgSchemaSql,
  PostgresOntologyStore,
  type PgClientLike,
  type PgPoolLike,
  type PgQueryResult,
} from "./postgres-store.js";
export {
  computeEntitySimilarity,
  DefaultOntologyPathPruner,
  EntityResolver,
  mergeEntitiesMedoid,
  type EntityResolverOptions,
  type HubDampingPrunerOptions,
  type MedoidMergeResult,
  type OntologyPathPruner,
  type PruneCandidate,
  type ResolutionCluster,
} from "./resolution.js";
export {
  InvalidationAgent,
  isActiveAt,
  parseTemporalMs,
  type InvalidationResult,
  type TemporalRecord,
} from "./temporal.js";
export {
  OntologyVersionManager,
  type CanaryComparisonResult,
  type NamedDiff,
  type OntologyDiff,
  type OntologySnapshot,
  type RollbackRecord,
} from "./versioning.js";
