/**
 * Engine 2B compatibility shim re-exporting Stage-2 System-1 primitives from `engines/system1`.
 */

export {
  CalibrationFeedbackStore,
  type CalibrationReport,
  type DecisionQuestionSpec,
  type NativeDecisionBatchProtocol,
  System1DecisionClient,
  TemperatureScaler,
  buildVerbalizerCodes,
  logsumexpPair,
  softmaxLogprobs,
} from "../system1/index.js";
