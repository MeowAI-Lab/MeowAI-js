/**
 * Fastify HTTP Server Entrypoint for `@meowai/ontology/server`.
 */

export {
  AuthError,
  createApp,
  DEFAULT_ONTOLOGY_AUDIENCE,
  issueOntologyJwt,
  MEOWONTOLOGY_VERSION,
  resolveOntologyJwtSecret,
  verifyOntologyJwt,
  type CreateAppOptions,
} from "./server.js";
