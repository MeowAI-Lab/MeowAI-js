#!/usr/bin/env bash
set -euo pipefail

# MeowAI-js Unified Environment Bootstrapper (Node.js 24+ / TypeScript Strict)
#
# Usage:
#   ./scripts/bootstrap.sh             # Install deps & build MeowCore + all materialized repos
#   ./scripts/bootstrap.sh --recreate  # Force clean reinstall of node_modules & dist

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FORCE_RECREATE=false
if [[ "${1:-}" == "--recreate" ]]; then
  FORCE_RECREATE=true
fi

NODE_MAJOR="$(node -p "process.versions.node.split('.')[0]")"
if [[ "${NODE_MAJOR}" -lt 24 ]]; then
  echo "[bootstrap][ERROR] MeowAI-js requires Node.js >= 24 (native node:sqlite). Found $(node -v)." >&2
  exit 1
fi

bootstrap_ts_repo() {
  local name="$1"
  local repo_dir="${ROOT_DIR}/${name}"
  if [[ ! -f "${repo_dir}/package.json" ]]; then
    echo "[bootstrap] Skipping ${name} (not yet materialized)"
    return 0
  fi

  if [[ "${FORCE_RECREATE}" == "true" ]]; then
    rm -rf "${repo_dir}/node_modules" "${repo_dir}/dist"
  fi

  echo "[bootstrap] Installing & building ${name} ..."
  (
    cd "${repo_dir}"
    if [[ ! -d node_modules || "${FORCE_RECREATE}" == "true" ]]; then
      if [[ -f package-lock.json ]]; then
        npm ci --no-audit --no-fund
      else
        npm install --no-audit --no-fund
      fi
    fi
    if [[ "${name}" != "MeowConsole" ]]; then
      npm run build
    fi
  )
}

# Layer 0 MUST be built first so file:../MeowCore links resolve dist/index.js
bootstrap_ts_repo "MeowCore"

for repo in MeowRAG MeowWiki MeowOntology MeowFlow MeowHarness MeowGate MeowVoice MeowHub MeowConsole; do
  bootstrap_ts_repo "${repo}"
done

echo "============================================================"
echo "MEOWAI_JS_BOOTSTRAP_COMPLETE (${ROOT_DIR})"
echo "============================================================"
