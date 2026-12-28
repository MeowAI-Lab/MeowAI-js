#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SUITE="${1:-all}"
RUN_E2E="${RUN_E2E:-0}"
if [[ "${2:-}" == "--e2e" ]]; then
  RUN_E2E="1"
fi

echo "============================================================"
echo "[CI] Running Zero-Domain-Leak Purity & Single-Repo Isolation Gate"
echo "============================================================"
node "${ROOT_DIR}/scripts/check_domain_purity.mjs"

if [[ -f "${ROOT_DIR}/MeowCore/package.json" ]]; then
  echo "============================================================"
  echo "[CI] Ensuring MeowCore build before Eval-Gate"
  echo "============================================================"
  (cd "${ROOT_DIR}/MeowCore" && npm run build)
  if [[ -f "${ROOT_DIR}/MeowHarness/package.json" && -d "${ROOT_DIR}/MeowHarness/node_modules" ]]; then
    echo "============================================================"
    echo "[CI] Ensuring MeowHarness build before Eval-Gate"
    echo "============================================================"
    (cd "${ROOT_DIR}/MeowHarness" && npm run build)
  fi
  echo "============================================================"
  echo "[CI] Running Domain-Agnostic Golden Eval-Gate"
  echo "============================================================"
  node "${ROOT_DIR}/scripts/run_eval_gate.mjs"
fi

case "${SUITE}" in
  core)
    TS_REPOS=("MeowCore")
    INCLUDE_CONSOLE=0
    ;;
  all)
    TS_REPOS=("MeowCore" "MeowRAG" "MeowWiki" "MeowOntology" "MeowFlow" "MeowHarness" "MeowGate" "MeowVoice" "MeowHub")
    INCLUDE_CONSOLE=1
    ;;
  kb)
    TS_REPOS=("MeowCore" "MeowRAG" "MeowWiki" "MeowOntology")
    INCLUDE_CONSOLE=1
    ;;
  sop)
    TS_REPOS=("MeowCore" "MeowGate" "MeowFlow" "MeowRAG" "MeowWiki" "MeowOntology")
    INCLUDE_CONSOLE=1
    ;;
  gate)
    TS_REPOS=("MeowCore" "MeowGate")
    INCLUDE_CONSOLE=1
    ;;
  harness)
    TS_REPOS=("MeowCore" "MeowHarness" "MeowGate" "MeowWiki")
    INCLUDE_CONSOLE=1
    ;;
  voice)
    TS_REPOS=("MeowCore" "MeowVoice" "MeowGate" "MeowRAG" "MeowWiki" "MeowFlow")
    INCLUDE_CONSOLE=1
    ;;
  hub)
    TS_REPOS=("MeowCore" "MeowHub" "MeowHarness")
    INCLUDE_CONSOLE=1
    ;;
  *)
    # Support comma-separated custom repo subsets, e.g. MeowHarness,MeowOntology or MeowCore,MeowConsole
    TS_REPOS=()
    INCLUDE_CONSOLE=0
    IFS=',' read -r -a CUSTOM_REPOS <<< "${SUITE}"
    for raw_item in "${CUSTOM_REPOS[@]}"; do
      item="$(printf '%s' "${raw_item}" | xargs)"
      case "${item}" in
        MeowCore|MeowRAG|MeowWiki|MeowOntology|MeowFlow|MeowHarness|MeowGate|MeowVoice|MeowHub)
          already=false
          for existing in "${TS_REPOS[@]}"; do
            if [[ "${existing}" == "${item}" ]]; then
              already=true
              break
            fi
          done
          if [[ "${already}" == "false" ]]; then
            TS_REPOS+=("${item}")
          fi
          ;;
        MeowConsole)
          INCLUDE_CONSOLE=1
          ;;
        "")
          ;;
        *)
          echo "Unknown verification suite or repo '${item}'. Expected: core | all | kb | sop | gate | harness | voice | hub | comma-separated repo names" >&2
          exit 2
          ;;
      esac
    done
    if [[ ${#TS_REPOS[@]} -eq 0 && "${INCLUDE_CONSOLE}" == "0" ]]; then
      echo "No valid repos specified in '${SUITE}'." >&2
      exit 2
    fi
    ;;
esac

TOTAL=$(( ${#TS_REPOS[@]} + INCLUDE_CONSOLE ))
PASSED=0

verify_mandatory_gates_present() {
  local name="$1"
  if [[ "${name}" == "MeowCore" ]]; then
    return 0
  fi
  local boot_match security_match
  boot_match="$(find "${ROOT_DIR}/${name}/tests" -name "*default*boot*smoke*.test.ts" -print -quit)"
  if [[ -z "${boot_match}" ]]; then
    echo "[FAIL] ${name} missing mandatory gate: default-boot-smoke test" >&2
    exit 1
  fi
  security_match="$(find "${ROOT_DIR}/${name}/tests" -name "*http*security*negative*.test.ts" -print -quit)"
  if [[ -z "${security_match}" ]]; then
    echo "[FAIL] ${name} missing mandatory gate: http-security-negative test" >&2
    exit 1
  fi
}

run_ts_repo() {
  local name="$1"
  echo "============================================================"
  echo "[CI] Verifying TypeScript/Node repo: ${name}"
  echo "============================================================"
  if [[ ! -f "${ROOT_DIR}/${name}/package.json" ]]; then
    echo "[FAIL] Missing ${name}/package.json" >&2
    exit 1
  fi
  verify_mandatory_gates_present "${name}"
  (
    cd "${ROOT_DIR}/${name}"
    npm run ci
  )
  PASSED=$((PASSED + 1))
  echo "[OK] ${name} passed (${PASSED}/${TOTAL})"
}

for repo in "${TS_REPOS[@]}"; do
  run_ts_repo "${repo}"
done

if [[ "${INCLUDE_CONSOLE}" == "1" ]]; then
  echo "============================================================"
  echo "[CI] Verifying TypeScript/Next.js repo: MeowConsole"
  echo "============================================================"
  (
    cd "${ROOT_DIR}/MeowConsole"
    npm run ci
    if [[ "${RUN_E2E}" == "1" ]]; then
      npm run test:e2e
    fi
  )
  PASSED=$((PASSED + 1))
  echo "[OK] MeowConsole passed (${PASSED}/${TOTAL})"
fi

echo "============================================================"
if [[ "${SUITE}" == "all" ]]; then
  echo "ALL_${PASSED}_OF_${TOTAL}_MEOWAI_JS_REPOS_PASSED_100PCT_CI"
else
  echo "SUITE_${SUITE}_PASSED_${PASSED}_OF_${TOTAL}_REPOS_100PCT_CI"
fi
echo "============================================================"
