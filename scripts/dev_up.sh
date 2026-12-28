#!/usr/bin/env bash
set -euo pipefail

# MeowAI-js Business-Kit Local Dev Launcher (Zero-Docker Offline Mode)
#
# Usage:
#   ./scripts/dev_up.sh <kit|service1,service2,...> [--no-console]
#
# Presets:
#   kb       : MeowWiki (:8020) + MeowOntology (:8050) + MeowRAG (:8000) + MeowConsole (:3000/:3001)
#   ontology : MeowOntology (:8050) + MeowConsole (:3000/:3001)
#   sop      : MeowWiki (:8020) + MeowOntology (:8050) + MeowRAG (:8000) + MeowGate (:8095) + MeowFlow (:8010) + MeowConsole (:3000/:3001)
#   gate     : MeowGate (:8095) + MeowConsole (:3000/:3001)
#   harness  : MeowWiki (:8020) + MeowGate (:8095) + MeowHarness (:8090) + MeowConsole (:3000/:3001)
#   voice    : MeowWiki (:8020) + MeowRAG (:8000) + MeowGate (:8095) + MeowFlow (:8010) + MeowVoice (:8030) + MeowConsole (:3000/:3001)
#   hub      : MeowHarness (:8090) + MeowHub-Proxy (:8041) + MeowHub (:8040) + MeowConsole (:3000/:3001)
#   all      : All 8 Node/TS backends + MeowHub Proxy (:8041) + MeowConsole (:3000/:3001)
#
# Custom subset examples:
#   ./scripts/dev_up.sh meowwiki,meowontology,meowconsole
#   ./scripts/dev_up.sh meowharness --no-console

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUNTIME_DIR="${ROOT_DIR}/.meow-runtime"
mkdir -p "${RUNTIME_DIR}"

# Load .env if present without overwriting already-set environment variables
if [[ -f "${ROOT_DIR}/.env" ]]; then
  while IFS= read -r line || [[ -n "${line}" ]]; do
    line="${line%$'\r'}"
    [[ -z "${line}" || "${line}" =~ ^[[:space:]]*# ]] && continue
    if [[ "${line}" =~ ^[[:space:]]*(export[[:space:]]+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$ ]]; then
      key="${BASH_REMATCH[2]}"
      val="${BASH_REMATCH[3]}"
      if [[ "${val}" =~ ^\"(.*)\"$ ]]; then
        val="${BASH_REMATCH[1]}"
      elif [[ "${val}" =~ ^\'(.*)\'$ ]]; then
        val="${BASH_REMATCH[1]}"
      fi
      if [[ -z "${!key+x}" ]]; then
        export "${key}=${val}"
      fi
    fi
  done < "${ROOT_DIR}/.env"
fi

export MEOW_ALLOWED_HOSTS="${MEOW_ALLOWED_HOSTS:-localhost,127.0.0.1,::1,host.docker.internal}"
export MEOWWIKI_URL="${MEOWWIKI_URL:-http://127.0.0.1:8020}"
export MEOWONTOLOGY_URL="${MEOWONTOLOGY_URL:-http://127.0.0.1:8050}"
export MEOWHUB_EGRESS_PROXY_URL="${MEOWHUB_EGRESS_PROXY_URL:-http://127.0.0.1:8041}"

KIT="${1:-kb}"
START_CONSOLE=true
NO_CONSOLE_FLAG=false
if [[ "${2:-}" == "--no-console" ]]; then
  START_CONSOLE=false
  NO_CONSOLE_FLAG=true
fi

is_port_open() {
  local port="$1"
  node -e '
    const net = require("node:net");
    const s = net.connect({ host: "127.0.0.1", port: Number(process.argv[1]) });
    const done = (code) => { s.destroy(); process.exit(code); };
    s.setTimeout(300, () => done(1));
    s.on("connect", () => done(0));
    s.on("error", () => done(1));
  ' "${port}" 2>/dev/null
}

kill_tree() {
  local target_pid="$1"
  local sig="${2:-TERM}"
  local children
  children="$(pgrep -P "${target_pid}" 2>/dev/null || true)"
  for child in ${children}; do
    kill_tree "${child}" "${sig}"
  done
  kill "-${sig}" "${target_pid}" 2>/dev/null || true
}

start_service() {
  local id="$1"
  local workdir="$2"
  local port="$3"
  local health_path="$4"
  shift 4

  local pid_file="${RUNTIME_DIR}/${id}.pid"
  local log_file="${RUNTIME_DIR}/${id}.log"

  if [[ -f "${pid_file}" ]]; then
    local old_pid
    old_pid="$(cat "${pid_file}")"
    if kill -0 "${old_pid}" 2>/dev/null; then
      echo "[dev_up] ${id} already running (PID ${old_pid}, :${port})"
      return 0
    fi
    rm -f "${pid_file}"
  fi

  if is_port_open "${port}"; then
    echo "[FAIL] Port 127.0.0.1:${port} is already in use by another process before starting ${id}. Stop it or run ./scripts/dev_down.sh first." >&2
    return 1
  fi

  echo "[dev_up] Starting ${id} on 127.0.0.1:${port} ..."
  (
    cd "${ROOT_DIR}/${workdir}"
    nohup "$@" >"${log_file}" 2>&1 </dev/null &
    echo $! >"${pid_file}"
  )

  local child_pid
  child_pid="$(cat "${pid_file}")"

  local ok=false
  for _ in $(seq 1 60); do
    if ! kill -0 "${child_pid}" 2>/dev/null; then
      echo "[FAIL] ${id} (PID ${child_pid}) exited prematurely before answering ${health_path}; check ${log_file}" >&2
      tail -n 30 "${log_file}" || true
      rm -f "${pid_file}"
      return 1
    fi
    if curl -fsS --max-time 1 "http://127.0.0.1:${port}${health_path}" >/dev/null 2>&1; then
      ok=true
      break
    fi
    sleep 0.5
  done

  if [[ "${ok}" == "true" ]]; then
    echo "[OK] ${id} healthy at http://127.0.0.1:${port}${health_path} (PID ${child_pid})"
  else
    echo "[FAIL] ${id} did not answer ${health_path} within 30s; terminating PID ${child_pid}. Check ${log_file}" >&2
    tail -n 30 "${log_file}" || true
    kill_tree "${child_pid}" TERM
    sleep 0.5
    kill_tree "${child_pid}" KILL
    rm -f "${pid_file}"
    return 1
  fi
}

start_by_key() {
  case "$1" in
    meowrag)
      start_service "meowrag" "MeowRAG" 8000 "/healthz" node dist/cli.js serve 127.0.0.1 8000
      ;;
    meowwiki)
      start_service "meowwiki" "MeowWiki" 8020 "/healthz" node dist/cli.js serve --host 127.0.0.1 --port 8020
      ;;
    meowontology)
      start_service "meowontology" "MeowOntology" 8050 "/healthz" node dist/cli.js serve --host 127.0.0.1 --port 8050
      ;;
    meowflow)
      start_service "meowflow" "MeowFlow" 8010 "/healthz" node dist/cli.js serve 127.0.0.1 8010
      ;;
    meowharness)
      start_service "meowharness" "MeowHarness" 8090 "/healthz" node dist/cli.js serve 127.0.0.1 8090
      ;;
    meowgate)
      start_service "meowgate" "MeowGate" 8095 "/healthz" node dist/cli.js serve --host 127.0.0.1 --port 8095
      ;;
    meowvoice)
      start_service "meowvoice" "MeowVoice" 8030 "/healthz" node dist/cli.js serve --host 127.0.0.1 --port 8030
      ;;
    meowhub-proxy)
      start_service "meowhub-proxy" "MeowHub" 8041 "/healthz" node dist/cli.js serve-proxy --host 127.0.0.1 --port 8041
      ;;
    meowhub)
      # Dependency order: zero-credential egress proxy (:8041) before control plane (:8040)
      start_service "meowhub-proxy" "MeowHub" 8041 "/healthz" node dist/cli.js serve-proxy --host 127.0.0.1 --port 8041
      start_service "meowhub" "MeowHub" 8040 "/healthz" node dist/cli.js serve --host 127.0.0.1 --port 8040
      ;;
    meowconsole)
      # Dependency order: outer MCP Apps sandbox proxy (:3001) before Next.js control plane (:3000)
      start_service "meowconsole-sandbox" "MeowConsole" 3001 "/healthz" node sandbox-proxy/server.mjs
      start_service "meowconsole" "MeowConsole" 3000 "/api/ops/health" \
        env MEOWONTOLOGY_URL="${MEOWONTOLOGY_URL:-http://127.0.0.1:8050}" \
            MEOWCONSOLE_ENABLED_BACKENDS="${MEOWCONSOLE_ENABLED_BACKENDS:-${AUTO_ENABLED_BACKENDS:-}}" \
        npm run dev
      ;;
    *)
      echo "Unknown service key: $1" >&2
      exit 1
      ;;
  esac
}

case "${KIT}" in
  kb)
    SERVICES=(meowwiki meowontology meowrag)
    ;;
  ontology)
    SERVICES=(meowontology)
    ;;
  sop)
    SERVICES=(meowwiki meowontology meowrag meowgate meowflow)
    ;;
  gate)
    SERVICES=(meowgate)
    ;;
  harness)
    SERVICES=(meowwiki meowgate meowharness)
    ;;
  voice)
    SERVICES=(meowwiki meowrag meowgate meowflow meowvoice)
    ;;
  hub)
    SERVICES=(meowharness meowhub)
    ;;
  all)
    SERVICES=(meowwiki meowontology meowrag meowgate meowflow meowharness meowvoice meowhub)
    ;;
  *)
    # Support arbitrary comma-separated service lists, e.g. meowwiki,meowontology,meowconsole
    IFS=',' read -r -a RAW_CUSTOM <<< "${KIT}"
    SERVICES=()
    for item in "${RAW_CUSTOM[@]}"; do
      item="$(printf '%s' "${item}" | tr '[:upper:]' '[:lower:]' | xargs)"
      case "${item}" in
        meowwiki|meowontology|meowrag|meowgate|meowflow|meowharness|meowvoice|meowhub-proxy|meowhub)
          already=false
          for existing in "${SERVICES[@]}"; do
            if [[ "${existing}" == "${item}" ]]; then
              already=true
              break
            fi
          done
          if [[ "${already}" == "false" ]]; then
            SERVICES+=("${item}")
          fi
          ;;
        meowconsole)
          if [[ "${NO_CONSOLE_FLAG}" != "true" ]]; then
            START_CONSOLE=true
          fi
          ;;
        "")
          ;;
        *)
          echo "Unknown kit or service '${item}'. Choose preset (kb|ontology|sop|gate|harness|voice|hub|all) or comma-separated services." >&2
          exit 1
          ;;
      esac
    done
    if [[ ${#SERVICES[@]} -eq 0 && "${START_CONSOLE}" != "true" ]]; then
      echo "No valid services specified in '${KIT}'." >&2
      exit 1
    fi
    ;;
esac

# Auto-derive MEOWCONSOLE_ENABLED_BACKENDS for subset kits when not explicitly set
AUTO_ENABLED_BACKENDS=""
for svc in "${SERVICES[@]}"; do
  case "${svc}" in
    meowrag|meowwiki|meowontology|meowflow|meowharness|meowgate|meowvoice|meowhub)
      AUTO_ENABLED_BACKENDS="${AUTO_ENABLED_BACKENDS:+${AUTO_ENABLED_BACKENDS},}${svc}"
      ;;
  esac
done

for svc in "${SERVICES[@]}"; do
  start_by_key "${svc}"
done

if [[ "${START_CONSOLE}" == "true" ]]; then
  start_by_key "meowconsole"
fi

echo "============================================================"
echo "MeowAI-js kit '${KIT}' is UP. Logs & PIDs in ${RUNTIME_DIR}"
echo "Stop all services anytime with: ./scripts/dev_down.sh"
echo "============================================================"
