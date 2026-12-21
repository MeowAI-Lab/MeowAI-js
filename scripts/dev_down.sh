#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUNTIME_DIR="${ROOT_DIR}/.meow-runtime"

if [[ ! -d "${RUNTIME_DIR}" ]]; then
  echo "[dev_down] No running MeowAI-js local services (.meow-runtime not found)."
  exit 0
fi

shopt -s nullglob
pid_files=("${RUNTIME_DIR}"/*.pid)
if [[ ${#pid_files[@]} -eq 0 ]]; then
  echo "[dev_down] No PID files found in ${RUNTIME_DIR}."
  exit 0
fi

collect_descendants() {
  local parent="$1"
  local child
  for child in $(pgrep -P "${parent}" 2>/dev/null || true); do
    collect_descendants "${child}"
    echo "${child}"
  done
}

signal_tree() {
  local root_pid="$1"
  local sig="$2"
  local desc
  # Post-order: signal deepest grandchildren (e.g. next-server) before wrappers (sh/npm)
  for desc in $(collect_descendants "${root_pid}"); do
    kill "-${sig}" "${desc}" 2>/dev/null || true
  done
  kill "-${sig}" "${root_pid}" 2>/dev/null || true
}

tree_alive() {
  local root_pid="$1"
  if kill -0 "${root_pid}" 2>/dev/null; then
    return 0
  fi
  local desc
  for desc in $(collect_descendants "${root_pid}"); do
    if kill -0 "${desc}" 2>/dev/null; then
      return 0
    fi
  done
  return 1
}

for pid_file in "${pid_files[@]}"; do
  name="$(basename "${pid_file}" .pid)"
  pid="$(cat "${pid_file}")"
  if tree_alive "${pid}"; then
    echo "[dev_down] Stopping ${name} (PID ${pid} and descendant tree)..."
    signal_tree "${pid}" TERM
    for _ in $(seq 1 25); do
      if ! tree_alive "${pid}"; then
        break
      fi
      sleep 0.2
    done
    if tree_alive "${pid}"; then
      signal_tree "${pid}" KILL
    fi
    echo "[OK] Stopped ${name}"
  else
    echo "[dev_down] ${name} (PID ${pid}) already exited."
  fi
  rm -f "${pid_file}"
done

echo "[dev_down] All local MeowAI-js services stopped."
