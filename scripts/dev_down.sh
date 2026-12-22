#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUNTIME_DIR="${ROOT_DIR}/.meow-runtime"

if [[ ! -d "${RUNTIME_DIR}" ]]; then
  echo "[dev_down] No running MeowAI local services (.meow-runtime not found)."
  exit 0
fi

shopt -s nullglob
pid_files=("${RUNTIME_DIR}"/*.pid)
if [[ ${#pid_files[@]} -eq 0 ]]; then
  echo "[dev_down] No PID files found in ${RUNTIME_DIR}."
  exit 0
fi

# Recursively signal an entire process tree (handles npm -> sh -> next dev -> next-server grandchildren)
signal_tree() {
  local pid="$1"
  local sig="$2"
  local children
  children="$(pgrep -P "${pid}" 2>/dev/null || true)"
  for child in ${children}; do
    signal_tree "${child}" "${sig}"
  done
  kill "-${sig}" "${pid}" 2>/dev/null || true
}

for pid_file in "${pid_files[@]}"; do
  name="$(basename "${pid_file}" .pid)"
  pid="$(cat "${pid_file}")"
  if kill -0 "${pid}" 2>/dev/null; then
    echo "[dev_down] Stopping ${name} (PID ${pid}) and descendants..."
    signal_tree "${pid}" "TERM"
    for _ in $(seq 1 15); do
      if ! kill -0 "${pid}" 2>/dev/null; then
        break
      fi
      sleep 0.2
    done
    if kill -0 "${pid}" 2>/dev/null; then
      signal_tree "${pid}" "KILL"
    fi
    echo "[OK] Stopped ${name}"
  else
    echo "[dev_down] ${name} (PID ${pid}) already exited."
  fi
  rm -f "${pid_file}"
done

echo "[dev_down] All local MeowAI services stopped."
