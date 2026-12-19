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

for pid_file in "${pid_files[@]}"; do
  name="$(basename "${pid_file}" .pid)"
  pid="$(cat "${pid_file}")"
  if kill -0 "${pid}" 2>/dev/null; then
    echo "[dev_down] Stopping ${name} (PID ${pid})..."
    # Terminate child processes spawned by uv/npm wrapper as well
    pkill -TERM -P "${pid}" 2>/dev/null || true
    kill -TERM "${pid}" 2>/dev/null || true
    for _ in $(seq 1 15); do
      if ! kill -0 "${pid}" 2>/dev/null; then
        break
      fi
      sleep 0.2
    done
    if kill -0 "${pid}" 2>/dev/null; then
      pkill -KILL -P "${pid}" 2>/dev/null || true
      kill -KILL "${pid}" 2>/dev/null || true
    fi
    echo "[OK] Stopped ${name}"
  else
    echo "[dev_down] ${name} (PID ${pid}) already exited."
  fi
  rm -f "${pid_file}"
done

echo "[dev_down] All local MeowAI services stopped."
