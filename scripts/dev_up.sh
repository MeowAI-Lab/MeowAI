#!/usr/bin/env bash
set -euo pipefail

# MeowAI Business-Kit Local Dev Launcher (Zero-Docker Offline Mode)
#
# Usage:
#   ./scripts/dev_up.sh <kit> [--no-console]
#
# Kits (topologically ordered: wiki -> rag -> gate -> flow -> harness -> voice -> hub-proxy -> hub -> console-sandbox -> console):
#   kb       : MeowWiki (:8020) + MeowRAG (:8000) + MeowConsole (:3000/:3001)
#   sop      : MeowWiki (:8020) + MeowRAG (:8000) + MeowGate (:8095) + MeowFlow (:8010) + MeowConsole (:3000/:3001)
#   gate     : MeowGate (:8095) + MeowConsole (:3000/:3001)
#   harness  : MeowWiki (:8020) + MeowGate (:8095) + MeowHarness (:8090) + MeowConsole (:3000/:3001)
#   voice    : MeowWiki (:8020) + MeowRAG (:8000) + MeowGate (:8095) + MeowFlow (:8010) + MeowVoice (:8030) + MeowConsole (:3000/:3001)
#   hub      : MeowHarness (:8090) + MeowHub Proxy (:8041) + MeowHub (:8040) + MeowConsole (:3000/:3001)
#   all      : All 7 Python backends + MeowHub Proxy (:8041) + MeowConsole (:3000/:3001)

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUNTIME_DIR="${ROOT_DIR}/.meow-runtime"
mkdir -p "${RUNTIME_DIR}"

KIT="${1:-kb}"
START_CONSOLE=true
if [[ "${2:-}" == "--no-console" ]]; then
  START_CONSOLE=false
fi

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

  echo "[dev_up] Starting ${id} on 127.0.0.1:${port} ..."
  (
    cd "${ROOT_DIR}/${workdir}"
    nohup "$@" >"${log_file}" 2>&1 </dev/null &
    echo $! >"${pid_file}"
  )

  # Poll health endpoint up to 20s
  local ok=false
  for _ in $(seq 1 40); do
    if curl -fsS --max-time 1 "http://127.0.0.1:${port}${health_path}" >/dev/null 2>&1; then
      ok=true
      break
    fi
    sleep 0.5
  done

  if [[ "${ok}" == "true" ]]; then
    echo "[OK] ${id} healthy at http://127.0.0.1:${port}${health_path} (PID $(cat "${pid_file}"))"
  else
    echo "[WARN] ${id} did not answer ${health_path} within 20s; check ${log_file}"
    tail -n 20 "${log_file}" || true
    return 1
  fi
}

start_by_key() {
  case "$1" in
    meowwiki)
      start_service "meowwiki" "MeowWiki" 8020 "/healthz" uv run meowwiki serve --host 127.0.0.1 --port 8020
      ;;
    meowrag)
      start_service "meowrag" "MeowRAG" 8000 "/healthz" uv run meowrag serve 127.0.0.1 8000
      ;;
    meowgate)
      start_service "meowgate" "MeowGate" 8095 "/healthz" uv run meowgate serve --host 127.0.0.1 --port 8095
      ;;
    meowflow)
      start_service "meowflow" "MeowFlow" 8010 "/healthz" uv run meowflow serve 127.0.0.1 8010
      ;;
    meowharness)
      start_service "meowharness" "MeowHarness" 8090 "/healthz" uv run meowharness serve 127.0.0.1 8090
      ;;
    meowvoice)
      start_service "meowvoice" "MeowVoice" 8030 "/healthz" uv run meowvoice serve --host 127.0.0.1 --port 8030
      ;;
    meowhub-proxy)
      start_service "meowhub-proxy" "MeowHub" 8041 "/healthz" uv run meowhub serve-proxy --host 127.0.0.1 --port 8041
      ;;
    meowhub)
      start_service "meowhub" "MeowHub" 8040 "/healthz" uv run meowhub serve --host 127.0.0.1 --port 8040
      ;;
    meowconsole-sandbox)
      start_service "meowconsole-sandbox" "MeowConsole" 3001 "/healthz" node sandbox-proxy/server.mjs
      ;;
    meowconsole)
      start_service "meowconsole" "MeowConsole" 3000 "/api/ops/health" npm run dev -- -H 127.0.0.1 -p 3000
      ;;
    *)
      echo "Unknown service key: $1" >&2
      exit 1
      ;;
  esac
}

case "${KIT}" in
  kb)
    SERVICES=(meowwiki meowrag)
    ;;
  sop)
    SERVICES=(meowwiki meowrag meowgate meowflow)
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
    SERVICES=(meowharness meowhub-proxy meowhub)
    ;;
  all)
    SERVICES=(meowwiki meowrag meowgate meowflow meowharness meowvoice meowhub-proxy meowhub)
    ;;
  *)
    echo "Unknown kit '${KIT}'. Choose from: kb | sop | gate | harness | voice | hub | all" >&2
    exit 1
    ;;
esac

for svc in "${SERVICES[@]}"; do
  start_by_key "${svc}"
done

if [[ "${START_CONSOLE}" == "true" ]]; then
  start_by_key "meowconsole-sandbox"
  start_by_key "meowconsole"
fi

echo "============================================================"
echo "MeowAI kit '${KIT}' is UP. Logs & PIDs in ${RUNTIME_DIR}"
echo "Stop all services anytime with: ./scripts/dev_down.sh"
echo "============================================================"
