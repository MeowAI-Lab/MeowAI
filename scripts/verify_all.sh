#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TOTAL=9
PASSED=0

# Auto-heal stale .venv shebangs if the workspace folder was moved/renamed
check_and_heal_venv() {
  local name="$1"
  local probe="${ROOT_DIR}/${name}/.venv/bin/pytest"
  if [[ -f "${probe}" ]]; then
    local shebang
    shebang="$(head -n 1 "${probe}" || true)"
    if [[ "${shebang}" == "#!"* && "${shebang}" != "#!${ROOT_DIR}/${name}/.venv/bin/"* ]]; then
      echo "[CI] Detected stale .venv shebang in ${name} after directory move -> running scripts/bootstrap.sh"
      "${ROOT_DIR}/scripts/bootstrap.sh"
      return 0
    fi
  fi
}

check_and_heal_venv "MeowCore"

echo "============================================================"
echo "[CI] Running Zero-Domain-Leak Purity Gate"
echo "============================================================"
python3 "${ROOT_DIR}/scripts/check_domain_purity.py"

run_python_repo() {
  local name="$1"
  echo "============================================================"
  echo "[CI] Verifying Python repo: ${name}"
  echo "============================================================"
  (
    cd "${ROOT_DIR}/${name}"
    uv run ruff check src tests
    uv run mypy src
    uv run pytest
  )
  PASSED=$((PASSED + 1))
  echo "[OK] ${name} passed (${PASSED}/${TOTAL})"
}

# 1. Shared Engineering Foundation Library
run_python_repo "MeowCore"

# 2-8. All 7 Enterprise Python Service Templates
run_python_repo "MeowRAG"
run_python_repo "MeowWiki"
run_python_repo "MeowFlow"
run_python_repo "MeowHarness"
run_python_repo "MeowGate"
run_python_repo "MeowVoice"
run_python_repo "MeowHub"

# 9. Full-Stack Streaming Frontend + Cryptographic HITL Control Plane (incl. MeowCore Golden Parity)
echo "============================================================"
echo "[CI] Verifying TypeScript/Next.js repo: MeowConsole"
echo "============================================================"
(
  cd "${ROOT_DIR}/MeowConsole"
  npm run ci
)
PASSED=$((PASSED + 1))
echo "[OK] MeowConsole passed (${PASSED}/${TOTAL})"

echo "============================================================"
echo "ALL_${PASSED}_OF_${TOTAL}_MEOWAI_REPOS_PASSED_100PCT_CI"
echo "============================================================"
