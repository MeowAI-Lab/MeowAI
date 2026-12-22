#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SUITE="${1:-all}"
RUN_E2E="${RUN_E2E:-0}"
if [[ "${2:-}" == "--e2e" ]]; then
  RUN_E2E="1"
fi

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
echo "[CI] Running Zero-Domain-Leak Purity & Single-Repo Isolation Gate"
echo "============================================================"
python3 "${ROOT_DIR}/scripts/check_domain_purity.py"

echo "============================================================"
echo "[CI] Running Domain-Agnostic Golden Eval-Gate (B-05)"
echo "============================================================"
(cd "${ROOT_DIR}/MeowCore" && uv run python "${ROOT_DIR}/scripts/run_eval_gate.py")

case "${SUITE}" in
  all)
    PY_REPOS=("MeowCore" "MeowRAG" "MeowWiki" "MeowFlow" "MeowHarness" "MeowGate" "MeowVoice" "MeowHub")
    INCLUDE_CONSOLE=1
    ;;
  kb)
    PY_REPOS=("MeowCore" "MeowRAG" "MeowWiki")
    INCLUDE_CONSOLE=1
    ;;
  sop)
    PY_REPOS=("MeowCore" "MeowGate" "MeowFlow" "MeowRAG" "MeowWiki")
    INCLUDE_CONSOLE=1
    ;;
  gate)
    PY_REPOS=("MeowCore" "MeowGate")
    INCLUDE_CONSOLE=1
    ;;
  harness)
    PY_REPOS=("MeowCore" "MeowHarness" "MeowGate" "MeowWiki")
    INCLUDE_CONSOLE=1
    ;;
  voice)
    PY_REPOS=("MeowCore" "MeowVoice" "MeowGate" "MeowRAG" "MeowWiki" "MeowFlow")
    INCLUDE_CONSOLE=1
    ;;
  hub)
    PY_REPOS=("MeowCore" "MeowHub" "MeowHarness")
    INCLUDE_CONSOLE=1
    ;;
  *)
    echo "Unknown verification suite '${SUITE}'. Expected: all | kb | sop | gate | harness | voice | hub" >&2
    exit 2
    ;;
esac

TOTAL=$(( ${#PY_REPOS[@]} + INCLUDE_CONSOLE ))
PASSED=0

verify_mandatory_gates_present() {
  local name="$1"
  if [[ "${name}" == "MeowCore" ]]; then
    return 0
  fi
  if ! find "${ROOT_DIR}/${name}/tests" -name "test_default_boot_smoke.py" | grep -q .; then
    echo "[FAIL] ${name} missing mandatory W2-04 gate: test_default_boot_smoke.py" >&2
    exit 1
  fi
  if ! find "${ROOT_DIR}/${name}/tests" -name "test_http_security_negative.py" | grep -q .; then
    echo "[FAIL] ${name} missing mandatory W2-04 gate: test_http_security_negative.py" >&2
    exit 1
  fi
}

run_python_repo() {
  local name="$1"
  echo "============================================================"
  echo "[CI] Verifying Python repo: ${name}"
  echo "============================================================"
  verify_mandatory_gates_present "${name}"
  (
    cd "${ROOT_DIR}/${name}"
    uv run ruff check src tests
    uv run mypy src
    uv run pytest
  )
  PASSED=$((PASSED + 1))
  echo "[OK] ${name} passed (${PASSED}/${TOTAL})"
}

for repo in "${PY_REPOS[@]}"; do
  run_python_repo "${repo}"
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
  echo "ALL_${PASSED}_OF_${TOTAL}_MEOWAI_REPOS_PASSED_100PCT_CI"
else
  echo "SUITE_${SUITE}_PASSED_${PASSED}_OF_${TOTAL}_REPOS_100PCT_CI"
fi
echo "============================================================"
