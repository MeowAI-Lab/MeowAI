#!/usr/bin/env bash
set -euo pipefail

# MeowAI Unified Environment Bootstrapper
# Safely installs/rebuilds all 8 Python `.venv`s (auto-healing stale shebangs after directory moves)
# and installs MeowConsole Node dependencies.
#
# Usage:
#   ./scripts/bootstrap.sh             # Auto-detect stale .venv & sync all 9 repos
#   ./scripts/bootstrap.sh --recreate  # Force clean recreate of all 8 Python .venv dirs

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export UV_PYTHON_PREFERENCE="${UV_PYTHON_PREFERENCE:-only-managed}"
FORCE_RECREATE=false
if [[ "${1:-}" == "--recreate" ]]; then
  FORCE_RECREATE=true
fi

bootstrap_python_repo() {
  local name="$1"
  shift
  local repo_dir="${ROOT_DIR}/${name}"
  local venv_dir="${repo_dir}/.venv"
  local needs_recreate="${FORCE_RECREATE}"

  if [[ -d "${venv_dir}" && "${needs_recreate}" == "false" ]]; then
    # Detect broken shebangs after moving/renaming parent directory
    local probe_bin=""
    for candidate in "${venv_dir}/bin/pytest" "${venv_dir}/bin/ruff" "${venv_dir}/bin/pip"; do
      if [[ -f "${candidate}" ]]; then
        probe_bin="${candidate}"
        break
      fi
    done
    if [[ -n "${probe_bin}" ]]; then
      local shebang
      shebang="$(head -n 1 "${probe_bin}" || true)"
      if [[ "${shebang}" == "#!"* && "${shebang}" != "#!${venv_dir}/bin/"* ]]; then
        echo "[bootstrap] Detected moved directory in ${name} (.venv shebang mismatch) -> recreating .venv"
        needs_recreate=true
      fi
    fi
  fi

  if [[ "${needs_recreate}" == "true" && -d "${venv_dir}" ]]; then
    rm -rf "${venv_dir}"
  fi

  echo "[bootstrap] Syncing Python repo: ${name} ($*)"
  (
    cd "${repo_dir}"
    uv sync "$@"
  )
}

bootstrap_python_repo "MeowCore" --extra dev
bootstrap_python_repo "MeowRAG" --extra dev --extra server --extra security
bootstrap_python_repo "MeowWiki" --extra dev --extra server --extra security
bootstrap_python_repo "MeowFlow" --extra dev --extra server --extra security
bootstrap_python_repo "MeowHarness" --extra dev --extra server --extra security
bootstrap_python_repo "MeowGate" --extra dev --extra server --extra security
bootstrap_python_repo "MeowVoice" --extra dev
bootstrap_python_repo "MeowHub" --extra dev

echo "[bootstrap] Checking MeowConsole Node dependencies..."
(
  cd "${ROOT_DIR}/MeowConsole"
  if [[ ! -d node_modules || "${FORCE_RECREATE}" == "true" ]]; then
    npm install --no-audit --no-fund
  else
    echo "[bootstrap] MeowConsole node_modules already present (skipping npm install; pass --recreate to reinstall)"
  fi
)

echo "============================================================"
echo "MEOWAI_BOOTSTRAP_COMPLETE (9/9 repos ready at ${ROOT_DIR})"
echo "============================================================"
