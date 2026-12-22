SHELL := /usr/bin/env bash
.PHONY: help bootstrap bootstrap-clean verify verify-all verify-kb verify-sop verify-gate verify-harness verify-voice verify-hub verify-e2e eval-gate smoke-live up-kb up-sop up-gate up-harness up-voice up-hub up-all down status clean

help:
	@echo "MeowAI Enterprise AI Template Suite — Root Commands"
	@echo "  make bootstrap        Auto-heal & install all 8 Python envs + MeowConsole deps"
	@echo "  make bootstrap-clean  Force recreate all 8 .venv dirs and reinstall deps"
	@echo "  make verify           Run full 9-repo CI (purity + isolation + ruff + mypy + pytest + npm run ci)"
	@echo "  make verify-all       Alias for make verify"
	@echo "  make verify-kb        Verify Knowledge Kit only (Core + RAG + Wiki + Console)"
	@echo "  make verify-sop       Verify SOP Kit only (Core + Gate + Flow + RAG + Wiki + Console)"
	@echo "  make verify-gate      Verify System-1 Kit only (Core + Gate + Console)"
	@echo "  make verify-harness   Verify Pure Harness Kit only (Core + Harness + Gate + Wiki + Console)"
	@echo "  make verify-voice     Verify Realtime Voice Kit only (Core + Voice + Gate + RAG + Wiki + Flow + Console)"
	@echo "  make verify-hub       Verify Platform Hub Kit only (Core + Hub + Harness + Console)"
	@echo "  make verify-e2e       Run full 9-repo CI + live Playwright E2E in MeowConsole"
	@echo "  make eval-gate        Run domain-agnostic GoldenEvalRunner + Four Verifier Probes CI gate"
	@echo "  make smoke-live       Run read-only live cross-service health & host-guard smoke probe"
	@echo "  make up-kb            Start Knowledge Kit (MeowRAG :8000 + MeowWiki :8020 + MeowConsole :3000/:3001)"
	@echo "  make up-sop           Start SOP Kit (Gate :8095 + Flow :8010 + RAG :8000 + Wiki :8020 + Console :3000/:3001)"
	@echo "  make up-gate          Start System-1 Kit (MeowGate :8095 + MeowConsole :3000/:3001)"
	@echo "  make up-harness       Start Pure Harness Kit (Harness :8090 + Gate :8095 + Wiki :8020 + Console :3000/:3001)"
	@echo "  make up-voice         Start Realtime Voice Kit (Voice :8030 + Gate + RAG + Wiki + Flow + Console :3000/:3001)"
	@echo "  make up-hub           Start Multi-Harness Platform Kit (Hub :8040/:8041 + Harness :8090 + Console :3000/:3001)"
	@echo "  make up-all           Start all 7 Python backends + Hub Proxy + MeowConsole (:3000/:3001)"
	@echo "  make down             Stop all locally launched MeowAI background services"
	@echo "  make status           Probe /healthz across all canonical MeowAI service ports"
	@echo "  make clean            Remove local .meow-runtime logs/PIDs"

bootstrap:
	@./scripts/bootstrap.sh

bootstrap-clean:
	@./scripts/bootstrap.sh --recreate

verify:
	@./scripts/verify_all.sh all

verify-all:
	@./scripts/verify_all.sh all

verify-kb:
	@./scripts/verify_all.sh kb

verify-sop:
	@./scripts/verify_all.sh sop

verify-gate:
	@./scripts/verify_all.sh gate

verify-harness:
	@./scripts/verify_all.sh harness

verify-voice:
	@./scripts/verify_all.sh voice

verify-hub:
	@./scripts/verify_all.sh hub

verify-e2e:
	@RUN_E2E=1 ./scripts/verify_all.sh all

eval-gate:
	@uv run --project MeowCore python scripts/run_eval_gate.py

smoke-live:
	@python3 scripts/smoke_live.py

up-kb:
	@./scripts/dev_up.sh kb

up-sop:
	@./scripts/dev_up.sh sop

up-gate:
	@./scripts/dev_up.sh gate

up-harness:
	@./scripts/dev_up.sh harness

up-voice:
	@./scripts/dev_up.sh voice

up-hub:
	@./scripts/dev_up.sh hub

up-all:
	@./scripts/dev_up.sh all

down:
	@./scripts/dev_down.sh

status:
	@for item in "MeowRAG:8000:/healthz" "MeowWiki:8020:/healthz" "MeowFlow:8010:/healthz" "MeowHarness:8090:/healthz" "MeowGate:8095:/healthz" "MeowVoice:8030:/healthz" "MeowHub:8040:/healthz" "MeowHub-Proxy:8041:/healthz" "Sandbox-Proxy:3001:/healthz" "MeowConsole:3000:/api/ops/health"; do \
		IFS=: read -r name port path <<< "$$item"; \
		if curl -fsS --max-time 1 "http://127.0.0.1:$${port}$${path}" >/dev/null 2>&1; then \
			printf "  [UP]   %-15s http://127.0.0.1:%s%s\n" "$$name" "$$port" "$$path"; \
		else \
			printf "  [DOWN] %-15s http://127.0.0.1:%s%s\n" "$$name" "$$port" "$$path"; \
		fi; \
	done

clean:
	@./scripts/dev_down.sh || true
	@rm -rf .meow-runtime
