#!/usr/bin/env python3
"""Read-only live cross-service health, readiness, and DNS-rebinding Host-guard smoke probe.

Usage:
  python3 scripts/smoke_live.py [--timeout 2.0]
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass

BACKEND_SERVICES: tuple[tuple[str, int], ...] = (
    ("MeowRAG", 8000),
    ("MeowWiki", 8020),
    ("MeowFlow", 8010),
    ("MeowHarness", 8090),
    ("MeowGate", 8095),
    ("MeowVoice", 8030),
    ("MeowHub", 8040),
    ("MeowHub-Proxy", 8041),
)


@dataclass(frozen=True)
class ProbeResult:
    name: str
    url: str
    status: int
    ok: bool
    detail: str


def _http_get(url: str, *, host_header: str | None = None, timeout: float = 2.0) -> tuple[int, str]:
    req = urllib.request.Request(url, method="GET")
    if host_header:
        req.add_header("Host", host_header)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return int(resp.status), resp.read(256).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return int(exc.code), exc.read(256).decode("utf-8", errors="replace")
    except Exception as exc:
        return 0, str(exc)


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only live cross-service smoke probe for MeowAI.")
    parser.add_argument("--timeout", type=float, default=2.0)
    args = parser.parse_args()

    results: list[ProbeResult] = []

    for name, port in BACKEND_SERVICES:
        base = f"http://127.0.0.1:{port}"
        st_h, body_h = _http_get(f"{base}/healthz", host_header="10.244.1.10:8000", timeout=args.timeout)
        results.append(ProbeResult(f"{name}/healthz(pod-ip)", f"{base}/healthz", st_h, st_h == 200, body_h[:80]))

        st_r, body_r = _http_get(f"{base}/readyz", host_header="10.244.1.10:8000", timeout=args.timeout)
        results.append(ProbeResult(f"{name}/readyz(pod-ip)", f"{base}/readyz", st_r, st_r == 200, body_r[:80]))

        st_evil, body_evil = _http_get(
            f"{base}/v1/health-probe-host-check",
            host_header="evil.attacker.invalid",
            timeout=args.timeout,
        )
        results.append(
            ProbeResult(
                f"{name}/host-guard",
                f"{base}/v1/health-probe-host-check",
                st_evil,
                st_evil == 403,
                body_evil[:80],
            )
        )

    st_sbx, body_sbx = _http_get("http://127.0.0.1:3001/healthz", timeout=args.timeout)
    results.append(ProbeResult("MeowConsole-Sandbox/healthz", "http://127.0.0.1:3001/healthz", st_sbx, st_sbx == 200, body_sbx[:80]))

    st_ui, body_ui = _http_get("http://127.0.0.1:3000/api/ops/health", timeout=args.timeout)
    results.append(ProbeResult("MeowConsole/ops-health", "http://127.0.0.1:3000/api/ops/health", st_ui, st_ui == 200, body_ui[:80]))

    passed = sum(1 for r in results if r.ok)
    payload = {
        "passed": passed,
        "total": len(results),
        "all_ok": passed == len(results),
        "checks": [r.__dict__ for r in results],
    }
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0 if payload["all_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
