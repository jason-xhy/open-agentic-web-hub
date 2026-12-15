"""End-to-end HTTP integration tests for Open Agentic Web Hub."""
from __future__ import annotations

import json
import pathlib
import sys
import threading
import urllib.request
from http.server import ThreadingHTTPServer

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from server import HubState, make_handler


def _req(url: str, payload: dict | None = None) -> tuple[int, dict | str]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if payload is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data else "GET")
    with urllib.request.urlopen(req, timeout=5) as resp:
        raw = resp.read().decode("utf-8")
        if "application/json" in (resp.headers.get("Content-Type") or ""):
            return resp.status, json.loads(raw)
        return resp.status, raw


def test_open_agentic_web_end_to_end():
    state = HubState()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(state))
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{port}"
    try:
        code, html = _req(f"{base}/")
        assert code == 200 and "Open Agentic Web Hub" in html

        code, manifest = _req(f"{base}/.well-known/agent.json")
        assert code == 200
        assert manifest["schema"] == "open-agentic-web-v1"
        assert manifest["trust"]["signature_algorithm"] == "Ed25519"
        assert manifest["a2a_agent_card"]["protocol_version"] == "0.2"
        assert manifest["mcp"]["tools_endpoint"].endswith("/api/mcp/tools")
        assert len(manifest["agents"]) == 3

        code, mcp_tools = _req(f"{base}/api/mcp/tools")
        assert code == 200 and mcp_tools["schema"] == "mcp-tools-v1"
        assert len(mcp_tools["tools"]) == 4

        code, bench = _req(f"{base}/api/benchmark/tamper-matrix", {})
        assert code == 200
        assert bench["valid_accepted"] is True
        assert bench["attacks_tested"] == 4
        assert bench["attacks_rejected"] == 4
        assert bench["rejection_rate"] == 1.0

        code, reg = _req(
            f"{base}/api/agents/register",
            {"name": "CAD Checker", "endpoint": "https://cad.example.org/a2a", "capabilities": ["drc", "erc"]},
        )
        assert code == 201 and reg["agent"]["name"] == "CAD Checker"

        code, delegated = _req(f"{base}/api/tasks/delegate", {"goal": "Verify HVAC clearance"})
        assert code == 200 and delegated["receipt"]["verdict"] == "passed"

        code, ok_ver = _req(
            f"{base}/api/receipts/verify",
            {"receipt": delegated["receipt"], "signature_ed25519": delegated["signature_ed25519"]},
        )
        assert code == 200 and ok_ver["valid"] is True

        tampered = dict(delegated["receipt"], verdict="tampered")
        code, bad_ver = _req(
            f"{base}/api/receipts/verify",
            {"receipt": tampered, "signature_ed25519": delegated["signature_ed25519"]},
        )
        assert code == 200 and bad_ver["valid"] is False
    finally:
        srv.shutdown()
        srv.server_close()
