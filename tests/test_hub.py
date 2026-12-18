"""End-to-end HTTP and cryptographic integration tests for Open Agentic Web Hub."""
from __future__ import annotations

import json
import pathlib
import sys
import threading
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from server import GENESIS_HASH, HubState, make_handler


def _req(url: str, payload: dict | None = None) -> tuple[int, dict | str]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if payload is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data is not None else "GET")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            raw = resp.read().decode("utf-8")
            if "application/json" in (resp.headers.get("Content-Type") or ""):
                return resp.status, json.loads(raw)
            return resp.status, raw
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8")
        try:
            return err.code, json.loads(raw)
        except Exception:
            return err.code, raw


@pytest.fixture()
def hub_server():
    state = HubState()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(state))
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{port}"
    try:
        yield base, state
    finally:
        srv.shutdown()
        srv.server_close()


def test_index_html_served_and_in_sync(hub_server):
    base, _ = hub_server
    code, html = _req(f"{base}/")
    assert code == 200
    assert "M6 Open Agentic Web Hub" in html
    assert (ROOT / "static" / "index.html").read_bytes() == (ROOT / "docs" / "index.html").read_bytes()


def test_well_known_agent_json_schema(hub_server):
    base, _ = hub_server
    code, manifest = _req(f"{base}/.well-known/agent.json")
    assert code == 200
    assert manifest["schema"] == "open-agentic-web-v1"
    assert manifest["trust"]["signature_algorithm"] == "Ed25519"
    assert manifest["trust"]["merkle_chain"] is True
    assert manifest["trust"]["replay_protection"] is True
    assert manifest["a2a_agent_card"]["protocol_version"] == "0.2"
    assert manifest["mcp"]["tools_endpoint"].endswith("/api/mcp/tools")
    assert manifest["discovery_endpoints"]["jwks"].endswith("/.well-known/jwks.json")
    assert manifest["discovery_endpoints"]["conformance"].endswith("/api/conformance")
    assert len(manifest["agents"]) == 4


def test_static_docs_agent_json_schema():
    doc_manifest = json.loads((ROOT / "docs" / ".well-known" / "agent.json").read_text(encoding="utf-8"))
    assert doc_manifest["schema"] == "open-agentic-web-v1"
    assert doc_manifest["a2a_agent_card"]["protocol_version"] == "0.2"
    assert doc_manifest["trust"]["signature_algorithm"] == "Ed25519"
    assert doc_manifest["trust"]["merkle_chain"] is True
    assert [a["role"] for a in doc_manifest["agents"]] == ["spec", "planner", "builder", "evaluator"]


def test_well_known_jwks_json_structure(hub_server):
    base, state = hub_server
    code, jwks = _req(f"{base}/.well-known/jwks.json")
    assert code == 200
    assert jwks["schema"] == "oaw-jwks-v1"
    assert jwks["active_kid"] == state.signer.kid
    assert len(jwks["keys"]) == 1
    key = jwks["keys"][0]
    assert key["kty"] == "OKP"
    assert key["crv"] == "Ed25519"
    assert key["alg"] == "EdDSA"
    assert key["use"] == "sig"
    assert key["status"] == "active"
    assert len(key["x"]) >= 40


def test_mcp_tools_manifest(hub_server):
    base, _ = hub_server
    code, mcp_tools = _req(f"{base}/api/mcp/tools")
    assert code == 200
    assert mcp_tools["schema"] == "mcp-tools-v1"
    assert len(mcp_tools["tools"]) == 6
    names = {t["name"] for t in mcp_tools["tools"]}
    assert {"discover_agents", "delegate_verified_task", "verify_ed25519_receipt", "verify_merkle_chain", "run_conformance_suite"} <= names


def test_agent_registration_success_and_validation(hub_server):
    base, _ = hub_server
    code, reg = _req(
        f"{base}/api/agents/register",
        {"name": "CAD Checker", "endpoint": "https://cad.example.org/a2a", "capabilities": ["drc", "erc"]},
    )
    assert code == 201
    assert reg["agent"]["name"] == "CAD Checker"

    bad_code, bad_body = _req(f"{base}/api/agents/register", {"name": "Incomplete"})
    assert bad_code == 400
    assert "error" in bad_body


def test_multi_hop_4stage_delegation_and_ed25519_verify(hub_server):
    base, _ = hub_server
    code, delegated = _req(f"{base}/api/tasks/delegate", {"goal": "Verify HVAC clearance"})
    assert code == 200
    receipt = delegated["receipt"]
    assert receipt["verdict"] == "passed"
    assert receipt["delegation_hops"] == ["spec", "planner", "build", "evaluate"]
    assert [h["stage"] for h in receipt["trace"]] == ["spec", "planner", "build", "evaluate"]
    assert receipt["trace"][0]["prev_hop_hash"] == GENESIS_HASH
    assert receipt["trace"][1]["prev_hop_hash"] == receipt["trace"][0]["hop_hash"]

    v_code, v_res = _req(
        f"{base}/api/receipts/verify",
        {"receipt": receipt, "signature_ed25519": delegated["signature_ed25519"]},
    )
    assert v_code == 200
    assert v_res["valid"] is True
    assert v_res["hops_verified"] == 4


def test_tamper_verdict_forgery_rejected(hub_server):
    base, _ = hub_server
    _, delegated = _req(f"{base}/api/tasks/delegate", {"goal": "Check structural load"})
    tampered = dict(delegated["receipt"], verdict="tampered")
    code, res = _req(
        f"{base}/api/receipts/verify",
        {"receipt": tampered, "signature_ed25519": delegated["signature_ed25519"]},
    )
    assert code == 200
    assert res["valid"] is False
    assert res["reason"] == "invalid_ed25519_signature"


def test_tamper_goal_injection_rejected(hub_server):
    base, _ = hub_server
    _, delegated = _req(f"{base}/api/tasks/delegate", {"goal": "Audit thermal budget"})
    tampered = dict(delegated["receipt"], goal=delegated["receipt"]["goal"] + " && rm -rf /")
    code, res = _req(
        f"{base}/api/receipts/verify",
        {"receipt": tampered, "signature_ed25519": delegated["signature_ed25519"]},
    )
    assert code == 200
    assert res["valid"] is False


def test_tamper_signature_bit_flip_rejected(hub_server):
    base, _ = hub_server
    _, delegated = _req(f"{base}/api/tasks/delegate", {"goal": "Validate PCB clearances"})
    sig = delegated["signature_ed25519"]
    flipped = ("0" if sig[0] != "0" else "1") + sig[1:]
    code, res = _req(
        f"{base}/api/receipts/verify",
        {"receipt": delegated["receipt"], "signature_ed25519": flipped},
    )
    assert code == 200
    assert res["valid"] is False


def test_tamper_malformed_hex_signature_rejected(hub_server):
    base, _ = hub_server
    _, delegated = _req(f"{base}/api/tasks/delegate", {"goal": "Validate malformed sig"})
    code, res = _req(
        f"{base}/api/receipts/verify",
        {"receipt": delegated["receipt"], "signature_ed25519": "not-valid-hex"},
    )
    assert code == 200
    assert res["valid"] is False


def test_tamper_hop_chain_omission_rejected(hub_server):
    base, state = hub_server
    _, delegated = _req(f"{base}/api/tasks/delegate", {"goal": "Check hop chain"})
    bad_receipt = json.loads(json.dumps(delegated["receipt"]))
    bad_receipt["trace"] = bad_receipt["trace"][:2]
    _, re_signed = state.signer.sign(bad_receipt)
    code, res = _req(
        f"{base}/api/receipts/verify",
        {"receipt": bad_receipt, "signature_ed25519": re_signed},
    )
    assert code == 200
    assert res["valid"] is False
    assert res["reason"] == "invalid_hop_count"


def test_tamper_broken_hop_link_rejected(hub_server):
    base, state = hub_server
    _, delegated = _req(f"{base}/api/tasks/delegate", {"goal": "Check hop link"})
    bad_receipt = json.loads(json.dumps(delegated["receipt"]))
    bad_receipt["trace"][2]["prev_hop_hash"] = "f" * 64
    _, re_signed = state.signer.sign(bad_receipt)
    code, res = _req(
        f"{base}/api/receipts/verify",
        {"receipt": bad_receipt, "signature_ed25519": re_signed},
    )
    assert code == 200
    assert res["valid"] is False
    assert res["reason"] == "broken_hop_link_2"


def test_tamper_benchmark_matrix(hub_server):
    base, _ = hub_server
    code, bench = _req(f"{base}/api/benchmark/tamper-matrix", {})
    assert code == 200
    assert bench["valid_accepted"] is True
    assert bench["attacks_tested"] == 4
    assert bench["attacks_rejected"] == 4
    assert bench["rejection_rate"] == 1.0


def test_replay_delegation_nonce_rejected(hub_server):
    base, _ = hub_server
    c1, _ = _req(f"{base}/api/tasks/delegate", {"goal": "First run", "nonce": "unique-nonce-123"})
    assert c1 == 200
    c2, body2 = _req(f"{base}/api/tasks/delegate", {"goal": "Replay run", "nonce": "unique-nonce-123"})
    assert c2 == 409
    assert body2["error"] == "replay_detected"


def test_replay_verify_enforce_replay_rejected(hub_server):
    base, _ = hub_server
    _, delegated = _req(f"{base}/api/tasks/delegate", {"goal": "One-time receipt verify"})
    payload = {"receipt": delegated["receipt"], "signature_ed25519": delegated["signature_ed25519"], "enforce_replay": True}
    c1, r1 = _req(f"{base}/api/receipts/verify", payload)
    assert c1 == 200 and r1["valid"] is True
    c2, r2 = _req(f"{base}/api/receipts/verify", payload)
    assert c2 == 409
    assert r2["valid"] is False
    assert r2["replay_detected"] is True


def test_timestamp_skew_window_rejected(hub_server):
    base, _ = hub_server
    stale_ts = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
    code, body = _req(f"{base}/api/tasks/delegate", {"goal": "Stale request", "timestamp_utc": stale_ts})
    assert code == 400
    assert body["error"] == "timestamp_skew_exceeded"


def test_expired_delegation_ttl_and_receipt_rejected(hub_server):
    base, state = hub_server
    c_ttl, body_ttl = _req(f"{base}/api/tasks/delegate", {"goal": "Zero TTL", "ttl_seconds": 0})
    assert c_ttl == 400
    assert body_ttl["error"] == "delegation_expired"

    _, delegated = _req(f"{base}/api/tasks/delegate", {"goal": "Valid then expired"})
    expired = dict(delegated["receipt"], expires_at_utc="2020-01-01T00:00:00+00:00")
    _, sig_exp = state.signer.sign(expired)
    c_exp, res_exp = _req(f"{base}/api/receipts/verify", {"receipt": expired, "signature_ed25519": sig_exp})
    assert c_exp == 200
    assert res_exp["valid"] is False
    assert res_exp["reason"] == "delegation_expired"


def test_merkle_chain_integrity_and_tamper_detection(hub_server):
    base, state = hub_server
    _, r1 = _req(f"{base}/api/tasks/delegate", {"goal": "Merkle item 1"})
    _, r2 = _req(f"{base}/api/tasks/delegate", {"goal": "Merkle item 2"})
    assert r1["seq"] == 0 and r1["prev_hash"] == GENESIS_HASH
    assert r2["seq"] == 1 and r2["prev_hash"] == r1["entry_hash"]

    c_ver, ver = _req(f"{base}/api/receipts/chain/verify")
    assert c_ver == 200
    assert ver["valid"] is True
    assert ver["length"] == 2
    assert ver["merkle_root"] == r2["merkle_root"]

    # Mutate stored receipt in-place and confirm Merkle chain verifier catches it
    state.receipts[0]["receipt"]["verdict"] = "corrupted"
    _, bad_ver = _req(f"{base}/api/receipts/chain/verify")
    assert bad_ver["valid"] is False
    assert len(bad_ver["errors"]) >= 1


def test_key_rotation_and_jwks_continuity(hub_server):
    base, _ = hub_server
    _, rec_old = _req(f"{base}/api/tasks/delegate", {"goal": "Signed with key 1"})
    old_kid = rec_old["kid"]

    c_rot, rot = _req(f"{base}/api/keys/rotate", {})
    assert c_rot == 200
    new_kid = rot["rotated_to_kid"]
    assert new_kid != old_kid
    assert len(rot["jwks"]["keys"]) == 2
    statuses = {k["kid"]: k["status"] for k in rot["jwks"]["keys"]}
    assert statuses[old_kid] == "rotated"
    assert statuses[new_kid] == "active"

    # Old receipt remains verifiable via historical JWKS kid
    c_old_v, old_v = _req(
        f"{base}/api/receipts/verify",
        {"receipt": rec_old["receipt"], "signature_ed25519": rec_old["signature_ed25519"]},
    )
    assert c_old_v == 200 and old_v["valid"] is True and old_v["kid"] == old_kid

    # Unknown kid is rejected
    unknown_rec = dict(rec_old["receipt"], kid="oaw-ed25519-unknown")
    _, unk_v = _req(f"{base}/api/receipts/verify", {"receipt": unknown_rec, "signature_ed25519": rec_old["signature_ed25519"]})
    assert unk_v["valid"] is False
    assert unk_v["reason"] == "unknown_or_revoked_kid"


def test_live_conformance_endpoint(hub_server):
    base, _ = hub_server
    c_get, res_get = _req(f"{base}/api/conformance")
    assert c_get == 200
    assert res_get["schema"] == "oaw-conformance-v1"
    assert res_get["all_passed"] is True
    assert res_get["failed"] == 0
    assert res_get["total"] == 9
    assert all(c["passed"] for c in res_get["checks"])


def test_stage1_agent_manifest_and_network_served_with_cors(hub_server):
    base, _ = hub_server
    req_m = urllib.request.Request(f"{base}/agent-manifest.json", headers={"Origin": "https://caller.example"})
    with urllib.request.urlopen(req_m, timeout=5) as resp:
        assert resp.status == 200
        assert resp.headers.get("Access-Control-Allow-Origin") == "*"
        manifest = json.loads(resp.read().decode("utf-8"))

    assert manifest["networks"][0]["name"] == "open_agentic_web_hub"
    assert manifest["networks"][0]["front_man"] == "spec_architect"
    assert manifest["networks"][0]["hocon"] == "./open_agentic_web_hub.network.json"
    assert manifest["llm_router"]["mock"] is False
    assert manifest["llm_router"]["byok_router"].startswith("https://")

    req_n = urllib.request.Request(
        f"{base}/open_agentic_web_hub.network.json",
        headers={"Origin": "https://caller.example"},
    )
    with urllib.request.urlopen(req_n, timeout=5) as resp:
        assert resp.status == 200
        assert resp.headers.get("Access-Control-Allow-Origin") == "*"
        net = json.loads(resp.read().decode("utf-8"))

    agent_names = [t["name"] for t in net["tools"] if "instructions" in t]
    assert agent_names == [
        "spec_architect",
        "planner_orchestrator",
        "builder_synthesizer",
        "independent_evaluator",
    ]


def test_stage1_static_and_docs_mirrored_and_sandbox_csp(hub_server):
    base, _ = hub_server
    mirrored_files = [
        "index.html",
        "agent-manifest.json",
        "links.json",
        "open_agentic_web_hub.hocon",
        "open_agentic_web_hub.network.json",
        "agent-mcp.json",
        "hub-app.js",
        "site.js",
        "site-actions.js",
        "chat-follow.js",
        "bridge/action-bridge.html",
        "bridge/agent-manifest.json",
        "bridge/bridge-actions.js",
    ]
    for rel in mirrored_files:
        assert (ROOT / "static" / rel).read_bytes() == (ROOT / "docs" / rel).read_bytes(), f"Mismatch in {rel}"

    with urllib.request.urlopen(f"{base}/runtime/sandbox-worker.js", timeout=5) as resp:
        assert resp.status == 200
        csp = resp.headers.get("Content-Security-Policy") or ""
        assert "default-src 'none'" in csp
        assert "connect-src 'none'" in csp
