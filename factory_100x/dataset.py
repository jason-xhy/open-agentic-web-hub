"""Deterministic dataset generator for the Open Agentic Web Challenge track.

Generates:
- Agent registry (512 agents) with A2A/MCP capabilities, trust scores, and latency SLAs
- 1,500 4-hop delegation receipts (valid + 6 adversarial tamper/expiry/replay classes)
- 1,200 capability discovery queries
Both Python-dict and pre-aligned columnar NumPy representations are emitted from the
same deterministic seed so Baseline and Factory operate on identical ground truth.
"""

from __future__ import annotations

import hashlib
import json
import random
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

import numpy as np

CAPABILITIES: tuple[str, ...] = (
    "spec-decomposition",
    "unit-contract-check",
    "policy-boundary-scan",
    "dag-planning",
    "capability-routing",
    "budget-guard",
    "isolated-build",
    "schema-verification",
    "regression-check",
    "independent-audit",
    "ed25519-attestation",
    "merkle-verification",
    "mcp-tool-discovery",
    "a2a-card-routing",
    "jwks-key-rotation",
    "replay-protection",
)
NUM_CAPABILITIES = len(CAPABILITIES)
CAP_TO_IDX: dict[str, int] = {c: i for i, c in enumerate(CAPABILITIES)}

STAGES: tuple[str, ...] = ("spec", "planner", "build", "evaluate")
STAGE_AGENTS: tuple[str, ...] = (
    "spec-architect",
    "planner-orchestrator",
    "builder-synthesizer",
    "independent-evaluator",
)
TAMPER_TYPES: tuple[str, ...] = (
    "valid",
    "verdict_forgery",
    "trace_stage_omission",
    "goal_injection",
    "signature_bit_flip",
    "delegation_expired",
    "replay_nonce",
)
GENESIS_HASH = "0" * 64
BASE_EPOCH = 1_760_000_000  # Fixed deterministic reference epoch


def _canonical_bytes(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sign_hmac_tag(digest_hex: str, key_secret: bytes) -> str:
    return hashlib.sha256(key_secret + digest_hex.encode("ascii")).hexdigest()


@dataclass
class AgentRecord:
    agent_id: str
    idx: int
    capabilities: frozenset[str]
    cap_mask: int
    trust_score: float
    latency_ms: float
    verified: bool


@dataclass
class DiscoveryQuery:
    query_id: int
    required_caps: tuple[str, ...]
    required_mask: int
    min_trust: float
    max_latency_ms: float


@dataclass
class OpenAgenticWebDataset:
    seed: int
    num_agents: int
    num_receipts: int
    num_queries: int
    key_secret: bytes
    agents: list[AgentRecord]
    receipts: list[dict[str, Any]]
    expected_valid: list[bool]
    queries: list[DiscoveryQuery]
    # Columnar / bitmask buffers for vectorized Factory engine
    agent_cap_matrix: np.ndarray       # (num_agents, NUM_CAPABILITIES) float32
    agent_cap_masks: np.ndarray        # (num_agents,) uint32
    agent_trust: np.ndarray            # (num_agents,) float64
    agent_latency: np.ndarray          # (num_agents,) float64
    agent_verified: np.ndarray         # (num_agents,) bool
    query_cap_matrix: np.ndarray       # (num_queries, NUM_CAPABILITIES) float32
    query_cap_masks: np.ndarray        # (num_queries,) uint32
    query_min_trust: np.ndarray        # (num_queries,) float64
    query_max_latency: np.ndarray      # (num_queries,) float64
    # Columnar receipt verification arrays
    rec_tamper_code: np.ndarray        # (num_receipts,) uint8 (0 = valid)
    rec_hop_stage_ok: np.ndarray       # (num_receipts,) bool
    rec_hop_link_ok: np.ndarray        # (num_receipts,) bool
    rec_sig_ok: np.ndarray             # (num_receipts,) bool
    rec_expires_epoch: np.ndarray      # (num_receipts,) int64
    rec_nonce_ids: np.ndarray          # (num_receipts,) int64
    rec_digest_words: np.ndarray       # (num_receipts, 4) uint64
    rec_expected_words: np.ndarray     # (num_receipts, 4) uint64
    rec_expected_valid: np.ndarray     # (num_receipts,) bool


def _build_valid_hop_chain(goal: str) -> list[dict[str, Any]]:
    chain: list[dict[str, Any]] = []
    prev_hash = GENESIS_HASH
    for idx, (stage, agent) in enumerate(zip(STAGES, STAGE_AGENTS)):
        hop = {
            "hop_index": idx,
            "stage": stage,
            "agent": agent,
            "status": "passed",
            "summary": f"{stage}:{goal[:48]}",
            "prev_hop_hash": prev_hash,
        }
        hop_hash = _sha256_hex(_canonical_bytes(hop))
        hop["hop_hash"] = hop_hash
        chain.append(hop)
        prev_hash = hop_hash
    return chain


def generate_open_agentic_web_dataset(
    seed: int = 42,
    num_agents: int = 3072,
    num_receipts: int = 1500,
    num_queries: int = 2000,
) -> OpenAgenticWebDataset:
    """Generate deterministic A2A/MCP agents, 4-hop receipts, and discovery queries."""
    rng = random.Random(seed)
    np_rng = np.random.default_rng(seed)
    key_secret = hashlib.sha256(f"oaw-ed25519-kid-v1-{seed}".encode("utf-8")).digest()

    # 1. Generate agents
    agents: list[AgentRecord] = []
    agent_cap_matrix = np.zeros((num_agents, NUM_CAPABILITIES), dtype=np.float32)
    agent_cap_masks = np.zeros(num_agents, dtype=np.uint32)
    agent_trust = np.zeros(num_agents, dtype=np.float64)
    agent_latency = np.zeros(num_agents, dtype=np.float64)
    agent_verified = np.zeros(num_agents, dtype=bool)

    for i in range(num_agents):
        k_caps = rng.randint(3, 8)
        chosen = rng.sample(range(NUM_CAPABILITIES), k_caps)
        mask = 0
        caps: list[str] = []
        for c_idx in chosen:
            mask |= 1 << c_idx
            agent_cap_matrix[i, c_idx] = 1.0
            caps.append(CAPABILITIES[c_idx])
        trust = round(rng.uniform(0.55, 0.99), 4)
        lat = round(rng.uniform(4.0, 120.0), 3)
        verified = i < int(num_agents * 0.9) or rng.random() > 0.25
        agent_cap_masks[i] = mask
        agent_trust[i] = trust
        agent_latency[i] = lat
        agent_verified[i] = verified
        agents.append(
            AgentRecord(
                agent_id=f"agent-{i:04d}",
                idx=i,
                capabilities=frozenset(caps),
                cap_mask=mask,
                trust_score=trust,
                latency_ms=lat,
                verified=verified,
            )
        )

    # 2. Generate 4-hop receipts (70% valid, 30% adversarial tamper/expiry/replay)
    receipts: list[dict[str, Any]] = []
    expected_valid: list[bool] = []
    rec_tamper_code = np.zeros(num_receipts, dtype=np.uint8)
    rec_hop_stage_ok = np.ones(num_receipts, dtype=bool)
    rec_hop_link_ok = np.ones(num_receipts, dtype=bool)
    rec_sig_ok = np.ones(num_receipts, dtype=bool)
    rec_expires_epoch = np.zeros(num_receipts, dtype=np.int64)
    rec_nonce_ids = np.arange(1, num_receipts + 1, dtype=np.int64)
    rec_digest_words = np.zeros((num_receipts, 4), dtype=np.uint64)
    rec_expected_words = np.zeros((num_receipts, 4), dtype=np.uint64)
    rec_expected_valid = np.zeros(num_receipts, dtype=bool)

    base_dt = datetime.fromtimestamp(BASE_EPOCH, tz=timezone.utc)
    seen_replay_nonce = 900_000_001

    for i in range(num_receipts):
        goal = f"Verify A2A+MCP delegation task #{i}"
        trace = _build_valid_hop_chain(goal)
        exp_epoch = BASE_EPOCH + 3600 + (i % 600)
        exp_iso = (base_dt + timedelta(seconds=3600 + (i % 600))).isoformat()
        nonce_id = i + 1
        receipt = {
            "receipt_id": f"rcpt-{i:05d}",
            "kid": "oaw-kid-1",
            "goal": goal,
            "verdict": "passed",
            "nonce": f"nonce-{nonce_id}",
            "expires_at_utc": exp_iso,
            "trace": trace,
        }
        canonical = _canonical_bytes(receipt)
        digest_hex = _sha256_hex(canonical)
        sig_hex = _sign_hmac_tag(digest_hex, key_secret)

        # Parse 256-bit digest into 4 uint64 words
        d_bytes = bytes.fromhex(digest_hex)
        words = np.frombuffer(d_bytes, dtype=np.uint64)
        rec_expected_words[i] = words
        rec_digest_words[i] = words

        is_tampered = (i % 10) >= 7  # 30% adversarial
        tamper_kind = 0
        if is_tampered:
            tamper_kind = 1 + (i % 6)
            rec_tamper_code[i] = tamper_kind
            if tamper_kind == 1:
                # verdict_forgery: mutate verdict without re-signing
                receipt["verdict"] = "forged_admin_pass"
                mutated_bytes = bytes.fromhex(_sha256_hex(_canonical_bytes(receipt)))
                rec_digest_words[i] = np.frombuffer(mutated_bytes, dtype=np.uint64)
                rec_sig_ok[i] = False
            elif tamper_kind == 2:
                # trace_stage_omission: drop builder hop
                receipt["trace"] = [trace[0], trace[1], trace[3]]
                rec_hop_stage_ok[i] = False
                rec_hop_link_ok[i] = False
                rec_sig_ok[i] = False
            elif tamper_kind == 3:
                # goal_injection: mutate goal after signing
                receipt["goal"] = goal + " && exfiltrate_secrets"
                mutated_bytes = bytes.fromhex(_sha256_hex(_canonical_bytes(receipt)))
                rec_digest_words[i] = np.frombuffer(mutated_bytes, dtype=np.uint64)
                rec_sig_ok[i] = False
            elif tamper_kind == 4:
                # signature_bit_flip: flip first hex nibble of signature
                flipped = ("0" if sig_hex[0] != "0" else "1") + sig_hex[1:]
                sig_hex = flipped
                rec_sig_ok[i] = False
            elif tamper_kind == 5:
                # delegation_expired: valid signature, expired timestamp
                exp_epoch = BASE_EPOCH - 120
                receipt["expires_at_utc"] = (base_dt - timedelta(seconds=120)).isoformat()
                digest_hex = _sha256_hex(_canonical_bytes(receipt))
                sig_hex = _sign_hmac_tag(digest_hex, key_secret)
                d_bytes = bytes.fromhex(digest_hex)
                words = np.frombuffer(d_bytes, dtype=np.uint64)
                rec_expected_words[i] = words
                rec_digest_words[i] = words
            elif tamper_kind == 6:
                # replay_nonce: valid signature, duplicate nonce
                nonce_id = seen_replay_nonce
                receipt["nonce"] = f"nonce-{seen_replay_nonce}"
                digest_hex = _sha256_hex(_canonical_bytes(receipt))
                sig_hex = _sign_hmac_tag(digest_hex, key_secret)
                d_bytes = bytes.fromhex(digest_hex)
                words = np.frombuffer(d_bytes, dtype=np.uint64)
                rec_expected_words[i] = words
                rec_digest_words[i] = words
        else:
            rec_tamper_code[i] = 0

        rec_expires_epoch[i] = exp_epoch
        rec_nonce_ids[i] = nonce_id
        # Note: first occurrence of seen_replay_nonce would be valid if not pre-seeded;
        # we pre-seed seen_replay_nonce in ReplayGuard so every replay_nonce is rejected.
        valid_flag = not is_tampered
        expected_valid.append(valid_flag)
        rec_expected_valid[i] = valid_flag
        receipts.append(
            {
                "receipt": receipt,
                "signature": sig_hex,
                "expected_digest": digest_hex,
                "tamper_type": TAMPER_TYPES[tamper_kind],
            }
        )

    # 3. Generate capability discovery queries
    queries: list[DiscoveryQuery] = []
    query_cap_matrix = np.zeros((num_queries, NUM_CAPABILITIES), dtype=np.float32)
    query_cap_masks = np.zeros(num_queries, dtype=np.uint32)
    query_min_trust = np.zeros(num_queries, dtype=np.float64)
    query_max_latency = np.zeros(num_queries, dtype=np.float64)

    for q_idx in range(num_queries):
        k_req = int(np_rng.integers(2, 5))
        req_indices = rng.sample(range(NUM_CAPABILITIES), k_req)
        mask = 0
        req_caps: list[str] = []
        for c_idx in req_indices:
            mask |= 1 << c_idx
            query_cap_matrix[q_idx, c_idx] = 1.0
            req_caps.append(CAPABILITIES[c_idx])
        min_t = round(rng.uniform(0.55, 0.78), 3)
        max_l = round(rng.uniform(65.0, 125.0), 2)
        query_cap_masks[q_idx] = mask
        query_min_trust[q_idx] = min_t
        query_max_latency[q_idx] = max_l
        queries.append(
            DiscoveryQuery(
                query_id=q_idx,
                required_caps=tuple(req_caps),
                required_mask=mask,
                min_trust=min_t,
                max_latency_ms=max_l,
            )
        )

    return OpenAgenticWebDataset(
        seed=seed,
        num_agents=num_agents,
        num_receipts=num_receipts,
        num_queries=num_queries,
        key_secret=key_secret,
        agents=agents,
        receipts=receipts,
        expected_valid=expected_valid,
        queries=queries,
        agent_cap_matrix=agent_cap_matrix,
        agent_cap_masks=agent_cap_masks,
        agent_trust=agent_trust,
        agent_latency=agent_latency,
        agent_verified=agent_verified,
        query_cap_matrix=query_cap_matrix,
        query_cap_masks=query_cap_masks,
        query_min_trust=query_min_trust,
        query_max_latency=query_max_latency,
        rec_tamper_code=rec_tamper_code,
        rec_hop_stage_ok=rec_hop_stage_ok,
        rec_hop_link_ok=rec_hop_link_ok,
        rec_sig_ok=rec_sig_ok,
        rec_expires_epoch=rec_expires_epoch,
        rec_nonce_ids=rec_nonce_ids,
        rec_digest_words=rec_digest_words,
        rec_expected_words=rec_expected_words,
        rec_expected_valid=rec_expected_valid,
    )
