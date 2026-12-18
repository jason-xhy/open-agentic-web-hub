"""Pure-Python baseline engine for Open Agentic Web Challenge."""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from tracks.open_agentic_web.dataset import (
    BASE_EPOCH,
    GENESIS_HASH,
    STAGES,
    OpenAgenticWebDataset,
)


@dataclass
class BaselineOAWResult:
    """Outputs and timings from the pure-Python Open Agentic Web baseline."""

    receipts_verified: int
    verify_elapsed_s: float
    verify_rate_per_sec: float
    tamper_rejection_rate: float
    valid_manifest_accept_rate: float
    discovery_results: list[tuple[int, float]]
    discovery_elapsed_s: float
    discovery_qps: float
    discovery_p99_s: float
    assertions_count: int


def _verify_hop_chain_py(trace: Any) -> bool:
    if not isinstance(trace, list) or len(trace) != len(STAGES):
        return False
    prev_hash = GENESIS_HASH
    for idx, expected_stage in enumerate(STAGES):
        hop = trace[idx]
        if not isinstance(hop, dict):
            return False
        if hop.get("stage") != expected_stage or hop.get("hop_index") != idx:
            return False
        if hop.get("prev_hop_hash") != prev_hash:
            return False
        hop_hash = hop.get("hop_hash")
        hop_body = {k: v for k, v in hop.items() if k != "hop_hash"}
        canonical = json.dumps(hop_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        expected_hash = hashlib.sha256(canonical).hexdigest()
        if hop_hash != expected_hash:
            return False
        prev_hash = expected_hash
    return True


class BaselineOpenAgenticWebEngine:
    """Idiomatic pure-Python Open Agentic Web Hub reference engine."""

    def __init__(self, dataset: OpenAgenticWebDataset) -> None:
        self.dataset = dataset

    def verify_receipts(self) -> tuple[list[bool], float, float]:
        """Verify 4-hop hash chains, canonical JSON digests, signatures, expiry, and nonces."""
        seen_nonces: set[str] = {"nonce-900000001"}
        now_dt = datetime.fromtimestamp(BASE_EPOCH, tz=timezone.utc)
        key_secret = self.dataset.key_secret
        verdicts: list[bool] = []

        for item in self.dataset.receipts:
            receipt = item["receipt"]
            sig_hex = item["signature"]

            canonical = json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode("utf-8")
            digest_hex = hashlib.sha256(canonical).hexdigest()
            expected_sig = hashlib.sha256(key_secret + digest_hex.encode("ascii")).hexdigest()

            if sig_hex != expected_sig:
                verdicts.append(False)
                continue

            exp_dt = datetime.fromisoformat(str(receipt["expires_at_utc"]))
            if now_dt > exp_dt:
                verdicts.append(False)
                continue

            if not _verify_hop_chain_py(receipt.get("trace")):
                verdicts.append(False)
                continue

            nonce = str(receipt["nonce"])
            if nonce in seen_nonces:
                verdicts.append(False)
                continue
            seen_nonces.add(nonce)
            verdicts.append(True)

        tampered_total = sum(1 for v in self.dataset.expected_valid if not v)
        tampered_rejected = sum(
            1 for exp, got in zip(self.dataset.expected_valid, verdicts) if not exp and not got
        )
        valid_total = sum(1 for v in self.dataset.expected_valid if v)
        valid_accepted = sum(
            1 for exp, got in zip(self.dataset.expected_valid, verdicts) if exp and got
        )
        tamper_rej = tampered_rejected / max(1, tampered_total)
        valid_acc = valid_accepted / max(1, valid_total)
        return verdicts, tamper_rej, valid_acc

    def run_discovery_queries(self) -> tuple[list[tuple[int, float]], list[float]]:
        """Pure-Python linear scan over agents for capability matching."""
        results: list[tuple[int, float]] = []
        latencies: list[float] = []
        agents = self.dataset.agents

        for q in self.dataset.queries:
            t0 = time.perf_counter()
            req_set = set(q.required_caps)
            best_idx = -1
            best_score = -1.0
            for ag in agents:
                if not ag.verified or ag.trust_score < q.min_trust or ag.latency_ms > q.max_latency_ms:
                    continue
                overlap = len(req_set & ag.capabilities)
                score = float(overlap) * 10.0 + ag.trust_score - 0.001 * ag.latency_ms
                if score > best_score:
                    best_score = score
                    best_idx = ag.idx
            latencies.append(time.perf_counter() - t0)
            results.append((best_idx, round(best_score, 6)))
        return results, latencies

    def run(self) -> BaselineOAWResult:
        t0 = time.perf_counter()
        _verdicts, tamper_rej, valid_acc = self.verify_receipts()
        verify_elapsed = time.perf_counter() - t0

        t1 = time.perf_counter()
        disc_results, disc_latencies = self.run_discovery_queries()
        disc_elapsed = time.perf_counter() - t1

        sorted_lat = sorted(disc_latencies)
        p99_idx = min(len(sorted_lat) - 1, int(0.99 * len(sorted_lat)))

        return BaselineOAWResult(
            receipts_verified=self.dataset.num_receipts,
            verify_elapsed_s=verify_elapsed,
            verify_rate_per_sec=self.dataset.num_receipts / max(1e-12, verify_elapsed),
            tamper_rejection_rate=tamper_rej,
            valid_manifest_accept_rate=valid_acc,
            discovery_results=disc_results,
            discovery_elapsed_s=disc_elapsed,
            discovery_qps=self.dataset.num_queries / max(1e-12, disc_elapsed),
            discovery_p99_s=sorted_lat[p99_idx],
            assertions_count=1,
        )
