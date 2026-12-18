"""Head-to-head reproducible benchmark: Baseline Open Agentic Web vs Factory Engine."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from tracks.open_agentic_web.baseline import BaselineOpenAgenticWebEngine
from tracks.open_agentic_web.dataset import (
    OpenAgenticWebDataset,
    generate_open_agentic_web_dataset,
)
from tracks.open_agentic_web.factory_engine import FactoryOpenAgenticWebEngine


def run_benchmark(
    seed: int = 42,
    output_path: Path | None = None,
) -> dict[str, Any]:
    """Run baseline vs factory_engine on identical dataset and emit results.json."""
    dataset: OpenAgenticWebDataset = generate_open_agentic_web_dataset(seed=seed)

    base_res = BaselineOpenAgenticWebEngine(dataset).run()
    fac_res = FactoryOpenAgenticWebEngine(dataset).run()

    base_p99_ms = base_res.discovery_p99_s * 1000.0
    fac_p99_ms = fac_res.discovery_p99_s * 1000.0

    results: dict[str, Any] = {
        "track": "open_agentic_web",
        "seed": seed,
        "dataset": {
            "num_agents": dataset.num_agents,
            "num_receipts": dataset.num_receipts,
            "num_queries": dataset.num_queries,
        },
        "bounded_metrics": {
            "tamper_rejection_rate": {
                "baseline": round(base_res.tamper_rejection_rate, 6),
                "factory": round(fac_res.tamper_rejection_rate, 6),
                "ratio": round(
                    fac_res.tamper_rejection_rate / max(1e-12, base_res.tamper_rejection_rate),
                    6,
                ),
                "unit": "rate",
            },
            "valid_manifest_accept_rate": {
                "baseline": round(base_res.valid_manifest_accept_rate, 6),
                "factory": round(fac_res.valid_manifest_accept_rate, 6),
                "ratio": round(
                    fac_res.valid_manifest_accept_rate / max(1e-12, base_res.valid_manifest_accept_rate),
                    6,
                ),
                "unit": "rate",
            },
        },
        "unbounded_metrics": {
            "manifest_tamper_verify_rate": {
                "baseline": round(base_res.verify_rate_per_sec, 2),
                "factory": round(fac_res.verify_rate_per_sec, 2),
                "ratio": round(
                    fac_res.verify_rate_per_sec / max(1e-12, base_res.verify_rate_per_sec),
                    2,
                ),
                "unit": "receipts/sec",
            },
            "agent_discovery_query_throughput": {
                "baseline": round(base_res.discovery_qps, 2),
                "factory": round(fac_res.discovery_qps, 2),
                "ratio": round(
                    fac_res.discovery_qps / max(1e-12, base_res.discovery_qps),
                    2,
                ),
                "unit": "queries/sec",
            },
            "p99_capability_match_latency_speedup": {
                "baseline": round(base_p99_ms, 6),
                "factory": round(fac_p99_ms, 6),
                "ratio": round(base_p99_ms / max(1e-12, fac_p99_ms), 2),
                "unit": "ms (ratio = baseline_p99 / factory_p99)",
            },
            "verification_assertions_per_run": {
                "baseline": float(base_res.assertions_count),
                "factory": float(fac_res.assertions_count),
                "ratio": round(
                    fac_res.assertions_count / max(1, base_res.assertions_count),
                    2,
                ),
                "unit": "assertions/run",
            },
        },
        "governance": {
            "frozen_core_passed": fac_res.governance.frozen_core_passed,
            "finish_gate_passed": fac_res.governance.finish_gate_passed,
            "steady_state_passed": fac_res.governance.steady_state_passed,
            "ipr_succeeded": fac_res.governance.ipr_succeeded,
            "km_mttf": round(fac_res.governance.km_mttf, 4),
            "admission_verdict": fac_res.governance.admission_verdict,
            "compiled_hyperedges": fac_res.governance.compiled_hyperedges,
            "metering_allowed": fac_res.governance.metering_allowed,
            "total_assertions": fac_res.governance.total_assertions,
        },
    }

    out = output_path or (Path(__file__).resolve().parent / "results.json")
    out.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    return results


if __name__ == "__main__":
    res = run_benchmark()
    print(json.dumps(res, indent=2))
