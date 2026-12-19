"""Paired historical experiment: transitive contract invalidation at direct cache API.

Run this script under an exact historical or corrected source checkout. It
measures *admission*, not whether a missing source-level contract was violated.
The fixture is deterministic, uses a public test signing key and no native
execution of the source contract.
"""
from __future__ import annotations

import argparse
import json
import runpy
import tempfile
from pathlib import Path

from ovk.core.incremental_assurance import protected_effect_semantic_digest
from ovk.core.protected_effect_evidence import (
    ProtectedEffectEvidenceCache, evaluate_protected_effect_evidence_reuse,
)
from ovk.core.result_cache import HardenedResultCache


def replay(*, expected: str) -> dict:
    if expected not in {"reused", "reverified"}:
        raise ValueError("expected must be reused or reverified")
    test_path = Path(__file__).resolve().parents[1] / "tests/test_protected_effect_evidence_reuse.py"
    fixture = runpy.run_path(str(test_path))
    base, head = fixture["_transitive_contract_pair"]()
    head.function_contracts[1].contract_id = "repository-v2"
    base_semantic_digest = protected_effect_semantic_digest(base, "pe:refund")
    head_semantic_digest = protected_effect_semantic_digest(head, "pe:refund")
    evaluation, fingerprint, evidence = fixture["_evidence"](base)
    assert evaluation.status == "pass"
    key = fixture["TEST_SIGNING_KEY"]
    with tempfile.TemporaryDirectory(prefix="ovk-transitive-replay-") as directory:
        cache = ProtectedEffectEvidenceCache(HardenedResultCache(Path(directory)))
        cache.put(ir=base, protected_effect_id="pe:refund", policy_digest="policy-a",
                  execution_fingerprint=fingerprint, evidence=evidence, signature_key=key)
        decision = evaluate_protected_effect_evidence_reuse(
            evidence, head_ir=head, protected_effect_id="pe:refund",
            policy_digest="policy-a",
            current_runtime_fingerprint=fingerprint.runtime_fingerprint,
            signature_key=key,
        )
        reused = cache.reuse_for_head(
            head_ir=head, protected_effect_id="pe:refund",
            policy_digest="policy-a",
            current_runtime_fingerprint=fingerprint.runtime_fingerprint,
            signature_key=key,
        )
    admitted = reused is not None
    assert admitted == decision.eligible, decision
    if expected == "reused":
        assert base_semantic_digest == head_semantic_digest
        assert admitted and reused.backend_claims[0].status.value == "pass"
    else:
        assert base_semantic_digest != head_semantic_digest
        assert not admitted and reused is None
        assert "semantic_slice_mismatch" in decision.reason_codes
    return {
        "schema": "ovk.development.transitive_direct_cache_replay.v1",
        "expected": expected,
        "historical_dependency_changed": "Repository.load",
        "directly_referenced_contract": "Service.refund",
        "base_slice_digest": base_semantic_digest,
        "head_slice_digest": head_semantic_digest,
        "cache_admitted": admitted,
        "claim_if_reused": reused.backend_claims[0].status.value if admitted else None,
        "reason_codes": decision.reason_codes,
        "production_reliance_authorized": False,
        "limitations": [
            "Generated Assurance IR fixture; no source-level reachability claim.",
            "Fresh direct checker may still PASS; test measures evidence applicability.",
            "Public signing key and controlled synthetic runtime fingerprint.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expected", choices=["reused", "reverified"], required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists():
        raise ValueError("refusing to overwrite an existing replay output")
    result = replay(expected=args.expected)
    output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print("Transitive direct cache replay:", result["expected"], result["cache_admitted"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
