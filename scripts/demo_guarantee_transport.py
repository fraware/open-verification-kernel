"""Development-only, real-Git FastAPI guarantee-continuity demonstration.

This controlled fixture uses committed source and declarations, the existing
source extractor, PE evaluator/cache, and the predecessor admission gate. It
does not authenticate an external repository, evaluate real runtime helpers,
or constitute the independent historical-certificate oracle of issue #177.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from ovk.compilers.authorization.material_loader import materials_from_pair
from ovk.compilers.authorization.protected_effect_fastapi import (
    FastApiProtectedEffectExtractor,
    ProtectedEffectProfile,
)
from ovk.core.guarantee_assurance_state import build_guarantee_assurance_snapshot
from ovk.core.guarantee_graph import GuaranteeSelector, GuaranteeSpec
from ovk.core.guarantee_transport import evaluate_guarantee_transport_admission
from ovk.core.incremental_protected_effect_execution import (
    execute_incremental_protected_effect_assurance,
)
from ovk.core.protected_effect_evaluation import evaluate_protected_effect_integrity
from ovk.core.protected_effect_evidence import (
    ProtectedEffectEvidenceCache,
    ProtectedEffectReusePolicy,
    ProtectedEffectRuntimeFingerprint,
    build_execution_fingerprint,
    protected_effect_evaluation_to_evidence,
)
from ovk.core.result_cache import HardenedResultCache

# Public test key and explicitly synthetic runtime provenance. They are
# suitable only for testing local integrity/lineage, never issuer identity.
KEY = b"public-ovk-guarantee-transport-development-fixture"
REPO = "development/fastapi-transport-fixture"
POLICY = "development-fixture-policy-v1"
EFFECT = "billing.invoice.refund"
SOURCE = """from fastapi import FastAPI
app = FastAPI()

@app.post("/invoices/{invoice_id}/refund")
def refund(invoice_id: str, user):
    invoice = load_invoice(invoice_id)
    authorize(user, "billing.invoice.refund", invoice)
    issue_refund(invoice)
"""
PROFILE = ProtectedEffectProfile(
    sink_effects={"issue_refund": EFFECT},
    principal_parameter="user",
    guard_functions=frozenset({"authorize"}),
    resource_loader_identity_args={"load_invoice": 0},
)
RUNTIME = ProtectedEffectRuntimeFingerprint(
    environment_digest="fixture:local-python",
    tool_digest="fixture:deterministic-pe-evaluator",
    worker_image_digest="fixture:no-worker-attestation",
    native_execution=False,
)


def _git(repo: Path, *args: str) -> str:
    env = dict(os.environ)
    env.update(GIT_AUTHOR_NAME="OVK development fixture",
               GIT_AUTHOR_EMAIL="fixture@example.invalid",
               GIT_COMMITTER_NAME="OVK development fixture",
               GIT_COMMITTER_EMAIL="fixture@example.invalid",
               GIT_AUTHOR_DATE="2026-01-01T00:00:00Z",
               GIT_COMMITTER_DATE="2026-01-01T00:00:00Z")
    result = subprocess.run(
        ["git", "-C", str(repo), "-c", "core.autocrlf=false", "-c",
         "commit.gpgsign=false", *args], env=env, check=True,
        text=True, encoding="utf-8", capture_output=True, timeout=30,
    )
    return result.stdout


def _write(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8", newline="\n")


def _commit(repo: Path, message: str) -> str:
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", message)
    return _git(repo, "rev-parse", "HEAD").strip()


def _spec_at(repo: Path, sha: str) -> GuaranteeSpec:
    return GuaranteeSpec.model_validate_json(_git(repo, "show", f"{sha}:guarantee.json"))


def _compile(repo: Path, base: str, head: str):
    return FastApiProtectedEffectExtractor().compile(
        materials_from_pair(
            path="app.py",
            base_source=_git(repo, "show", f"{base}:app.py"),
            head_source=_git(repo, "show", f"{head}:app.py"),
            repo=REPO, base_revision=base, head_revision=head,
        ), PROFILE,
    )


def run_demo(output: Path) -> dict[str, Any]:
    """Run four development controls and retain the actual evidence and Git history."""
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        raise ValueError("demo output directory must be empty")
    with tempfile.TemporaryDirectory(prefix="ovk-transport-fixture-") as directory:
        root = Path(directory)
        repo = root / "repo"
        repo.mkdir()
        _git(repo, "init", "-b", "main")
        spec = GuaranteeSpec(
            guarantee_id="G-REFUND",
            statement="Refund authorization for the acted invoice.",
            selector=GuaranteeSelector(effect_name=EFFECT),
        )
        _write(repo / "app.py", SOURCE)
        _write(repo / "guarantee.json", spec.model_dump_json(indent=2) + "\n")
        initial = _commit(repo, "initial supported source and declaration")
        _write(repo / "README.md", "Source fixture\n")
        source_sha = _commit(repo, "establish source revision")
        source_spec = _spec_at(repo, source_sha)
        source_ir = _compile(repo, initial, source_sha)
        assert source_ir.coverage.status == "complete", source_ir.coverage
        evaluations = evaluate_protected_effect_integrity(source_ir)
        assert len(evaluations) == 1 and evaluations[0].status == "pass", evaluations
        evaluation = evaluations[0]
        fingerprint = build_execution_fingerprint(
            evaluation, environment_digest=RUNTIME.environment_digest,
            tool_digest=RUNTIME.tool_digest, worker_image_digest=RUNTIME.worker_image_digest,
            native_execution=RUNTIME.native_execution,
        )
        original = protected_effect_evaluation_to_evidence(
            source_ir, evaluation, policy_digest=POLICY,
            execution_fingerprint=fingerprint, signing_key=KEY,
        )
        source_snapshot = build_guarantee_assurance_snapshot(
            source_ir, [source_spec], [original], policy_digest=POLICY, signature_key=KEY,
        )
        assert source_snapshot.state_for(spec.guarantee_id).status == "established"

        _git(repo, "checkout", "-b", "unrelated", source_sha)
        _write(repo / "README.md", "Unrelated documentation change\n")
        unrelated = _commit(repo, "change unrelated documentation")
        _git(repo, "checkout", "-b", "declaration", source_sha)
        modified = spec.model_copy(update={"assumptions": ["changed operating assumption"]})
        _write(repo / "guarantee.json", modified.model_dump_json(indent=2) + "\n")
        declaration = _commit(repo, "change durable declaration only")
        _git(repo, "checkout", "-b", "guard-removed", source_sha)
        _write(repo / "app.py", SOURCE.replace('    authorize(user, "billing.invoice.refund", invoice)\n', ""))
        guard_removed = _commit(repo, "remove modeled authorization guard")

        rows = []
        for name, head_sha, revoked, expected_status, expected_reuse, expected_eligible in (
            ("unrelated_change", unrelated, False, "established", True, True),
            ("changed_declaration", declaration, False, "established", True, False),
            ("removed_guard", guard_removed, False, "violated", False, False),
            ("revoked_source", unrelated, True, "established", False, False),
        ):
            target_ir = _compile(repo, source_sha, head_sha)
            target_spec = _spec_at(repo, head_sha)
            cache = ProtectedEffectEvidenceCache(HardenedResultCache(root / name))
            cache.put(
                ir=source_ir, protected_effect_id=evaluation.protected_effect_id,
                policy_digest=POLICY, execution_fingerprint=fingerprint,
                evidence=original, signature_key=KEY,
            )
            policy = ProtectedEffectReusePolicy(
                revoked_evidence_digests=[original.evidence_digest] if revoked else [],
            )
            execution = execute_incremental_protected_effect_assurance(
                source_ir, target_ir, policy_digest=POLICY,
                runtime_fingerprint_provider=lambda _effect_id: RUNTIME,
                evidence_cache=cache, signature_key=KEY, signing_key=KEY,
                reuse_policy=policy,
            )
            assert len(execution.evidence) == 1, (name, execution)
            target_evidence = execution.evidence[0]
            target_snapshot = build_guarantee_assurance_snapshot(
                target_ir, [target_spec], [target_evidence],
                policy_digest=POLICY, signature_key=KEY,
            )
            state = target_snapshot.state_for(spec.guarantee_id)
            admission = evaluate_guarantee_transport_admission(
                source_snapshot, target_snapshot, guarantee_id=spec.guarantee_id,
                source_spec=source_spec, target_spec=target_spec,
                source_evidence=original, target_evidence=target_evidence,
                signature_key=KEY,
            )
            fresh_control = evaluate_protected_effect_integrity(target_ir)
            assert len(fresh_control) == 1, (name, fresh_control)
            assert fresh_control[0].status == ("fail" if expected_status == "violated" else "pass")
            assert state.status == expected_status, (name, state)
            assert bool(execution.reused_effects) is expected_reuse, (name, execution)
            assert admission.eligible is expected_eligible, (name, admission)
            assert admission.production_reliance_authorized is False
            if name == "changed_declaration":
                assert "guarantee_definition_changed" in admission.reason_codes
                assert source_snapshot.state_for(spec.guarantee_id).binding.semantic_slice_digest == state.binding.semantic_slice_digest
            if name == "revoked_source":
                assert execution.fresh_effects and not execution.reused_effects
            rows.append({
                "case": name, "target_revision": head_sha,
                "changed_paths": _git(repo, "diff", "--name-only", source_sha, head_sha).splitlines(),
                "target_spec": target_spec.model_dump(mode="json"),
                "target_ir": target_ir.model_dump(mode="json"),
                "target_snapshot": target_snapshot.model_dump(mode="json"),
                "target_evidence": target_evidence.model_dump(mode="json"),
                "incremental_execution": execution.model_dump(mode="json"),
                "reuse_policy": policy.model_dump(mode="json"),
                "current_typed_state": state.status,
                "fresh_same_evaluator_control": fresh_control[0].status,
                "historical_transport": admission.model_dump(mode="json"),
            })
        bundle = output / "fixture.git.bundle"
        _git(repo, "bundle", "create", str(bundle), "--all")
        _git(repo, "bundle", "verify", str(bundle))
        report = {
            "schema": "ovk.development.guarantee_transport_demo.v1",
            "scope": "controlled development fixture; not independent adoption or confirmatory evaluation",
            "source_revision": source_sha,
            "source_spec": source_spec.model_dump(mode="json"),
            "source_ir": source_ir.model_dump(mode="json"),
            "source_snapshot": source_snapshot.model_dump(mode="json"),
            "source_evidence": original.model_dump(mode="json"),
            "runtime_fingerprint": RUNTIME.model_dump(mode="json"),
            "fixture_key_is_public": True,
            "production_reliance_authorized": False,
            "limitations": [
                "Configured guard, sink and loader semantics are assumptions; helpers are not executed.",
                "Fresh target evaluation uses the same evaluator; it is not an independent old-certificate oracle.",
                "Git objects are local fixture observations, not authenticated external source.",
                "Runtime fingerprints and HMAC signer are deliberately synthetic development controls.",
            ],
            "cases": rows,
        }
        _write(output / "report.json", json.dumps(report, indent=2, sort_keys=True) + "\n")
        lines = [
            "# Controlled guarantee-continuity demonstration",
            "",
            f"Source revision: `{source_sha}`",
            "",
            "| Case | Current typed claim | PE evidence | Definition transport eligible | Reasons |",
            "|---|---|---|---|---|",
        ]
        for row in rows:
            decision = row["historical_transport"]
            origin = "reused" if row["incremental_execution"]["reused_effects"] else "fresh"
            reasons = ", ".join(decision["reason_codes"]) or "none"
            lines.append(f"| {row['case']} | {row['current_typed_state']} | {origin} | {decision['eligible']} | {reasons} |")
        lines.extend(["", "Production reliance authorized: false.", "", *["- " + item for item in report["limitations"]]])
        _write(output / "report.md", "\n".join(lines) + "\n")
        return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    report = run_demo(args.output_dir)
    print(f"Development controls passed: {len(report['cases'])}")
    print((args.output_dir / "report.md").read_text(encoding="utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
