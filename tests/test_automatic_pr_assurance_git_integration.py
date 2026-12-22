from __future__ import annotations

import copy
import json
import subprocess
from pathlib import Path

from typer.testing import CliRunner

from ovk.cli import app
from ovk.core.check import run_check
from ovk.core.portable_assurance import (
    build_portable_assurance_review,
    validate_portable_assurance_review,
)


SECURE_ROUTE = """
from fastapi import Depends, FastAPI
app = FastAPI()

@app.get("/workspaces/{workspace_id}/agents/{agent_id}")
async def get_agent(
    workspace_id: str,
    agent_id: str,
    user = Depends(require_workspace_member),
):
    svc = AgentService()
    agent = await svc.get(agent_id, workspace_id=workspace_id)
    return agent
""".strip()


def _git(repo: Path, *args: str) -> str:
    completed = subprocess.run(
        ["git", *args],
        cwd=repo,
        capture_output=True,
        text=True,
        check=True,
    )
    return completed.stdout.strip()


def _write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def test_run_check_builds_assurance_diff_from_exact_git_revisions(
    tmp_path: Path,
    monkeypatch,
) -> None:
    repo = tmp_path / "consumer"
    repo.mkdir()
    _git(repo, "init")
    # Keep the fixture worktree and committed policy byte-identical.
    _git(repo, "config", "core.autocrlf", "false")
    _git(repo, "config", "user.email", "ovk-test@example.invalid")
    _git(repo, "config", "user.name", "OVK Test")

    (repo / "routes.py").write_text(SECURE_ROUTE + "\n", encoding="utf-8")

    _write_json(
        repo / ".verification" / "guarantees.json",
        {
            "schema_version": "ovk.guarantee_manifest.v1",
            "guarantees": [
                {
                    "guarantee_id": "G-WORKSPACE-AGENT-READ",
                    "spec_version": "1",
                    "guarantee_type": "protected_effect_integrity_v1",
                    "statement": (
                        "Agent reads are authorized for the acted workspace."
                    ),
                    "selector": {
                        "effect_name": "workspace.agent.read",
                        "entrypoint": (
                            "GET /workspaces/{workspace_id}/agents/{agent_id}"
                        ),
                    },
                    "assumptions": [],
                    "dependencies": [],
                    "origin_intent": {"owner": "security"},
                }
            ],
        },
    )
    _write_json(
        repo / ".verification" / "protected-effects.fastapi.json",
        {
            "schema_version": "ovk.protected_effect_profile.v1",
            "profile_type": "fastapi_dependency_effects_v1",
            "source_paths": ["routes.py"],
            "sink_effects": {
                "svc.get": "workspace.agent.read",
            },
            "sink_identity_args": {"svc.get": 0},
            "sink_scope_keywords": {
                "svc.get": "workspace_id",
            },
            "sink_missing_scope_unconstrained": ["svc.get"],
            "dependency_guard_resources": {
                "require_workspace_member": "workspace_id",
            },
            "dependency_guard_effects": {
                "require_workspace_member": ["workspace.agent.read"],
            },
            "principal_parameter": "user",
        },
    )

    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base assurance state")
    base_sha = _git(repo, "rev-parse", "HEAD")

    (repo / "README.md").write_text(
        "unrelated documentation change\n",
        encoding="utf-8",
    )
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-m", "unrelated change")
    head_sha = _git(repo, "rev-parse", "HEAD")

    monkeypatch.chdir(repo)
    monkeypatch.setenv(
        "OVK_SIGNING_KEY",
        "automatic-git-integration-test-key",
    )
    monkeypatch.setenv(
        "OVK_WORKER_IMAGE_DIGEST",
        "sha256:automatic-git-integration-worker",
    )

    result = run_check(
        changed_files=["README.md"],
        repo="example/consumer",
        base_sha=base_sha,
        head_sha=head_sha,
        cache_dir=repo / ".verification" / "cache",
        use_cache=True,
        parallel=False,
    )

    automatic = result.plan["pr_assurance_review"]
    assert automatic["status"] == "complete"
    assert automatic["reason_codes"] == []
    assert automatic["base_fresh_effects"]
    assert automatic["head_fresh_effects"] == []
    assert automatic["head_reused_effects"]

    review = automatic["review"]
    assert review["code_diff"]["changed_files"] == ["README.md"]
    assert review["guarantee_diff"]["governance_review_required"] is False
    assert review["assurance_diff"]["available"] is True
    assert review["assurance_diff"]["freshly_established_guarantee_ids"] == []
    assert review["assurance_diff"]["reused_established_guarantee_ids"] == [
        "G-WORKSPACE-AGENT-READ"
    ]
    assert review["assurance_diff"]["deltas"][0]["head_status"] == "established"
    assert review["assurance_diff"]["deltas"][0]["head_evidence_origin"] == "reused"

    assert "### Code Diff" in result.markdown
    assert "### Guarantee Diff" in result.markdown
    assert "### Assurance Diff" in result.markdown
    assert "current_established_reused" in result.markdown

    # A real two-revision Git check must preserve the typed guarantee result
    # in a portable diagnostic, not just transient stdout or an internal plan.
    evidence_payload = result.bundle.model_dump(mode="json")
    evidence_bytes = json.dumps(evidence_payload, sort_keys=True).encode("utf-8")
    portable = build_portable_assurance_review(
        plan=result.plan,
        evidence=evidence_payload,
        evidence_bytes=evidence_bytes,
    )
    validate_portable_assurance_review(
        portable, evidence=evidence_payload, evidence_bytes=evidence_bytes,
    )
    assert portable["typed_review_available"] is True
    assert portable["source_binding_level"] == "caller_or_event_supplied"
    assert portable["subject"]["base_sha"] == base_sha
    assert portable["subject"]["head_sha"] == head_sha
    assert [claim["guarantee_id"] for claim in portable["guarantees"]] == [
        "G-WORKSPACE-AGENT-READ"
    ]
    assert portable["guarantees"][0]["head_model_status"] == "established"
    assert portable["guarantees"][0]["head_evidence_origin"] == "reused"
    assert portable["historical_certificate_transport_qualified"] is False
    assert portable["production_reliance_authorized"] is False

    # Exercise the actual public CLI artifact path on the same committed Git
    # source, then on a scope-bypassing revision and on an unavailable signer.
    runner = CliRunner()

    def check_on_revision(base: str, head: str, *, name: str) -> dict:
        out = tmp_path / name
        response = runner.invoke(
            app,
            [
                "check", "--diff", "changed-files.txt",
                "--repo", "example/consumer",
                "--base-sha", base,
                "--head-sha", head,
                "--output-dir", str(out),
                "--advisory", "--no-cache",
            ],
        )
        assert response.exit_code == 0, response.output
        assert "### Assurance Diff" in (out / "ovk-pr-comment.md").read_text(encoding="utf-8")
        raw = (out / "ovk-evidence.json").read_bytes()
        evidence = json.loads(raw)
        artifact = json.loads((out / "ovk-assurance-review.json").read_text(encoding="utf-8"))
        validate_portable_assurance_review(artifact, evidence=evidence, evidence_bytes=raw)
        return artifact

    # Changed-file declarations match the actual Git comparison in each case.
    (repo / "changed-files.txt").write_text("README.md\n", encoding="utf-8")
    good = check_on_revision(base_sha, head_sha, name="good-artifact")
    assert good["typed_review_available"] is True
    assert good["guarantees"][0]["head_model_status"] == "established"

    changed = SECURE_ROUTE.replace(
        "svc.get(agent_id, workspace_id=workspace_id)", "svc.get(agent_id)"
    )
    (repo / "routes.py").write_text(changed + "\n", encoding="utf-8")
    _git(repo, "add", "routes.py")
    _git(repo, "commit", "-m", "remove security-critical workspace scope")
    unsafe_sha = _git(repo, "rev-parse", "HEAD")
    (repo / "changed-files.txt").write_text("routes.py\n", encoding="utf-8")
    negative = check_on_revision(head_sha, unsafe_sha, name="negative-artifact")
    assert negative["typed_review_available"] is True
    assert negative["guarantees"][0]["head_model_status"] != "established"
    assert negative["production_reliance_authorized"] is False

    monkeypatch.delenv("OVK_SIGNING_KEY")
    unresolved = check_on_revision(head_sha, unsafe_sha, name="unresolved-artifact")
    assert unresolved["typed_review_available"] is False
    assert "evidence_signing_key_unavailable" in unresolved["reason_codes"]
    assert not unresolved["guarantees"]


    # The source-replay command independently rechecks Git material and uses
    # fresh model evidence: the prior locally HMAC-signed or cached result is
    # not imported as a certificate.
    _git(repo, "checkout", head_sha)
    report_path = tmp_path / "good-artifact" / "ovk-assurance-review.json"
    evidence_path = tmp_path / "good-artifact" / "ovk-evidence.json"
    command = [
        "verify-assurance-review", str(report_path),
        "--evidence", str(evidence_path),
        "--replay-source",
        "--expected-repo", "example/consumer",
        "--expected-base", base_sha,
        "--expected-head", head_sha,
    ]
    replayed = runner.invoke(app, command)
    assert replayed.exit_code == 0, replayed.output
    assert '"fresh_model_replay_agrees": true' in replayed.output
    assert '"original_effect_evidence_signature_authenticated": false' in replayed.output
    assert '"original_historical_certificate_transport_verified": false' in replayed.output

    # An attacker rehashing the entire portable artifact defeats a self-digest.
    # Fresh checking from the exact committed source must still reject the lie.
    from ovk.core.portable_assurance import _digest
    report = json.loads(report_path.read_text(encoding="utf-8"))
    report["guarantees"][0]["head_model_status"] = "violated"
    report.pop("artifact_digest")
    report["artifact_digest"] = _digest(report)
    report_path.write_text(json.dumps(report), encoding="utf-8")
    forged = runner.invoke(app, command)
    assert forged.exit_code == 2, forged.output
    assert "source replay disagrees" in forged.output

    # A changed HEAD cannot be silently described by a preserved report.
    _git(repo, "checkout", unsafe_sha)
    wrong_checkout = runner.invoke(app, command)
    assert wrong_checkout.exit_code == 2
    assert "checked-out source HEAD" in wrong_checkout.output


    # Restore a locally consistent report; refuse a policy that exists in the
    # workspace but not in the checked target commit.
    _git(repo, "checkout", head_sha)
    report.pop("artifact_digest")
    report["guarantees"][0]["head_model_status"] = "established"
    report["artifact_digest"] = _digest(report)
    report_path.write_text(json.dumps(report), encoding="utf-8")
    untrusted_policy = repo / ".verification" / "config.yml"
    untrusted_policy.write_text(
        "schema_version: ovk.config.v1\nmode: advisory\n",
        encoding="utf-8",
    )
    injected = runner.invoke(app, command)
    assert injected.exit_code == 2, injected.output
    assert "uncommitted verification-policy injection" in injected.output
    untrusted_policy.unlink()

    wrong_expectation = runner.invoke(
        app, [*(command[:-1]), "f" * 40]
    )
    assert wrong_expectation.exit_code == 2
    assert "expected source" in wrong_expectation.output


    # Export an actual *fresh-only* HMAC-sealed Protected Effect evidence
    # packet from source revisions (the shared test key is never exported).
    from ovk.core.bundle import content_digest

    key_file = tmp_path / "reviewer-key-outside-source.bin"
    key_file.write_bytes(b"ovk-test-only-independent-32-byte-shared-root-2026")
    packet_path = tmp_path / "bounded-proof-packet.json"
    exported = runner.invoke(
        app, [
            "export-assurance-evidence",
            "--repo", "example/consumer",
            "--base-sha", base_sha,
            "--head-sha", head_sha,
            "--signer-key-file", str(key_file),
            "--output", str(packet_path),
        ],
    )
    assert exported.exit_code == 0, exported.output
    assert packet_path.exists()
    packet = json.loads(packet_path.read_text(encoding="utf-8"))
    assert packet["capture"]["base_evidence"]
    assert packet["capture"]["head_evidence"]
    assert packet["historical_certificate_transport_qualified"] is False
    assert packet["publicly_verifiable_signature"] is False

    verify_command = [
        "verify-assurance-evidence", str(packet_path),
        "--trusted-key-file", str(key_file),
        "--expected-repo", "example/consumer",
        "--expected-base", base_sha,
        "--expected-head", head_sha,
    ]
    reviewed = runner.invoke(app, verify_command)
    assert reviewed.exit_code == 0, reviewed.output
    assert '"original_effect_evidence_hmac_valid_under_supplied_shared_secret": true' in reviewed.output
    assert '"fresh_exact_git_extraction_matches_original_ir": true' in reviewed.output
    assert '"production_reliance_authorized": false' in reviewed.output

    # A self-rehashed and structurally plausible forged native checker result
    # remains unauthenticated: the original evidence HMAC is independently
    # verified relative to a reviewer-provisioned shared secret.
    spoofed = copy.deepcopy(packet)
    spoofed["capture"]["head_evidence"][0]["backend_claims"][0]["status"] = "fail"
    spoofed.pop("packet_digest")
    spoofed["packet_digest"] = content_digest(spoofed)
    packet_path.write_text(json.dumps(spoofed), encoding="utf-8")
    forged_evidence = runner.invoke(app, verify_command)
    assert forged_evidence.exit_code == 2, forged_evidence.output
    assert "original effect evidence digest or HMAC" in forged_evidence.output

    # A wrong independently supplied HMAC secret also refuses the original.
    packet_path.write_text(json.dumps(packet), encoding="utf-8")
    wrong_key = tmp_path / "incorrect-external-key.bin"
    wrong_key.write_bytes(b"incorrect-reviewer-key-independent-of-source-2026")
    rejected_key = runner.invoke(
        app, [*verify_command[:3], str(wrong_key), *verify_command[4:]]
    )
    assert rejected_key.exit_code == 2
    assert "authentication failed" in rejected_key.output


    # A true security-scope regression must remain non-established even with
    # completely valid original checker signatures and a fresh verifier run.
    _git(repo, "checkout", unsafe_sha)
    unsafe_packet = tmp_path / "bounded-unsafe-evidence-packet.json"
    unsafe_export = runner.invoke(
        app, [
            "export-assurance-evidence",
            "--repo", "example/consumer",
            "--base-sha", head_sha,
            "--head-sha", unsafe_sha,
            "--signer-key-file", str(key_file),
            "--output", str(unsafe_packet),
        ],
    )
    assert unsafe_export.exit_code == 0, unsafe_export.output
    unsafe_verify = runner.invoke(
        app, [
            "verify-assurance-evidence", str(unsafe_packet),
            "--trusted-key-file", str(key_file),
            "--expected-repo", "example/consumer",
            "--expected-base", head_sha,
            "--expected-head", unsafe_sha,
        ],
    )
    assert unsafe_verify.exit_code == 0, unsafe_verify.output
    unsafe_result, _ = json.JSONDecoder().raw_decode(unsafe_verify.output.lstrip())
    assert unsafe_result["recomputed_model_guarantee_statuses"]["G-WORKSPACE-AGENT-READ"] != "established"
    assert unsafe_result["production_reliance_authorized"] is False

    assert unsafe_result["independent_declared_sink_syntax_census"]["base"]["status"] == "matched"
    assert unsafe_result["independent_declared_sink_syntax_census"]["head"]["status"] == "matched"
    assert unsafe_result["all_runtime_effects_discovered_independently"] is False

    # A new direct invocation of a declared sensitive operation in a Python
    # file outside the source profile must be observed by the second scanner,
    # even if a stale IR has no representation for it.
    from ovk.core.assurance_ir import AssuranceIR
    from ovk.core.git_source_effect_census import compare_git_effect_census

    new_file = repo / "forgotten.py"
    new_file.write_text(
        'from fastapi import FastAPI\napp = FastAPI()\n'
        '@app.get("/new-sensitive-endpoint")\n'
        'def missing_route():\n'
        '    return svc.get("unrepresented")\n',
        encoding="utf-8",
    )
    _git(repo, "add", "forgotten.py")
    _git(repo, "commit", "-m", "additional configured sensitive call not in old source IR")
    altered_sha = _git(repo, "rev-parse", "HEAD")
    previous_head_ir = AssuranceIR.model_validate(packet["capture"]["head_ir"])
    omitted = compare_git_effect_census(
        root=repo,
        source_sha=altered_sha,
        base_sha=base_sha,
        ir=previous_head_ir,
        expected_profile_digest=packet["capture"]["protected_effect_profile_digest"],
    )
    assert omitted.status == "mismatch", omitted.to_dict()
    assert any("configured_source_sink_omitted_from_ir" == r for r in omitted.reasons)
    assert any("forgotten.py" in call for call in omitted.unmatched_source_calls)
