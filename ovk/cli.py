"""Command-line interface for Open Verification Kernel."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

import typer
from jsonschema import Draft202012Validator

from ovk.adapters.ci_secrets.evidence import evaluate_ci_secrets_exposure
from ovk.adapters.deployment.evidence import evaluate_approval_state_machine
from ovk.adapters.infra.evidence import evaluate_infra_exposure
from ovk.adapters.infra.normalize import normalize_infra_input
from ovk.adapters.infra.policy_config import load_policy
from ovk.adapters.opa import evaluate_self_protection
from ovk.adapters.z3.validated_path import evaluate_validated_authorization_path
from ovk.core.bundle import make_bundle
from ovk.core.changed_files import load_changed_files
from ovk.core.evidence_quality import build_evidence_quality_report
from ovk.core.exit_codes import exit_code_for_decision_state, exit_code_for_recommendation
from ovk.core.json_io import read_json_file, write_json_file
from ovk.core.models import EvidenceBundle, VerificationEvidence
from ovk.core.output_validation import validate_output_directory
from ovk.adapters.workflow.yaml_extract import workflow_path_to_ci_secrets_input
from ovk.core.diff_parser import is_unified_diff
from ovk.core.multi_lane import (
    load_verification_manifest,
    manifest_material_paths,
    plan_required_inputs,
    plan_required_inputs_from_diff,
    run_verification_manifest,
)
from ovk.core.planner import plan_from_changed_files, plan_from_diff_text
from ovk.core.release_bundle import ReleaseBundlePaths, verify_release_bundle, write_release_bundle
from ovk.core.render import render_bundle_markdown
from ovk.core.run_outputs import StandardOutputPaths, write_standard_run_outputs
from ovk.core.sprint1_runner import (
    build_metadata_from_inputs,
    run_sprint1_self_protection,
    write_sprint1_outputs,
)
from ovk.core.check import load_diff_or_changed_files, run_check
from ovk.core.portable_assurance import (
    build_portable_assurance_review,
    validate_portable_assurance_review,
)
from ovk.core.context import build_repository_context
from ovk.core.counterexample_translator import repair_hint_for_counterexample, write_generated_tests
from ovk.core.doctor import run_doctor
from ovk.core.repo_memory import record_run
from ovk.core.run import run_from_changed_files
from ovk.core.templates_cli import apply_template, list_templates, show_template

app = typer.Typer(help="Open Verification Kernel CLI")
template_app = typer.Typer(help="Verification intent template commands")
app.add_typer(template_app, name="template")


def _bundle_decision_state(bundle: EvidenceBundle) -> str:
    """Primary decision_state with deprecated merge_recommendation fallback."""
    decision = bundle.decision or {}
    if decision.get("decision_state"):
        return str(decision["decision_state"])
    return str(decision.get("merge_recommendation", "needs_review"))


def _finish_lane(
    bundle: EvidenceBundle,
    *,
    label: str,
    advisory: bool,
    paths: StandardOutputPaths | None = None,
    evidence_output: Path | None = None,
    markdown_output: Path | None = None,
    attestation_output: Path | None = None,
    manifest_output: Path | None = None,
    quality_output: Path | None = None,
) -> None:
    if paths is None:
        paths = StandardOutputPaths(
            evidence=evidence_output or Path("ovk-evidence.json"),
            markdown=markdown_output or Path("ovk-pr-comment.md"),
            attestation=attestation_output or Path("ovk-attestation.json"),
            manifest=manifest_output,
            quality_report=quality_output,
        )
    write_standard_run_outputs(bundle, paths)
    decision_state = str(
        bundle.decision.get("decision_state")
        or bundle.decision.get("merge_recommendation", "needs_review")
    )
    recommendation = str(bundle.decision.get("merge_recommendation", decision_state))
    typer.echo(f"OVK {label} decision_state: {decision_state} (merge_recommendation={recommendation})")
    if not advisory:
        raise typer.Exit(code=exit_code_for_decision_state(decision_state))


@app.command("init")
def init(path: Path = typer.Option(Path(".verification"), help="Verification directory to create.")) -> None:
    """Create a starter .verification directory."""
    path.mkdir(parents=True, exist_ok=True)
    for child in ["intents", "capabilities", "evidence", "counterexamples", "generated_tests", "memory", "cache"]:
        (path / child).mkdir(exist_ok=True)
    config = path / "config.yml"
    if not config.exists():
        config.write_text(
            "# OVK policy configuration schema: schemas/verification.config.schema.json\n"
            "schema_version: ovk.config.v1\n"
            "\n"
            "# Recipe 1: Advisory OSS default\n"
            "mode: advisory\n"
            "default_on_unknown: require_human_review\n"
            "budget:\n"
            "  max_wall_time_seconds: 30\n"
            "  max_memory_mb: 512\n"
            "  allowed_backends: [opa, z3, cedar]\n"
            "  denied_backends: []\n"
            "routing:\n"
            "  prefer_deterministic: false\n"
            "\n"
            "# Recipe 2: Strict production\n"
            "# mode: strict\n"
            "# budget:\n"
            "#   denied_backends: [dafny, lean, verus]\n"
            "\n"
            "# Recipe 3: Deterministic-only CI\n"
            "# budget:\n"
            "#   denied_backends: [dafny, verus, lean, kani]\n"
            "# routing:\n"
            "#   prefer_deterministic: true\n"
            "\n"
            "# Recipe 4: Security-sensitive bot PRs\n"
            "# budget:\n"
            "#   max_wall_time_seconds: 15\n"
            "#   max_memory_mb: 256\n"
            "#   allowed_backends: [opa, z3, cedar]\n"
            "\n"
            "# Recipe 5: Full formal stack\n"
            "# budget:\n"
            "#   max_wall_time_seconds: 300\n"
            "#   max_memory_mb: 2048\n"
            "#   denied_backends: []\n",
            encoding="utf-8",
        )
    manifest_example = Path("examples/verification_manifests/full_mvp.json")
    manifest_dest = path / "manifest.json"
    if manifest_example.exists() and not manifest_dest.exists():
        manifest_dest.write_text(manifest_example.read_text(encoding="utf-8"), encoding="utf-8")
    templates_index = path / "templates-index.json"
    if not templates_index.exists():
        write_json_file(templates_index, {"templates": list_templates()})
    typer.echo(f"Initialized {path}")


@app.command("validate")
def validate(instance: Path, schema: Path) -> None:
    """Validate a JSON instance against a JSON schema."""
    instance_data = read_json_file(instance)
    schema_data = read_json_file(schema)
    validator = Draft202012Validator(schema_data)
    errors = sorted(validator.iter_errors(instance_data), key=lambda e: e.path)
    if errors:
        for error in errors:
            typer.echo(f"validation error at {list(error.path)}: {error.message}")
        raise typer.Exit(code=1)
    typer.echo("valid")


@app.command("decide-bundle")
def decide_bundle(evidence_bundle: Path, enforce: bool = True) -> None:
    """Compute a decision_state for an evidence bundle."""
    from ovk.core.decision import decide_with_reason

    bundle = EvidenceBundle.model_validate(read_json_file(evidence_bundle))
    decision = decide_with_reason(bundle, enforce=enforce)
    typer.echo(decision["decision_state"])
    typer.echo(f"merge_recommendation={decision['merge_recommendation']}", err=True)


@app.command("render-pr-comment")
def render_pr_comment(evidence_bundle: Path, output: Optional[Path] = None) -> None:
    """Render an evidence bundle as pull-request Markdown."""
    bundle = EvidenceBundle.model_validate(read_json_file(evidence_bundle))
    rendered = render_bundle_markdown(bundle)
    if output:
        output.write_text(rendered, encoding="utf-8")
    else:
        typer.echo(rendered)


@app.command("validate-outputs")
def validate_outputs_cmd(
    bundle_dir: Path = typer.Argument(..., help="Release bundle directory to validate."),
) -> None:
    """Validate generated JSON artifacts and manifest hashes in a bundle directory.

    Directory form of the same verifier TCB as ``ovk verify-evidence``.
    """
    from ovk.core.evidence_verifier import verify_serialized_artifact

    report = verify_serialized_artifact(bundle_dir)
    failures = [f"{item['path']}: {item['message']}" for item in report.get("issues", [])]
    for failure in failures:
        typer.echo(failure)
    if not report.get("valid"):
        raise typer.Exit(code=1)
    typer.echo("OVK output validation passed")


@app.command("verify-evidence")
def verify_evidence_cmd(
    bundle_or_directory: Path = typer.Argument(..., help="Evidence bundle JSON or release directory."),
    output: Optional[Path] = typer.Option(None, help="Optional verifier.report.v1 JSON output."),
) -> None:
    """Independently verify schema, semantic trace, digests, decision, manifest, and attestation."""
    from ovk.core.evidence_verifier import verify_serialized_artifact

    report = verify_serialized_artifact(bundle_or_directory)
    if output:
        write_json_file(output, report)
    else:
        typer.echo(json.dumps(report, indent=2))
    if not report.get("valid"):
        raise typer.Exit(code=1)


@app.command("evidence-quality")
def evidence_quality(
    evidence_bundle: Path,
    output: Optional[Path] = typer.Option(None, help="Optional quality report JSON output."),
) -> None:
    """Check evidence bundle invariants and emit a quality report."""
    bundle = EvidenceBundle.model_validate(read_json_file(evidence_bundle))
    report = build_evidence_quality_report(bundle)
    payload = report.to_dict()
    if output:
        write_json_file(output, payload)
    else:
        typer.echo(json.dumps(payload, indent=2))
    if not report.passed:
        raise typer.Exit(code=1)


@app.command("pilot")
def pilot_cmd(
    pilot_dir: Optional[Path] = typer.Option(None, help="Directory of pilot manifest JSON files."),
    output: Optional[Path] = typer.Option(None, help="Optional pilot report JSON output."),
    repo: str = typer.Option("pilot/repo"),
    head_sha: str = typer.Option("pilot-head"),
) -> None:
    """Run the OVK pilot program manifests and emit adoption metrics."""
    from ovk.core.pilot import PILOT_DIR, run_pilot_program
    from ovk.core.schema_validation import require_schema_valid

    report = run_pilot_program(pilot_dir or PILOT_DIR, repo=repo, head_sha=head_sha)
    from ovk.paths import schema_path as ovk_schema_path

    pilot_schema = ovk_schema_path("pilot.report.schema.json")
    if pilot_schema.exists():
        require_schema_valid(report, read_json_file(pilot_schema), context="pilot report")
    if output:
        write_json_file(output, report)
    else:
        typer.echo(json.dumps(report, indent=2))
    for result in report["results"]:
        status = "PASS" if result["passed"] else result["merge_recommendation"].upper()
        typer.echo(f"{result['name']}: {status} ({result['elapsed_ms']:.0f}ms, {result['lane_count']} lanes)")
    if report["manifests_passed"] != report["manifests_total"]:
        raise typer.Exit(code=1)


@app.command("bench")
def bench_cmd(
    expanded: bool = typer.Option(False, help="Score the 100-case expanded benchmark set."),
    no_extended: bool = typer.Option(False, help="Skip routing/adversarial/repair-loop cases."),
    leaderboard: Path = typer.Option(
        Path(".verification/formal-pr-bench-leaderboard.json"),
        help="Leaderboard JSON output path.",
    ),
) -> None:
    """Run FormalPR-Bench and write a multi-dimensional leaderboard artifact."""
    from ovk.core.bench import run_formal_pr_bench
    from ovk.core.schema_validation import require_schema_valid

    scores, report = run_formal_pr_bench(expanded=expanded, include_extended=not no_extended)
    leaderboard.parent.mkdir(parents=True, exist_ok=True)
    from ovk.paths import schema_path as ovk_schema_path

    leaderboard_schema = ovk_schema_path("formal_pr_bench.leaderboard.schema.json")
    if leaderboard_schema.exists():
        require_schema_valid(report, read_json_file(leaderboard_schema), context="leaderboard")
    write_json_file(leaderboard, report)
    failures = [score for score in scores if not score.passed]
    summary = report["summary"]
    typer.echo(
        f"FormalPR-Bench: {summary['cases_passed']}/{summary['cases_total']} passed "
        f"(p95 {report['timing_ms']['p95']:.0f}ms)"
    )
    typer.echo(f"Leaderboard written to {leaderboard}")
    if failures:
        for score in failures:
            typer.echo(f"FAIL {score.case_id}: {score.details}")
        raise typer.Exit(code=1)


@app.command("release-preflight")
def release_preflight(
    output: Optional[Path] = typer.Option(None, help="Optional structured preflight report JSON."),
) -> None:
    """Run local release preflight checks."""
    from ovk.core.release_preflight_report import build_release_preflight_report

    report = build_release_preflight_report()
    if output:
        payload = report.to_dict()
        # WP-17: include ledger-oriented fields for release-ledger construction.
        payload["ledger_fields"] = {
            "schema_version": "ovk.release_ledger.v1",
            "preflight_passed": report.passed,
            "failures": list(report.failures),
            "verified_source_sha": None,
            "note": "verified_source_sha is set only after offline release-ledger verification",
        }
        write_json_file(output, payload)
    for failure in report.failures:
        typer.echo(failure)
    if not report.passed:
        raise typer.Exit(code=1)
    typer.echo("OVK release preflight checks passed")


@app.command("verify-release-ledger")
def verify_release_ledger_cmd(
    ledger: Path = typer.Argument(..., help="Path to .verification/release-ledger.json"),
    require_artifacts: bool = typer.Option(False, help="Require wheel/sdist digests"),
    require_consumers: bool = typer.Option(False, help="Require consumer evidence entries"),
    require_holdout: bool = typer.Option(False, help="Require holdout digests"),
    write_authorized: Optional[Path] = typer.Option(
        None, help="Optional path to write authorized ledger (still published=false, no tag)"
    ),
) -> None:
    """Offline release-ledger verifier. Does not tag or publish."""
    from ovk.core.release_ledger import verify_release_ledger, write_release_ledger

    payload = json.loads(ledger.read_text(encoding="utf-8"))
    ok, failures, authorized = verify_release_ledger(
        payload,
        repo_root=Path.cwd(),
        require_artifacts=require_artifacts,
        require_consumers=require_consumers,
        require_holdout=require_holdout,
    )
    for failure in failures:
        typer.echo(failure)
    if write_authorized is not None:
        write_authorized.parent.mkdir(parents=True, exist_ok=True)
        write_authorized.write_text(json.dumps(authorized, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        if write_authorized.name == "release-ledger.json":
            write_release_ledger(Path.cwd(), authorized)
    if not ok:
        raise typer.Exit(code=1)
    typer.echo(
        "release ledger authorized for "
        f"{authorized['release_state']['verified_source_sha']} "
        "(published=false; no tag created)"
    )

@app.command("release-bundle")
def release_bundle(
    lane: str = typer.Option(..., help="Lane: authorization, infrastructure, self_protection, ci_secrets, deployment."),
    input_json: Path = typer.Option(..., "--input", help="Lane input JSON."),
    output_dir: Path = typer.Option(Path("ovk-release-bundle"), help="Output directory."),
    input_format: str = typer.Option(
        "infra",
        help="Infrastructure input format when lane=infrastructure: infra, terraform, kubernetes, graph.",
    ),
    policy: Optional[Path] = typer.Option(None, help="Infrastructure policy JSON."),
    repo: str = typer.Option("unknown/repo"),
    head_sha: str = typer.Option("unknown"),
    base_sha: Optional[str] = typer.Option(None),
) -> None:
    """Write a complete verifiable release bundle for a lane."""
    evidence = _evaluate_lane(
        lane, input_json, input_format=input_format, policy=policy, repo=repo, head_sha=head_sha, base_sha=base_sha
    )
    bundle = make_bundle([evidence])
    write_release_bundle(bundle, ReleaseBundlePaths(root=output_dir))
    failures = verify_release_bundle(output_dir)
    for failure in failures:
        typer.echo(failure)
    if failures:
        raise typer.Exit(code=1)
    typer.echo(f"Release bundle written to {output_dir}")


def _evaluate_lane(
    lane: str,
    input_json: Path,
    *,
    input_format: str = "infra",
    policy: Path | None = None,
    repo: str = "unknown/repo",
    head_sha: str = "unknown",
    base_sha: str | None = None,
) -> VerificationEvidence:
    data = read_json_file(input_json)
    if lane == "authorization":
        return evaluate_validated_authorization_path(data, repo=repo, head_sha=head_sha, base_sha=base_sha)
    if lane == "infrastructure":
        normalized = normalize_infra_input(data, input_format)
        return evaluate_infra_exposure(
            normalized, repo=repo, head_sha=head_sha, base_sha=base_sha, policy=load_policy(policy)
        )
    if lane == "self_protection":
        return evaluate_self_protection(data, repo=repo, head_sha=head_sha, base_sha=base_sha)
    if lane == "ci_secrets":
        return evaluate_ci_secrets_exposure(data, repo=repo, head_sha=head_sha, base_sha=base_sha)
    if lane == "deployment":
        return evaluate_approval_state_machine(data, repo=repo, head_sha=head_sha, base_sha=base_sha)
    raise typer.BadParameter(f"unsupported lane: {lane}")


@app.command("demo-self-protection")
def demo_self_protection(
    input_json: Path,
    output: Path = typer.Option(Path("ovk-evidence.json"), help="Evidence bundle output path."),
    markdown_output: Optional[Path] = typer.Option(None, help="Optional Markdown output."),
    repo: str = typer.Option("unknown/repo", help="Repository name for evidence subject."),
    head_sha: str = typer.Option("unknown", help="Head commit SHA."),
    enforce: bool = typer.Option(True, help="Use non-zero exits for non-allow recommendations."),
) -> None:
    """Run the first OVK demo and emit an evidence bundle."""
    data = read_json_file(input_json)
    evidence = evaluate_self_protection(data, repo=repo, head_sha=head_sha)
    bundle = make_bundle([evidence])
    output.write_text(json.dumps(bundle.model_dump(mode="json"), indent=2) + "\n", encoding="utf-8")
    if markdown_output:
        markdown_output.write_text(render_bundle_markdown(bundle), encoding="utf-8")
    recommendation = bundle.decision.get("merge_recommendation", "require_human_review")
    decision_state = _bundle_decision_state(bundle)
    typer.echo(f"OVK decision_state: {decision_state} (merge_recommendation={recommendation})")
    if enforce:
        raise typer.Exit(code=exit_code_for_decision_state(decision_state))


@app.command("ci")
def ci(
    metadata: Optional[Path] = typer.Option(None, help="Optional self-protection metadata JSON."),
    changed_files: Optional[Path] = typer.Option(None, help="Changed files as JSON, newline text, or diff."),
    check_metadata: Optional[Path] = typer.Option(None, help="Required-check metadata JSON."),
    github_event: Optional[Path] = typer.Option(None, help="Optional GitHub event payload JSON."),
    backend_strategy: str = typer.Option("deterministic", help="Backend strategy: deterministic, opa, or both."),
    repo: str = typer.Option("unknown/repo", help="Repository name for evidence subject."),
    head_sha: str = typer.Option("unknown", help="Head commit SHA."),
    base_sha: Optional[str] = typer.Option(None, help="Base commit SHA."),
    evidence_output: Path = typer.Option(Path("ovk-evidence.json"), help="Evidence bundle output path."),
    markdown_output: Path = typer.Option(Path("ovk-pr-comment.md"), help="Markdown output path."),
    attestation_output: Path = typer.Option(Path("ovk-attestation.json"), help="Attestation output path."),
    manifest_output: Path = typer.Option(Path("ovk-artifact-manifest.json"), help="Artifact manifest output path."),
    quality_output: Path = typer.Option(Path("ovk-evidence-quality.json"), help="Evidence quality report output path."),
    advisory: bool = typer.Option(False, help="Write outputs and exit 0."),
) -> None:
    """Run the self-protection CI path."""
    normalized = build_metadata_from_inputs(
        metadata_path=metadata,
        changed_files_path=changed_files,
        check_metadata_path=check_metadata,
        github_event_path=github_event,
    )
    result = run_sprint1_self_protection(
        metadata=normalized,
        repo=repo,
        head_sha=head_sha,
        base_sha=base_sha,
        backend_strategy=backend_strategy,
    )
    write_sprint1_outputs(
        result,
        evidence_output=evidence_output,
        markdown_output=markdown_output,
        attestation_output=attestation_output,
        manifest_output=manifest_output,
        quality_output=quality_output,
    )
    typer.echo(f"OVK recommendation: {result.recommendation}")
    if not advisory:
        raise typer.Exit(code=exit_code_for_recommendation(result.recommendation))


@app.command("auth-obligation")
def auth_obligation(
    input_json: Path,
    repo: str = typer.Option("unknown/repo", help="Repository name for evidence subject."),
    head_sha: str = typer.Option("unknown", help="Head commit SHA."),
    base_sha: Optional[str] = typer.Option(None, help="Base commit SHA."),
    evidence_output: Path = typer.Option(Path("ovk-auth-evidence.json"), help="Evidence bundle output path."),
    markdown_output: Path = typer.Option(Path("ovk-auth-comment.md"), help="Markdown output path."),
    attestation_output: Path = typer.Option(Path("ovk-auth-attestation.json"), help="Attestation output path."),
    manifest_output: Path = typer.Option(
        Path("ovk-auth-artifact-manifest.json"), help="Artifact manifest output path."
    ),
    quality_output: Path = typer.Option(
        Path("ovk-auth-evidence-quality.json"), help="Evidence quality report output path."
    ),
    advisory: bool = typer.Option(False, help="Write outputs and exit 0."),
) -> None:
    """Run the validated authorization obligation path."""
    data = read_json_file(input_json)
    evidence = evaluate_validated_authorization_path(data, repo=repo, head_sha=head_sha, base_sha=base_sha)
    _finish_lane(
        make_bundle([evidence]),
        label="authorization",
        advisory=advisory,
        evidence_output=evidence_output,
        markdown_output=markdown_output,
        attestation_output=attestation_output,
        manifest_output=manifest_output,
        quality_output=quality_output,
    )


@app.command("infra-exposure")
def infra_exposure(
    input_json: Path,
    input_format: str = typer.Option("infra", help="Input format: infra, terraform, kubernetes, or graph."),
    policy: Optional[Path] = typer.Option(None, help="Optional infrastructure exposure policy JSON."),
    repo: str = typer.Option("unknown/repo", help="Repository name for evidence subject."),
    head_sha: str = typer.Option("unknown", help="Head commit SHA."),
    base_sha: Optional[str] = typer.Option(None, help="Base commit SHA."),
    evidence_output: Path = typer.Option(Path("ovk-infra-evidence.json"), help="Evidence bundle output path."),
    markdown_output: Path = typer.Option(Path("ovk-infra-comment.md"), help="Markdown output path."),
    attestation_output: Path = typer.Option(Path("ovk-infra-attestation.json"), help="Attestation output path."),
    manifest_output: Path = typer.Option(
        Path("ovk-infra-artifact-manifest.json"), help="Artifact manifest output path."
    ),
    quality_output: Path = typer.Option(
        Path("ovk-infra-evidence-quality.json"), help="Evidence quality report output path."
    ),
    advisory: bool = typer.Option(False, help="Write outputs and exit 0."),
) -> None:
    """Run the infrastructure exposure path."""
    data = normalize_infra_input(read_json_file(input_json), input_format)
    evidence = evaluate_infra_exposure(
        data,
        repo=repo,
        head_sha=head_sha,
        base_sha=base_sha,
        policy=load_policy(policy),
    )
    _finish_lane(
        make_bundle([evidence]),
        label="infrastructure",
        advisory=advisory,
        evidence_output=evidence_output,
        markdown_output=markdown_output,
        attestation_output=attestation_output,
        manifest_output=manifest_output,
        quality_output=quality_output,
    )


@app.command("ci-secrets")
def ci_secrets(
    input_json: Path,
    repo: str = typer.Option("unknown/repo", help="Repository name for evidence subject."),
    head_sha: str = typer.Option("unknown", help="Head commit SHA."),
    base_sha: Optional[str] = typer.Option(None, help="Base commit SHA."),
    evidence_output: Path = typer.Option(Path("ovk-ci-secrets-evidence.json"), help="Evidence bundle output path."),
    markdown_output: Path = typer.Option(Path("ovk-ci-secrets-comment.md"), help="Markdown output path."),
    attestation_output: Path = typer.Option(Path("ovk-ci-secrets-attestation.json"), help="Attestation output path."),
    manifest_output: Path = typer.Option(
        Path("ovk-ci-secrets-artifact-manifest.json"), help="Artifact manifest output path."
    ),
    quality_output: Path = typer.Option(
        Path("ovk-ci-secrets-evidence-quality.json"), help="Evidence quality report output path."
    ),
    advisory: bool = typer.Option(False, help="Write outputs and exit 0."),
) -> None:
    """Run the CI secrets exposure path."""
    evidence = evaluate_ci_secrets_exposure(read_json_file(input_json), repo=repo, head_sha=head_sha, base_sha=base_sha)
    _finish_lane(
        make_bundle([evidence]),
        label="ci_secrets",
        advisory=advisory,
        evidence_output=evidence_output,
        markdown_output=markdown_output,
        attestation_output=attestation_output,
        manifest_output=manifest_output,
        quality_output=quality_output,
    )


@app.command("deployment-state")
def deployment_state(
    input_json: Path,
    repo: str = typer.Option("unknown/repo", help="Repository name for evidence subject."),
    head_sha: str = typer.Option("unknown", help="Head commit SHA."),
    base_sha: Optional[str] = typer.Option(None, help="Base commit SHA."),
    evidence_output: Path = typer.Option(Path("ovk-deployment-evidence.json"), help="Evidence bundle output path."),
    markdown_output: Path = typer.Option(Path("ovk-deployment-comment.md"), help="Markdown output path."),
    attestation_output: Path = typer.Option(Path("ovk-deployment-attestation.json"), help="Attestation output path."),
    manifest_output: Path = typer.Option(
        Path("ovk-deployment-artifact-manifest.json"), help="Artifact manifest output path."
    ),
    quality_output: Path = typer.Option(
        Path("ovk-deployment-evidence-quality.json"), help="Evidence quality report output path."
    ),
    advisory: bool = typer.Option(False, help="Write outputs and exit 0."),
) -> None:
    """Run the deployment approval state machine path."""
    evidence = evaluate_approval_state_machine(
        read_json_file(input_json), repo=repo, head_sha=head_sha, base_sha=base_sha
    )
    _finish_lane(
        make_bundle([evidence]),
        label="deployment",
        advisory=advisory,
        evidence_output=evidence_output,
        markdown_output=markdown_output,
        attestation_output=attestation_output,
        manifest_output=manifest_output,
        quality_output=quality_output,
    )


@app.command("verify")
def verify(
    manifest: Path = typer.Option(..., help="Multi-lane verification manifest JSON."),
    output_dir: Path = typer.Option(Path("ovk-verify-bundle"), help="Release bundle output directory."),
    repo: Optional[str] = typer.Option(None, help="Repository override."),
    head_sha: Optional[str] = typer.Option(None, help="Head SHA override."),
    base_sha: Optional[str] = typer.Option(None, help="Base SHA override."),
    advisory: bool = typer.Option(False, help="Write outputs and exit 0."),
) -> None:
    """Run a multi-lane verification manifest and emit a signed release bundle."""
    manifest_data = load_verification_manifest(manifest)
    manifest_root = manifest.parent
    bundle = run_verification_manifest(
        manifest_data,
        repo=repo or str(manifest_data.get("repo", "unknown/repo")),
        head_sha=head_sha or str(manifest_data.get("head_sha", "unknown")),
        base_sha=base_sha or manifest_data.get("base_sha"),
        root=manifest_root,
    )
    write_release_bundle(
        bundle,
        ReleaseBundlePaths(
            root=output_dir,
            materials=manifest_material_paths(manifest_data, manifest_root),
        ),
    )
    failures = verify_release_bundle(output_dir)
    failures.extend(validate_output_directory(output_dir))
    for failure in failures:
        typer.echo(failure)
    if failures:
        raise typer.Exit(code=1)
    recommendation = str(bundle.decision.get("merge_recommendation", "require_human_review"))
    decision_state = _bundle_decision_state(bundle)
    typer.echo(f"OVK multi-lane decision_state: {decision_state} (merge_recommendation={recommendation})")
    typer.echo(f"Release bundle written to {output_dir}")
    if not advisory:
        raise typer.Exit(code=exit_code_for_decision_state(decision_state))


@app.command("extract-workflow")
def extract_workflow(
    workflow: Path,
    output: Optional[Path] = typer.Option(None, help="Optional CI secrets lane input JSON output."),
    trust_context: str = typer.Option("untrusted_fork_pr"),
) -> None:
    """Extract a CI secrets lane input from GitHub Actions workflow YAML."""
    payload = workflow_path_to_ci_secrets_input(workflow, trust_context=trust_context)
    if output:
        write_json_file(output, payload)
    else:
        typer.echo(json.dumps(payload, indent=2))


def _changed_files_payload(changed_files: Optional[Path]) -> dict:
    """Build infer/plan payload from a changed-files fixture or unified diff."""
    if changed_files is None:
        return plan_required_inputs([])
    text = changed_files.read_text(encoding="utf-8")
    if is_unified_diff(text):
        return plan_required_inputs_from_diff(text)
    return plan_required_inputs(load_changed_files(changed_files))


def _verification_plan(changed_files: Optional[Path]) -> dict:
    """Build a full verification plan from changed-files input."""
    if changed_files is None:
        return plan_from_changed_files([])
    text = changed_files.read_text(encoding="utf-8")
    if is_unified_diff(text):
        return plan_from_diff_text(text)
    return plan_from_changed_files(load_changed_files(changed_files))


@app.command("infer")
def infer(
    changed_files: Optional[Path] = typer.Option(None, help="Changed files as JSON, newline text, or diff."),
) -> None:
    """Infer candidate verification intents from changed files."""
    typer.echo(json.dumps(_changed_files_payload(changed_files), indent=2))


@app.command("plan")
def plan(
    changed_files: Optional[Path] = typer.Option(None, help="Changed files as JSON, newline text, or diff."),
) -> None:
    """Create a verification plan from changed files."""
    typer.echo(json.dumps(_verification_plan(changed_files), indent=2))


@app.command("check")
def check(
    diff: Optional[Path] = typer.Option(None, "--diff", help="Unified diff or changed-files input."),
    changed_files: Optional[Path] = typer.Option(None, help="Alias for --diff."),
    github_event: Optional[Path] = typer.Option(None, help="GitHub event payload JSON."),
    check_metadata: Optional[Path] = typer.Option(None, help="Required-check metadata JSON."),
    metadata: Optional[Path] = typer.Option(None, help="Self-protection metadata JSON."),
    repo: str = typer.Option("unknown/repo"),
    head_sha: str = typer.Option("unknown"),
    base_sha: Optional[str] = typer.Option(None),
    output_dir: Path = typer.Option(Path("."), help="Directory for standard run outputs."),
    advisory: bool = typer.Option(False, help="Write outputs and exit 0."),
    strict: bool = typer.Option(False, help="Enforce non-zero exit codes (overrides advisory)."),
    no_cache: bool = typer.Option(False, help="Disable lane result cache."),
    format: str = typer.Option("md", help="Output format: md, json, or github."),
    source_binding: Optional[Path] = typer.Option(
        None, "--source-binding",
        help="Local PR merge-preview source receipt; checked against Git/event/diff before choosing evidence subject.",
    ),
) -> None:
    """Infer, compile, and verify affected lanes for a PR diff."""
    enforce_exit = strict or not advisory
    # Reserve and invalidate the portable result *before* source collection or
    # checker execution. Any subsequent exception must not leave a stale PASS.
    if output_dir.is_symlink():
        raise typer.BadParameter("refusing symlinked check output directory")
    output_dir.mkdir(parents=True, exist_ok=True)
    assurance_path = output_dir / "ovk-assurance-review.json"
    if assurance_path.is_symlink() or (
        assurance_path.exists() and not assurance_path.is_file()
    ):
        raise typer.BadParameter("refusing unsafe portable assurance output")
    assurance_path.unlink(missing_ok=True)
    input_path = diff or changed_files
    if source_binding is None:
        files, diff_text = load_diff_or_changed_files(input_path)
    else:
        if input_path is None or github_event is None:
            raise typer.BadParameter("source binding requires an input file and GitHub PR event")
        # A valid Git merge preview can have an empty diff. The byte-level
        # receipt check still applies; lack of changed lines must not be
        # mislabeled as a validated source-to-model PASS.
        from ovk.core.source_binding_identity import (
            SourceSubjectMismatch,
            require_bound_merge_preview_subject,
        )

        from ovk.core.diff_parser import extract_changed_paths, is_unified_diff

        try:
            observed = require_bound_merge_preview_subject(
                receipt_path=source_binding,
                diff_path=input_path,
                event_path=github_event,
                repo=repo,
                head_sha=head_sha,
                base_sha=base_sha,
            )
            # Compile the exact validated byte snapshot; do not reopen the diff.
            decoded = observed.decode("utf-8")
            if decoded and not is_unified_diff(decoded):
                raise SourceSubjectMismatch("validated input is not a supported unified diff")
            files = extract_changed_paths(decoded)
            diff_text = decoded if decoded else None
        except (SourceSubjectMismatch, OSError, ValueError) as exc:
            raise typer.BadParameter(f"refusing unbound evidence subject: {exc}") from exc
    meta = read_json_file(metadata) if metadata else None
    result = run_check(
        changed_files=files,
        diff_text=diff_text,
        metadata=meta,
        check_metadata_path=check_metadata,
        github_event_path=github_event,
        repo=repo,
        head_sha=head_sha,
        base_sha=base_sha,
        preserve_explicit_subject=source_binding is not None,
        use_cache=not no_cache,
    )
    # The durable guarantee diagnostic stays separate from lane authorization.
    paths = StandardOutputPaths(
        evidence=output_dir / "ovk-evidence.json",
        markdown=output_dir / "ovk-pr-comment.md",
        attestation=output_dir / "ovk-attestation.json",
        manifest=output_dir / "ovk-artifact-manifest.json",
        quality_report=output_dir / "ovk-evidence-quality.json",
    )
    write_standard_run_outputs(result.bundle, paths, markdown_override=result.markdown)
    raw_evidence = paths.evidence.read_bytes()
    receipt = read_json_file(source_binding) if source_binding is not None else None
    assurance = build_portable_assurance_review(
        plan=result.plan,
        evidence=result.bundle.model_dump(mode="json"),
        evidence_bytes=raw_evidence,
        source_receipt=receipt,
    )
    validate_portable_assurance_review(
        assurance,
        evidence=result.bundle.model_dump(mode="json"),
        evidence_bytes=raw_evidence,
    )
    write_json_file(assurance_path, assurance)
    record_run(result.bundle.model_dump(mode="json"))
    recommendation = str(result.bundle.decision.get("merge_recommendation", "require_human_review"))
    decision_state = _bundle_decision_state(result.bundle)
    typer.echo(
        f"OVK check decision_state: {decision_state} "
        f"(merge_recommendation={recommendation}, {result.elapsed_ms:.0f}ms)"
    )
    if format == "json":
        typer.echo(json.dumps(result.bundle.model_dump(mode="json"), indent=2))
    elif format != "md":
        typer.echo(result.markdown)
    else:
        typer.echo(result.markdown)
    if enforce_exit:
        raise typer.Exit(code=exit_code_for_decision_state(decision_state))


@app.command("verify-assurance-review")
def verify_assurance_review_cmd(
    report: Path = typer.Argument(..., help="Portable source-derived assurance report JSON."),
    evidence: Path = typer.Option(..., help="Exact locally retained ovk-evidence.json file."),
    replay_source: bool = typer.Option(
        False, "--replay-source",
        help="Freshly re-evaluate the exact checked-out Git source under the same bounded model.",
    ),
    expected_repo: Optional[str] = typer.Option(
        None, "--expected-repo", help="Repository owner/name independently supplied by reviewer.",
    ),
    expected_base: Optional[str] = typer.Option(
        None, "--expected-base", help="40-hex trusted target base Git commit.",
    ),
    expected_head: Optional[str] = typer.Option(
        None, "--expected-head", help="40-hex trusted target HEAD Git commit.",
    ),
) -> None:
    """Validate local integrity; optionally replay the source-derived model."""
    from ovk.core.portable_assurance import (
        PortableAssuranceError,
        validate_portable_assurance_review,
    )

    try:
        if report.is_symlink() or evidence.is_symlink():
            raise PortableAssuranceError("refusing symlinked review or evidence input")
        raw_evidence = evidence.read_bytes()
        payload = read_json_file(report)
        evidence_payload = json.loads(raw_evidence)
        if not isinstance(payload, dict) or not isinstance(evidence_payload, dict):
            raise PortableAssuranceError("review and evidence must be JSON objects")
        validate_portable_assurance_review(
            payload,
            evidence=evidence_payload,
            evidence_bytes=raw_evidence,
        )
        replay_result = None
        if replay_source:
            from ovk.core.source_replay import replay_portable_assurance

            if not all((expected_repo, expected_base, expected_head)):
                raise PortableAssuranceError(
                    "source replay requires --expected-repo, --expected-base and --expected-head"
                )
            replay_result = replay_portable_assurance(
                payload,
                expected_repo=expected_repo,
                expected_base=expected_base,
                expected_head=expected_head,
            )
    except (OSError, ValueError, TypeError) as error:
        typer.echo(
            f"OVK portable assurance local integrity failure: {error}",
            err=True,
        )
        raise typer.Exit(code=2) from error

    count = len(payload["guarantees"])
    typer.echo(
        f"OVK portable assurance local integrity OK; "
        f"{count} governed model states; "
        "source-model correspondence and signing authority NOT independently checked; "
        "production reliance NOT authorized"
    )
    if replay_result is not None:
        typer.echo(json.dumps(replay_result, indent=2, sort_keys=True))
        typer.echo(
            "Fresh source-derived model replay agrees with this diagnostic; "
            "not a verification of original certificate transport, signer "
            "authority, GitHub event authenticity, or unrestricted source behavior."
        )


def _review_hmac_key_file(path: Path) -> bytes:
    """Load a reviewer-controlled shared secret outside the source repository."""
    if path.is_symlink() or not path.is_file():
        raise ValueError("HMAC key must be a non-symlink regular file")
    if path.resolve().is_relative_to(Path.cwd().resolve()):
        raise ValueError("refusing HMAC key stored under the checked-out source repository")
    size = path.stat().st_size
    if not 32 <= size <= 4096:
        raise ValueError("HMAC key file must contain 32–4096 bytes")
    return path.read_bytes()


@app.command("export-assurance-evidence")
def export_assurance_evidence_cmd(
    repo: str = typer.Option(..., help="Repository owner/name."),
    base_sha: str = typer.Option(..., help="Independently selected 40-hex base commit."),
    head_sha: str = typer.Option(..., help="Exact checked-out 40-hex target commit."),
    signer_key_file: Path = typer.Option(..., help="Private HMAC key file outside this Git checkout."),
    output: Path = typer.Option(
        ..., help="Private evidence output outside this checked-out Git repository.",
    ),
) -> None:
    """Export fresh-only source IR and HMAC-sealed effect records, for scoped review."""
    from ovk.core.bounded_evidence_packet import (
        EvidencePacketError,
        create_bounded_evidence_packet,
    )

    try:
        if output.is_symlink() or (output.exists() and not output.is_file()):
            raise EvidencePacketError("refusing unsafe evidence packet output")
        if output.resolve().is_relative_to(Path.cwd().resolve()):
            raise EvidencePacketError("private effect evidence must be exported outside source repository")
        output.unlink(missing_ok=True)
        key = _review_hmac_key_file(signer_key_file)
        packet = create_bounded_evidence_packet(
            repository=repo,
            base_sha=base_sha,
            head_sha=head_sha,
            signer_key=key,
        )
        write_json_file(output, packet)
    except (OSError, ValueError, TypeError) as error:
        typer.echo(f"OVK fresh evidence packet refused: {error}", err=True)
        raise typer.Exit(code=2) from error
    typer.echo(
        "OVK fresh signed-effect packet exported for bounded model review; "
        "HMAC is a shared-secret credential and does not provide public verification; "
        "production reliance NOT authorized"
    )


@app.command("verify-assurance-evidence")
def verify_assurance_evidence_cmd(
    packet: Path = typer.Argument(..., help="Opt-in bounded effect-evidence packet."),
    trusted_key_file: Path = typer.Option(..., help="Independently provisioned shared HMAC verifier key."),
    expected_repo: str = typer.Option(..., help="Independent expected repository owner/name."),
    expected_base: str = typer.Option(..., help="Independent expected Git base SHA40."),
    expected_head: str = typer.Option(..., help="Independent expected Git head SHA40."),
) -> None:
    """Check original HMAC evidence and redo fresh source-model verification."""
    from ovk.core.bounded_evidence_packet import (
        EvidencePacketError,
        verify_bounded_evidence_packet,
    )

    try:
        if packet.is_symlink() or not packet.is_file():
            raise EvidencePacketError("refusing missing or symlinked evidence packet")
        if packet.stat().st_size > 8_000_000:
            raise EvidencePacketError("bounded evidence packet exceeds the size limit")
        trusted_key = _review_hmac_key_file(trusted_key_file)
        payload = read_json_file(packet)
        if not isinstance(payload, dict):
            raise EvidencePacketError("packet must be a JSON object")
        verdict = verify_bounded_evidence_packet(
            payload,
            expected_repo=expected_repo,
            expected_base=expected_base,
            expected_head=expected_head,
            trusted_hmac_key=trusted_key,
        )
    except (OSError, ValueError, TypeError) as error:
        typer.echo(f"OVK bounded evidence verification refused: {error}", err=True)
        raise typer.Exit(code=2) from error
    typer.echo(json.dumps(verdict, indent=2, sort_keys=True))
    typer.echo(
        "Original Protected Effect HMAC records and fresh bounded source-IR model "
        "checked under reviewer-supplied shared secret. Source-to-model soundness, "
        "signer authority and production reliance NOT independently established."
    )


@app.command("doctor")
def doctor_cmd(
    verification_dir: Path = typer.Option(Path(".verification"), help="Verification directory to inspect."),
    output: Optional[Path] = typer.Option(None, help="Optional JSON report output."),
) -> None:
    """Validate local OVK environment and repository layout."""
    report = run_doctor(verification_dir=verification_dir)
    if output:
        write_json_file(output, report)
    else:
        typer.echo(json.dumps(report, indent=2))
    if not report["passed"]:
        raise typer.Exit(code=1)


@app.command("run")
def run_cmd(
    changed_files: Optional[Path] = typer.Option(None, help="Changed files as JSON, newline text, or diff."),
    plan_json: Optional[Path] = typer.Option(None, "--plan", help="Optional plan JSON from `ovk plan`."),
    github_event: Optional[Path] = typer.Option(None, help="GitHub event payload JSON."),
    check_metadata: Optional[Path] = typer.Option(None, help="Required-check metadata JSON."),
    repo: str = typer.Option("unknown/repo"),
    head_sha: str = typer.Option("unknown"),
    base_sha: Optional[str] = typer.Option(None),
    output_dir: Path = typer.Option(Path("."), help="Directory for standard run outputs."),
    advisory: bool = typer.Option(False, help="Write outputs and exit 0."),
) -> None:
    """Execute a verification plan with routing metadata."""
    files, diff_text = load_diff_or_changed_files(changed_files)
    context = build_repository_context(
        changed_files=files,
        github_event_path=github_event,
        check_metadata_path=check_metadata,
        repo=repo,
        head_sha=head_sha,
        base_sha=base_sha,
    )
    if plan_json is not None:
        from ovk.core.run import run_from_plan_dict

        plan = read_json_file(plan_json)
        result = run_from_plan_dict(plan, context=context, diff_text=diff_text)
    else:
        result = run_from_changed_files(files, diff_text=diff_text, context=context)
    output_dir.mkdir(parents=True, exist_ok=True)
    paths = StandardOutputPaths(
        evidence=output_dir / "ovk-evidence.json",
        markdown=output_dir / "ovk-pr-comment.md",
        attestation=output_dir / "ovk-attestation.json",
        manifest=output_dir / "ovk-artifact-manifest.json",
        quality_report=output_dir / "ovk-evidence-quality.json",
    )
    write_standard_run_outputs(result.bundle, paths)
    record_run(result.bundle.model_dump(mode="json"))
    recommendation = str(result.bundle.decision.get("merge_recommendation", "require_human_review"))
    decision_state = _bundle_decision_state(result.bundle)
    typer.echo(
        f"OVK run decision_state: {decision_state} "
        f"(merge_recommendation={recommendation}, {result.elapsed_ms:.0f}ms)"
    )
    typer.echo(f"OVK run lanes: {sorted({item['lane'] for item in result.obligations})}")
    if not advisory:
        raise typer.Exit(code=exit_code_for_decision_state(decision_state))


@app.command("generate-test")
def generate_test(
    evidence_bundle: Path = typer.Option(..., "--evidence", help="Evidence bundle JSON."),
    output_dir: Path = typer.Option(
        Path(".verification/generated_tests"), help="Regression artifact output directory."
    ),
) -> None:
    """Generate regression artifacts from bundle counterexamples."""
    bundle = EvidenceBundle.model_validate(read_json_file(evidence_bundle))
    written = write_generated_tests(bundle, output_dir)
    for path in written:
        typer.echo(str(path))


@app.command("repair-suggest")
def repair_suggest(
    evidence_bundle: Path = typer.Option(..., "--evidence", help="Evidence bundle JSON."),
) -> None:
    """Emit machine-readable repair hints from bundle counterexamples."""
    bundle = EvidenceBundle.model_validate(read_json_file(evidence_bundle))
    counterexamples = [counterexample for evidence in bundle.evidence for counterexample in evidence.counterexamples]
    if not counterexamples:
        typer.echo(json.dumps({"repair_hints": [], "blocked": bundle.decision.get("merge_recommendation") == "block"}))
        return
    hints = [repair_hint_for_counterexample(item) for item in counterexamples]
    typer.echo(
        json.dumps(
            {
                "blocked": bundle.decision.get("merge_recommendation") == "block",
                "repair_hints": hints,
            },
            indent=2,
        )
    )


@template_app.command("list")
def template_list() -> None:
    """List available verification intent templates."""
    typer.echo(json.dumps(list_templates(), indent=2))


@template_app.command("show")
def template_show(path: Path) -> None:
    """Show one verification intent template."""
    typer.echo(json.dumps(show_template(path), indent=2))


@template_app.command("apply")
def template_apply(
    path: Path,
    destination: Path = typer.Option(Path(".verification/intents/applied.intent.json")),
) -> None:
    """Copy a template into `.verification/intents/`."""
    applied = apply_template(path, destination)
    typer.echo(f"Applied template to {applied}")


if __name__ == "__main__":
    app()
