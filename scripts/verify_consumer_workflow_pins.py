"""Verify direct OVK Action pins in committed consumer workflows.

This is static pin evidence, not proof that the workflows execute, are safe,
or have independent maintainers. Consumer files are data; never import or
execute consumer-provided code.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
from collections.abc import Mapping
from pathlib import Path

import yaml
from yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode

ACTION = "fraware/open-verification-kernel"
SHA = re.compile(r"[0-9a-f]{40}")
WORKFLOW = re.compile(r"\.github/workflows/[^/]+\.ya?ml")
MAX_WORKFLOW_BYTES = 1024 * 1024


def _mapping(node: Node | None, context: str) -> dict[str, Node]:
    if not isinstance(node, MappingNode):
        raise ValueError(f"{context}: expected YAML mapping")
    result: dict[str, Node] = {}
    for key, value in node.value:
        if not isinstance(key, ScalarNode) or key.value == "<<" or key.value in result:
            raise ValueError(f"{context}: ambiguous or duplicate mapping key")
        result[key.value] = value
    return result


def _uses(node: Node, context: str) -> str:
    if not isinstance(node, ScalarNode) or node.tag != "tag:yaml.org,2002:str":
        raise ValueError(f"{context}: uses must be a literal string")
    value = node.value
    if not value or value != value.strip() or "${{" in value or any(ch.isspace() for ch in value):
        raise ValueError(f"{context}: invalid or dynamic uses")
    if value.startswith("./"):
        raise ValueError(f"{context}: local action/workflow reference prohibited by consumer pin contract")
    return value


def validate_workflow_pins(workflows: Mapping[str, bytes], candidate: str) -> list[dict[str, str]]:
    """Require a direct, parsed step pin and reject every inconsistent OVK reference."""
    if SHA.fullmatch(candidate) is None:
        raise ValueError("candidate must be a lowercase 40-hex commit SHA")
    if not workflows:
        raise ValueError("no consumer workflow files")
    matches = 0

    def inspect(node: Node, context: str, *, step: bool) -> None:
        nonlocal matches
        ref = _uses(node, context)
        location, separator, revision = ref.partition("@")
        parts = location.casefold().split("/")
        if len(parts) < 2 or parts[1] != "open-verification-kernel":
            return
        if not step or location.casefold() != ACTION or not separator or revision != candidate:
            raise ValueError(f"{context}: OVK reference must be the exact root Action and candidate SHA")
        matches += 1

    digests = []
    for path, raw in sorted(workflows.items()):
        if WORKFLOW.fullmatch(path) is None or len(raw) > MAX_WORKFLOW_BYTES:
            raise ValueError(f"invalid or oversized workflow path: {path!r}")
        try:
            root = _mapping(yaml.compose(raw.decode("utf-8"), Loader=yaml.SafeLoader), path)
            jobs = _mapping(root.get("jobs"), f"{path}:jobs")
            for job_id, job_node in jobs.items():
                context = f"{path}:jobs.{job_id}"
                job = _mapping(job_node, context)
                if "uses" in job:
                    inspect(job["uses"], context, step=False)
                if "steps" not in job:
                    continue
                steps = job["steps"]
                if not isinstance(steps, SequenceNode):
                    raise ValueError(f"{context}: steps must be a sequence")
                for i, step_node in enumerate(steps.value):
                    step_context = f"{context}.steps[{i}]"
                    item = _mapping(step_node, step_context)
                    if "uses" in item:
                        if "run" in item:
                            raise ValueError(f"{step_context}: both run and uses")
                        inspect(item["uses"], step_context, step=True)
        except (UnicodeError, yaml.YAMLError, RecursionError) as exc:
            raise ValueError(f"{path}: invalid workflow YAML") from exc
        digests.append({"path": path, "sha256": hashlib.sha256(raw).hexdigest()})
    if matches == 0:
        raise ValueError("no parsed consumer step uses the exact OVK Action pin")
    return digests


def _git(root: Path, *args: str) -> bytes:
    result = subprocess.run(
        ["git", "--no-replace-objects", "-C", str(root), *args],
        capture_output=True, check=True, timeout=30,
    )
    return result.stdout


def committed_workflows(root: Path, sha: str) -> dict[str, bytes]:
    """Read ordinary workflow blobs from one exact commit, not the worktree."""
    if SHA.fullmatch(sha) is None:
        raise ValueError("invalid consumer commit SHA")
    if _git(root, "rev-parse", "--verify", f"{sha}^{{commit}}").decode().strip() != sha:
        raise ValueError("consumer commit identity mismatch")
    entries = _git(root, "ls-tree", "-r", "-z", "--full-tree", sha, "--", ".github/workflows")
    workflows: dict[str, bytes] = {}
    for entry in entries.split(b"\0"):
        if not entry:
            continue
        header, name = entry.split(b"\t", 1)
        path = name.decode("utf-8")
        if WORKFLOW.fullmatch(path) is None:
            continue
        mode, kind, oid = header.decode("ascii").split()
        if mode not in {"100644", "100755"} or kind != "blob":
            raise ValueError(f"workflow is not an ordinary committed file: {path}")
        if int(_git(root, "cat-file", "-s", oid)) > MAX_WORKFLOW_BYTES:
            raise ValueError(f"oversized workflow: {path}")
        workflows[path] = _git(root, "cat-file", "blob", oid)
    return workflows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--consumer-dir", type=Path, required=True)
    parser.add_argument("--consumer-repo", required=True)
    parser.add_argument("--consumer-ref", required=True)
    parser.add_argument("--candidate-sha", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    consumer_source_sha = _git(args.consumer_dir, "rev-parse", "HEAD").decode("ascii").strip()
    workflow_digests = validate_workflow_pins(
        committed_workflows(args.consumer_dir, consumer_source_sha), args.candidate_sha,
    )
    payload = {
        "schema_version": "ovk.consumer_pin_evidence.v1",
        "consumer_repository": args.consumer_repo,
        "consumer_ref": args.consumer_ref,
        "consumer_source_sha": consumer_source_sha,
        "ovk_candidate_sha": args.candidate_sha,
        "pin": f"{ACTION}@{args.candidate_sha}",
        "workflow_digests": workflow_digests,
        "note": "Static committed-workflow pin evidence only; not independent adoption or execution.",
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)
        handle.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
