"""GitHub Git-object readback tests for the release authorization boundary."""
from __future__ import annotations

import base64

import pytest

from ovk.core.release_ledger import REQUIRED_CONSUMER_REPOSITORIES
from scripts.verify_release_ledger_github import _read_consumer_workflows_at_commit

REPO = REQUIRED_CONSUMER_REPOSITORIES[0]
COMMIT = "a" * 40
ROOT = "b" * 40
GITHUB = "c" * 40
WORKFLOWS = "d" * 40
RAW = b"jobs:\n  check:\n    steps:\n      - run: echo ok\n"
# Independently computed with git hash-object --stdin for RAW.
BLOB = "8f4aebc7309d1dde930e22164df3fbe80f35f588"


def _fixture(monkeypatch):
    def tree(oid, entries):
        return {"sha": oid, "truncated": False, "tree": entries}

    def directory(name, oid):
        return {"path": name, "sha": oid, "mode": "040000", "type": "tree"}

    responses = {
        f"git/commits/{COMMIT}": {"sha": COMMIT, "tree": {"sha": ROOT}},
        f"git/trees/{ROOT}": tree(ROOT, [directory(".github", GITHUB)]),
        f"git/trees/{GITHUB}": tree(GITHUB, [directory("workflows", WORKFLOWS)]),
        f"git/trees/{WORKFLOWS}": tree(WORKFLOWS, [
            {"path": "ci.yml", "sha": BLOB, "mode": "100644", "type": "blob", "size": len(RAW)}
        ]),
        f"git/blobs/{BLOB}": {
            "sha": BLOB, "size": len(RAW), "encoding": "base64",
            "content": base64.b64encode(RAW).decode(),
        },
    }

    def get(endpoint):
        prefix = f"repos/{REPO}/"
        assert endpoint.startswith(prefix)
        return responses[endpoint.removeprefix(prefix)]

    monkeypatch.setattr("scripts.verify_release_ledger_github._gh_json", get)
    return responses


def test_readback_exact_git_blob(monkeypatch) -> None:
    _fixture(monkeypatch)
    assert _read_consumer_workflows_at_commit(REPO, COMMIT) == {".github/workflows/ci.yml": RAW}


@pytest.mark.parametrize("mutation", ["wrong_commit", "truncated_tree", "symlink", "wrong_blob", "duplicate_path"])
def test_readback_rejects_inconsistent_objects(monkeypatch, mutation) -> None:
    responses = _fixture(monkeypatch)
    if mutation == "wrong_commit":
        responses[f"git/commits/{COMMIT}"]["sha"] = "e" * 40
    elif mutation == "truncated_tree":
        responses[f"git/trees/{WORKFLOWS}"]["truncated"] = True
    elif mutation == "symlink":
        responses[f"git/trees/{WORKFLOWS}"]["tree"][0]["mode"] = "120000"
    elif mutation == "wrong_blob":
        responses[f"git/blobs/{BLOB}"]["content"] = base64.b64encode(b"x" * len(RAW)).decode()
    else:
        entries = responses[f"git/trees/{WORKFLOWS}"]["tree"]
        entries.append(dict(entries[0]))
    with pytest.raises(RuntimeError):
        _read_consumer_workflows_at_commit(REPO, COMMIT)


def test_readback_rejects_unexpected_repo(monkeypatch) -> None:
    _fixture(monkeypatch)
    with pytest.raises(RuntimeError):
        _read_consumer_workflows_at_commit("other/repo", COMMIT)
