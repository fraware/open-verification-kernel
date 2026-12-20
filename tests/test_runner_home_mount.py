"""Mount ordering for hosted checkouts below the runner's home."""

from pathlib import Path

from ovk.core.sandbox_worker import build_bwrap_argv


def test_home_mask_preserves_only_nested_checkout(tmp_path, monkeypatch):
    home = tmp_path.resolve() / "runner"
    checkout = home / "work" / "repo"
    git = checkout / ".git"
    git.mkdir(parents=True)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    argv = build_bwrap_argv(
        ["true"], cwd=checkout, scratch=tmp_path / "scratch",
        allow_network=False, allow_repository_write=False,
    )
    mask = argv.index(str(home))
    mount = argv.index(str(checkout))
    assert argv[mask - 1] == "--tmpfs"
    assert argv[mount - 1:mount + 2] == ["--ro-bind", str(checkout), str(checkout)]
    assert mask < mount < argv.index(str(git))
    assert argv[argv.index(str(git)) - 1] == "--tmpfs"
    assert "--unshare-net" in argv
    assert "--bind" not in argv
