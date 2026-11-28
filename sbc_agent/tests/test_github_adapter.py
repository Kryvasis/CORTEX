"""Commit-pinned GitHub adapter: no hooks, no submodules, no credential leakage."""

from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path

import pytest

from sbc_agent import config
from sbc_agent.consent import create_consent
from sbc_agent.errors import SbcAgentError, SourceAdapterError
from sbc_agent.github_adapter import scan_github_repo
from sbc_agent.keys import generate_private_key
from sbc_agent.scanner import ScanSession

_REPO_URL = "https://github.com/acme/net-configs"
_SECRET = "ghp_SbcOnlySecret-2026"
_CONFIG_TEXT = (
    "hostname edge-router\nenable secret strong-value\n"
    f"username admin password 0 {_SECRET}\n"
)


def _git_env(tmp_path: Path) -> dict[str, str]:
    home = tmp_path / "git-home"
    home.mkdir(exist_ok=True)
    return {
        "PATH": os.getenv("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_AUTHOR_NAME": "SBC Test",
        "GIT_AUTHOR_EMAIL": "sbc@example.invalid",
        "GIT_COMMITTER_NAME": "SBC Test",
        "GIT_COMMITTER_EMAIL": "sbc@example.invalid",
        "GIT_AUTHOR_DATE": "2026-11-28T10:00:00Z",
        "GIT_COMMITTER_DATE": "2026-11-28T10:00:00Z",
        "LC_ALL": "C",
        "TZ": "UTC",
    }


def _git(args: list[str], cwd: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args], cwd=str(cwd), env=env, check=True,
        capture_output=True, text=True,
    )


def _local_repo(tmp_path: Path, *, subdir: str = "configs", symlink_escape: bool = False) -> tuple[Path, str, dict[str, str]]:
    repo = tmp_path / "fixture"
    repo.mkdir()
    env = _git_env(tmp_path)
    _git(["init", "-q", "-b", "main"], repo, env)

    target_dir = repo / subdir
    target_dir.mkdir(parents=True, exist_ok=True)
    (target_dir / "router.cfg").write_text(_CONFIG_TEXT, encoding="utf-8")
    (target_dir / "page.cfg").write_text("<!doctype html><html>x</html>", encoding="utf-8")
    (repo / "README.md").write_text("not a config", encoding="utf-8")
    (repo / ".gitmodules").write_text("[submodule \"remote\"]\n\tpath = vendored\n", encoding="utf-8")

    if symlink_escape:
        outside = tmp_path / "outside"
        outside.mkdir(exist_ok=True)
        (outside / "escape.cfg").write_text("hostname outside\n", encoding="utf-8")
        (target_dir / "escape").symlink_to(outside, target_is_directory=True)

    _git(["add", "."], repo, env)
    _git(["commit", "-q", "-m", "fixture"], repo, env)
    head = _git(["rev-parse", "HEAD"], repo, env).stdout.strip()
    return repo, head, env


def _consent(tmp_path: Path, commit: str, *, subdir: str | None = "configs", **kwargs) -> dict:
    key = tmp_path / "device.key"
    if not key.exists():
        generate_private_key(key)
    return create_consent(
        source_type="github",
        repo_url=_REPO_URL,
        repo_subdir=subdir,
        resolved_commit=commit,
        private_key=key,
        device_id="sbc-edge-01",
        **kwargs,
    )


class LocalGitTransport:
    """Run real Git against a local fixture while auditing production options."""

    def __init__(
        self,
        repo: Path,
        *,
        override_commit: str | None = None,
        fail_on: str | None = None,
        failure_stderr: str = "fatal: authentication failed",
        remote_url: str = _REPO_URL + ".git",
    ):
        self.repo = str(repo)
        self.override_commit = override_commit
        self.fail_on = fail_on
        self.failure_stderr = failure_stderr
        self.remote_url = remote_url
        self.calls: list[tuple[list[str], dict[str, str]]] = []

    def __call__(self, args: list[str], env: dict[str, str], cwd: Path | None):
        self.calls.append((list(args), dict(env)))
        if self.fail_on and self.fail_on in args:
            return subprocess.CompletedProcess(args, 128, "", self.failure_stderr)

        cleaned: list[str] = []
        index = 0
        while index < len(args):
            if (args[index] == "-c" and index + 1 < len(args)
                    and args[index + 1] == "protocol.file.allow=never"):
                index += 2
                continue
            cleaned.append(args[index])
            index += 1

        local_env = dict(env)
        local_env["GIT_ALLOW_PROTOCOL"] = "file"
        if "ls-remote" in cleaned:
            separator = cleaned.index("--") + 1
            cleaned[separator] = self.repo
        elif "clone" in cleaned:
            separator = cleaned.index("--") + 1
            cleaned[separator] = self.repo

        result = subprocess.run(
            ["git", *cleaned], cwd=str(cwd) if cwd else None,
            env=local_env, capture_output=True, text=True, check=False,
        )
        if self.override_commit and "ls-remote" in cleaned and result.returncode == 0:
            stdout = re.sub(
                r"(?m)^[0-9a-f]{40}(?=\tHEAD$)", self.override_commit, result.stdout
            )
            result = subprocess.CompletedProcess(
                cleaned, result.returncode, stdout, result.stderr
            )
        if ("remote" in cleaned and "get-url" in cleaned and result.returncode == 0):
            result = subprocess.CompletedProcess(
                cleaned, result.returncode, self.remote_url + "\n", result.stderr
            )
        return result


def test_github_scan_pins_commit_disables_git_execution_and_returns_redacted_records(tmp_path):
    repo, head, _ = _local_repo(tmp_path)
    consent = _consent(tmp_path, head)
    transport = LocalGitTransport(repo)
    session = ScanSession(tmp_path / "device.key", git_transport=transport)
    session.consent = consent

    manifest = session.scan_github(_REPO_URL, "configs", credential="unused-local-fixture")

    assert session.state == "CANDIDATES_READY"
    assert manifest["source"] == {
        "source_type": "github",
        "local_root": None,
        "repo_url": _REPO_URL + ".git",
        "repo_subdir": "configs",
        "resolved_commit": head,
    }
    by_path = {row["relative_path"]: row for row in manifest["files"]}
    assert set(by_path) == {"router.cfg", "page.cfg"}
    assert by_path["router.cfg"]["classification"] == "flagged"
    assert by_path["page.cfg"]["classification"] == "blocked"
    assert "README.md" not in by_path and ".gitmodules" not in by_path
    assert _SECRET not in json.dumps(manifest)

    clone_args = next(args for args, _ in transport.calls if "clone" in args)
    assert "--depth" in clone_args and "1" in clone_args
    assert "--branch" in clone_args and "main" in clone_args
    assert "--single-branch" in clone_args
    assert "--no-tags" in clone_args
    assert "--no-recurse-submodules" in clone_args
    assert "core.hooksPath=/dev/null" in clone_args
    assert "http.followRedirects=false" in clone_args
    assert "protocol.file.allow=never" in clone_args
    assert all(env["GIT_ALLOW_PROTOCOL"] == "https" for _, env in transport.calls)
    assert all(env["GIT_TERMINAL_PROMPT"] == "0" for _, env in transport.calls)
    assert any(args[0:2] == ["-c", "core.hooksPath=/dev/null"] for args, _ in transport.calls)


def test_commit_mismatch_rejects_scan_before_candidates(tmp_path):
    repo, head, _ = _local_repo(tmp_path)
    consent = _consent(tmp_path, head)
    transport = LocalGitTransport(repo, override_commit="1" * 40)
    session = ScanSession(tmp_path / "device.key", git_transport=transport)
    session.consent = consent

    with pytest.raises(SourceAdapterError, match="does not match"):
        session.scan_github(_REPO_URL, "configs")

    assert session.state == "ERROR"
    assert session.records == []
    assert session.candidate_manifest is None
    assert not any("rev-parse" in args for args, _ in transport.calls)


def test_auth_failure_is_opaque_and_never_echoes_credentials(tmp_path):
    repo, head, _ = _local_repo(tmp_path)
    consent = _consent(tmp_path, head)
    transport = LocalGitTransport(
        repo, fail_on="ls-remote", failure_stderr=f"fatal: {_SECRET} rejected"
    )
    session = ScanSession(tmp_path / "device.key", git_transport=transport)
    session.consent = consent

    with pytest.raises(SourceAdapterError) as caught:
        session.scan_github(_REPO_URL, "configs", credential=_SECRET)

    assert _SECRET not in str(caught.value)
    assert session.state == "ERROR"
    assert session.candidate_manifest is None


def test_scope_drift_subdir_escape_and_working_tree_cap_are_rejected(tmp_path, monkeypatch):
    repo, head, _ = _local_repo(tmp_path, symlink_escape=True)
    consent = _consent(tmp_path, head)
    session = ScanSession(tmp_path / "device.key", git_transport=LocalGitTransport(repo))
    session.consent = consent

    with pytest.raises(SbcAgentError, match="repo_url|repo_subdir"):
        session.scan_github("https://github.com/acme/other-repo", "configs")
    assert session.state == "ERROR"

    escaped = _consent(tmp_path, head, subdir="configs/escape", max_files=50)
    with pytest.raises(SourceAdapterError, match="escapes"):
        scan_github_repo(escaped, transport=LocalGitTransport(repo))

    monkeypatch.setattr(config, "MAX_SCAN_BYTES", 64)
    capped = _consent(tmp_path, head, subdir="configs", max_bytes=64)
    with pytest.raises(SourceAdapterError, match="exceeds"):
        scan_github_repo(capped, transport=LocalGitTransport(repo))


def test_credentials_are_read_from_sbc_environment_only(tmp_path, monkeypatch):
    repo, head, _ = _local_repo(tmp_path)
    consent = _consent(tmp_path, head)
    monkeypatch.setenv("CORTEX_SBC_GITHUB_TOKEN", _SECRET)
    transport = LocalGitTransport(repo)

    from sbc_agent.server import SbcAgentService

    service = SbcAgentService(
        private_key_path=tmp_path / "device.key",
        token_file=tmp_path / "device.token",
        git_transport=transport,
    )
    service.scan.consent = _consent(tmp_path, head)

    manifest = service.scan_github(_REPO_URL, "configs")
    assert _SECRET not in json.dumps(manifest)
    assert _SECRET not in json.dumps(service.status())
    assert any(env.get("GIT_CONFIG_VALUE_1") == f"AUTHORIZATION: bearer {_SECRET}"
               for _, env in transport.calls)
