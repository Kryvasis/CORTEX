"""Commit-pinned GitHub source adapter for the SBC agent.

The SBC never executes repository content. It resolves the default branch and
its commit, makes one shallow read-only clone with hooks, submodules, extra
protocols, redirects and credential helpers disabled, verifies HEAD against the
signed consent, then screens allowlisted text bytes in memory. The clone and
all Git credential state are discarded before the function returns.
"""

from __future__ import annotations

import os
import re
import stat
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Callable

from . import config
from .consent import validate_github_repo_url, validate_repo_subdir
from .errors import SourceAdapterError
from .local_adapter import scan_tree

_BRANCH_RE = re.compile(r"^(?!-)[A-Za-z0-9._/-]{1,128}$")
_GIT_TIMEOUT_SECONDS = 60

GitTransport = Callable[[list[str], dict[str, str], Path | None], Any]


def _run_git(
    args: list[str],
    env: dict[str, str],
    cwd: Path | None,
    transport: GitTransport | None,
) -> Any:
    """Run one Git command with no shell and a fully controlled environment."""
    if transport is not None:
        return transport(args, env, cwd)
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd) if cwd is not None else None,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=_GIT_TIMEOUT_SECONDS,
    )


def _git_args() -> list[str]:
    """Runtime-only safety options; none are persisted into the clone."""
    return [
        "-c", "core.hooksPath=/dev/null",
        "-c", "core.fsmonitor=false",
        "-c", "submodule.recurse=false",
        "-c", "protocol.file.allow=never",
        "-c", "http.followRedirects=false",
        "-c", "credential.helper=",
    ]


def _git_env(credential: str | None, home: Path) -> dict[str, str]:
    """Build a minimal environment; credentials appear only as config values."""
    env = {
        "PATH": os.getenv("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ALLOW_PROTOCOL": "https",
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "credential.helper",
        "GIT_CONFIG_VALUE_0": "",
        "LC_ALL": "C",
        "LANG": "C",
        "TZ": "UTC",
    }
    if credential:
        token = credential.strip()
        if not token or len(token) > 256 or any(ch in token for ch in "\r\n\x00"):
            raise SourceAdapterError("GitHub credential is invalid")
        env["GIT_CONFIG_COUNT"] = "2"
        env["GIT_CONFIG_KEY_1"] = "http.https://github.com/.extraheader"
        env["GIT_CONFIG_VALUE_1"] = f"AUTHORIZATION: bearer {token}"
    return env


def _parse_ls_remote(stdout: str) -> tuple[str, str]:
    branch: str | None = None
    commit: str | None = None
    for line in stdout.splitlines():
        parts = line.split("\t", 1)
        if len(parts) != 2 or parts[1].strip() != "HEAD":
            continue
        head = parts[0].strip()
        if head.startswith("ref: "):
            ref = head[5:].strip()
            if ref.startswith("refs/heads/"):
                candidate = ref[len("refs/heads/"):]
                safe_branch = (
                    _BRANCH_RE.fullmatch(candidate)
                    and ".." not in candidate and "@{" not in candidate
                    and not candidate.startswith("/") and not candidate.endswith("/")
                    and "//" not in candidate
                )
                if safe_branch:
                    branch = candidate
        elif config.COMMIT_RE.fullmatch(head.lower()):
            commit = head.lower()
    if not branch or not commit:
        raise SourceAdapterError("GitHub default branch could not be pinned")
    return branch, commit


def resolve_github_head(
    repo_url: Any,
    *,
    credential: str | None = None,
    transport: GitTransport | None = None,
) -> dict:
    """Resolve the current default-branch commit without cloning repository code.

    The result is used only to pin a signed consent; no repository bytes are
    read, executed or retained here.
    """
    canonical = validate_github_repo_url(repo_url)
    try:
        with tempfile.TemporaryDirectory(prefix="cortex-sbc-lsremote-") as work_raw:
            work = Path(work_raw)
            home = work / "home"
            home.mkdir(mode=0o700)
            listed = _run_git(
                [*_git_args(), "ls-remote", "--symref", "--", canonical],
                _git_env(credential, home),
                None,
                transport,
            )
            if listed.returncode != 0:
                raise SourceAdapterError("GitHub repository is unavailable or unauthorized")
            branch, commit = _parse_ls_remote(str(listed.stdout or ""))
            return {"repo_url": canonical, "branch": branch, "commit": commit}
    except SourceAdapterError:
        raise
    except Exception as exc:
        raise SourceAdapterError("GitHub commit could not be resolved safely") from exc


def _resolve_base(clone_dir: Path, subdir: str | None) -> Path:
    root = clone_dir.resolve(strict=True)
    candidate = clone_dir if subdir is None else clone_dir / subdir
    try:
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        raise SourceAdapterError("consented GitHub subdirectory is unavailable") from exc
    if resolved != root and not resolved.is_relative_to(root):
        raise SourceAdapterError("consented GitHub subdirectory escapes the clone")
    if not resolved.is_dir():
        raise SourceAdapterError("consented GitHub subdirectory is not a directory")
    return resolved


def _enforce_tree_cap(base: Path, consent: dict) -> None:
    scope = consent.get("scope") or {}
    max_files = scope.get("max_files", config.MAX_FILES)
    max_bytes = scope.get("max_bytes", config.MAX_SCAN_BYTES)
    if (
        not isinstance(max_files, int) or isinstance(max_files, bool)
        or not isinstance(max_bytes, int) or isinstance(max_bytes, bool)
        or not (1 <= max_files <= config.MAX_FILES)
        or not (1 <= max_bytes <= config.MAX_SCAN_BYTES)
    ):
        raise SourceAdapterError("consent caps are invalid")

    count = 0
    total = 0
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False, topdown=True):
        dirnames[:] = sorted(
            name for name in dirnames if name.lower() not in config.SKIP_DIR_NAMES
        )
        for name in filenames:
            lower = name.lower()
            if lower.startswith(config.SKIP_FILE_PREFIXES) or lower.endswith(config.SKIP_FILE_SUFFIXES):
                continue
            if Path(name).suffix.lower() not in config.ALLOWED_EXTENSIONS:
                continue
            path = Path(dirpath) / name
            if path.is_symlink():
                continue
            try:
                details = path.stat()
            except OSError as exc:
                raise SourceAdapterError("GitHub working tree could not be measured") from exc
            if not stat.S_ISREG(details.st_mode):
                continue
            count += 1
            total += details.st_size
            if count > max_files or total > max_bytes:
                raise SourceAdapterError("GitHub working tree exceeds the consented cap")


def scan_github_repo(
    consent: dict,
    *,
    known_hashes: set[str] | None = None,
    credential: str | None = None,
    transport: GitTransport | None = None,
) -> list[dict]:
    """Clone one consent-pinned GitHub commit and return screened file records.

    ``transport`` exists for deterministic local-fixture tests; production
    always uses the real Git binary through ``_run_git`` with no shell.
    """
    scope = consent.get("scope") or {}
    if scope.get("source_type") != "github":
        raise SourceAdapterError("consent does not authorize a GitHub repository")
    try:
        repo_url = validate_github_repo_url(scope.get("repo_url"))
        subdir = validate_repo_subdir(scope.get("repo_subdir"))
    except Exception as exc:
        raise SourceAdapterError("consent GitHub scope is invalid") from exc
    resolved_commit = scope.get("resolved_commit")
    if not isinstance(resolved_commit, str) or not config.COMMIT_RE.fullmatch(resolved_commit):
        raise SourceAdapterError("consent GitHub commit is invalid")
    resolved_commit = resolved_commit.lower()
    if repo_url != scope.get("repo_url"):
        raise SourceAdapterError("GitHub URL does not match the signed consent")

    try:
        with tempfile.TemporaryDirectory(prefix="cortex-sbc-src-") as work_raw:
            work = Path(work_raw)
            home = work / "home"
            home.mkdir(mode=0o700)
            clone_dir = work / "repo"
            env = _git_env(credential, home)
            args = _git_args()

            listed = _run_git(
                [*args, "ls-remote", "--symref", "--", repo_url], env, None, transport
            )
            if listed.returncode != 0:
                raise SourceAdapterError("GitHub repository is unavailable or unauthorized")
            branch, commit = _parse_ls_remote(str(listed.stdout or ""))
            if commit != resolved_commit:
                raise SourceAdapterError("GitHub HEAD does not match the consented commit")

            cloned = _run_git(
                [
                    *args, "clone", "--depth", "1", "--branch", branch,
                    "--single-branch", "--no-tags", "--no-recurse-submodules",
                    "--", repo_url, str(clone_dir),
                ],
                env, None, transport,
            )
            if cloned.returncode != 0 or not clone_dir.is_dir():
                raise SourceAdapterError("GitHub repository could not be cloned")

            head = _run_git(
                [*args, "-C", str(clone_dir), "rev-parse", "HEAD"], env, None, transport
            )
            if head.returncode != 0 or str(head.stdout or "").strip().lower() != resolved_commit:
                raise SourceAdapterError("GitHub HEAD does not match the consented commit")

            origin = _run_git(
                [*args, "-C", str(clone_dir), "remote", "get-url", "origin"],
                env, None, transport,
            )
            if origin.returncode != 0 or str(origin.stdout or "").strip() != repo_url:
                raise SourceAdapterError("GitHub origin changed during transfer")

            base = _resolve_base(clone_dir, subdir)
            _enforce_tree_cap(base, consent)
            return scan_tree(base, consent=consent, known_hashes=known_hashes)
    except SourceAdapterError:
        raise
    except Exception as exc:
        raise SourceAdapterError("GitHub source could not be prepared safely") from exc
