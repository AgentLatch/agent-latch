"""``--changed-from REF``: report only the findings in files that differ from a Git ref.

The project is scanned in full; only the report is narrowed. A finding is left out only when its
file is provably the same as at the merge base of REF and HEAD, so anything this module cannot
tell (a new file, a submodule, a path outside the repository) is reported.

The scanned project is untrusted and its ``.git/config`` can name commands that ``git status``
and ``git diff`` run (clean filters, external diff, fsmonitor). Only commands that read Git
objects are used here, and the files are hashed in Python.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
from collections.abc import Iterable
from pathlib import Path

from agent_latch.findings import Finding


class ChangedFilesError(Exception):
    """The changed files cannot be determined, so nothing may be filtered."""


def _git(git: str, folder: Path, *args: str) -> bytes:
    # A Git hook sets GIT_DIR and friends, which would point away from the scanned folder.
    env = {
        key: value
        for key, value in os.environ.items()
        if key not in {"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR"}
    }
    # A partial clone would otherwise fetch missing objects, through a remote the project names.
    env |= {"GIT_NO_LAZY_FETCH": "1", "GIT_NO_REPLACE_OBJECTS": "1", "GIT_TERMINAL_PROMPT": "0"}
    command = [
        git, "-c", "core.fsmonitor=false", "-c", "protocol.allow=never", "-C", str(folder), *args,
    ]
    try:
        done = subprocess.run(command, capture_output=True, env=env, timeout=120, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ChangedFilesError(f"could not run git: {error}") from error
    if done.returncode != 0:
        lines = done.stderr.decode("utf-8", "replace").strip().splitlines()
        raise ChangedFilesError(lines[0] if lines else f"git {args[0]} found no result")
    return done.stdout


def _find_git(folder: Path) -> str:
    git = shutil.which("git")
    if git is None:
        raise ChangedFilesError("git is not installed or not on PATH")
    # Windows also searches the current folder, where a scanned project could plant a git.exe.
    if Path(git).resolve().is_relative_to(folder):
        raise ChangedFilesError("the only git found is inside the scanned project")
    return git


def _base_blobs(folder: Path, ref: str) -> dict[str, str]:
    """``{path relative to folder: blob id}`` at the merge base of ``ref`` and HEAD."""
    git = _find_git(folder)
    prefix = os.fsdecode(_git(git, folder, "rev-parse", "--show-prefix")).rstrip("\r\n")
    try:
        commit = _git(
            git, folder, "rev-parse", "--verify", "--quiet", "--end-of-options", f"{ref}^{{commit}}"
        ).decode("ascii").strip()
    except ChangedFilesError as error:
        raise ChangedFilesError(f"{ref!r} is not a known commit in this repository") from error
    try:
        base = _git(git, folder, "merge-base", commit, "HEAD").decode("ascii").strip()
    except ChangedFilesError as error:
        raise ChangedFilesError(
            f"no common commit with {ref!r}; a shallow clone needs more history"
            " (actions/checkout: fetch-depth: 0)"
        ) from error
    blobs: dict[str, str] = {}
    for entry in _git(git, folder, "ls-tree", "-r", "-z", "--full-tree", base).split(b"\0"):
        if not entry:
            continue
        meta, _, name = entry.partition(b"\t")
        path = os.fsdecode(name)
        if path.startswith(prefix):
            blobs[path[len(prefix):]] = meta.split()[2].decode("ascii")
    return blobs


def _unchanged(path: Path, blob: str) -> bool:
    try:
        data = path.read_bytes()
    except OSError:
        return False
    algorithm = "sha256" if len(blob) == 64 else "sha1"
    # The second form is a CRLF checkout (core.autocrlf on Windows) of a file stored with LF.
    for content in (data, data.replace(b"\r\n", b"\n")):
        header = b"blob %d\0" % len(content)
        if hashlib.new(algorithm, header + content, usedforsecurity=False).hexdigest() == blob:
            return True
    return False


def split_unchanged(
    findings: Iterable[Finding], folder: Path, ref: str
) -> tuple[list[Finding], list[Finding]]:
    """``(in changed files, in unchanged files)``. ``folder`` is what finding paths are relative
    to. Raises :class:`ChangedFilesError` when Git cannot answer."""
    blobs = _base_blobs(folder, ref)
    same: dict[str, bool] = {}
    changed: list[Finding] = []
    unchanged: list[Finding] = []
    for finding in findings:
        if finding.path not in same:
            blob = blobs.get(finding.path)
            same[finding.path] = blob is not None and _unchanged(folder / finding.path, blob)
        (unchanged if same[finding.path] else changed).append(finding)
    return changed, unchanged
