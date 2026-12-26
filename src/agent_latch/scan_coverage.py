"""What a static scan looked at, and what it did not.

A scan with no findings is only as strong as its coverage, so every report states the other side
of the result: how many files were read, which were skipped and why, and which Python files
could not be parsed (a file the parser rejects is never analysed by the AST rules, so it must
not look clean). The same idea as a "coverage ledger" in manual audits: a gap is recorded, never
silently dropped.

This is metadata about the scan. It is not a gate or a detector and it never changes findings,
severity or exit codes.
"""

from __future__ import annotations

from dataclasses import dataclass, field

# Reasons a file is not read. Keys are stable: they appear in JSON and SARIF output.
SKIP_REASONS = {
    "symlink": "symbolic link (not followed, it can point outside the project)",
    "too_large": "larger than the per-file size limit",
    "binary": "binary file (contains NUL bytes)",
    "unreadable": "could not be read (permission or I/O error)",
}
# Cap on the paths listed in a report; the counts are always exact.
MAX_LISTED = 50


@dataclass
class ScanCoverage:
    """Mutable while a scan runs, then handed to the reporters. Counts are exact; lists are capped."""

    files_seen: int = 0
    files_read: int = 0
    python_files: int = 0
    python_unparsed: list[str] = field(default_factory=list)
    yaml_files: int = 0
    yaml_unparsed: list[str] = field(default_factory=list)
    prompt_files: int = 0
    javascript_files: int = 0
    javascript_unparsed: list[str] = field(default_factory=list)
    javascript_unparsed_total: int = 0
    # JavaScript/TypeScript files whose code rules did not run because the [js] extra is missing.
    javascript_not_checked: int = 0
    skipped: dict[str, int] = field(default_factory=dict)
    skipped_paths: list[tuple[str, str]] = field(default_factory=list)
    environments: list[str] = field(default_factory=list)
    size_limit_bytes: int = 1_000_000
    # Counts past MAX_LISTED, so a report can say "and N more" without listing everything.
    python_unparsed_total: int = 0
    yaml_unparsed_total: int = 0
    environments_total: int = 0
    # Folders the walker could not list. Everything below one is unscanned and unknown, so no
    # file counts are invented for it.
    unreadable_directories: list[str] = field(default_factory=list)
    unreadable_directories_total: int = 0

    def skip(self, reason: str, path: str) -> None:
        self.skipped[reason] = self.skipped.get(reason, 0) + 1
        if len(self.skipped_paths) < MAX_LISTED:
            self.skipped_paths.append((reason, path))

    def unparsed_python(self, path: str) -> None:
        self.python_unparsed_total += 1
        if len(self.python_unparsed) < MAX_LISTED:
            self.python_unparsed.append(path)

    def unparsed_yaml(self, path: str) -> None:
        self.yaml_unparsed_total += 1
        if len(self.yaml_unparsed) < MAX_LISTED:
            self.yaml_unparsed.append(path)

    def unparsed_javascript(self, path: str) -> None:
        self.javascript_unparsed_total += 1
        if len(self.javascript_unparsed) < MAX_LISTED:
            self.javascript_unparsed.append(path)

    def unreadable_directory(self, path: str) -> None:
        self.unreadable_directories_total += 1
        if len(self.unreadable_directories) < MAX_LISTED:
            self.unreadable_directories.append(path)

    def environment(self, path: str) -> None:
        self.environments_total += 1
        if len(self.environments) < MAX_LISTED:
            self.environments.append(path)

    @property
    def skipped_total(self) -> int:
        return sum(self.skipped.values())

    @property
    def complete(self) -> bool:
        """True when every folder was listed, every file found was read and every Python/YAML file parsed.

        Installed environments are skipped by design and are not a gap in this sense.
        """
        return not (
            self.skipped_total
            or self.python_unparsed_total
            or self.yaml_unparsed_total
            or self.javascript_unparsed_total
            or self.javascript_not_checked
            or self.unreadable_directories_total
        )

    def as_dict(self) -> dict[str, object]:
        return {
            "files_seen": self.files_seen,
            "files_read": self.files_read,
            "python_files": self.python_files,
            "python_unparsed": {
                "count": self.python_unparsed_total,
                "paths": list(self.python_unparsed),
            },
            "yaml_files": self.yaml_files,
            "yaml_unparsed": {
                "count": self.yaml_unparsed_total,
                "paths": list(self.yaml_unparsed),
            },
            "prompt_files": self.prompt_files,
            "javascript_files": self.javascript_files,
            "javascript_unparsed": {
                "count": self.javascript_unparsed_total,
                "paths": list(self.javascript_unparsed),
            },
            "javascript_not_checked": self.javascript_not_checked,
            "unreadable_directories": {
                "count": self.unreadable_directories_total,
                "paths": list(self.unreadable_directories),
            },
            "skipped": {reason: self.skipped.get(reason, 0) for reason in SKIP_REASONS},
            "skipped_paths": [{"reason": r, "path": p} for r, p in self.skipped_paths],
            "installed_environments_skipped": {
                "count": self.environments_total,
                "paths": list(self.environments),
            },
            "size_limit_bytes": self.size_limit_bytes,
            "complete": self.complete,
            "note": (
                "complete=false means some files were not analysed. A clean result does not "
                "cover them."
            ),
        }

    def summary_lines(self) -> list[str]:
        """Plain-text lines for the text and terminal reports."""
        lines = [
            (
                f"Scan coverage: read {self.files_read} of {self.files_seen} file(s) "
                f"({self.python_files} Python, {self.yaml_files} YAML, {self.prompt_files} prompt"
                + (f", {self.javascript_files} JavaScript/TypeScript" if self.javascript_files else "")
                + ")."
            )
        ]
        if self.unreadable_directories_total:
            lines.append(
                f"  Not scanned: {self.unreadable_directories_total} folder(s) could not be "
                "listed (permission or I/O error), so nothing below them was read: "
                + _listed(self.unreadable_directories, self.unreadable_directories_total)
            )
        for reason, text in SKIP_REASONS.items():
            if self.skipped.get(reason):
                lines.append(f"  Not read: {self.skipped[reason]} {reason.replace('_', ' ')} - {text}.")
        if self.python_unparsed_total:
            lines.append(
                f"  Not analysed: {self.python_unparsed_total} Python file(s) could not be parsed "
                f"(syntax this Python version rejects), so the code rules did not run on: "
                + _listed(self.python_unparsed, self.python_unparsed_total)
            )
        if self.yaml_unparsed_total:
            lines.append(
                f"  Not analysed: {self.yaml_unparsed_total} YAML file(s) could not be parsed, so "
                f"the prompt rules did not run on: "
                + _listed(self.yaml_unparsed, self.yaml_unparsed_total)
            )
        if self.javascript_not_checked:
            lines.append(
                f"  Not analysed: {self.javascript_not_checked} JavaScript/TypeScript file(s), "
                "because their parser is not installed, so only the secret checks ran on them. "
                'Install "agentlatch-security[js]".'
            )
        if self.javascript_unparsed_total:
            lines.append(
                f"  Partly analysed: {self.javascript_unparsed_total} JavaScript/TypeScript "
                "file(s) with syntax the parser could not read: "
                + _listed(self.javascript_unparsed, self.javascript_unparsed_total)
            )
        if self.environments_total:
            lines.append(
                f"  Skipped by design: {self.environments_total} installed environment folder(s) "
                "(for example a virtualenv or node_modules with a package-manager marker)."
            )
        return lines


def _listed(paths: list[str], total: int) -> str:
    shown = ", ".join(paths[:5])
    return shown + (f" and {total - min(total, 5)} more" if total > 5 else "") + "."
