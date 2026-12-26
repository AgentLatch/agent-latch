"""Command-line entry point for AgentLatch."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table
from rich.text import Text
from rich_argparse import RawDescriptionRichHelpFormatter

from agent_latch import __version__
from agent_latch.assessment import build_assessment, run_result
from agent_latch.catalog import display_id
from agent_latch.changed import ChangedFilesError, split_unchanged
from agent_latch.demo import default_demo_dir, write_demo_project
from agent_latch.findings import dedupe
from agent_latch.html_report import default_path, render_html, shareable, write_html
from agent_latch.init_clients import init_main
from agent_latch.manifest import ManifestError, find_manifest, scan_manifest
from agent_latch.owasp import OWASP_AGENTIC_TITLE, category_label, coverage, coverage_status
from agent_latch.report import (
    changed_from_line,
    escape_surrogates,
    finding_dict,
    json_report,
    report_dict,
    sarif_report,
    severity_sort_key,
    text_report,
    write_private_report,
    write_report_file,
    write_stdout,
)
from agent_latch.rules import (
    DependencyAuditError,
    Finding,
    audit_requirements,
    scan_project_with_coverage,
)
from agent_latch.runtime.results import (
    RuntimeReport,
    alert_dict,
    collect_runtime_report,
    print_runtime_summary,
    render_runtime_report,
    runtime_dict,
    runtime_exit_code,
)
from agent_latch.scan_coverage import ScanCoverage
from agent_latch.suppress import IGNORE_FILE, ConfigError, filter_findings, load_ignore_rules

_EPILOG = """\
[bold bright_cyan]EXAMPLES:[/bold bright_cyan]
  [cyan]agent-latch demo[/cyan]                                   try it on a built-in insecure example
  [cyan]agent-latch init cursor[/cyan]                            record an app's MCP tool calls
  [cyan]agent-latch scan[/cyan]                                   scan the current directory
  [cyan]agent-latch scan --config agent-manifest.yaml[/cyan]      audit tools and prompts in a manifest
  [cyan]agent-latch scan ./my-agent --fail-on high[/cyan]         fail CI on high-severity findings
  [cyan]agent-latch scan . --project-ignores[/cyan]               your own repo: apply its .agent-latch-ignore
  [cyan]agent-latch scan . --min-severity medium[/cyan]           hide low and info findings
  [cyan]agent-latch scan . --changed-from main[/cyan]             report only files changed since main
  [cyan]agent-latch scan --format sarif --output results.sarif[/cyan]
  [cyan]agent-latch --interactive[/cyan]                          guided scan
  [cyan]agent-latch --runtime-result[/cyan]                       print the runtime gate report
  [cyan]agent-latch scan . --runtime-result RUN/gate-results.csv[/cyan]
                                                     static scan and runtime report together

[dim]Scans run locally. Findings are heuristics, not a security certification.[/dim]
"""


_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

SEVERITY_STYLES = {
    "critical": "bold white on red",
    "high": "bold red",
    "medium": "yellow",
    "low": "blue",
    "info": "dim",
    "unknown": "dim",
}


def build_parser() -> argparse.ArgumentParser:
    RawDescriptionRichHelpFormatter.styles.update(
        {"argparse.groups": "bold bright_cyan", "argparse.prog": "bold bright_cyan"}
    )
    RawDescriptionRichHelpFormatter.group_name_formatter = str.upper
    parser = argparse.ArgumentParser(
        prog="agent-latch",
        usage="agent-latch [scan] [path] [options]",
        description=(
            f"[bold bright_cyan]AgentLatch[/bold bright_cyan] [dim]v{__version__}[/dim]\n"
            "Local-first security checks for AI-agent projects."
        ),
        epilog=_EPILOG,
        formatter_class=RawDescriptionRichHelpFormatter,
    )
    parser.add_argument("path", nargs="?", default=".", help="Project directory or file (default: current directory)")
    parser.add_argument("-V", "--version", action="version", version=f"agent-latch {__version__}")

    checks = parser.add_argument_group("Checks")
    checks.add_argument(
        "--config",
        metavar="MANIFEST",
        help="Agent manifest declaring tools and prompts (default: agent-manifest.yaml in the target, if present)",
    )
    checks.add_argument(
        "--exclude",
        metavar="PATH",
        action="append",
        default=[],
        help="Skip findings under this path or glob, relative to the target (repeatable)",
    )
    checks.add_argument(
        "--ignore-file",
        metavar="FILE",
        help="Ignore file of accepted findings (default: .agent-latch-ignore in the target, if present)",
    )
    checks.add_argument(
        "--project-ignores",
        action="store_true",
        help=(
            "Apply suppressions from the scanned project itself (.agent-latch-ignore, pyproject excludes, "
            "inline ignore comments). Off by default, because the project's author controls them; "
            "use only for code you trust. --exclude and --ignore-file always apply"
        ),
    )
    checks.add_argument(
        "--changed-from",
        metavar="REF",
        help=(
            "Report only findings in files that differ from where this branch left the Git ref REF"
            " (for example origin/main), including uncommitted and new files. The whole project is"
            " still scanned, hidden findings are counted, and --fail-on applies to what is shown"
        ),
    )
    checks.add_argument(
        "--dependencies",
        action="store_true",
        help="Audit requirements*.txt with pip-audit (contacts advisory service; no package install)",
    )
    checks.add_argument(
        "-i",
        "--interactive",
        action="store_true",
        help="Launch the guided terminal scanner",
    )

    output = parser.add_argument_group("Output")
    output.add_argument(
        "--runtime-result",
        nargs="?",
        const="runtime-logs/gate-results.csv",
        metavar="CSV",
        help=(
            "Print the runtime gate report from this CSV instead of scanning"
            " (default: runtime-logs/gate-results.csv). Every gate uses the same"
            " columns. The path argument is the project searched for a local tool's file and line."
            " --format json writes agentlatch.runtime-report/1. With the scan verb"
            " (agent-latch scan PROJECT --runtime-result CSV) the project is also scanned: both"
            " reports are shown, json writes agentlatch.assessment/1, and the exit code is the"
            " worse of the two"
        ),
    )
    output.add_argument(
        "--ledger",
        metavar="FILE",
        help=(
            "With --runtime-result: check the audit ledger written by `agent-latch-runtime proxy"
            " --ledger` and print the verdict in bold above the findings"
        ),
    )
    output.add_argument(
        "--anchor",
        metavar="PATH",
        help=(
            "With --ledger: also compare the ledger head with the newest anchor point, so a"
            " rewritten log is caught and not only an edited one"
        ),
    )
    output.add_argument(
        "--database",
        metavar="FILE",
        help=(
            "With --runtime-result: check the event store written by `agent-latch-runtime"
            " import-logs --database` (its seals and layout) and print its verdict above the"
            " findings. A store that does not seal its rows is reported as ALR15-R02"
        ),
    )
    output.add_argument(
        "--database-anchor",
        metavar="PATH",
        help=(
            "With --database: also compare the store with every point in this anchor file, so a"
            " rebuilt store is caught and not only an edited one"
        ),
    )
    output.add_argument(
        "--ledger-rows",
        metavar="N",
        type=int,
        default=20,
        help=(
            "With --ledger: records to list in the audit table (default: 20). Every record with a"
            " problem is always listed. 0 lists all records"
        ),
    )
    output.add_argument(
        "--format",
        choices=("text", "json", "sarif", "html"),
        default="text",
        help=(
            "Report format (default: text). html writes the HTML report to --output (the terminal"
            " report is still shown), or to stdout without --output"
        ),
    )
    output.add_argument("--output", metavar="FILE", help="Write report to a file instead of stdout")
    output.add_argument(
        "--no-html",
        action="store_true",
        help=(
            "Do not write the HTML report. By default every run writes one (a static scan to"
            " ~/agent-latch/reports/, a runtime or combined report beside the runtime results;"
            " never inside the scanned project) and prints its link last"
        ),
    )
    output.add_argument(
        "--plain",
        action="store_true",
        help="Plain-text report even in a terminal (the table is used only when stdout is a terminal)",
    )

    output.add_argument(
        "--min-severity",
        choices=("info", "low", "medium", "high", "critical"),
        default="info",
        help=(
            "Report only findings at or above this severity (default: info, i.e. all). Hidden findings are "
            "counted in the report; unknown-severity findings are always shown"
        ),
    )

    ci = parser.add_argument_group("CI")
    ci.add_argument(
        "--fail-on",
        choices=("none", "low", "medium", "high", "critical"),
        default="none",
        help="Exit 1 for this severity or higher; unknown-severity findings also fail closed",
    )
    return parser


def _render_coverage(console: Console, findings: list[Finding]) -> None:
    table = Table(
        title=f"{OWASP_AGENTIC_TITLE} · informational mapping",
        title_style="bold",
        show_edge=False,
    )
    table.add_column("ID", style="cyan", no_wrap=True)
    table.add_column("Category")
    table.add_column("Status")
    for entry in coverage(findings):
        if not entry["has_checks"]:
            style = "dim"
        elif entry["finding_count"]:
            style = "bold red"
        else:
            style = "green"
        table.add_row(entry["id"], entry["name"], Text(coverage_status(entry), style=style))
    console.print(table)


def _render_findings(console: Console, findings: list[Finding]) -> None:
    if not findings:
        console.print(
            Panel(
                Text("No findings from the enabled checks. This does not mean the project is secure."),
                title="[green]Scan complete[/green]",
                border_style="green",
            )
        )
        _render_coverage(console, findings)
        return

    table = Table(title=f"Security findings · {len(findings)}", show_lines=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Rule", style="cyan", no_wrap=True)
    table.add_column("Location", style="dim")
    table.add_column("OWASP Agentic")
    table.add_column("Finding")

    for finding in sorted(findings, key=severity_sort_key):
        style = SEVERITY_STYLES.get(finding.severity, "white")
        detail = Text(finding.title, style="bold")
        detail.append("\n" + finding.message)
        detail.append("\nEvidence: " + finding.evidence, style="dim")
        table.add_row(
            Text(finding.severity.upper(), style=style),
            Text(display_id(finding.rule_id)),
            Text(f"{finding.path}:{finding.line}:{finding.column}"),
            Text("\n".join(category_label(cid) for cid in finding.owasp) or "—"),
            detail,
        )
    console.print(table)
    _render_coverage(console, findings)
    console.print("[dim]Findings need human review; they are not a security certification.[/dim]")


def _print_fail_summary(blocking: list[Finding], fail_on: str, label: str = "") -> None:
    # stderr keeps machine-readable stdout (json/sarif) intact; color only on a terminal.
    console = Console(stderr=True, highlight=False, soft_wrap=True)
    rule_width = max(len(display_id(finding.rule_id)) for finding in blocking)
    locations = [f"{finding.path}:{finding.line}" for finding in blocking]
    location_width = max(len(location) for location in locations)
    console.print(
        f"\n[bold red]✗ Failing (exit 1):[/] {len(blocking)} {label}finding(s) at or above "
        f"[bold]--fail-on {fail_on}[/]"
    )
    for finding, location in zip(blocking, locations):
        line = Text("  ")
        line.append(f"{finding.severity.upper():<8}", style=SEVERITY_STYLES.get(finding.severity, "white"))
        line.append(f" {display_id(finding.rule_id):<{rule_width}}  ")
        line.append(f"{location:<{location_width}}", style="cyan")
        line.append(f"  {finding.title}")
        console.print(line)
    console.print(
        "[dim]Fix these, list accepted ones in .agent-latch-ignore (applied with --project-ignores), "
        "or raise --fail-on.[/]"
    )


def filter_min_severity(findings: list[Finding], min_severity: str) -> tuple[list[Finding], int]:
    """Drop findings below min_severity. Unknown severity is kept, so it can still fail closed."""
    threshold = _SEVERITY_RANK[min_severity]
    kept = [
        finding
        for finding in findings
        if finding.severity not in _SEVERITY_RANK or _SEVERITY_RANK[finding.severity] <= threshold
    ]
    return kept, len(findings) - len(kept)


def _render_scan(
    console: Console,
    findings: list[Finding],
    target: Path,
    manifest: Path | None,
    dependency_manifests: int | None,
    suppressed: int = 0,
    min_severity: str = "info",
    hidden: int = 0,
    scan_coverage: ScanCoverage | None = None,
    changed_from: str | None = None,
    hidden_unchanged: int = 0,
) -> None:
    target_message = Text("Target: ", style="bold")
    target_message.append(str(target))
    console.print(target_message)
    if manifest is not None:
        manifest_message = Text("Manifest: ", style="bold")
        manifest_message.append(str(manifest))
        console.print(manifest_message)
    if dependency_manifests is not None:
        if dependency_manifests:
            console.print(
                f"[dim]Dependency audit checked {dependency_manifests} requirements manifest(s).[/dim]"
            )
        else:
            console.print(
                "[yellow]No supported requirements*.txt files found; dependency audit had no coverage.[/yellow]"
            )
    if suppressed:
        console.print(f"[dim]{suppressed} finding(s) suppressed by ignore rules or inline comments.[/dim]")
    if hidden:
        console.print(f"[dim]{hidden} finding(s) below --min-severity {min_severity} not shown.[/dim]")
    if changed_from is not None:
        console.print(Text(changed_from_line(changed_from, hidden_unchanged), style="yellow"))
    _render_findings(console, findings)
    _render_scan_coverage(console, scan_coverage)


def _render_scan_coverage(console: Console, scan_coverage: ScanCoverage | None) -> None:
    """What was not analysed is shown in yellow, so a clean table is never read as full coverage."""
    if scan_coverage is None:
        return
    style = "dim" if scan_coverage.complete else "yellow"
    for line in scan_coverage.summary_lines():
        console.print(Text(line, style=style))


def _write_interactive_report(
    console: Console,
    findings: list[Finding],
    target: Path,
    dependency_manifests: int | None,
    scan_coverage: ScanCoverage | None = None,
) -> None:
    report_format = Prompt.ask(
        "Export a machine-readable report?",
        choices=["skip", "json", "sarif"],
        default="skip",
    )
    if report_format == "skip":
        return

    default_name = f"agent-latch-report.{report_format}"
    output_text = Prompt.ask("Report filename", default=default_name)
    output_path = Path(output_text).expanduser()
    if output_path.exists() and not Confirm.ask(
        Text(f"{output_path} already exists. Overwrite it?", style="yellow"), default=False
    ):
        console.print("[yellow]Report export skipped.[/yellow]")
        return

    report = (
        json_report(findings, str(target), dependency_manifests, scan_coverage=scan_coverage)
        if report_format == "json"
        else sarif_report(findings, str(target), dependency_manifests, scan_coverage=scan_coverage)
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(report + "\n", encoding="utf-8")
    saved_message = Text("Report saved: ", style="green")
    saved_message.append(str(output_path.resolve()))
    console.print(saved_message)


def interactive_main() -> int:
    console = Console()
    console.print(
        Panel.fit(
            "[bold bright_cyan]AgentLatch[/bold bright_cyan]"
            f"  [dim]v{__version__}[/dim]\n"
            "[white]Local-first security checks for AI-agent projects[/white]",
            border_style="bright_cyan",
        )
    )
    console.print("[dim]Selected static checks only—not a complete security assessment.[/dim]\n")

    try:
        target = Path(Prompt.ask("Project folder or file", default=".")).expanduser().resolve()
        if not target.exists():
            console.print(Text(f"Path not found: {target}", style="bold red"))
            return 2

        project_ignores = Confirm.ask(
            "Apply this project's own ignore file and inline ignore comments? Choose yes only for code you trust.",
            default=False,
        )
        include_dependencies = Confirm.ask(
            "Run optional Python dependency audit? It contacts the advisory service with package names and versions.",
            default=False,
        )

        manifest = find_manifest(target)
        with console.status("[bold cyan]Scanning source and configuration files…"):
            findings, scan_coverage = scan_project_with_coverage(target)
            if manifest is not None:
                findings = dedupe([*scan_manifest(manifest, target), *findings])

        dependency_manifests: int | None = None
        if include_dependencies:
            with console.status("[bold cyan]Checking dependency advisories…"):
                dependency_findings, dependency_manifests = audit_requirements(target)
            findings.extend(dependency_findings)

        base = target if target.is_dir() else target.parent
        findings, suppressed = filter_findings(
            findings,
            base,
            load_ignore_rules(target, project_config=project_ignores),
            inline=project_ignores,
        )

        console.print()
        _render_scan(
            console, findings, target, manifest, dependency_manifests, suppressed,
            scan_coverage=scan_coverage,
        )
        _write_interactive_report(
            console, findings, target, dependency_manifests, scan_coverage
        )
        return 0
    except (ManifestError, ConfigError) as exc:
        error_message = Text("Configuration error: ", style="bold red")
        error_message.append(str(exc))
        console.print(error_message)
        return 2
    except DependencyAuditError as exc:
        error_message = Text("Dependency audit failed: ", style="bold red")
        error_message.append(str(exc))
        console.print(error_message)
        return 2
    except (KeyboardInterrupt, EOFError):
        console.print("\n[yellow]Scan cancelled.[/yellow]")
        return 130
    except OSError as exc:
        error_message = Text("Could not complete the scan: ", style="bold red")
        error_message.append(str(exc))
        console.print(error_message)
        return 2


@dataclass(frozen=True)
class StaticScan:
    """One static scan after suppressions and ``--min-severity``, ready for any report format."""

    target: Path
    manifest: Path | None
    findings: list[Finding]
    scan_coverage: ScanCoverage | None
    dependency_manifests: int | None
    suppressed: int
    hidden: int
    min_severity: str
    # What ``--min-severity`` left out: the gate rollup still counts it.
    hidden_findings: list[Finding]
    changed_from: str | None = None
    hidden_unchanged: int = 0

    @property
    def manifest_text(self) -> str | None:
        return str(self.manifest) if self.manifest is not None else None

    @property
    def shown_min(self) -> str | None:
        return self.min_severity if self.min_severity != "info" else None

    def report_kwargs(self) -> dict:
        """The arguments every static report renderer takes, by name."""
        return {
            "findings": self.findings,
            "scanned_path": str(self.target),
            "dependency_manifests": self.dependency_manifests,
            "manifest": self.manifest_text,
            "suppressed": self.suppressed,
            "min_severity": self.shown_min,
            "hidden": self.hidden,
            "scan_coverage": self.scan_coverage,
            "changed_from": self.changed_from,
            "hidden_unchanged": self.hidden_unchanged,
        }


def _check_min_severity(args: argparse.Namespace) -> bool:
    if args.fail_on != "none" and _SEVERITY_RANK[args.min_severity] < _SEVERITY_RANK[args.fail_on]:
        print(
            f"Error: --min-severity {args.min_severity} would hide {args.fail_on} findings that "
            f"--fail-on {args.fail_on} fails on. Use a --min-severity at or below --fail-on.",
            file=sys.stderr,
        )
        return False
    return True


def run_static_scan(args: argparse.Namespace) -> StaticScan | int:
    """The static scan as the options ask for it, or exit code 2 after printing why."""
    target = Path(args.path).expanduser().resolve()
    if not target.exists():
        print(f"Error: scan target does not exist: {target}", file=sys.stderr)
        return 2

    if args.config:
        manifest: Path | None = Path(args.config).expanduser()
        if not manifest.is_file():
            print(f"Error: manifest does not exist: {manifest}", file=sys.stderr)
            return 2
    else:
        manifest = find_manifest(target)

    # Source checks always run; a manifest only adds findings and can never hide them.
    findings, scan_coverage = scan_project_with_coverage(target)
    if manifest is not None:
        try:
            findings = dedupe([*scan_manifest(manifest, target), *findings])
        except ManifestError as exc:
            print(f"Manifest error: {exc}", file=sys.stderr)
            return 2

    dependency_manifests: int | None = None
    if args.dependencies:
        try:
            dependency_findings, dependency_manifests = audit_requirements(target)
        except DependencyAuditError as exc:
            print(f"Dependency audit error: {exc}", file=sys.stderr)
            return 2
        findings.extend(dependency_findings)

    try:
        ignore_file = Path(args.ignore_file).expanduser() if args.ignore_file else None
        ignore_rules = load_ignore_rules(
            target, args.exclude, ignore_file, project_config=args.project_ignores
        )
    except ConfigError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2
    base = target if target.is_dir() else target.parent
    findings, suppressed = filter_findings(findings, base, ignore_rules, inline=args.project_ignores)
    reported, unchanged = findings, []
    if args.changed_from is not None:
        try:
            reported, unchanged = split_unchanged(findings, base, args.changed_from)
        except ChangedFilesError as exc:
            print(f"Error: --changed-from: {exc}", file=sys.stderr)
            return 2
    kept, hidden = filter_min_severity(reported, args.min_severity)
    shown = {id(finding) for finding in kept}
    if not args.project_ignores and ignore_file is None and (base / IGNORE_FILE).is_file():
        print(
            f"Note: {IGNORE_FILE} in the scanned project was not applied. "
            "Add --project-ignores if you trust this project.",
            file=sys.stderr,
        )
    return StaticScan(
        target=target,
        manifest=manifest,
        findings=kept,
        scan_coverage=scan_coverage,
        dependency_manifests=dependency_manifests,
        suppressed=suppressed,
        hidden=hidden,
        min_severity=args.min_severity,
        hidden_findings=[finding for finding in findings if id(finding) not in shown],
        changed_from=args.changed_from,
        hidden_unchanged=len(unchanged),
    )


def _show_static_text(args: argparse.Namespace, scan: StaticScan) -> None:
    """The static report for a reader: the table on a terminal, plain text otherwise."""
    if not args.plain and sys.stdout.isatty():
        _render_scan(
            Console(), scan.findings, scan.target, scan.manifest, scan.dependency_manifests,
            scan.suppressed, args.min_severity, scan.hidden, scan.scan_coverage,
            scan.changed_from, scan.hidden_unchanged,
        )
    else:
        print(text_report(**scan.report_kwargs()))


def static_exit_code(findings: list[Finding], fail_on: str, label: str = "") -> int:
    """0, or 1 (with a summary on stderr) when a finding is at or above ``--fail-on``.
    ``label`` names the findings in that summary (``static-scan `` in a combined run)."""
    if fail_on == "none":
        return 0
    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    threshold = severity_rank[fail_on]
    blocking = [
        finding
        for finding in sorted(findings, key=severity_sort_key)
        if finding.severity == "unknown" or severity_rank.get(finding.severity, 99) <= threshold
    ]
    if not blocking:
        return 0
    _print_fail_summary(blocking, fail_on, label)
    return 1


def combined_exit_code(*codes: int) -> int:
    """The worse of the two reports: 2 (error) before 1 (failed) before 0."""
    if 2 in codes:
        return 2
    return 1 if 1 in codes else 0


def _hidden(scan: StaticScan | None, runtime: RuntimeReport | None) -> dict[str, list[dict]]:
    """The findings ``--min-severity`` left out, as the gate rollup takes them."""
    return {
        "hidden_static": [finding_dict(f) for f in scan.hidden_findings] if scan else [],
        "hidden_runtime": [alert_dict(a) for a in runtime.hidden_alerts] if runtime else [],
    }


def _run_files(args: argparse.Namespace) -> list[Path]:
    """Every file this run was given or wrote, which the default HTML page must not replace."""
    named = (
        args.path, args.output, args.runtime_result, args.ledger, args.anchor, args.database,
        args.database_anchor, args.config, args.ignore_file,
    )
    return [Path(value).expanduser() for value in named if value]


def _finish_html(
    args: argparse.Namespace,
    code: int,
    *,
    static: dict | None,
    runtime: dict | None,
    target: Path | None,
    results: Path | None,
    hidden: dict[str, list[dict]],
) -> int:
    """Write the HTML report for this run and print its link as the last line; return the exit
    code. The default file is an extra: failing to write it warns and keeps ``code``. With
    ``--format html`` the page is the report itself, so a write failure exits 2."""
    explicit = args.format == "html"
    if code == 2 or (args.no_html and not explicit):
        return code
    document = build_assessment(
        static, runtime, **hidden,
        result=run_result(static, runtime, fail_on=args.fail_on, exit_code=code),
    )
    if explicit and not args.output:
        # Bytes, not text: the page declares UTF-8 and its CSP hashes the exact script, so the
        # console code page (cp1252 on Windows) or \r\n line endings would break both.
        return code if write_stdout(render_html(shareable(document)), "html") else 2
    if explicit:
        path: Path | None = Path(args.output).expanduser()
    else:
        try:
            path = default_path(target, results, avoid=_run_files(args))
        except (OSError, RuntimeError) as error:
            print(f"Warning: could not write the HTML report: {error}", file=sys.stderr)
            return code
    if path is None:
        print(
            "Note: no HTML report was written: its default location is inside the scanned"
            " project, or is a file of this run. Use --format html --output FILE to choose a place.",
            file=sys.stderr,
        )
        return code
    try:
        written = write_html(document, path)
    except OSError as error:
        print(
            f"{'Error' if explicit else 'Warning'}: could not write the HTML report to {path}:"
            f" {error}",
            file=sys.stderr,
        )
        return 2 if explicit else code
    sys.stdout.flush()
    _print_report_link(written.as_uri(), plain=args.plain)
    return code


def _print_report_link(uri: str, *, plain: bool) -> None:
    """The last line on stderr. The link is blue on a terminal; with ``--plain``, NO_COLOR or
    redirected output the line is plain text."""
    label = "Full report (contains findings, share with care): "
    if plain or not sys.stderr.isatty():
        print(f"{label}{uri}", file=sys.stderr)
        return
    # soft_wrap keeps the link on one logical line, so the terminal can still open it.
    Console(stderr=True, highlight=False).print(
        Text.assemble(label, (uri, "bold underline bright_blue")), soft_wrap=True
    )


def _runtime_paths(args: argparse.Namespace) -> dict:
    return {
        "ledger": Path(args.ledger).expanduser() if args.ledger else None,
        "anchor": Path(args.anchor).expanduser() if args.anchor else None,
        "database": Path(args.database).expanduser() if args.database else None,
        "database_anchor": (
            Path(args.database_anchor).expanduser() if args.database_anchor else None
        ),
    }


def _needs_full_report(args: argparse.Namespace) -> bool:
    """Whether this run writes JSON or HTML, the only reports with the recorded traffic."""
    return args.format in {"json", "html"} or not args.no_html


def _runtime_main(args: argparse.Namespace) -> int:
    """``agent-latch --runtime-result CSV``: the runtime report alone. Nothing is scanned, so the
    HTML report always goes beside the results file."""
    if not _check_min_severity(args):
        return 2
    runtime = collect_runtime_report(
        Path(args.runtime_result).expanduser(), Path(args.path).expanduser().resolve(),
        min_severity=args.min_severity, full=_needs_full_report(args), **_runtime_paths(args),
    )
    if isinstance(runtime, int):
        return runtime
    if args.format == "html" and not args.output:
        code = runtime_exit_code(runtime, args.fail_on)
        if code != 2:
            print_runtime_summary(runtime)
    else:
        machine = args.format in {"json", "sarif"}
        code = render_runtime_report(
            runtime, plain=args.plain, fail_on=args.fail_on,
            output_format=args.format if machine else "text",
            output=Path(args.output).expanduser() if machine and args.output else None,
            ledger_rows_limit=args.ledger_rows,
        )
    if code == 2:
        return code
    return _finish_html(
        args, code, static=None, runtime=runtime_dict(runtime, ledger_rows_limit=args.ledger_rows),
        target=None, results=runtime.csv_path, hidden=_hidden(None, runtime),
    )


def _combined_main(args: argparse.Namespace) -> int:
    """``agent-latch scan PROJECT --runtime-result CSV``: the static scan and the runtime report in
    one run. Text shows both reports; JSON writes the combined assessment."""
    if args.format == "sarif":
        print(
            "Error: a combined run (scan with --runtime-result) writes text or json. For SARIF,"
            " run the static scan and the runtime report separately.",
            file=sys.stderr,
        )
        return 2
    if args.format == "text" and args.output:
        print(
            "Error: a combined run writes --output only with --format json or html",
            file=sys.stderr,
        )
        return 2
    if not _check_min_severity(args):
        return 2
    scan = run_static_scan(args)
    if isinstance(scan, int):
        return scan
    runtime = collect_runtime_report(
        Path(args.runtime_result).expanduser(), scan.target,
        min_severity=args.min_severity, full=_needs_full_report(args), **_runtime_paths(args),
    )
    if isinstance(runtime, int):
        return runtime
    hidden = _hidden(scan, runtime)
    if args.format == "json":
        if runtime.ledger_missing:
            return runtime_exit_code(runtime, args.fail_on)  # prints why, exit 2
        static = report_dict(**scan.report_kwargs())
        runtime_doc = runtime_dict(runtime, ledger_rows_limit=args.ledger_rows)
        code = combined_exit_code(
            static_exit_code(scan.findings, args.fail_on, "static-scan "),
            runtime_exit_code(runtime, args.fail_on),
        )
        result = run_result(static, runtime_doc, fail_on=args.fail_on, exit_code=code)
        document = build_assessment(static, runtime_doc, result=result, **hidden)
        text = escape_surrogates(json.dumps(document, indent=2, ensure_ascii=False))
        count = len(scan.findings) + len(runtime.alerts)
        if args.output:
            if not write_private_report(text, Path(args.output).expanduser(), "json", count):
                return 2
        else:
            if not write_stdout(text + "\n", "json"):
                return 2
            print_runtime_summary(runtime)  # the report is on stdout; the verdicts go to stderr
        return _finish_html(args, code, static=static, runtime=runtime_doc,
                            target=scan.target, results=runtime.csv_path, hidden=hidden)
    if args.format == "html" and not args.output:
        # The page is on stdout, so the reports' summaries go to stderr.
        if runtime.ledger_missing:
            return runtime_exit_code(runtime, args.fail_on)
        static_code = static_exit_code(scan.findings, args.fail_on, "static-scan ")
        print_runtime_summary(runtime)
        code = combined_exit_code(static_code, runtime_exit_code(runtime, args.fail_on))
    else:
        # Each report is followed by its own failure summary, so the two never read as one count.
        _show_static_text(args, scan)
        static_code = static_exit_code(scan.findings, args.fail_on, "static-scan ")
        print()
        runtime_code = render_runtime_report(
            runtime, plain=args.plain, fail_on=args.fail_on, ledger_rows_limit=args.ledger_rows
        )
        code = combined_exit_code(static_code, runtime_code)
    if code == 2:
        return code
    return _finish_html(
        args, code, static=report_dict(**scan.report_kwargs()),
        runtime=runtime_dict(runtime, ledger_rows_limit=args.ledger_rows),
        target=scan.target, results=runtime.csv_path, hidden=hidden,
    )


def _demo_main(argv: list[str]) -> int:
    """``agent-latch demo``: write the example project, then scan it like any other project."""
    parser = argparse.ArgumentParser(
        prog="agent-latch demo",
        description=(
            "Scan a deliberately insecure example agent that ships with AgentLatch. Its files are"
            " written to a folder so you can open the lines the findings point to. Nothing in it"
            " is run, and nothing leaves your machine."
        ),
        formatter_class=RawDescriptionRichHelpFormatter,
    )
    parser.add_argument(
        "--dir",
        metavar="DIR",
        help="Where to write the example (default: ~/agent-latch/demo/vulnerable-agent)",
    )
    parser.add_argument("--plain", action="store_true", help="Plain-text report even in a terminal")
    parser.add_argument("--no-html", action="store_true", help="Do not write the HTML report")
    args = parser.parse_args(argv)
    try:
        target = Path(args.dir).expanduser() if args.dir else default_demo_dir()
        kept = write_demo_project(target)
    except (OSError, RuntimeError) as error:
        print(f"Error: could not write the demo project: {error}", file=sys.stderr)
        return 2
    # Before the scan, so the HTML report link stays the last line.
    print(
        f"Demo: a deliberately insecure example agent in {target}\n"
        "These findings are planted. Scan your own project with: agent-latch scan PATH",
        file=sys.stderr,
    )
    if kept:
        print(
            f"Note: kept your changed file(s): {', '.join(kept)}. Delete the folder to reset.",
            file=sys.stderr,
        )
    flags = [flag for flag, on in (("--plain", args.plain), ("--no-html", args.no_html)) if on]
    return main(["scan", str(target), *flags])


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    # "scan" is an optional verb; `agent-latch <path>` keeps working. Use ./scan for a folder named scan.
    # With --runtime-result, the verb also runs the static scan (a combined run).
    if argv[:1] == ["demo"]:
        return _demo_main(argv[1:])
    if argv[:1] == ["init"]:
        return init_main(argv[1:])
    explicit_scan = argv[:1] == ["scan"]
    if explicit_scan:
        argv = argv[1:]
    args = build_parser().parse_args(argv)
    if args.anchor is not None and args.ledger is None:
        print("Error: --anchor needs --ledger", file=sys.stderr)
        return 2
    if args.database_anchor is not None and args.database is None:
        print("Error: --database-anchor needs --database", file=sys.stderr)
        return 2
    if args.no_html and args.format == "html":
        print("Error: --no-html cannot be used with --format html", file=sys.stderr)
        return 2
    if args.database is not None and args.runtime_result is None:
        print("Error: --database needs --runtime-result", file=sys.stderr)
        return 2
    if args.changed_from is not None and (
        args.interactive or (args.runtime_result is not None and not explicit_scan)
    ):
        print("Error: --changed-from needs a static scan without --interactive", file=sys.stderr)
        return 2
    if args.runtime_result is not None:
        if args.ledger_rows < 0:
            print("Error: --ledger-rows must be 0 or more", file=sys.stderr)
            return 2
        if explicit_scan:
            return _combined_main(args)
        return _runtime_main(args)
    if args.interactive:
        return interactive_main()

    if not _check_min_severity(args):
        return 2
    scan = run_static_scan(args)
    if isinstance(scan, int):
        return scan

    if args.format == "html":
        if args.output:
            _show_static_text(args, scan)  # the page goes to the file; the terminal gets the table
    elif args.format == "text" and not args.output:
        _show_static_text(args, scan)
    else:
        renderer = {"json": json_report, "sarif": sarif_report, "text": text_report}[args.format]
        report = renderer(**scan.report_kwargs())
        if args.output:
            if not write_report_file(report, Path(args.output).expanduser(), args.format,
                                     len(scan.findings)):
                return 2
        else:
            print(report)
    code = static_exit_code(scan.findings, args.fail_on)
    return _finish_html(args, code, static=report_dict(**scan.report_kwargs()), runtime=None,
                        target=scan.target, results=None, hidden=_hidden(scan, None))


if __name__ == "__main__":
    raise SystemExit(main())
