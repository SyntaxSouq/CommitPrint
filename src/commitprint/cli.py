"""CommitPrint commands. Only explicit JSON reports are written."""

from __future__ import annotations

import json
import os
import subprocess
from enum import StrEnum
from pathlib import Path

import httpx
import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

from . import __version__
from .audit import analyze, fails, read_git, remediation
from .github import audit_user

app = typer.Typer(no_args_is_help=True, help="Self-audit Git metadata. Never rewrites history.")
console = Console()


class Threshold(StrEnum):
    low = "low"
    medium = "medium"
    high = "high"


def show(report: dict) -> None:
    console.print(f"CommitPrint {__version__} · {report['commit_count']} commits")
    table = Table("Severity", "Finding", "Evidence")
    for finding in report["findings"]:
        table.add_row(
            finding["severity"],
            Text(finding["summary"]),
            Text(json.dumps(finding["evidence"], ensure_ascii=False)),
        )
    console.print(table)
    console.print("Recorded author local-time activity (Mon–Sun; 0–23 h):")
    console.print("    012345678901234567890123")
    maximum = max((max(row) for row in report["heatmap"]), default=0)
    for day, row in zip(
        ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"), report["heatmap"], strict=True
    ):
        symbols = "".join(
            "." if count == 0 else "123456789"[min(8, (count * 9 - 1) // max(1, maximum))]
            for count in row
        )
        console.print(f"{day} {symbols}")
    if report["quiet_window"]:
        quiet = report["quiet_window"]
        console.print(
            f"Inferred quiet window: {quiet['start']:02d}:00–{quiet['end']:02d}:00 (not proof of sleep)"
        )
    for warning in report["warnings"]:
        console.print(Text(warning))


def error(exc: Exception) -> None:
    # httpx/subprocess errors may contain sensitive URLs; display a fixed message for them.
    message = (
        str(exc) if isinstance(exc, ValueError) else "Operation failed; check Git/network access"
    )
    typer.echo(f"Error: {message}", err=True)
    raise typer.Exit(2)


def output(report: dict, json_file: Path | None) -> None:
    if json_file:
        json_file.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    show(report)


@app.command()
def scan(
    path: Path = typer.Argument(Path(".")),
    all_refs: bool = typer.Option(False, "--all-refs"),
    json_file: Path | None = typer.Option(None, "--json"),
    fail_on: Threshold | None = typer.Option(None, "--fail-on"),
) -> None:
    """Read local Git history; audit only repos you own or are authorized to audit."""
    try:
        report = analyze(read_git(path, all_refs))
        output(report, json_file)
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        error(exc)
    if fails(report, fail_on.value if fail_on else None):
        raise typer.Exit(1)


@app.command()
def user(handle: str, json_file: Path | None = typer.Option(None, "--json")) -> None:
    """Audit your own public GitHub events and recent commits (token login must match)."""
    try:
        commits, coverage = audit_user(handle, os.environ.get("GITHUB_TOKEN", ""))
        report = analyze(commits)
        report["github"] = coverage
        report["warnings"].append(coverage["coverage"])
        output(report, json_file)
    except (ValueError, OSError, httpx.HTTPError) as exc:
        error(exc)


@app.command()
def fix(
    path: Path = typer.Argument(Path(".")),
    handle: str = typer.Option("YOUR-HANDLE"),
    name: str = typer.Option("Your Name"),
) -> None:
    """Print future-only advice and a mailmap; never writes files/config or rewrites commits."""
    try:
        typer.echo(remediation(read_git(path), handle, name))
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        error(exc)


@app.command()
def version() -> None:
    typer.echo(__version__)


if __name__ == "__main__":
    app()
