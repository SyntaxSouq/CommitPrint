"""Git log parsing and deliberately conservative metadata heuristics."""

from __future__ import annotations

import re
import subprocess
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from . import __version__

LEVELS = {"info": 0, "low": 1, "medium": 2, "high": 3}
FORMAT = "%H%x1f%an%x1f%ae%x1f%cn%x1f%ce%x1f%at%x1f%ai%x1f%ct%x1f%ci%x1f%GK%x1e"
NOREPLY = re.compile(r"^(?:\d+\+)?[a-z0-9-]+@users\.noreply\.github\.com$", re.I)


@dataclass(frozen=True)
class Commit:
    sha: str
    author_name: str
    author_email: str
    committer_name: str
    committer_email: str
    author_time: int
    author_offset: str
    committer_time: int
    committer_offset: str
    signing_key: str = ""


def offset_minutes(offset: str) -> int:
    if not re.fullmatch(r"[+-]\d{4}", offset):
        raise ValueError("Invalid Git UTC offset")
    hours, minutes = int(offset[1:3]), int(offset[3:5])
    if hours > 23 or minutes > 59:
        raise ValueError("Invalid Git UTC offset")
    return (hours * 60 + minutes) * (-1 if offset[0] == "-" else 1)


def parse_log(raw: str) -> list[Commit]:
    commits = []
    for record in raw.split("\x1e"):
        record = record.strip("\n\r")
        if not record:
            continue
        fields = record.split("\x1f")
        if len(fields) != 10:
            raise ValueError("Malformed Git log record (unexpected control characters)")
        sha, an, ae, cn, ce, at, ai, ct, ci, key = fields
        ao, co = ai.rsplit(" ", 1)[-1], ci.rsplit(" ", 1)[-1]
        offset_minutes(ao)
        offset_minutes(co)
        commits.append(Commit(sha, an, ae, cn, ce, int(at), ao, int(ct), co, key))
    return commits


def read_git(path: Path, all_refs: bool = False) -> list[Commit]:
    command = [
        "git",
        "--no-pager",
        "-C",
        str(path.resolve()),
        "log",
        "--no-show-signature",
        f"--format={FORMAT}",
    ]
    if all_refs:
        command.append("--all")
    result = subprocess.run(command, capture_output=True, text=True, errors="replace", timeout=60)
    if result.returncode:
        # Empty repositories are valid audits; other Git errors remain errors.
        check = subprocess.run(
            ["git", "-C", str(path.resolve()), "rev-parse", "--git-dir"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if check.returncode == 0 and "does not have any commits yet" in result.stderr:
            return []
        raise ValueError("Cannot read Git history; check PATH and repository access")
    return parse_log(result.stdout)


def region_band(offset: str) -> str:
    hours = offset_minutes(offset) / 60
    if hours <= -3:
        return "Americas-compatible offsets"
    if hours <= 3:
        return "Europe/Africa/Atlantic-compatible offsets"
    if hours <= 9:
        return "Asia-compatible offsets"
    return "Pacific-compatible offsets"


def analyze(commits: list[Commit]) -> dict:
    findings = []

    def add(code: str, severity: str, summary: str, evidence: object) -> None:
        findings.append(dict(code=code, severity=severity, summary=summary, evidence=evidence))

    emails = Counter(e for c in commits for e in (c.author_email, c.committer_email))
    for email, count in sorted(emails.items()):
        if not NOREPLY.fullmatch(email):
            domain = email.rpartition("@")[2].lower()
            hostname = domain in ("localhost", "local") or domain.endswith(".local")
            add(
                "hostname_email" if hostname else "exposed_email",
                "high",
                "Hostname-style email exposed" if hostname else "Non-GitHub-noreply email exposed",
                {"email": email, "occurrences": count},
            )
    # Variants for one email are stronger evidence than names of unrelated contributors.
    names: dict[str, set[str]] = {}
    for c in commits:
        for email, name in ((c.author_email, c.author_name), (c.committer_email, c.committer_name)):
            names.setdefault(email.lower(), set()).add(name)
    for email, variants in sorted(names.items()):
        if len(variants) > 1:
            add(
                "name_variants",
                "medium",
                "Multiple names used with the same email",
                {"email": email, "names": sorted(variants)},
            )
    offsets = Counter(o for c in commits for o in (c.author_offset, c.committer_offset))
    if offsets:
        dominant, count = sorted(offsets.items(), key=lambda pair: (-pair[1], pair[0]))[0]
        add(
            "dominant_offset",
            "medium",
            "Dates expose a dominant UTC offset (not a location)",
            {
                "offset": dominant,
                "fraction": round(count / sum(offsets.values()), 3),
                "region_band": region_band(dominant),
                "caveat": "Offsets can be configured or forged.",
            },
        )
        if len(offsets) > 1:
            add(
                "multiple_offsets",
                "low",
                "Multiple offsets: DST, travel or configuration changes",
                dict(sorted(offsets.items())),
            )
    heatmap = [[0] * 24 for _ in range(7)]
    for c in commits:
        local = datetime.fromtimestamp(c.author_time, UTC) + timedelta(
            minutes=offset_minutes(c.author_offset)
        )
        heatmap[local.weekday()][local.hour] += 1
    hours = [sum(row[h] for row in heatmap) for h in range(24)]
    quiet = min(range(24), key=lambda start: sum(hours[(start + i) % 24] for i in range(6)))
    if commits:
        add(
            "activity_window",
            "info",
            "Activity and quiet window in recorded author local time",
            {
                "quiet_start_hour": quiet,
                "quiet_end_hour": (quiet + 6) % 24,
                "caveat": "Not proof of sleep; mixed contributors and sparse samples mislead.",
            },
        )
    keys = sorted({c.signing_key for c in commits if c.signing_key})
    if keys:
        add("signing_keys", "info", "Public signing key identifiers exposed", keys)
    return {
        "tool": "commitprint",
        "version": __version__,
        "commit_count": len(commits),
        "findings": findings,
        "offset_counts": dict(sorted(offsets.items())),
        "heatmap": heatmap,
        "heatmap_time_basis": "recorded author local time",
        "quiet_window": {"start": quiet, "end": (quiet + 6) % 24} if commits else None,
        "warnings": ["Heuristics, not attribution. Audit only repositories you own or may audit."],
    }


def fails(report: dict, threshold: str | None) -> bool:
    return threshold is not None and any(
        LEVELS[f["severity"]] >= LEVELS[threshold] for f in report["findings"]
    )


def remediation(commits: list[Commit], handle: str, name: str) -> str:
    import shlex

    if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?", handle):
        raise ValueError("Use a valid GitHub handle")
    if any(ch in name for ch in "\r\n<>\x00"):
        raise ValueError("Name cannot contain line breaks or mailmap delimiters")
    email = f"{handle}@users.noreply.github.com"
    entries = sorted(
        {(c.author_name, c.author_email) for c in commits}
        | {(c.committer_name, c.committer_email) for c in commits}
    )
    lines = [
        "Printed advice only; no files or Git configuration changed.",
        f"git config user.email {shlex.quote(email)}",
        "Use your exact ID+handle noreply address from GitHub Settings > Emails if available.",
        "TZ=UTC git commit  # applies UTC to new author/committer dates",
        "For a new author date: git commit --date='2026-01-01T12:00:00+00:00'",
        "Author --date alone does NOT change the committer date.",
        "Review this generated .mailmap (it only changes display, not stored commits):",
    ]
    for old_name, old_email in entries:
        if any(ch in old_name + old_email for ch in "\r\n<>\x00"):
            lines.append("# Skipped unsafe mailmap identity; inspect it manually.")
        else:
            lines.append(f"{name} <{email}> {old_name} <{old_email}>")
    lines.extend(
        [
            "Optional history rewrite, NEVER executed by CommitPrint:",
            "git filter-repo --mailmap .mailmap",
            "WARNING: rewrites commit IDs, invalidates signatures and may require a force-push.",
            "Coordinate with collaborators; old emails remain in forks and caches.",
        ]
    )
    return "\n".join(lines)
