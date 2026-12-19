"""Bounded GitHub API self-audit; refuses other users before reading their data."""

from __future__ import annotations

import re
from datetime import datetime

import httpx

from .audit import Commit


class AuditError(ValueError):
    """Safe-to-display audit failure (never includes tokens or response bodies)."""


def _get(client: httpx.Client, path: str, **params):
    response = client.get(path, params=params)
    if response.status_code != 200:
        raise AuditError(
            f"GitHub API returned HTTP {response.status_code}; check access/rate limits"
        )
    remaining = response.headers.get("X-RateLimit-Remaining")
    if remaining is not None and int(remaining) <= 1:
        raise AuditError("GitHub rate limit nearly exhausted; retry after its reset")
    return response.json()


def _date(value: str) -> tuple[int, str]:
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.utcoffset() is None:
        raise AuditError("GitHub returned a date without an offset")
    minutes = int(dt.utcoffset().total_seconds() // 60)
    sign = "-" if minutes < 0 else "+"
    hours, minute = divmod(abs(minutes), 60)
    return int(dt.timestamp()), f"{sign}{hours:02d}{minute:02d}"


def _commit(item: dict, handle: str) -> Commit | None:
    # Other contributors' metadata is explicitly out of scope.
    if (item.get("author") or {}).get("login", "").casefold() != handle.casefold():
        return None
    data = item["commit"]
    author, committer = data["author"], data["committer"]
    at, ao = _date(author["date"])
    ct, co = _date(committer["date"])
    # REST commit verification does not expose a dependable key ID.
    return Commit(
        item["sha"],
        author["name"],
        author["email"],
        committer["name"],
        committer["email"],
        at,
        ao,
        ct,
        co,
    )


def audit_user(
    handle: str, token: str, client: httpx.Client | None = None
) -> tuple[list[Commit], dict]:
    if not token:
        raise AuditError("Set GITHUB_TOKEN for your own account; self-audit only")
    if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?", handle):
        raise AuditError("Invalid GitHub handle")
    if client is None:
        with httpx.Client(
            base_url="https://api.github.com",
            timeout=30,
            follow_redirects=False,
            headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"},
        ) as owned:
            return audit_user(handle, token, owned)
    login = _get(client, "/user")["login"]
    if login.casefold() != handle.casefold():
        raise AuditError("Refused: GITHUB_TOKEN login must equal HANDLE (self-audit only)")
    commits: dict[str, Commit] = {}
    events = _get(client, f"/users/{handle}/events/public", per_page=100)
    repos = _get(
        client, "/user/repos", visibility="public", affiliation="owner", sort="pushed", per_page=30
    )
    repo_count = 0
    for repo in repos:
        if repo.get("private") or repo["owner"]["login"].casefold() != login.casefold():
            continue
        full_name = repo["full_name"]
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", full_name):
            raise AuditError("Unexpected repository name")
        # Ignore empty repositories without treating every 409 as a valid result.
        if repo.get("size") == 0:
            continue
        repo_count += 1
        for item in _get(client, f"/repos/{full_name}/commits", author=handle, per_page=30):
            commit = _commit(item, handle)
            if commit:
                commits[commit.sha] = commit
    # Public events provide additional recent own commits that are no longer on HEAD.
    fetched = 0
    owned_names = {
        r["full_name"]
        for r in repos
        if r["owner"]["login"].casefold() == login.casefold() and not r.get("private")
    }
    for event in events:
        name = event.get("repo", {}).get("name")
        if event.get("type") != "PushEvent" or name not in owned_names:
            continue
        for entry in event.get("payload", {}).get("commits", []):
            sha = entry.get("sha", "")
            if sha in commits or not re.fullmatch(r"[a-fA-F0-9]{40}", sha) or fetched >= 30:
                continue
            fetched += 1
            commit = _commit(_get(client, f"/repos/{name}/commits/{sha}"), handle)
            if commit:
                commits[commit.sha] = commit
    return list(commits.values()), {
        "public_events": len(events),
        "repos_scanned": repo_count,
        "coverage": "Bounded sample: 30 repos, 30 commits/repo, 100 events; not full history",
    }
