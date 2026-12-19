import json
import os
import subprocess
from dataclasses import replace

import httpx
import pytest
from typer.testing import CliRunner

from commitprint.audit import Commit, analyze, fails, offset_minutes, parse_log, read_git
from commitprint.cli import app
from commitprint.github import AuditError, audit_user


@pytest.fixture
def repo(tmp_path):
    path = tmp_path / "repo"
    path.mkdir()
    subprocess.run(["git", "init", "-b", "main", str(path)], check=True, capture_output=True)
    for i, (name, email, date) in enumerate(
        [
            ("Demo", "demo@example.org", "2026-01-05T10:00:00+0200"),
            ("Demo Name", "demo@example.org", "2026-01-06T11:00:00+0300"),
            ("Demo", "demo@workstation.local", "2026-01-07T12:00:00+0200"),
        ]
    ):
        env = dict(
            os.environ,
            GIT_AUTHOR_NAME=name,
            GIT_COMMITTER_NAME=name,
            GIT_AUTHOR_EMAIL=email,
            GIT_COMMITTER_EMAIL=email,
            GIT_AUTHOR_DATE=date,
            GIT_COMMITTER_DATE=date,
        )
        subprocess.run(
            ["git", "-C", str(path), "commit", "--allow-empty", "-m", f"demo {i}"],
            env=env,
            check=True,
            capture_output=True,
        )
    return path


def test_raw_parsing_heatmap_offsets(repo):
    commits = read_git(repo)
    report = analyze(commits)
    assert len(commits) == 3
    assert commits[0].author_offset == "+0200"
    assert report["heatmap"][0][10] == 1
    assert report["heatmap"][1][11] == 1
    assert report["heatmap"][2][12] == 1
    assert sum(map(sum, report["heatmap"])) == 3
    findings = {f["code"]: f for f in report["findings"]}
    assert findings["exposed_email"]["severity"] == "high"
    assert findings["hostname_email"]["severity"] == "high"
    assert findings["name_variants"]["severity"] == "medium"
    assert findings["dominant_offset"]["evidence"]["offset"] == "+0200"
    assert findings["multiple_offsets"]["severity"] == "low"
    assert findings["activity_window"]["severity"] == "info"


def test_noreply_signing_thresholds():
    c = Commit(
        "a" * 40,
        "Demo",
        "123+demo@users.noreply.github.com",
        "Demo",
        "demo@users.noreply.github.com",
        0,
        "+0000",
        0,
        "+0000",
        "DEMO-KEY",
    )
    report = analyze([c])
    assert not fails(report, "high")
    assert fails(report, "medium") and fails(report, "low")
    assert any(f["code"] == "signing_keys" for f in report["findings"])
    assert not any(f["severity"] == "high" for f in report["findings"])
    assert fails(analyze([replace(c, author_email="demo@localhost")]), "high")
    assert offset_minutes("-0330") == -210
    with pytest.raises(ValueError):
        parse_log("broken\x1e")
    with pytest.raises(ValueError):
        offset_minutes("+2460")


def test_json_exit_fix_readonly(repo, tmp_path):
    runner = CliRunner()
    target = tmp_path / "report.json"
    before = subprocess.check_output(["git", "-C", str(repo), "show-ref"])
    result = runner.invoke(app, ["scan", str(repo), "--json", str(target), "--fail-on", "high"])
    assert result.exit_code == 1, result.output
    assert json.loads(target.read_text())["commit_count"] == 3
    assert runner.invoke(app, ["scan", str(repo)]).exit_code == 0
    assert runner.invoke(app, ["scan", str(repo), "--fail-on", "invalid"]).exit_code == 2
    fix = runner.invoke(app, ["fix", str(repo), "--handle", "Demo", "--name", "Demo"])
    assert fix.exit_code == 0, fix.output
    assert "git config user.email" in fix.output
    assert "TZ=UTC" in fix.output and ".mailmap" in fix.output
    assert "git filter-repo --mailmap" in fix.output and "force-push" in fix.output
    assert not (repo / ".mailmap").exists()
    assert subprocess.check_output(["git", "-C", str(repo), "show-ref"]) == before


def test_all_refs(repo):
    subprocess.run(["git", "-C", str(repo), "branch", "other", "HEAD~1"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "checkout", "--orphan", "unused"], check=True, capture_output=True
    )
    env = dict(
        os.environ,
        GIT_AUTHOR_NAME="Demo",
        GIT_COMMITTER_NAME="Demo",
        GIT_AUTHOR_EMAIL="demo@example.org",
        GIT_COMMITTER_EMAIL="demo@example.org",
    )
    subprocess.run(
        ["git", "-C", str(repo), "commit", "--allow-empty", "-m", "orphan"],
        env=env,
        check=True,
        capture_output=True,
    )
    assert len(read_git(repo)) == 1
    assert len(read_git(repo, True)) == 4


def test_empty_and_invalid(tmp_path):
    subprocess.run(["git", "init", str(tmp_path)], check=True, capture_output=True)
    assert read_git(tmp_path) == []
    assert not fails(analyze([]), "low")
    assert CliRunner().invoke(app, ["scan", str(tmp_path / "missing")]).exit_code == 2


def test_user_mismatch_before_reading():
    paths = []

    def handler(request):
        paths.append(request.url.path)
        return httpx.Response(200, json={"login": "somebody-else"})

    with httpx.Client(
        base_url="https://api.github.com", transport=httpx.MockTransport(handler)
    ) as c:
        with pytest.raises(AuditError, match="self-audit only"):
            audit_user("Demo", "mock-token", c)
    assert paths == ["/user"]


def test_user_own_commits_and_events():
    date = "2026-01-05T10:00:00+02:00"
    metadata = {"name": "Demo", "email": "demo@example.org", "date": date}
    item = {
        "sha": "a" * 40,
        "author": {"login": "Demo"},
        "commit": {"author": metadata, "committer": metadata},
    }

    def handler(request):
        path = request.url.path
        if path == "/user":
            data = {"login": "Demo"}
        elif path.endswith("events/public"):
            data = [
                {
                    "type": "PushEvent",
                    "repo": {"name": "Demo/repo"},
                    "payload": {"commits": [{"sha": "b" * 40}]},
                }
            ]
        elif path == "/user/repos":
            data = [{"full_name": "Demo/repo", "owner": {"login": "Demo"}, "size": 1}]
        elif path.endswith("/commits"):
            data = [item, dict(item, sha="c" * 40, author={"login": "other"})]
        else:
            data = dict(item, sha="b" * 40)
        return httpx.Response(200, json=data, headers={"X-RateLimit-Remaining": "200"})

    with httpx.Client(
        base_url="https://api.github.com", transport=httpx.MockTransport(handler)
    ) as c:
        commits, coverage = audit_user("demo", "mock-token", c)
    assert len(commits) == 2
    assert commits[0].author_offset == "+0200"
    assert coverage["repos_scanned"] == 1


def test_user_rate_and_missing_token():
    with pytest.raises(AuditError, match="GITHUB_TOKEN"):
        audit_user("Demo", "")
    transport = httpx.MockTransport(
        lambda r: httpx.Response(
            200, json={"login": "Demo"}, headers={"X-RateLimit-Remaining": "0"}
        )
    )
    with httpx.Client(base_url="https://api.github.com", transport=transport) as c:
        with pytest.raises(AuditError, match="rate limit"):
            audit_user("Demo", "mock-token", c)
