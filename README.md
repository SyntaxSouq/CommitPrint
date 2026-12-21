<p align="center"><img src="assets/logo.png" alt="CommitPrint" width="128"></p>
<h1 align="center">CommitPrint</h1>
<p align="center"><strong>Your code is public. Your routine doesn't have to be.</strong><br>Read-only Git metadata privacy self-audit.</p>
<p align="center">
<a href="LICENSE"><img alt="MIT" src="https://img.shields.io/badge/license-MIT-blue"></a>
<a href="https://pypi.org/project/commitprint/"><img alt="PyPI" src="https://img.shields.io/pypi/v/commitprint"></a>
<a href="https://github.com/SyntaxSouq/CommitPrint/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/SyntaxSouq/CommitPrint/ci.yml?branch=main"></a>
<img alt="Python" src="https://img.shields.io/badge/python-3.11%2B-blue">
</p>
<p align="center"><img src="assets/demo.gif" alt="Synthetic repository self-audit with exposed example.org email" width="820"><br><sub>Generated from synthetic data by scripts/make_assets.py.</sub></p>

## TL;DR

```sh
pipx install commitprint  # or: uv tool install commitprint
commitprint scan . --fail-on high
```

v0.1.0 is a local MVP until published. Use the source install below in the meantime.

## What it does

| Finding | Severity | Evidence |
|---|---|---|
| Non-GitHub-noreply / hostname-style email | high | Author and committer addresses, including `@localhost` / `@*.local` |
| Name variants | medium | Different names with the same email, not unrelated contributors |
| Dominant recorded UTC offset | medium | Coarse compatible region band; never a location claim |
| Multiple offsets | low | May reflect DST, travel or configuration |
| 24×7 heatmap / six-hour quiet window | info | Author local wall-clock times; not proof of sleep |
| Signing key IDs | info | Public key identifiers reported by Git |

Rich tables, an ASCII heatmap, JSON reports and severity-based exit codes. It never edits Git configuration or history.

## Why it exists

| Approach | Metadata risk findings | Activity context | CI threshold | Never rewrites history |
|---|:---:|:---:|:---:|:---:|
| `git log` | manual | manual | custom script | ✅ |
| Secret scanners | secrets-focused | ❌ | ✅ | ✅ |
| History rewrite tools | manual | ❌ | ❌ | ❌ |
| **CommitPrint** | ✅ | ✅ | ✅ | ✅ |

## Install

Python 3.11+ and Git. CommitPrint is **not published on PyPI**, so you install it from
this repository. `scan` and `fix` run entirely offline; only `user` (which audits your
public GitHub activity) needs a personal access token.

### Easiest — one command (if you already have `pipx`)

```sh
pipx install git+https://github.com/SyntaxSouq/CommitPrint.git
```

### Step-by-step (from a fresh Debian/Ubuntu terminal)

```sh
# 1. tools
sudo apt update && sudo apt install -y git python3 python3-pip pipx
pipx ensurepath            # close and reopen the terminal once
# 2. download + install
git clone https://github.com/SyntaxSouq/CommitPrint.git
cd CommitPrint
pipx install .             # or: uv tool install .
```

### Check

```sh
commitprint --help
commitprint scan .         # audit the current repository
```

## Usage

```sh
commitprint scan /path/to/your/repo
commitprint scan . --all-refs --json audit.json --fail-on medium
commitprint fix . --handle YOUR-HANDLE --name 'Your Name'
# GITHUB_TOKEN must belong to HANDLE; set it privately in your shell.
commitprint user YOUR-HANDLE
```

`scan` reads raw stored identities (not mailmap-normalized names), author and committer dates. `--all-refs` includes all local refs; it does not fetch. Exit codes: 0 successful audit, 1 threshold met, 2 invalid input or operation error. `--fail-on` accepts low, medium or high. JSON contains findings, evidence, offset counts, heatmap and limitations. Treat exported reports as sensitive.

`user` first checks `/user` against HANDLE and refuses a mismatch. It samples your public events and recent own commits in your public repositories (30 repos, 30 commits per repo, 100 events). This is bounded coverage, not a full-history scan. Private repositories and other contributors' authored commits are excluded; rate-limit exhaustion stops the audit.

`fix` only prints future-only email/date advice and `.mailmap` content. A mailmap changes display, not stored commits. The optional `git filter-repo` command is printed with a force-push warning and **never executed**. Forks and caches retain old identities.

### GitHub Action

```yaml
permissions:
  contents: read
steps:
  - uses: actions/checkout@v4
    with:
      fetch-depth: 0
  - uses: SyntaxSouq/CommitPrint@v0.1.0
    with:
      fail-on: high
```

The composite action installs from its checked-out version. Use a full commit SHA for stronger supply-chain pinning. GitHub logs will contain finding evidence: review log visibility and retention. On a multi-author repo, findings apply to all checked-out contributors; use this only with their authorization.

## Privacy & ethics

Self-audit only. Local `scan` makes no network requests; `user` contacts GitHub only and requires your own token. No telemetry. Offsets, quiet windows and name variants are heuristics; scheduled jobs, mixed contributors, sparse data and forged metadata can mislead. It is not an attribution system or an anonymity guarantee.

## Stack context

**Rotate → Automate → Verify → Prevent**: [ShadowShift](https://github.com/SyntaxSouq/ShadowShift) rotates; [GNOME extensions](https://github.com/SyntaxSouq/Gnome-Extensions) and this Action automate; [TraceZero](https://github.com/SyntaxSouq/TraceZero), CommitPrint and [Unvoice](https://github.com/SyntaxSouq/Unvoice) verify. ClipSentry and TunnelGuard are roadmap items only.

## Roadmap

- [ ] Per-identity activity reports for authorized team audits.
- [ ] Broader GitHub pagination with explicit request budgets.
- [ ] Homebrew packaging.

## Contributing

```sh
uv run --extra dev pytest
uv run --extra dev ruff check src tests scripts
uv run --extra dev ruff format --check src tests scripts
uv run --extra dev python scripts/make_assets.py
uv build
```

Tests use synthetic temporary Git repos and mocked GitHub responses. Do not submit real personal metadata in fixtures or screenshots.

## License

[MIT](LICENSE).
