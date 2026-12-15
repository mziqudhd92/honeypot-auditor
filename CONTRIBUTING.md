# Contributing

Thanks for helping improve Honeypot Auditor.

Human credits live in [CONTRIBUTORS.md](CONTRIBUTORS.md). Significant PRs are also thanked in
[CHANGELOG.md](CHANGELOG.md) for the release that ships them.

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
uv sync --locked --extra full --extra dev --extra security
make test          # fast unit tests (no coverage)
make test-cov      # branch coverage + HTML report
make lint          # Ruff lint, format, and mypy
make security      # Semgrep, Bandit, dependencies, and secret history
```

On Windows PowerShell, activate with `.\.venv\Scripts\Activate.ps1` and run the commands
shown in the Makefile directly if `make` is unavailable. CI includes a native Windows job.

## Coverage

Configuration lives in `pyproject.toml` under `[tool.coverage.*]` (single source of truth).

| Command | Purpose |
|---------|---------|
| `make test` | Unit tests only, with coverage disabled |
| `make test-cov` | Unit tests with branch coverage and an HTML report in `htmlcov/index.html` |
| `pytest` | Coverage + terminal/XML/HTML reports; fails under **80%** |

CI runs a dedicated **coverage** job on Python 3.12 and uploads `coverage.xml` + `htmlcov/` as a workflow artifact (`coverage-report`). The Linux version matrix covers Python 3.11 through 3.14. The coverage job also runs `make lint`.

Docker golden tests run separately. With the benchmark Compose fixtures running, use
`HPA_REQUIRE_GOLDEN_FIXTURES=1 pytest --no-cov -m integration` to fail on unavailable services.

When changing probe or scoring logic, add or update tests and keep `make test-cov` green before opening a PR.

The following replay and fixture instructions apply to the `v1.4.1` release checkout.

The fixture images are pinned by digest. The nginx control must stay clean,
Cowrie SSH must retain its confirmed verdict, and Dionaea’s HTTP listener
must retain its inconclusive verdict with evidence of a silent connection.
When updating a digest, verify the observed outcome before changing the expectation.

`pytest --no-cov tests/test_wire_parser_properties.py` runs the deterministic
BGP, NFS and SNMP corpus offline, including every truncation of generated
frames. The child process has a 30-second deadline and an 8 MiB traced Python
allocation budget.

### RTSP and IRC conformance replays

Run `pytest --no-cov -m replay tests/test_rtsp_irc_conformance.py` to replay
the stored MediaMTX RTSP and Ergo IRC exchanges. The JSON fixtures include
both sides of each exchange and the image digest. The tests read the files
locally and apply no Honeyscore. The live reference captures cover RTSP 1.0
and untagged IRC. Separate synthetic cases cover malformed framing and RTSP
2.0 body length.

- RTSP accepts a repeated status when the reply carries the correct request
  sequence number. It rejects a response reused with the wrong CSeq.
  [RTSP 1.0, RFC 2326 §12.17](https://www.rfc-editor.org/rfc/rfc2326.html#section-12.17) ·
  [RTSP 2.0, RFC 7826 §18.20](https://www.rfc-editor.org/rfc/rfc7826.html#section-18.20)
- IRC accepts an identical PONG for the same token and rejects a PONG with a
  stale token. Classic messages use CRLF framing and fit in 512 octets.
  [IRC framing, RFC 2812 §2.3](https://www.rfc-editor.org/rfc/rfc2812.html#section-2.3) ·
  [Client-facing PONG format](https://modern.ircdocs.horse/#pong-message)

## Code conventions

- Probes deliberately **contain their own exceptions**: a probe wraps its socket work in
  `except Exception` that records the failure into indicator meta, so one broken protocol
  never kills an audit. Keep new probes in that style, and never swallow an exception
  without recording or debug-logging it.
- By participating in this project you agree to the
  [Code of Conduct](CODE_OF_CONDUCT.md).

## Pull requests

1. Fork and create a feature branch.
2. Add or update tests for behavior changes.
3. Run `make test-cov`, `make lint` (Ruff plus mypy), and `make security`.
4. Keep probes **non-destructive** — banner/state checks only.
5. Do not add exploit payloads or third-party honeypot product names in shipped strings (use neutral “low-interaction emulator” language).
6. Prefer **small, focused PRs** (one theme: protocol probe · scoring/schema · CI/docs). Mega-PRs are hard to review.
7. Do **not** mix pure `ruff format` / import churn with behavior changes — land formatting as a separate `chore:` PR so `git blame` stays useful.

Security-tool suppressions must be line-scoped, identify the exact rule, and have an adjacent
reason explaining why the construct is necessary. Never add a repository-wide rule exclusion to
make a pull request pass. Synthetic secret fixtures must use an inline allowlist marker or an exact
historical fingerprint; real credentials must never enter the repository.

Required reviewers are listed in `.github/CODEOWNERS` (analyzer, probes, plugins, reporters, workflows).

## Commit messages

Use conventional prefixes: `feat:`, `fix:`, `docs:`, `test:`, `chore:`.

## Documentation

Docs live under [`docs/`](docs/README.md). The hub lists the **doc ↔ code contract**:

- New protocol → `docs/strategies/<proto>/README.md`, transport stub under `docs/tcp/` or
  `docs/udp/`, rows in README + `docs/strategies/README.md`, CHANGELOG Unreleased, and the
  inventory table in `docs/README.md`.
- New CLI flag → `docs/CLI.md` + README usage if user-facing.
- New `--deep` indicator → `docs/DEEP.md` + a line in `docs/SCORING.md` when it affects weights.
- Do not document features that are not in `main` yet; do not leave code features without a
  strategy guide or CLI note.

## Scope

In scope: new protocol tells, clearer scoring, docs, optional intel providers with explicit opt-in.

Out of scope: unauthorized scanning features, auto-exploitation, removing the public-IP authorization gate.
