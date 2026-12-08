# Publishing to PyPI

Goal: `pip install honeypot-auditor` from [PyPI](https://pypi.org/project/honeypot-auditor/).

Repository: **https://github.com/mziqudhd92/honeypot-auditor**

## CI / release model

| Event | What runs |
|-------|-----------|
| Push / PR to `main` | Unit tests (3.11–3.14), ruff, coverage, build, security, golden |
| Push tag `vX.Y.Z` | Both publishers run `verify-release.yml` against the tagged commit. PyPI uploads the verified wheel and source distribution. GHCR builds and smoke-tests the image from the verified commit before pushing with provenance and SBOM attestations. |
| Dispatch GHCR with an existing `vX.Y.Z` tag | Runs the same verification before publishing the image. |
| GitHub Release `vX.Y.Z` | **`publish.yml`** → tests + version check + CycloneDX SBOM attached to the release (does **not** upload to PyPI) |

**Versions are not auto-bumped on push.** Bump `pyproject.toml` + `__init__.py`, update `CHANGELOG.md`, tag `vX.Y.Z`, push the tag, then optionally create a GitHub Release for notes.

## Trusted Publishing (required for CI uploads)

1. [pypi.org](https://pypi.org/) → project **honeypot-auditor** → **Publishing** → add publisher:
   - Owner: `mziqudhd92`
   - Repository: `honeypot-auditor`
   - Workflow: **`publish-pypi.yml`** (not `publish.yml`)
   - Environment: `pypi`
2. GitHub → repo → **Settings** → **Environments** → ensure **`pypi`** exists
3. Tag and push (this is what publishes). **Sign the tag** so release identity is
   verifiable end-to-end (`git config --global user.signingkey …` / SSH signing first):

   ```bash
   git tag -s vX.Y.Z -m "vX.Y.Z"
   git push origin vX.Y.Z
   ```

   Optionally create a GitHub Release from that tag for release notes — it will **not** re-upload to PyPI.

The release gate checks that the tag matches `version` in `pyproject.toml`. It also runs unit tests, the branch coverage gate, lint, type checks, and an installed-wheel smoke test before either publisher runs. Confirm both publishing jobs succeeded before announcing the release.

## After publish

```bash
pip install -U honeypot-auditor
pip install "honeypot-auditor[full]"
honeypot-auditor --version
```
