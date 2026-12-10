# Report exports

| `--format` | Output | Notes |
|------------|--------|-------|
| `json` (default) | `.json` | Full audit payload; top-level `observables` always present (may be `{}`). Indicator `evidence` / `detail` / `error` / `skip_reason` are honeytoken-redacted before write. |
| `sarif` | `.sarif` | Static-analysis interchange |
| `html` / `csv` / `markdown` | `.html` / `.csv` / `.md` | Human-readable summaries |
| `stix` | `.stix.json` | STIX **2.1** bundle (SCO + Infrastructure + Indicator). File only — no TAXII push |
| `misp` | `.misp.json` | MISP event JSON with attributes/tags. File only — no live MISP sync |

Subnet scans: `stix` merges all hosts into one bundle; `misp` writes `{ "response": [ {"Event": …}, … ] }`.

Also available from the interactive wizard export step and the Python SDK
(`Auditor(..., output_format="stix"|"misp", shodan_history=True)`).

Reports may contain target evidence. File exports write a temporary file in the destination directory (mode `0600` on POSIX) and atomically replace the destination after a successful write. If writing fails, the previous report stays readable. Exporting to a symlink replaces the link and preserves its target.

Shared builder: `honeypot_auditor.reporters.cti_context.build_cti_context`.

## STIX 2.1 shape

- **Bundle** carries only `type`, `id`, and `objects` (no `spec_version` on the Bundle).
- **SDOs/SCOs** include `spec_version: "2.1"`.
- Timestamps (`created` / `modified` / `valid_from`) use UTC with a trailing `Z`.
- Indicators use required `indicator_types` (e.g. `anomalous-activity`); category/fidelity ride as `x_honeypot_auditor_*` custom properties (not deprecated `labels`).
- IPv4 and IPv6 targets emit `ipv4-addr` / `ipv6-addr` SCOs respectively; TLS cert hashes become `x509-certificate` SCOs related to infrastructure.

## Passive history / Censys

- `--shodan-history` always schedules the history path (emits a skipped indicator when no API key is present — never a silent no-op).
- Censys `multi_family_services` scores **current** co-resident diversity (not the Shodan 7-day sudden-buffet window).
