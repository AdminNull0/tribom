# Running TriBOM in a CI/CD pipeline

TriBOM is a single command with a deterministic exit code, so it fits any pipeline stage that receives a firmware
image and its declared BOMs (for example a SafeIoT continuous-verification job that re-runs on every new vendor
release).

- Exit code `0`: no confirmed finding at or above the `--fail-on` severity.
- Exit code `2`: at least one confirmed finding at or above `--fail-on`.
- `findings.sarif` (SARIF 2.1.0) can be uploaded to GitHub code scanning, DefectDojo or any SARIF consumer.
- `tribom.cdx.json` is an evidence-derived CycloneDX 1.6 BOM that downstream stages (vulnerability matching,
  license review, PQC migration planning) can consume instead of the vendor's declared BOM.

## GitHub Actions example

See `.github/workflows/verify-openwrt.yml`. It downloads the latest OpenWrt x86/64 release and its published SBOM,
checks them against the official `sha256sums`, runs TriBOM and uploads the SARIF report.

## Re-evaluation on change

Run the job when any of these change: the firmware release, the declared BOMs, the signature database
(`src/tribom/data/signatures.json`), or the SPDX snapshot. Because every finding carries a stable `(rule, component)`
key, two runs can be diffed to show which claims were fixed or regressed between vendor releases.
