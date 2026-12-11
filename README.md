# TriBOM

**Unified SBOM / CBOM / AI-BOM verification against IoT firmware evidence.**

IoT vendors now publish SBOMs because regulators ask for them (EU Cyber Resilience Act, US Cyber Trust Mark,
FDA premarket guidance, CISA minimum elements). Almost nobody checks whether the declared BOM matches what is
actually inside the firmware, and CBOMs (cryptography) and AI-BOMs (models) are rarely shipped at all.
TriBOM takes a firmware image plus whatever BOMs the vendor declares, extracts evidence from the image, and reports
every claim that is missing, wrong, unverifiable, or risky, with the evidence that supports each finding.

TriBOM was built for the SafeIoT Hackathon (Track 2) and is designed to run as a stage of the SafeIoT CI/CD
pipeline: it reads only data, never executes firmware code, and emits SARIF for CI gates.

```
firmware image ──► evidence extraction ──────────────► comparison ──► findings (confirmed / needs-review / unverifiable)
 rootfs tar        package DB + per-file digests         SBOM rules      JSON · Markdown · SARIF 2.1.0
 squashfs          ELF DT_NEEDED/SONAME + signatures     CBOM rules      unified CycloneDX 1.6 (SBOM+CBOM+AI-BOM)
 OpenWrt .bin      X.509, keys, compiled-in algorithms   AI-BOM rules
                   model files + AI runtimes
declared BOMs ───► CycloneDX 1.4–1.6 / SPDX 2.3 loader ─┘
```

## What it checks

| BOM | Rules (see `src/tribom/findings.py`) |
|---|---|
| SBOM | missing component, phantom component, unverifiable-from-image component, version mismatch (package DB), version mismatch (binary signature), undeclared statically-embedded component, undeclared dependency edge, license mismatch, license conflict with the identified upstream project, missing / non-SPDX license, no purl/CPE, NTIA minimum elements (hash, supplier, dependencies, author, primary component), file-integrity mismatch vs package-manager digests, unowned executables |
| CBOM | CBOM absent, crypto library not declared in the SBOM (cross-BOM), undeclared / phantom crypto asset, deprecated primitive compiled in, weak key size, SHA-1/MD5 certificate signature, expired / soon-expiring certificate, self-signed leaf, hard-coded private key, post-quantum readiness inventory |
| AI-BOM | undeclared model, phantom model, model metadata missing (hash, version, license, model card, supplier), hash mismatch, undeclared AI runtime, model format without a compatible runtime |

Every finding has a **status**: `confirmed` (proven from image evidence), `needs-review` (strong signal that a
human must confirm, e.g. a license inferred from a binary signature), or `unverifiable` (the claim cannot be
checked from this artifact, e.g. a bootloader package that installs nothing into the rootfs).

Private key material is never copied into a report: only path, type and a SHA-256 fingerprint.

## Install

```bash
python -m venv .venv && . .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
docker build -t tribom-unsquashfs:1 docker/unsquashfs   # only needed for squashfs / router images
```

Requires Python 3.10+. Dependencies: `cryptography`, `pyelftools`. Docker is used only to unpack squashfs
(network disabled, temporary mount).

## Use

```bash
# verify a vendor SBOM against the image it describes
tribom verify openwrt-25.12.6-x86-64-rootfs.tar.gz \
  --sbom openwrt-25.12.6-x86-64.bom.cdx.json --out out/

# optional: declared CBOM / AI-BOM, and a CI gate
tribom verify image.bin --sbom sbom.json --cbom cbom.json --aibom aibom.json --out out/ --fail-on high

# generate an evidence-based unified CycloneDX 1.6 BOM (SBOM + CBOM + AI-BOM + dependency graph)
tribom generate image.bin --out tribom.cdx.json
```

Outputs in `out/`: `report.md`, `findings.json`, `findings.sarif`, `tribom.cdx.json`.

## Reproduce the evaluation

```bash
python bench/fetch.py --dest corpus                 # official OpenWrt images + vendor SBOMs, sha256-verified
python bench/run_bench.py --corpus corpus           # per-image reports + mutation benchmark
python bench/baselines.py --corpus corpus           # Syft / Trivy / Grype / sbomqs comparisons (Docker)
python bench/aibom_eval.py                          # AI-BOM evaluation on public edge-AI container images
python bench/manifest_check.py --corpus corpus      # extraction validity vs OpenWrt's own build manifests
python bench/cbom_baseline.py --corpus corpus       # CBOMkit-theia CBOM baseline (Docker)
python examples/run_examples.py                     # declared CBOM / AI-BOM examples with known faults
python -m pytest -q tests                           # 14 unit tests
```

### Examples

`examples/` holds two declared BOMs written for real images, each with deliberate faults whose expected findings
are listed in `examples/README.md`: a CBOM for OpenWrt x86/64 25.12.6 and an AI-BOM for
`rhasspy/wyoming-openwakeword`. `examples/run_examples.py` checks that every expected finding is reported;
outputs are in `examples/out/`.

### Validity checks

- **Independent ground truth.** OpenWrt writes a `.manifest` (package + version) next to each image from its build
  system. TriBOM's package extraction agrees with it on 769/769 packages across the 6 image-level manifests, and on
  all 6 router images the packages absent from the target-level manifest are exactly the MISSING findings
  (`bench/results/manifest_check.json`).
- **CBOM baseline.** CBOMkit-theia on x86/64 25.12.6 reports 6 private keys (all PEM header strings inside
  `libmbedcrypto`) and 239 certificates (the 121-certificate trust store counted under two paths); TriBOM reports
  121 certificates, 0 private keys, 5 crypto libraries and 14 compiled-in algorithms
  (`bench/results/cbom_baseline.json`).

Committed results live in `bench/results/`. The paper reports the numbers from these files.

### Results at a glance

On 12 official OpenWrt images (23.05.6, 24.10.8, 25.12.6; x86/64, armsr/armv8, Netgear R6220, TP-Link Archer C7 v5),
each checked against the SBOM OpenWrt publishes for it:

- **Per-target SBOMs miss device packages.** The router images install their whole Wi-Fi stack (`kmod-mac80211`,
  `kmod-cfg80211`, `mt76` drivers, `wireless-regdb`) and its kernel crypto modules, none of which is in the SBOM.
- **Hidden second versions.** Archer C7 `kmod-ath9k` is declared `6.12.112` but installed as `6.12.112.6.18.55`
  (Linux backports), so CVE matching on the declared version is wrong.
- **License contradicts the binary.** `libc` is declared `GPL-3.0-with-GCC-exception`; `/lib/libc.so` is musl (MIT).
- **Undeclared bundled crypto.** Dropbear has no `DT_NEEDED` for LibTomCrypt/LibTomMath, so the bundled copies are
  compiled in; no BOM lists them.
- **Mutation benchmark:** 2,400 seeded faults, precision 1.000 / recall 1.000, versus recall 0.492 for a
  generate-and-diff baseline.
- **AI-BOM:** in `rhasspy/wyoming-openwakeword` and Frigate, TriBOM finds 7 and 6 deployed models plus their
  runtimes; Syft-generated SBOMs of the same images list 0 models.

- **Vulnerability matching:** Grype on the vendor SBOM returns 72,702 matches (kernel CPE copied onto kernel
  modules); on TriBOM's evidence-derived SBOM, 2,765 matches covering 2,719 unique vulnerabilities (vendor SBOM: 2,716), a 26x smaller triage queue.

Full numbers: `bench/results/corpus_summary.json`, `mutation_results.json`, `aibom_eval.json`, `baselines.json`,
`manifest_check.json`, `cbom_baseline.json`. Paper and pitch video: see the SafeIoT Hackathon submission.

## Extending

- New binary signature or bundled-library rule: `src/tribom/data/signatures.json` (see `docs/EXTENDING.md`).
- New firmware format: implement a `FirmwareFS` in `src/tribom/fs.py`.
- New package manager: add a parser in `src/tribom/evidence/pkgdb.py`.
- New rule: add it to `RULES` in `src/tribom/findings.py` and emit it from a verifier.

## Run in a CI/CD pipeline

`tribom verify ... --fail-on high` exits with code 2 when a **confirmed** finding of severity `high` or worse
exists; upload `findings.sarif` to any SARIF consumer (GitHub code scanning, DefectDojo, etc.).
See `docs/PIPELINE.md` for a GitHub Actions example.

## License

Apache-2.0. The SPDX identifier snapshot in `src/tribom/data/spdx_ids.json` is derived from the
[SPDX License List](https://github.com/spdx/license-list-data).
