# Example BOM artifacts

Real vendor CBOMs and AI-BOMs do not exist for the evaluated images, so these two declarations were written by hand
against real image evidence to exercise the CBOM and AI-BOM verifiers end to end. They are labelled as examples in
their `metadata.authors` field. Each contains deliberate, documented mistakes.

| File | Image it describes | Deliberate mistakes | Expected findings |
|---|---|---|---|
| `openwrt-x86-64-25.12.6.declared.cbom.json` | official OpenWrt 25.12.6 x86/64 rootfs | declares only 2 keys and 1 SSH algorithm; claims an OpenSSL TLS stack the image does not ship; omits the trust store, LibTomCrypt and most compiled-in algorithms | `CBOM-UNDECLARED-ASSET`, `CBOM-PHANTOM-ASSET` (OpenSSL), `CBOM-UNDECLARED-CRYPTO-LIBRARY` |
| `wyoming-openwakeword.declared.aibom.json` | `rhasspy/wyoming-openwakeword` container | wrong hash for `hey_jarvis`; `okay_nabu` declared with no metadata; phantom `hey_google`; 4 shipped models omitted | `AIBOM-HASH-MISMATCH`, `AIBOM-MODEL-METADATA-MISSING`, `AIBOM-PHANTOM-MODEL`, `AIBOM-UNDECLARED-MODEL` |

Run (after `python bench/fetch.py` and `python bench/aibom_eval.py`, which download the images):

```bash
python examples/run_examples.py --corpus corpus
```

Outputs are written to `examples/out/<name>/` (report.md, findings.json, findings.sarif, tribom.cdx.json). The
evidence-derived unified CycloneDX 1.6 BOMs in `bench/results/*/tribom.cdx.json` are further examples of
SBOM + CBOM + AI-BOM artifacts produced by TriBOM.
