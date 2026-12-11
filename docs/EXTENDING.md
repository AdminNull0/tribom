# Extending TriBOM

## Add a binary signature

Edit `src/tribom/data/signatures.json` and add an entry to `signatures`:

```json
{"component": "openssh", "identify": "OpenSSH_\\d", "version": "OpenSSH_(\\d+\\.\\d+p?\\d*)",
 "license": "BSD-2-Clause", "cpe": "cpe:2.3:a:openbsd:openssh:{version}:*:*:*:*:*:*:*",
 "purl": "pkg:generic/openssh@{version}", "crypto": true}
```

- `identify` (bytes regex) and/or `path` (file-path regex) decide whether the component is present in an ELF file.
- `version` (bytes regex, group 1) or the `path` regex group 1 extract the version.
- `license` is the upstream project license; it drives `SBOM-LICENSE-EVIDENCE-CONFLICT`.
- `crypto: true` puts the component into the CBOM library inventory.
- Add a name to `known_component_aliases` when the package name differs from the upstream name.

## Add a bundled-library rule

Some projects compile third-party code into their own binary. Describe that in `embed_rules`:

```json
{"host": "dropbear", "embeds": ["libtomcrypt", "libtommath"], "unless_needed": ["libtomcrypt", "libtommath"],
 "reason": "..."}
```

When the host signature matches and none of the `unless_needed` sonames appear in `DT_NEEDED`, TriBOM records the
embedded components with `inferred=True`; the resulting `SBOM-UNDECLARED-EMBEDDED` findings have status
`needs-review` because the inference relies on upstream build defaults rather than bytes in the binary.

## Add a firmware format

Implement `FirmwareFS` (`entries`, `read`, `open_stream`) in `src/tribom/fs.py` and route to it from
`open_firmware`. Extraction must never execute firmware code.

## Add a package manager

Add a parser to `src/tribom/evidence/pkgdb.py` that returns `InstalledPackage` objects (name, version, license,
origin, depends, files with digests when available), then call it from `load_installed`.

## Add a rule

1. Register it in `RULES` (`src/tribom/findings.py`) with BOM, default severity and title.
2. Emit it with `make(rule, component, message, status=..., evidence=[...])` from a verifier in `src/tribom/verify/`.
3. Add a unit test in `tests/` that triggers exactly that rule.
