# TriBOM verification report: `rootfs.tar`

- Declared SBOM: `syft.cdx.json`
- Package manager evidence: **none** (0 packages), 788 ELF files
- Crypto assets: algorithm=10, certificate=560, library=6
- AI models: 7, AI runtimes: tensorflow-lite
- Findings: **9876** (high=15, medium=4877, low=4982, info=2) · status confirmed=9870, needs-review=6
- Runtime: 5.468 s

Status legend: **confirmed** = proven from image evidence; **needs-review** = strong signal, a human must confirm; **unverifiable** = the claim cannot be checked from this artifact.

| Rule | BOM | Count | Title |
|---|---|---:|---|
| `SBOM-LICENSE-MISSING` | SBOM | 4882 | Component declares no license |
| `SBOM-NO-IDENTIFIER` | SBOM | 4873 | Component has neither purl nor CPE: vulnerability matching impossible |
| `SBOM-LICENSE-NOT-SPDX` | SBOM | 96 | License is not a valid, current SPDX identifier |
| `AIBOM-UNDECLARED-MODEL` | AIBOM | 7 | AI model file present but not declared |
| `CBOM-DEPRECATED-PRIMITIVE` | CBOM | 5 | Deprecated cryptographic primitive compiled in / enabled |
| `CBOM-UNDECLARED-CRYPTO-LIBRARY` | CBOM | 3 | Cryptographic library present but not declared |
| `AIBOM-UNDECLARED-RUNTIME` | AIBOM | 1 | AI inference runtime present but not declared |
| `CBOM-ABSENT` | CBOM | 1 | No CBOM declared although the image contains cryptographic assets |
| `CBOM-CERT-EXPIRED` | CBOM | 1 | Certificate expired at analysis time |
| `CBOM-CERT-EXPIRES-SOON` | CBOM | 1 | Certificate expires within the device support window |
| `CBOM-QUANTUM-VULNERABLE` | CBOM | 1 | Asymmetric primitive is not post-quantum safe (inventory for PQC migration) |
| `CBOM-WEAK-SIGNATURE-HASH` | CBOM | 1 | Certificate signed with SHA-1 or MD5 |
| `SBOM-BINARY-VERSION-MISMATCH` | SBOM | 1 | Version embedded in the binary differs from the declaration |
| `SBOM-NO-HASH` | SBOM | 1 | Component declares no cryptographic hash |
| `SBOM-NTIA-SUPPLIER` | SBOM | 1 | NTIA minimum element missing: supplier name |
| `SBOM-UNDECLARED-EMBEDDED` | SBOM | 1 | Statically embedded third-party component is not declared |

## AIBOM-UNDECLARED-MODEL — AI model file present but not declared (7)

- **high / confirmed** `/usr/src/.venv/lib/python3.11/site-packages/pyopen_wakeword/models/alexa.tflite`: tflite model /usr/src/.venv/lib/python3.11/site-packages/pyopen_wakeword/models/alexa.tflite (855,312 bytes) is not declared in any BOM
  - evidence: `/usr/src/.venv/lib/python3.11/site-packages/pyopen_wakeword/models/alexa.tflite sha256=7333a317a790070a7f3432b81d9439c779481cc4ebd67c73da7174ea3cf48397`
- **high / confirmed** `/usr/src/.venv/lib/python3.11/site-packages/pyopen_wakeword/models/embedding_model.tflite`: tflite model /usr/src/.venv/lib/python3.11/site-packages/pyopen_wakeword/models/embedding_model.tflite (1,330,312 bytes) is not declared in any BOM
  - evidence: `/usr/src/.venv/lib/python3.11/site-packages/pyopen_wakeword/models/embedding_model.tflite sha256=c0aea21eb84a4ce90a08c870da41b7a7173b45269e6a3207c71d67c40f3a59d8`
- **high / confirmed** `/usr/src/.venv/lib/python3.11/site-packages/pyopen_wakeword/models/hey_jarvis.tflite`: tflite model /usr/src/.venv/lib/python3.11/site-packages/pyopen_wakeword/models/hey_jarvis.tflite (1,278,912 bytes) is not declared in any BOM
  - evidence: `/usr/src/.venv/lib/python3.11/site-packages/pyopen_wakeword/models/hey_jarvis.tflite sha256=14bff778604985e1b5c19f0f7bbe477a69cf281d8db34b232b3b972411f710e2`
- **high / confirmed** `/usr/src/.venv/lib/python3.11/site-packages/pyopen_wakeword/models/hey_mycroft.tflite`: tflite model /usr/src/.venv/lib/python3.11/site-packages/pyopen_wakeword/models/hey_mycroft.tflite (860,300 bytes) is not declared in any BOM
  - evidence: `/usr/src/.venv/lib/python3.11/site-packages/pyopen_wakeword/models/hey_mycroft.tflite sha256=bf9e43136afd3ca323698820a6e32a47f885ef4c30a3b8b577ec71688a9d64d8`
- **high / confirmed** `/usr/src/.venv/lib/python3.11/site-packages/pyopen_wakeword/models/hey_rhasspy.tflite`: tflite model /usr/src/.venv/lib/python3.11/site-packages/pyopen_wakeword/models/hey_rhasspy.tflite (416,140 bytes) is not declared in any BOM
  - evidence: `/usr/src/.venv/lib/python3.11/site-packages/pyopen_wakeword/models/hey_rhasspy.tflite sha256=01d2526b45068f565aa3849d6ec2b7abae099154fc1b496f9ef20de9ef241fe9`
- **high / confirmed** `/usr/src/.venv/lib/python3.11/site-packages/pyopen_wakeword/models/melspectrogram.tflite`: tflite model /usr/src/.venv/lib/python3.11/site-packages/pyopen_wakeword/models/melspectrogram.tflite (1,092,516 bytes) is not declared in any BOM
  - evidence: `/usr/src/.venv/lib/python3.11/site-packages/pyopen_wakeword/models/melspectrogram.tflite sha256=96fa0adccb6e8cf95cb14465409a1a2898ee4a96a85bb9ed3c7eb0e68bf163e8`
- **high / confirmed** `/usr/src/.venv/lib/python3.11/site-packages/pyopen_wakeword/models/okay_nabu.tflite`: tflite model /usr/src/.venv/lib/python3.11/site-packages/pyopen_wakeword/models/okay_nabu.tflite (206,380 bytes) is not declared in any BOM
  - evidence: `/usr/src/.venv/lib/python3.11/site-packages/pyopen_wakeword/models/okay_nabu.tflite sha256=2982cecde4ee81cc7a2573d2602a7d54f0669425c94a7b64af77e0ff92b03a18`

## CBOM-DEPRECATED-PRIMITIVE — Deprecated cryptographic primitive compiled in / enabled (5)

- **high / needs-review** `EXPORT`: EXPORT is compiled into /usr/lib/x86_64-linux-gnu/libgnutls.so.30.34.3, /usr/lib/x86_64-linux-gnu/libssl.so.3: EXPORT-grade cipher suites. Whether it is negotiated depends on runtime configuration
  - evidence: `/usr/lib/x86_64-linux-gnu/libgnutls.so.30.34.3`
  - evidence: `/usr/lib/x86_64-linux-gnu/libssl.so.3`
- **high / needs-review** `NULL-cipher`: NULL-cipher is compiled into /usr/lib/x86_64-linux-gnu/libgnutls.so.30.34.3, /usr/lib/x86_64-linux-gnu/libssl.so.3: NULL cipher suites provide no confidentiality. Whether it is negotiated depends on runtime configuration
  - evidence: `/usr/lib/x86_64-linux-gnu/libgnutls.so.30.34.3`
  - evidence: `/usr/lib/x86_64-linux-gnu/libssl.so.3`
- **high / needs-review** `RC4`: RC4 is compiled into /usr/lib/x86_64-linux-gnu/libgnutls.so.30.34.3, /usr/lib/x86_64-linux-gnu/libssl.so.3: RC4 cipher suites prohibited (RFC 7465). Whether it is negotiated depends on runtime configuration
  - evidence: `/usr/lib/x86_64-linux-gnu/libgnutls.so.30.34.3`
  - evidence: `/usr/lib/x86_64-linux-gnu/libssl.so.3`
- **medium / needs-review** `3DES`: 3DES is compiled into /usr/lib/x86_64-linux-gnu/libgnutls.so.30.34.3, /usr/lib/x86_64-linux-gnu/libssl.so.3: 3DES cipher suites (Sweet32). Whether it is negotiated depends on runtime configuration
  - evidence: `/usr/lib/x86_64-linux-gnu/libgnutls.so.30.34.3`
  - evidence: `/usr/lib/x86_64-linux-gnu/libssl.so.3`
- **low / needs-review** `TLS-CBC-SHA1`: TLS-CBC-SHA1 is compiled into /usr/lib/x86_64-linux-gnu/libgnutls.so.30.34.3, /usr/lib/x86_64-linux-gnu/libssl.so.3: CBC-SHA1 cipher suites (no AEAD). Whether it is negotiated depends on runtime configuration
  - evidence: `/usr/lib/x86_64-linux-gnu/libgnutls.so.30.34.3`
  - evidence: `/usr/lib/x86_64-linux-gnu/libssl.so.3`

## CBOM-UNDECLARED-CRYPTO-LIBRARY — Cryptographic library present but not declared (3)

- **high / confirmed** `gnutls`: gnutls  (shared) in /usr/lib/x86_64-linux-gnu/libgnutls.so.30.34.3 is not declared in the SBOM
  - evidence: `/usr/lib/x86_64-linux-gnu/libgnutls.so.30.34.3`
- **high / confirmed** `nettle`: nettle  (shared) in /usr/lib/x86_64-linux-gnu/libhogweed.so.6.6 is not declared in the SBOM
  - evidence: `/usr/lib/x86_64-linux-gnu/libhogweed.so.6.6`
- **high / confirmed** `nettle`: nettle  (shared) in /usr/lib/x86_64-linux-gnu/libnettle.so.8.6 is not declared in the SBOM
  - evidence: `/usr/lib/x86_64-linux-gnu/libnettle.so.8.6`

## SBOM-BINARY-VERSION-MISMATCH — Version embedded in the binary differs from the declaration (1)

- **high / confirmed** `openssl`: /usr/lib/python3.11/lib-dynload/_hashlib.cpython-311-x86_64-linux-gnu.so embeds openssl 3.0.0 but the SBOM declares 3.0.17-1~deb12u3
  - evidence: `/usr/lib/python3.11/lib-dynload/_hashlib.cpython-311-x86_64-linux-gnu.so: 'OpenSSL 3.0.0 '`

## SBOM-UNDECLARED-EMBEDDED — Statically embedded third-party component is not declared (1)

- **high / confirmed** `zlib`: /usr/lib/x86_64-linux-gnu/libz.so.1.2.13 statically embeds zlib 1.2.13 which the SBOM does not declare
  - evidence: `/usr/lib/x86_64-linux-gnu/libz.so.1.2.13: 'deflate 1.2.13 Copyright'`
  - evidence: `DT_NEEDED: libc.so.6`

## AIBOM-UNDECLARED-RUNTIME — AI inference runtime present but not declared (1)

- **medium / confirmed** `tensorflow-lite`: tensorflow-lite inference runtime present but not declared
  - evidence: `/usr/src/.venv/lib/python3.11/site-packages/pyopen_wakeword/lib/libtensorflowlite_c.so`

## CBOM-ABSENT — No CBOM declared although the image contains cryptographic assets (1)

- **medium / confirmed** `bom`: No CBOM was supplied although the image contains 10 algorithm(s), 560 certificate(s), 6 library(s)

## CBOM-CERT-EXPIRED — Certificate expired at analysis time (1)

- **medium / confirmed** `20 trust anchors`: 20 root CA certificates in the trust store are already expired

## SBOM-NO-IDENTIFIER — Component has neither purl nor CPE: vulnerability matching impossible (4873)

- **medium / confirmed** `/etc/adduser.conf`: '/etc/adduser.conf' has neither purl nor CPE, so vulnerability databases cannot be matched
- **medium / confirmed** `/etc/alternatives/README`: '/etc/alternatives/README' has neither purl nor CPE, so vulnerability databases cannot be matched
- **medium / confirmed** `/etc/apt/apt.conf.d/01autoremove`: '/etc/apt/apt.conf.d/01autoremove' has neither purl nor CPE, so vulnerability databases cannot be matched
- **medium / confirmed** `/etc/apt/apt.conf.d/70debconf`: '/etc/apt/apt.conf.d/70debconf' has neither purl nor CPE, so vulnerability databases cannot be matched
- **medium / confirmed** `/etc/apt/trusted.gpg.d/debian-archive-bookworm-automatic.asc`: '/etc/apt/trusted.gpg.d/debian-archive-bookworm-automatic.asc' has neither purl nor CPE, so vulnerability databases cannot be matched
- **medium / confirmed** `/etc/apt/trusted.gpg.d/debian-archive-bookworm-security-automatic.asc`: '/etc/apt/trusted.gpg.d/debian-archive-bookworm-security-automatic.asc' has neither purl nor CPE, so vulnerability databases cannot be matched
- **medium / confirmed** `/etc/apt/trusted.gpg.d/debian-archive-bookworm-stable.asc`: '/etc/apt/trusted.gpg.d/debian-archive-bookworm-stable.asc' has neither purl nor CPE, so vulnerability databases cannot be matched
- **medium / confirmed** `/etc/apt/trusted.gpg.d/debian-archive-bullseye-automatic.asc`: '/etc/apt/trusted.gpg.d/debian-archive-bullseye-automatic.asc' has neither purl nor CPE, so vulnerability databases cannot be matched
- **medium / confirmed** `/etc/apt/trusted.gpg.d/debian-archive-bullseye-security-automatic.asc`: '/etc/apt/trusted.gpg.d/debian-archive-bullseye-security-automatic.asc' has neither purl nor CPE, so vulnerability databases cannot be matched
- **medium / confirmed** `/etc/apt/trusted.gpg.d/debian-archive-bullseye-stable.asc`: '/etc/apt/trusted.gpg.d/debian-archive-bullseye-stable.asc' has neither purl nor CPE, so vulnerability databases cannot be matched
- **medium / confirmed** `/etc/apt/trusted.gpg.d/debian-archive-trixie-automatic.asc`: '/etc/apt/trusted.gpg.d/debian-archive-trixie-automatic.asc' has neither purl nor CPE, so vulnerability databases cannot be matched
- **medium / confirmed** `/etc/apt/trusted.gpg.d/debian-archive-trixie-security-automatic.asc`: '/etc/apt/trusted.gpg.d/debian-archive-trixie-security-automatic.asc' has neither purl nor CPE, so vulnerability databases cannot be matched
- … 4861 more in the JSON report

## CBOM-CERT-EXPIRES-SOON — Certificate expires within the device support window (1)

- **low / needs-review** `132 trust anchors`: 132 root CAs expire within a 5-year device support window; devices without trust-store updates will lose TLS validation

## SBOM-LICENSE-MISSING — Component declares no license (4882)

- **low / confirmed** `/etc/adduser.conf`: '/etc/adduser.conf' declares no license
- **low / confirmed** `/etc/alternatives/README`: '/etc/alternatives/README' declares no license
- **low / confirmed** `/etc/apt/apt.conf.d/01autoremove`: '/etc/apt/apt.conf.d/01autoremove' declares no license
- **low / confirmed** `/etc/apt/apt.conf.d/70debconf`: '/etc/apt/apt.conf.d/70debconf' declares no license
- **low / confirmed** `/etc/apt/trusted.gpg.d/debian-archive-bookworm-automatic.asc`: '/etc/apt/trusted.gpg.d/debian-archive-bookworm-automatic.asc' declares no license
- **low / confirmed** `/etc/apt/trusted.gpg.d/debian-archive-bookworm-security-automatic.asc`: '/etc/apt/trusted.gpg.d/debian-archive-bookworm-security-automatic.asc' declares no license
- **low / confirmed** `/etc/apt/trusted.gpg.d/debian-archive-bookworm-stable.asc`: '/etc/apt/trusted.gpg.d/debian-archive-bookworm-stable.asc' declares no license
- **low / confirmed** `/etc/apt/trusted.gpg.d/debian-archive-bullseye-automatic.asc`: '/etc/apt/trusted.gpg.d/debian-archive-bullseye-automatic.asc' declares no license
- **low / confirmed** `/etc/apt/trusted.gpg.d/debian-archive-bullseye-security-automatic.asc`: '/etc/apt/trusted.gpg.d/debian-archive-bullseye-security-automatic.asc' declares no license
- **low / confirmed** `/etc/apt/trusted.gpg.d/debian-archive-bullseye-stable.asc`: '/etc/apt/trusted.gpg.d/debian-archive-bullseye-stable.asc' declares no license
- **low / confirmed** `/etc/apt/trusted.gpg.d/debian-archive-trixie-automatic.asc`: '/etc/apt/trusted.gpg.d/debian-archive-trixie-automatic.asc' declares no license
- **low / confirmed** `/etc/apt/trusted.gpg.d/debian-archive-trixie-security-automatic.asc`: '/etc/apt/trusted.gpg.d/debian-archive-trixie-security-automatic.asc' declares no license
- … 4870 more in the JSON report

## SBOM-LICENSE-NOT-SPDX — License is not a valid, current SPDX identifier (96)

- **low / confirmed** `apt`: Non-SPDX license identifier(s): Expat (unknown)
- **low / confirmed** `autocommand`: Non-SPDX license identifier(s): LGPLv3 (unknown)
- **low / confirmed** `base-files`: Non-SPDX license identifier(s): sha256:fd7e4aae7e7b05f217bcf2d02322825c360e66c52c4c2f1b28d784d6297a1c23 (unknown)
- **low / confirmed** `base-passwd`: Non-SPDX license identifier(s): public-domain (unknown)
- **low / confirmed** `bash`: Non-SPDX license identifier(s): GFDL-NIV-1.3 (unknown), MIT-like (unknown), permissive (unknown)
- **low / confirmed** `bsdutils`: Non-SPDX license identifier(s): BSLA (unknown), LGPL (unknown), public-domain (unknown)
- **low / confirmed** `coreutils`: Non-SPDX license identifier(s): GFDL-NIV-1.3 (unknown)
- **low / confirmed** `dash`: Non-SPDX license identifier(s): public-domain (unknown)
- **low / confirmed** `debian-archive-keyring`: Non-SPDX license identifier(s): sha256:b32aecaae84643700a33bc9ee83fa9b36938d35aa7b61b5042092eca77ddb732 (unknown)
- **low / confirmed** `debianutils`: Non-SPDX license identifier(s): public-domain (unknown)
- **low / confirmed** `diffutils`: Non-SPDX license identifier(s): GFDL-NIV-1.3 (unknown), public-domain (unknown)
- **low / confirmed** `dpkg`: Non-SPDX license identifier(s): public-domain-s-s-d (unknown)
- … 84 more in the JSON report

## SBOM-NO-HASH — Component declares no cryptographic hash (1)

- **low / confirmed** `159 components`: 159/5031 components declare no hash; integrity cannot be checked by consumers

## SBOM-NTIA-SUPPLIER — NTIA minimum element missing: supplier name (1)

- **low / confirmed** `4882 components`: 4882/5031 components have no supplier name

## CBOM-QUANTUM-VULNERABLE — Asymmetric primitive is not post-quantum safe (inventory for PQC migration) (1)

- **info / confirmed** `inventory`: Quantum-vulnerable asymmetric assets: ECDSA=138, RSA=420, unknown=2. No post-quantum key exchange found

## CBOM-WEAK-SIGNATURE-HASH — Certificate signed with SHA-1 or MD5 (1)

- **info / confirmed** `120 trust anchors`: 120 root CAs carry SHA-1 self-signatures (informational: self-signatures of trust anchors are not verified during path validation)
