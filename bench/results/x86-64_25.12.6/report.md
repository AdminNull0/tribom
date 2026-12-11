# TriBOM verification report: `openwrt-25.12.6-x86-64-rootfs.tar.gz`

- Declared SBOM: `openwrt-25.12.6-x86-64.bom.cdx.json`
- Package manager evidence: **apk** (136 packages), 143 ELF files
- Crypto assets: algorithm=14, certificate=121, config=2, library=5, public-key=2
- AI models: 0, AI runtimes: none
- Findings: **156** (high=4, medium=86, low=52, info=14) · status confirmed=135, needs-review=9, unverifiable=12
- Runtime: 17.153 s

Status legend: **confirmed** = proven from image evidence; **needs-review** = strong signal, a human must confirm; **unverifiable** = the claim cannot be checked from this artifact.

| Rule | BOM | Count | Title |
|---|---|---:|---|
| `SBOM-NO-IDENTIFIER` | SBOM | 83 | Component has neither purl nor CPE: vulnerability matching impossible |
| `SBOM-LICENSE-NOT-SPDX` | SBOM | 42 | License is not a valid, current SPDX identifier |
| `SBOM-UNVERIFIABLE-COMPONENT` | SBOM | 12 | Declared component lives outside the analysed filesystem |
| `SBOM-FILE-INTEGRITY` | SBOM | 3 | File content differs from the digest recorded by the package manager |
| `CBOM-DEPRECATED-PRIMITIVE` | CBOM | 2 | Deprecated cryptographic primitive compiled in / enabled |
| `CBOM-UNDECLARED-CRYPTO-LIBRARY` | CBOM | 2 | Cryptographic library present but not declared |
| `SBOM-UNDECLARED-EMBEDDED` | SBOM | 2 | Statically embedded third-party component is not declared |
| `CBOM-ABSENT` | CBOM | 1 | No CBOM declared although the image contains cryptographic assets |
| `CBOM-CERT-EXPIRES-SOON` | CBOM | 1 | Certificate expires within the device support window |
| `CBOM-QUANTUM-VULNERABLE` | CBOM | 1 | Asymmetric primitive is not post-quantum safe (inventory for PQC migration) |
| `CBOM-WEAK-SIGNATURE-HASH` | CBOM | 1 | Certificate signed with SHA-1 or MD5 |
| `SBOM-LICENSE-EVIDENCE-CONFLICT` | SBOM | 1 | Declared license conflicts with the identified upstream project |
| `SBOM-NO-HASH` | SBOM | 1 | Component declares no cryptographic hash |
| `SBOM-NTIA-AUTHOR` | SBOM | 1 | NTIA minimum element missing: author of SBOM data |
| `SBOM-NTIA-DEPENDENCIES` | SBOM | 1 | NTIA minimum element missing: dependency relationships |
| `SBOM-NTIA-PRIMARY` | SBOM | 1 | SBOM does not identify the primary component (the device image) |
| `SBOM-NTIA-SUPPLIER` | SBOM | 1 | NTIA minimum element missing: supplier name |

## CBOM-UNDECLARED-CRYPTO-LIBRARY — Cryptographic library present but not declared (2)

- **high / confirmed** `libtomcrypt`: libtomcrypt  (static) in /usr/sbin/dropbear is not declared in the SBOM
  - evidence: `/usr/sbin/dropbear`
- **high / confirmed** `libtommath`: libtommath  (static) in /usr/sbin/dropbear is not declared in the SBOM
  - evidence: `/usr/sbin/dropbear`

## SBOM-UNDECLARED-EMBEDDED — Statically embedded third-party component is not declared (2)

- **high / needs-review** `libtomcrypt`: /usr/sbin/dropbear (package dropbear) is expected to bundle libtomcrypt (version not embedded) which the SBOM does not declare
  - evidence: `/usr/sbin/dropbear: 'embed-rule:dropbear'`
  - evidence: `DT_NEEDED: libgcc_s.so.1, libc.so`
- **high / needs-review** `libtommath`: /usr/sbin/dropbear (package dropbear) is expected to bundle libtommath (version not embedded) which the SBOM does not declare
  - evidence: `/usr/sbin/dropbear: 'embed-rule:dropbear'`
  - evidence: `DT_NEEDED: libgcc_s.so.1, libc.so`

## CBOM-ABSENT — No CBOM declared although the image contains cryptographic assets (1)

- **medium / confirmed** `bom`: No CBOM was supplied although the image contains 14 algorithm(s), 121 certificate(s), 2 config(s), 5 library(s), 2 public-key(s)

## SBOM-LICENSE-EVIDENCE-CONFLICT — Declared license conflicts with the identified upstream project (1)

- **medium / needs-review** `libc`: /lib/libc.so is identified as musl (upstream license MIT) but the SBOM declares GPL-3.0-with-GCC-exception
  - evidence: `/lib/libc.so: 'musl libc ('`

## SBOM-NO-IDENTIFIER — Component has neither purl nor CPE: vulnerability matching impossible (83)

- **medium / confirmed** `apk-mbedtls`: 'apk-mbedtls' has neither purl nor CPE, so vulnerability databases cannot be matched
- **medium / confirmed** `attendedsysupgrade-common`: 'attendedsysupgrade-common' has neither purl nor CPE, so vulnerability databases cannot be matched
- **medium / confirmed** `base-files`: 'base-files' has neither purl nor CPE, so vulnerability databases cannot be matched
- **medium / confirmed** `ca-bundle`: 'ca-bundle' has neither purl nor CPE, so vulnerability databases cannot be matched
- **medium / confirmed** `cgi-io`: 'cgi-io' has neither purl nor CPE, so vulnerability databases cannot be matched
- **medium / confirmed** `firewall4`: 'firewall4' has neither purl nor CPE, so vulnerability databases cannot be matched
- **medium / confirmed** `fstools`: 'fstools' has neither purl nor CPE, so vulnerability databases cannot be matched
- **medium / confirmed** `fwtool`: 'fwtool' has neither purl nor CPE, so vulnerability databases cannot be matched
- **medium / confirmed** `getrandom`: 'getrandom' has neither purl nor CPE, so vulnerability databases cannot be matched
- **medium / confirmed** `jshn`: 'jshn' has neither purl nor CPE, so vulnerability databases cannot be matched
- **medium / confirmed** `jsonfilter`: 'jsonfilter' has neither purl nor CPE, so vulnerability databases cannot be matched
- **medium / confirmed** `kmod-button-hotplug`: 'kmod-button-hotplug' has neither purl nor CPE, so vulnerability databases cannot be matched
- … 71 more in the JSON report

## SBOM-NTIA-DEPENDENCIES — NTIA minimum element missing: dependency relationships (1)

- **medium / confirmed** `bom`: The SBOM has no dependency relationships; the image's package DB records 398 dependency edges
  - evidence: `apk database D: fields`

## CBOM-CERT-EXPIRES-SOON — Certificate expires within the device support window (1)

- **low / needs-review** `13 trust anchors`: 13 root CAs expire within a 5-year device support window; devices without trust-store updates will lose TLS validation

## CBOM-DEPRECATED-PRIMITIVE — Deprecated cryptographic primitive compiled in / enabled (2)

- **low / needs-review** `TLS-CBC-SHA1`: TLS-CBC-SHA1 is compiled into /usr/lib/libmbedtls.so.3.6.7: CBC-SHA1 cipher suites (no AEAD). Whether it is negotiated depends on runtime configuration
  - evidence: `/usr/lib/libmbedtls.so.3.6.7`
- **low / needs-review** `ssh-rsa`: ssh-rsa is compiled into /usr/sbin/dropbear: ssh-rsa signatures use SHA-1 (RFC 8332 recommends rsa-sha2-*). Whether it is negotiated depends on runtime configuration
  - evidence: `/usr/sbin/dropbear`

## SBOM-FILE-INTEGRITY — File content differs from the digest recorded by the package manager (3)

- **low / needs-review** `/etc/group`: /etc/group differs from the digest recorded for 'base-files'; consistent with build-time system-user provisioning by busybox, dnsmasq, logd, procd, ubusd (*.rusers). Review the added accounts
  - evidence: `/lib/apk/packages/busybox.rusers`
  - evidence: `/lib/apk/packages/dnsmasq.rusers`
- **low / needs-review** `/etc/passwd`: /etc/passwd differs from the digest recorded for 'base-files'; consistent with build-time system-user provisioning by busybox, dnsmasq, logd, procd, ubusd (*.rusers). Review the added accounts
  - evidence: `/lib/apk/packages/busybox.rusers`
  - evidence: `/lib/apk/packages/dnsmasq.rusers`
- **low / needs-review** `/etc/shadow`: /etc/shadow differs from the digest recorded for 'base-files'; consistent with build-time system-user provisioning by busybox, dnsmasq, logd, procd, ubusd (*.rusers). Review the added accounts
  - evidence: `/lib/apk/packages/busybox.rusers`
  - evidence: `/lib/apk/packages/dnsmasq.rusers`

## SBOM-LICENSE-NOT-SPDX — License is not a valid, current SPDX identifier (42)

- **low / confirmed** `attendedsysupgrade-common`: Non-SPDX license identifier(s): GPL-2.0 (deprecated; use GPL-2.0-only)
- **low / confirmed** `base-files`: Non-SPDX license identifier(s): GPL-2.0 (deprecated; use GPL-2.0-only)
- **low / confirmed** `busybox`: Non-SPDX license identifier(s): GPL-2.0 (deprecated; use GPL-2.0-only)
- **low / confirmed** `dnsmasq`: Non-SPDX license identifier(s): GPL-2.0 (deprecated; use GPL-2.0-only)
- **low / confirmed** `e2fsprogs`: Non-SPDX license identifier(s): GPL-2.0 (deprecated; use GPL-2.0-only)
- **low / confirmed** `fstools`: Non-SPDX license identifier(s): GPL-2.0 (deprecated; use GPL-2.0-only)
- **low / confirmed** `fwtool`: Non-SPDX license identifier(s): GPL-2.0 (deprecated; use GPL-2.0-only)
- **low / confirmed** `getrandom`: Non-SPDX license identifier(s): GPL-2.0 (deprecated; use GPL-2.0-only)
- **low / confirmed** `kernel`: Non-SPDX license identifier(s): GPL-2.0 (deprecated; use GPL-2.0-only)
- **low / confirmed** `kmod-button-hotplug`: Non-SPDX license identifier(s): GPL-2.0 (deprecated; use GPL-2.0-only)
- **low / confirmed** `libc`: Non-SPDX license identifier(s): GPL-3.0-with-GCC-exception (deprecated; use GPL-3.0-only WITH GCC-exception-3.1)
- **low / confirmed** `libcomerr`: Non-SPDX license identifier(s): GPL-2.0 (deprecated; use GPL-2.0-only)
- … 30 more in the JSON report

## SBOM-NO-HASH — Component declares no cryptographic hash (1)

- **low / confirmed** `136 components`: 136/136 components declare no hash; integrity cannot be checked by consumers

## SBOM-NTIA-AUTHOR — NTIA minimum element missing: author of SBOM data (1)

- **low / confirmed** `bom`: SBOM metadata names no author or generating tool

## SBOM-NTIA-PRIMARY — SBOM does not identify the primary component (the device image) (1)

- **low / confirmed** `bom`: SBOM metadata.component is empty: the BOM does not say which device image it describes

## SBOM-NTIA-SUPPLIER — NTIA minimum element missing: supplier name (1)

- **low / confirmed** `136 components`: 136/136 components have no supplier name

## CBOM-QUANTUM-VULNERABLE — Asymmetric primitive is not post-quantum safe (inventory for PQC migration) (1)

- **info / confirmed** `inventory`: Quantum-vulnerable asymmetric assets: ECDSA=42, Ed25519=1, RSA=80. Post-quantum key exchange available: sntrup761x25519-sha512, sntrup761x25519-sha512@openssh.com

## CBOM-WEAK-SIGNATURE-HASH — Certificate signed with SHA-1 or MD5 (1)

- **info / confirmed** `3 trust anchors`: 3 root CAs carry SHA-1 self-signatures (informational: self-signatures of trust anchors are not verified during path validation)

## SBOM-UNVERIFIABLE-COMPONENT — Declared component lives outside the analysed filesystem (12)

- **info / unverifiable** `grub2`: 'grub2' installs no files into this filesystem (metapackage, or stored in another partition such as the bootloader); its content cannot be verified from the rootfs
- **info / unverifiable** `grub2-efi`: 'grub2-efi' installs no files into this filesystem (metapackage, or stored in another partition such as the bootloader); its content cannot be verified from the rootfs
- **info / unverifiable** `kmod-input-core`: 'kmod-input-core' installs no files into this filesystem (metapackage, or stored in another partition such as the bootloader); its content cannot be verified from the rootfs
- **info / unverifiable** `kmod-nf-conntrack6`: 'kmod-nf-conntrack6' installs no files into this filesystem (metapackage, or stored in another partition such as the bootloader); its content cannot be verified from the rootfs
- **info / unverifiable** `kmod-nf-log6`: 'kmod-nf-log6' installs no files into this filesystem (metapackage, or stored in another partition such as the bootloader); its content cannot be verified from the rootfs
- **info / unverifiable** `kmod-nls-base`: 'kmod-nls-base' installs no files into this filesystem (metapackage, or stored in another partition such as the bootloader); its content cannot be verified from the rootfs
- **info / unverifiable** `libpthread`: 'libpthread' installs no files into this filesystem (metapackage, or stored in another partition such as the bootloader); its content cannot be verified from the rootfs
- **info / unverifiable** `librt`: 'librt' installs no files into this filesystem (metapackage, or stored in another partition such as the bootloader); its content cannot be verified from the rootfs
- **info / unverifiable** `luci`: 'luci' installs no files into this filesystem (metapackage, or stored in another partition such as the bootloader); its content cannot be verified from the rootfs
- **info / unverifiable** `luci-light`: 'luci-light' installs no files into this filesystem (metapackage, or stored in another partition such as the bootloader); its content cannot be verified from the rootfs
- **info / unverifiable** `luci-mod-admin-full`: 'luci-mod-admin-full' installs no files into this filesystem (metapackage, or stored in another partition such as the bootloader); its content cannot be verified from the rootfs
- **info / unverifiable** `luci-ssl`: 'luci-ssl' installs no files into this filesystem (metapackage, or stored in another partition such as the bootloader); its content cannot be verified from the rootfs
