# TriBOM verification report: `openwrt-25.12.6-ramips-mt7621-netgear_r6220-squashfs-sysupgrade.bin`

- Declared SBOM: `openwrt-25.12.6-ramips-mt7621.bom.cdx.json`
- Package manager evidence: **apk** (159 packages), 176 ELF files
- Crypto assets: algorithm=23, certificate=121, config=2, library=6, public-key=2
- AI models: 0, AI runtimes: none
- Findings: **179** (high=36, medium=88, low=47, info=8) · status confirmed=164, needs-review=9, unverifiable=6
- Runtime: 0.769 s

Status legend: **confirmed** = proven from image evidence; **needs-review** = strong signal, a human must confirm; **unverifiable** = the claim cannot be checked from this artifact.

| Rule | BOM | Count | Title |
|---|---|---:|---|
| `SBOM-NO-IDENTIFIER` | SBOM | 84 | Component has neither purl nor CPE: vulnerability matching impossible |
| `SBOM-LICENSE-NOT-SPDX` | SBOM | 37 | License is not a valid, current SPDX identifier |
| `SBOM-MISSING-COMPONENT` | SBOM | 30 | Installed component not declared in the SBOM |
| `SBOM-UNVERIFIABLE-COMPONENT` | SBOM | 6 | Declared component lives outside the analysed filesystem |
| `CBOM-UNDECLARED-CRYPTO-LIBRARY` | CBOM | 3 | Cryptographic library present but not declared |
| `SBOM-FILE-INTEGRITY` | SBOM | 3 | File content differs from the digest recorded by the package manager |
| `SBOM-UNDECLARED-EMBEDDED` | SBOM | 3 | Statically embedded third-party component is not declared |
| `CBOM-DEPRECATED-PRIMITIVE` | CBOM | 2 | Deprecated cryptographic primitive compiled in / enabled |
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
| `SBOM-PHANTOM-COMPONENT` | SBOM | 1 | Declared component has no evidence in the image |

## CBOM-UNDECLARED-CRYPTO-LIBRARY — Cryptographic library present but not declared (3)

- **high / confirmed** `libtomcrypt`: libtomcrypt  (static) in /usr/sbin/dropbear is not declared in the SBOM
  - evidence: `/usr/sbin/dropbear`
- **high / confirmed** `libtommath`: libtommath  (static) in /usr/sbin/dropbear is not declared in the SBOM
  - evidence: `/usr/sbin/dropbear`
- **high / confirmed** `wpa_supplicant`: wpa_supplicant 2.12 (static) in /usr/sbin/wpad is not declared in the SBOM
  - evidence: `/usr/sbin/wpad`

## SBOM-MISSING-COMPONENT — Installed component not declared in the SBOM (30)

- **high / confirmed** `iw`: 'iw' 6.17-r1 is installed but absent from the SBOM
  - evidence: `apk database entry 'iw' (origin feeds/base/network/utils/iw)`
  - evidence: `/usr/sbin/iw`
- **high / confirmed** `kmod-cfg80211`: 'kmod-cfg80211' 6.12.112.6.18.55-r2 is installed but absent from the SBOM
  - evidence: `apk database entry 'kmod-cfg80211' (origin feeds/base/kernel/mac80211)`
  - evidence: `/lib/modules/6.12.112/cfg80211.ko`
- **high / confirmed** `kmod-crypto-ccm`: 'kmod-crypto-ccm' 6.12.112-r1 is installed but absent from the SBOM
  - evidence: `apk database entry 'kmod-crypto-ccm' (origin feeds/base/kernel/linux)`
  - evidence: `/etc/modules.d/09-crypto-ccm`
- **high / confirmed** `kmod-crypto-cmac`: 'kmod-crypto-cmac' 6.12.112-r1 is installed but absent from the SBOM
  - evidence: `apk database entry 'kmod-crypto-cmac' (origin feeds/base/kernel/linux)`
  - evidence: `/etc/modules.d/09-crypto-cmac`
- **high / confirmed** `kmod-crypto-ctr`: 'kmod-crypto-ctr' 6.12.112-r1 is installed but absent from the SBOM
  - evidence: `apk database entry 'kmod-crypto-ctr' (origin feeds/base/kernel/linux)`
  - evidence: `/etc/modules.d/09-crypto-ctr`
- **high / confirmed** `kmod-crypto-gcm`: 'kmod-crypto-gcm' 6.12.112-r1 is installed but absent from the SBOM
  - evidence: `apk database entry 'kmod-crypto-gcm' (origin feeds/base/kernel/linux)`
  - evidence: `/etc/modules.d/09-crypto-gcm`
- **high / confirmed** `kmod-crypto-geniv`: 'kmod-crypto-geniv' 6.12.112-r1 is installed but absent from the SBOM
  - evidence: `apk database entry 'kmod-crypto-geniv' (origin feeds/base/kernel/linux)`
  - evidence: `/etc/modules.d/09-crypto-geniv`
- **high / confirmed** `kmod-crypto-gf128`: 'kmod-crypto-gf128' 6.12.112-r1 is installed but absent from the SBOM
  - evidence: `apk database entry 'kmod-crypto-gf128' (origin feeds/base/kernel/linux)`
  - evidence: `/etc/modules.d/09-crypto-gf128`
- **high / confirmed** `kmod-crypto-ghash`: 'kmod-crypto-ghash' 6.12.112-r1 is installed but absent from the SBOM
  - evidence: `apk database entry 'kmod-crypto-ghash' (origin feeds/base/kernel/linux)`
  - evidence: `/etc/modules.d/09-crypto-ghash`
- **high / confirmed** `kmod-crypto-hmac`: 'kmod-crypto-hmac' 6.12.112-r1 is installed but absent from the SBOM
  - evidence: `apk database entry 'kmod-crypto-hmac' (origin feeds/base/kernel/linux)`
  - evidence: `/etc/modules.d/09-crypto-hmac`
- **high / confirmed** `kmod-crypto-rng`: 'kmod-crypto-rng' 6.12.112-r1 is installed but absent from the SBOM
  - evidence: `apk database entry 'kmod-crypto-rng' (origin feeds/base/kernel/linux)`
  - evidence: `/etc/modules.d/09-crypto-rng`
- **high / confirmed** `kmod-crypto-seqiv`: 'kmod-crypto-seqiv' 6.12.112-r1 is installed but absent from the SBOM
  - evidence: `apk database entry 'kmod-crypto-seqiv' (origin feeds/base/kernel/linux)`
  - evidence: `/etc/modules.d/09-crypto-seqiv`
- … 18 more in the JSON report

## SBOM-UNDECLARED-EMBEDDED — Statically embedded third-party component is not declared (3)

- **high / needs-review** `libtomcrypt`: /usr/sbin/dropbear (package dropbear) is expected to bundle libtomcrypt (version not embedded) which the SBOM does not declare
  - evidence: `/usr/sbin/dropbear: 'embed-rule:dropbear'`
  - evidence: `DT_NEEDED: libgcc_s.so.1, libc.so`
- **high / needs-review** `libtommath`: /usr/sbin/dropbear (package dropbear) is expected to bundle libtommath (version not embedded) which the SBOM does not declare
  - evidence: `/usr/sbin/dropbear: 'embed-rule:dropbear'`
  - evidence: `DT_NEEDED: libgcc_s.so.1, libc.so`
- **high / confirmed** `wpa_supplicant`: /usr/sbin/wpad (package wpad-basic-mbedtls) statically embeds wpa_supplicant 2.12 which the SBOM does not declare
  - evidence: `/usr/sbin/wpad: 'wpa_supplicant v2.12'`
  - evidence: `DT_NEEDED: libmbedcrypto.so.16, libmbedx509.so.7, libmbedtls.so.21, libubox.so.20260213, libubus.so.20251202, libblobmsg_json.so.20260213, libucode.so.20230711, libnl-tiny.so.1, libudebug.so, libgcc_s.so.1, libc.so`

## CBOM-ABSENT — No CBOM declared although the image contains cryptographic assets (1)

- **medium / confirmed** `bom`: No CBOM was supplied although the image contains 23 algorithm(s), 121 certificate(s), 2 config(s), 6 library(s), 2 public-key(s)

## SBOM-LICENSE-EVIDENCE-CONFLICT — Declared license conflicts with the identified upstream project (1)

- **medium / needs-review** `libc`: /lib/libc.so is identified as musl (upstream license MIT) but the SBOM declares GPL-3.0-with-GCC-exception
  - evidence: `/lib/libc.so: 'musl libc ('`

## SBOM-NO-IDENTIFIER — Component has neither purl nor CPE: vulnerability matching impossible (84)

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
- **medium / confirmed** `kmod-gpio-button-hotplug`: 'kmod-gpio-button-hotplug' has neither purl nor CPE, so vulnerability databases cannot be matched
- … 72 more in the JSON report

## SBOM-NTIA-DEPENDENCIES — NTIA minimum element missing: dependency relationships (1)

- **medium / confirmed** `bom`: The SBOM has no dependency relationships; the image's package DB records 490 dependency edges
  - evidence: `apk database D: fields`

## SBOM-PHANTOM-COMPONENT — Declared component has no evidence in the image (1)

- **medium / confirmed** `uboot-envtools`: 'uboot-envtools' 2025.10 is declared but not installed according to the apk database
  - evidence: `apk database has no package named 'uboot-envtools'`

## CBOM-CERT-EXPIRES-SOON — Certificate expires within the device support window (1)

- **low / needs-review** `13 trust anchors`: 13 root CAs expire within a 5-year device support window; devices without trust-store updates will lose TLS validation

## CBOM-DEPRECATED-PRIMITIVE — Deprecated cryptographic primitive compiled in / enabled (2)

- **low / needs-review** `TLS-CBC-SHA1`: TLS-CBC-SHA1 is compiled into /usr/lib/libmbedtls.so.3.6.7: CBC-SHA1 cipher suites (no AEAD). Whether it is negotiated depends on runtime configuration
  - evidence: `/usr/lib/libmbedtls.so.3.6.7`
- **low / needs-review** `ssh-rsa`: ssh-rsa is compiled into /usr/sbin/dropbear: ssh-rsa signatures use SHA-1 (RFC 8332 recommends rsa-sha2-*). Whether it is negotiated depends on runtime configuration
  - evidence: `/usr/sbin/dropbear`

## SBOM-FILE-INTEGRITY — File content differs from the digest recorded by the package manager (3)

- **low / needs-review** `/etc/group`: /etc/group differs from the digest recorded for 'base-files'; consistent with build-time system-user provisioning by busybox, dnsmasq, logd, procd, ubusd, wpad-basic-mbedtls (*.rusers). Review the added accounts
  - evidence: `/lib/apk/packages/busybox.rusers`
  - evidence: `/lib/apk/packages/dnsmasq.rusers`
- **low / needs-review** `/etc/passwd`: /etc/passwd differs from the digest recorded for 'base-files'; consistent with build-time system-user provisioning by busybox, dnsmasq, logd, procd, ubusd, wpad-basic-mbedtls (*.rusers). Review the added accounts
  - evidence: `/lib/apk/packages/busybox.rusers`
  - evidence: `/lib/apk/packages/dnsmasq.rusers`
- **low / needs-review** `/etc/shadow`: /etc/shadow differs from the digest recorded for 'base-files'; consistent with build-time system-user provisioning by busybox, dnsmasq, logd, procd, ubusd, wpad-basic-mbedtls (*.rusers). Review the added accounts
  - evidence: `/lib/apk/packages/busybox.rusers`
  - evidence: `/lib/apk/packages/dnsmasq.rusers`

## SBOM-LICENSE-NOT-SPDX — License is not a valid, current SPDX identifier (37)

- **low / confirmed** `attendedsysupgrade-common`: Non-SPDX license identifier(s): GPL-2.0 (deprecated; use GPL-2.0-only)
- **low / confirmed** `base-files`: Non-SPDX license identifier(s): GPL-2.0 (deprecated; use GPL-2.0-only)
- **low / confirmed** `busybox`: Non-SPDX license identifier(s): GPL-2.0 (deprecated; use GPL-2.0-only)
- **low / confirmed** `dnsmasq`: Non-SPDX license identifier(s): GPL-2.0 (deprecated; use GPL-2.0-only)
- **low / confirmed** `fstools`: Non-SPDX license identifier(s): GPL-2.0 (deprecated; use GPL-2.0-only)
- **low / confirmed** `fwtool`: Non-SPDX license identifier(s): GPL-2.0 (deprecated; use GPL-2.0-only)
- **low / confirmed** `getrandom`: Non-SPDX license identifier(s): GPL-2.0 (deprecated; use GPL-2.0-only)
- **low / confirmed** `kernel`: Non-SPDX license identifier(s): GPL-2.0 (deprecated; use GPL-2.0-only)
- **low / confirmed** `kmod-gpio-button-hotplug`: Non-SPDX license identifier(s): GPL-2.0 (deprecated; use GPL-2.0-only)
- **low / confirmed** `libc`: Non-SPDX license identifier(s): GPL-3.0-with-GCC-exception (deprecated; use GPL-3.0-only WITH GCC-exception-3.1)
- **low / confirmed** `libgcc`: Non-SPDX license identifier(s): GPL-3.0-with-GCC-exception (deprecated; use GPL-3.0-only WITH GCC-exception-3.1)
- **low / confirmed** `libiwinfo`: Non-SPDX license identifier(s): GPL-2.0 (deprecated; use GPL-2.0-only)
- … 25 more in the JSON report

## SBOM-NO-HASH — Component declares no cryptographic hash (1)

- **low / confirmed** `130 components`: 130/130 components declare no hash; integrity cannot be checked by consumers

## SBOM-NTIA-AUTHOR — NTIA minimum element missing: author of SBOM data (1)

- **low / confirmed** `bom`: SBOM metadata names no author or generating tool

## SBOM-NTIA-PRIMARY — SBOM does not identify the primary component (the device image) (1)

- **low / confirmed** `bom`: SBOM metadata.component is empty: the BOM does not say which device image it describes

## SBOM-NTIA-SUPPLIER — NTIA minimum element missing: supplier name (1)

- **low / confirmed** `130 components`: 130/130 components have no supplier name

## CBOM-QUANTUM-VULNERABLE — Asymmetric primitive is not post-quantum safe (inventory for PQC migration) (1)

- **info / confirmed** `inventory`: Quantum-vulnerable asymmetric assets: ECDSA=42, Ed25519=1, RSA=80. Post-quantum key exchange available: sntrup761x25519-sha512, sntrup761x25519-sha512@openssh.com

## CBOM-WEAK-SIGNATURE-HASH — Certificate signed with SHA-1 or MD5 (1)

- **info / confirmed** `3 trust anchors`: 3 root CAs carry SHA-1 self-signatures (informational: self-signatures of trust anchors are not verified during path validation)

## SBOM-UNVERIFIABLE-COMPONENT — Declared component lives outside the analysed filesystem (6)

- **info / unverifiable** `kmod-nf-conntrack6`: 'kmod-nf-conntrack6' installs no files into this filesystem (metapackage, or stored in another partition such as the bootloader); its content cannot be verified from the rootfs
- **info / unverifiable** `kmod-nf-log6`: 'kmod-nf-log6' installs no files into this filesystem (metapackage, or stored in another partition such as the bootloader); its content cannot be verified from the rootfs
- **info / unverifiable** `luci`: 'luci' installs no files into this filesystem (metapackage, or stored in another partition such as the bootloader); its content cannot be verified from the rootfs
- **info / unverifiable** `luci-light`: 'luci-light' installs no files into this filesystem (metapackage, or stored in another partition such as the bootloader); its content cannot be verified from the rootfs
- **info / unverifiable** `luci-mod-admin-full`: 'luci-mod-admin-full' installs no files into this filesystem (metapackage, or stored in another partition such as the bootloader); its content cannot be verified from the rootfs
- **info / unverifiable** `luci-ssl`: 'luci-ssl' installs no files into this filesystem (metapackage, or stored in another partition such as the bootloader); its content cannot be verified from the rootfs
