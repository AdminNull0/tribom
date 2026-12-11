# TriBOM verification report: `openwrt-25.12.6-ath79-generic-tplink_archer-c7-v5-squashfs-sysupgrade.bin`

- Declared SBOM: `openwrt-25.12.6-ath79-generic.bom.cdx.json`
- Package manager evidence: **apk** (157 packages), 160 ELF files
- Crypto assets: algorithm=19, certificate=121, config=2, library=6, public-key=2
- AI models: 0, AI runtimes: none
- Findings: **177** (high=23, medium=96, low=49, info=9) · status confirmed=161, needs-review=9, unverifiable=7
- Runtime: 0.756 s

Status legend: **confirmed** = proven from image evidence; **needs-review** = strong signal, a human must confirm; **unverifiable** = the claim cannot be checked from this artifact.

| Rule | BOM | Count | Title |
|---|---|---:|---|
| `SBOM-NO-IDENTIFIER` | SBOM | 93 | Component has neither purl nor CPE: vulnerability matching impossible |
| `SBOM-LICENSE-NOT-SPDX` | SBOM | 39 | License is not a valid, current SPDX identifier |
| `SBOM-MISSING-COMPONENT` | SBOM | 12 | Installed component not declared in the SBOM |
| `SBOM-UNVERIFIABLE-COMPONENT` | SBOM | 7 | Declared component lives outside the analysed filesystem |
| `SBOM-VERSION-MISMATCH` | SBOM | 5 | Declared version differs from the installed version |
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

## CBOM-UNDECLARED-CRYPTO-LIBRARY — Cryptographic library present but not declared (3)

- **high / confirmed** `libtomcrypt`: libtomcrypt  (static) in /usr/sbin/dropbear is not declared in the SBOM
  - evidence: `/usr/sbin/dropbear`
- **high / confirmed** `libtommath`: libtommath  (static) in /usr/sbin/dropbear is not declared in the SBOM
  - evidence: `/usr/sbin/dropbear`
- **high / confirmed** `wpa_supplicant`: wpa_supplicant 2.12 (static) in /usr/sbin/wpad is not declared in the SBOM
  - evidence: `/usr/sbin/wpad`

## SBOM-MISSING-COMPONENT — Installed component not declared in the SBOM (12)

- **high / confirmed** `ath10k-board-qca988x`: 'ath10k-board-qca988x' 20260221-r1 is installed but absent from the SBOM
  - evidence: `apk database entry 'ath10k-board-qca988x' (origin feeds/base/firmware/linux-firmware)`
  - evidence: `/lib/firmware/ath10k/QCA988X/hw2.0/board.bin`
- **high / confirmed** `ath10k-firmware-qca988x-ct`: 'ath10k-firmware-qca988x-ct' 2023.04.04-r1 is installed but absent from the SBOM
  - evidence: `apk database entry 'ath10k-firmware-qca988x-ct' (origin feeds/base/firmware/ath10k-ct-firmware)`
  - evidence: `/lib/firmware/ath10k/QCA988X/hw2.0/firmware-2.bin`
- **high / confirmed** `kmod-ath10k-ct`: 'kmod-ath10k-ct' 6.12.112.2025.12.01~bb84e159-r1 is installed but absent from the SBOM
  - evidence: `apk database entry 'kmod-ath10k-ct' (origin feeds/base/kernel/ath10k-ct)`
  - evidence: `/etc/modules.d/ath10k-ct`
- **high / confirmed** `kmod-hwmon-core`: 'kmod-hwmon-core' 6.12.112-r1 is installed but absent from the SBOM
  - evidence: `apk database entry 'kmod-hwmon-core' (origin feeds/base/kernel/linux)`
  - evidence: `/lib/modules/6.12.112/hwmon.ko`
- **high / confirmed** `kmod-i2c-core`: 'kmod-i2c-core' 6.12.112-r1 is installed but absent from the SBOM
  - evidence: `apk database entry 'kmod-i2c-core' (origin feeds/base/kernel/linux)`
  - evidence: `/etc/modules.d/51-i2c-core`
- **high / confirmed** `kmod-nls-base`: 'kmod-nls-base' 6.12.112-r1 is installed but absent from the SBOM
  - evidence: `apk database entry 'kmod-nls-base' (origin feeds/base/kernel/linux)`
  - evidence: `/lib/modules/6.12.112/nls_base.ko`
- **high / confirmed** `kmod-phy-ath79-usb`: 'kmod-phy-ath79-usb' 6.12.112-r1 is installed but absent from the SBOM
  - evidence: `apk database entry 'kmod-phy-ath79-usb' (origin feeds/base/kernel/linux)`
  - evidence: `/etc/modules-boot.d/21-phy-ath79-usb`
- **high / confirmed** `kmod-usb-common`: 'kmod-usb-common' 6.12.112-r1 is installed but absent from the SBOM
  - evidence: `apk database entry 'kmod-usb-common' (origin feeds/base/kernel/linux)`
  - evidence: `/etc/modules-boot.d/20-usb-common`
- **high / confirmed** `kmod-usb-core`: 'kmod-usb-core' 6.12.112-r1 is installed but absent from the SBOM
  - evidence: `apk database entry 'kmod-usb-core' (origin feeds/base/kernel/linux)`
  - evidence: `/etc/modules-boot.d/20-usb-core`
- **high / confirmed** `kmod-usb-ehci`: 'kmod-usb-ehci' 6.12.112-r1 is installed but absent from the SBOM
  - evidence: `apk database entry 'kmod-usb-ehci' (origin feeds/base/kernel/linux)`
  - evidence: `/etc/modules-boot.d/35-usb-ehci`
- **high / confirmed** `kmod-usb-ledtrig-usbport`: 'kmod-usb-ledtrig-usbport' 6.12.112-r1 is installed but absent from the SBOM
  - evidence: `apk database entry 'kmod-usb-ledtrig-usbport' (origin feeds/base/kernel/linux)`
  - evidence: `/etc/modules.d/50-usb-ledtrig-usbport`
- **high / confirmed** `kmod-usb2`: 'kmod-usb2' 6.12.112-r1 is installed but absent from the SBOM
  - evidence: `apk database entry 'kmod-usb2' (origin feeds/base/kernel/linux)`
  - evidence: `/etc/modules-boot.d/40-usb2`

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

## SBOM-VERSION-MISMATCH — Declared version differs from the installed version (5)

- **high / confirmed** `kmod-ath`: SBOM declares 6.12.112 but kmod-ath 6.12.112.6.18.55-r2 is installed (the installed version embeds a second upstream version, e.g. a backported driver stack, that the SBOM hides)
  - evidence: `apk database: V:6.12.112.6.18.55-r2`
- **high / confirmed** `kmod-ath9k`: SBOM declares 6.12.112 but kmod-ath9k 6.12.112.6.18.55-r2 is installed (the installed version embeds a second upstream version, e.g. a backported driver stack, that the SBOM hides)
  - evidence: `apk database: V:6.12.112.6.18.55-r2`
- **high / confirmed** `kmod-ath9k-common`: SBOM declares 6.12.112 but kmod-ath9k-common 6.12.112.6.18.55-r2 is installed (the installed version embeds a second upstream version, e.g. a backported driver stack, that the SBOM hides)
  - evidence: `apk database: V:6.12.112.6.18.55-r2`
- **high / confirmed** `kmod-cfg80211`: SBOM declares 6.12.112 but kmod-cfg80211 6.12.112.6.18.55-r2 is installed (the installed version embeds a second upstream version, e.g. a backported driver stack, that the SBOM hides)
  - evidence: `apk database: V:6.12.112.6.18.55-r2`
- **high / confirmed** `kmod-mac80211`: SBOM declares 6.12.112 but kmod-mac80211 6.12.112.6.18.55-r2 is installed (the installed version embeds a second upstream version, e.g. a backported driver stack, that the SBOM hides)
  - evidence: `apk database: V:6.12.112.6.18.55-r2`

## CBOM-ABSENT — No CBOM declared although the image contains cryptographic assets (1)

- **medium / confirmed** `bom`: No CBOM was supplied although the image contains 19 algorithm(s), 121 certificate(s), 2 config(s), 6 library(s), 2 public-key(s)

## SBOM-LICENSE-EVIDENCE-CONFLICT — Declared license conflicts with the identified upstream project (1)

- **medium / needs-review** `libc`: /lib/libc.so is identified as musl (upstream license MIT) but the SBOM declares GPL-3.0-with-GCC-exception
  - evidence: `/lib/libc.so: 'musl libc ('`

## SBOM-NO-IDENTIFIER — Component has neither purl nor CPE: vulnerability matching impossible (93)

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
- **medium / confirmed** `kmod-ath`: 'kmod-ath' has neither purl nor CPE, so vulnerability databases cannot be matched
- … 81 more in the JSON report

## SBOM-NTIA-DEPENDENCIES — NTIA minimum element missing: dependency relationships (1)

- **medium / confirmed** `bom`: The SBOM has no dependency relationships; the image's package DB records 476 dependency edges
  - evidence: `apk database D: fields`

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

## SBOM-LICENSE-NOT-SPDX — License is not a valid, current SPDX identifier (39)

- **low / confirmed** `attendedsysupgrade-common`: Non-SPDX license identifier(s): GPL-2.0 (deprecated; use GPL-2.0-only)
- **low / confirmed** `base-files`: Non-SPDX license identifier(s): GPL-2.0 (deprecated; use GPL-2.0-only)
- **low / confirmed** `busybox`: Non-SPDX license identifier(s): GPL-2.0 (deprecated; use GPL-2.0-only)
- **low / confirmed** `dnsmasq`: Non-SPDX license identifier(s): GPL-2.0 (deprecated; use GPL-2.0-only)
- **low / confirmed** `fstools`: Non-SPDX license identifier(s): GPL-2.0 (deprecated; use GPL-2.0-only)
- **low / confirmed** `fwtool`: Non-SPDX license identifier(s): GPL-2.0 (deprecated; use GPL-2.0-only)
- **low / confirmed** `getrandom`: Non-SPDX license identifier(s): GPL-2.0 (deprecated; use GPL-2.0-only)
- **low / confirmed** `iw`: Non-SPDX license identifier(s): GPL-2.0 (deprecated; use GPL-2.0-only)
- **low / confirmed** `kernel`: Non-SPDX license identifier(s): GPL-2.0 (deprecated; use GPL-2.0-only)
- **low / confirmed** `kmod-gpio-button-hotplug`: Non-SPDX license identifier(s): GPL-2.0 (deprecated; use GPL-2.0-only)
- **low / confirmed** `libc`: Non-SPDX license identifier(s): GPL-3.0-with-GCC-exception (deprecated; use GPL-3.0-only WITH GCC-exception-3.1)
- **low / confirmed** `libgcc`: Non-SPDX license identifier(s): GPL-3.0-with-GCC-exception (deprecated; use GPL-3.0-only WITH GCC-exception-3.1)
- … 27 more in the JSON report

## SBOM-NO-HASH — Component declares no cryptographic hash (1)

- **low / confirmed** `145 components`: 145/145 components declare no hash; integrity cannot be checked by consumers

## SBOM-NTIA-AUTHOR — NTIA minimum element missing: author of SBOM data (1)

- **low / confirmed** `bom`: SBOM metadata names no author or generating tool

## SBOM-NTIA-PRIMARY — SBOM does not identify the primary component (the device image) (1)

- **low / confirmed** `bom`: SBOM metadata.component is empty: the BOM does not say which device image it describes

## SBOM-NTIA-SUPPLIER — NTIA minimum element missing: supplier name (1)

- **low / confirmed** `145 components`: 145/145 components have no supplier name

## CBOM-QUANTUM-VULNERABLE — Asymmetric primitive is not post-quantum safe (inventory for PQC migration) (1)

- **info / confirmed** `inventory`: Quantum-vulnerable asymmetric assets: ECDSA=42, Ed25519=1, RSA=80. Post-quantum key exchange available: sntrup761x25519-sha512, sntrup761x25519-sha512@openssh.com

## CBOM-WEAK-SIGNATURE-HASH — Certificate signed with SHA-1 or MD5 (1)

- **info / confirmed** `3 trust anchors`: 3 root CAs carry SHA-1 self-signatures (informational: self-signatures of trust anchors are not verified during path validation)

## SBOM-UNVERIFIABLE-COMPONENT — Declared component lives outside the analysed filesystem (7)

- **info / unverifiable** `kmod-nf-conntrack6`: 'kmod-nf-conntrack6' installs no files into this filesystem (metapackage, or stored in another partition such as the bootloader); its content cannot be verified from the rootfs
- **info / unverifiable** `kmod-nf-log6`: 'kmod-nf-log6' installs no files into this filesystem (metapackage, or stored in another partition such as the bootloader); its content cannot be verified from the rootfs
- **info / unverifiable** `kmod-random-core`: 'kmod-random-core' installs no files into this filesystem (metapackage, or stored in another partition such as the bootloader); its content cannot be verified from the rootfs
- **info / unverifiable** `luci`: 'luci' installs no files into this filesystem (metapackage, or stored in another partition such as the bootloader); its content cannot be verified from the rootfs
- **info / unverifiable** `luci-light`: 'luci-light' installs no files into this filesystem (metapackage, or stored in another partition such as the bootloader); its content cannot be verified from the rootfs
- **info / unverifiable** `luci-mod-admin-full`: 'luci-mod-admin-full' installs no files into this filesystem (metapackage, or stored in another partition such as the bootloader); its content cannot be verified from the rootfs
- **info / unverifiable** `luci-ssl`: 'luci-ssl' installs no files into this filesystem (metapackage, or stored in another partition such as the bootloader); its content cannot be verified from the rootfs
