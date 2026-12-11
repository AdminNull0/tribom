"""Cryptographic evidence for the CBOM: certificates, keys, libraries, compiled-in algorithms, crypto config.

Private key material is never copied into reports: only its path, type and a SHA-256 fingerprint of the file.
"""

from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from ..fs import FirmwareFS
from .binary import ElfInfo, canonical_component, signature_for

PEM_RE = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----\r?\n(.+?)-----END \1-----", re.S)
MAX_TEXT_SCAN = 4 * 1024 * 1024

CRYPTO_SONAMES = {
    "libcrypto": "openssl", "libssl": "openssl", "libmbedcrypto": "mbedtls", "libmbedtls": "mbedtls",
    "libmbedx509": "mbedtls", "libwolfssl": "wolfssl", "libgnutls": "gnutls", "libnettle": "nettle",
    "libhogweed": "nettle", "libsodium": "libsodium", "libgcrypt": "libgcrypt", "libtomcrypt": "libtomcrypt",
    "libbearssl": "bearssl", "libnss3": "nss",
}

# Algorithm identifiers searched for inside protocol daemons and TLS libraries.
SSH_ALGOS = [
    "ssh-rsa", "ssh-dss", "rsa-sha2-256", "rsa-sha2-512", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521", "ssh-ed25519", "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com",
    "curve25519-sha256", "curve25519-sha256@libssh.org", "diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1",
    "diffie-hellman-group14-sha256", "diffie-hellman-group16-sha512", "diffie-hellman-group-exchange-sha1",
    "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com", "mlkem768x25519-sha256", "aes128-ctr", "aes192-ctr", "aes256-ctr",
    "aes128-cbc", "aes256-cbc", "3des-cbc", "3des-ctr", "blowfish-cbc", "arcfour", "arcfour128", "arcfour256",
    "chacha20-poly1305@openssh.com", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com", "hmac-sha1",
    "hmac-sha1-96", "hmac-md5", "hmac-sha2-256", "hmac-sha2-512", "hmac-sha2-256-etm@openssh.com",
]
TLS_PATTERNS = {
    "RC4": rb"TLS[-_](?:ECDHE[-_])?(?:RSA|ECDSA|PSK)[-_]WITH[-_]RC4|RC4-SHA|RC4-MD5",
    "3DES": rb"TLS[-_][A-Z0-9_-]*WITH[-_]3DES[-_]EDE|DES-CBC3-SHA",
    "NULL-cipher": rb"TLS[-_][A-Z0-9_-]*WITH[-_]NULL[-_]",
    "EXPORT": rb"TLS[-_][A-Z0-9_-]*EXPORT|EXP-RC4",
    "SSLv3": rb"SSLv3_method|SSLv3 ",
    "TLS-CBC-SHA1": rb"TLS[-_](?:ECDHE[-_])?(?:RSA|ECDSA)[-_]WITH[-_]AES[-_](?:128|256)[-_]CBC[-_]SHA\b",
    "ML-KEM": rb"ML-?KEM|mlkem|MLKEM",
    "X25519MLKEM768": rb"X25519MLKEM768",
}
# deprecation verdicts: (severity, reason)
DEPRECATED = {
    "ssh-dss": ("medium", "DSA host keys (1024-bit, SHA-1) are disallowed by NIST SP 800-131A Rev. 2"),
    "ssh-rsa": ("low", "ssh-rsa signatures use SHA-1 (RFC 8332 recommends rsa-sha2-*)"),
    "diffie-hellman-group1-sha1": ("medium", "1024-bit MODP group with SHA-1 (RFC 9142: MUST NOT)"),
    "diffie-hellman-group14-sha1": ("low", "SHA-1 key exchange hash (RFC 9142: SHOULD NOT)"),
    "diffie-hellman-group-exchange-sha1": ("low", "SHA-1 key exchange hash (RFC 9142: SHOULD NOT)"),
    "3des-cbc": ("medium", "64-bit block cipher (Sweet32); NIST withdrew TDEA (SP 800-67 Rev. 2)"),
    "3des-ctr": ("medium", "64-bit block cipher (Sweet32); NIST withdrew TDEA"),
    "blowfish-cbc": ("medium", "64-bit block cipher"),
    "arcfour": ("high", "RC4 prohibited (RFC 8758)"),
    "arcfour128": ("high", "RC4 prohibited (RFC 8758)"),
    "arcfour256": ("high", "RC4 prohibited (RFC 8758)"),
    "hmac-md5": ("medium", "MD5-based MAC"),
    "hmac-sha1": ("low", "SHA-1 based MAC (acceptable for HMAC but deprecated for new designs)"),
    "hmac-sha1-96": ("low", "truncated SHA-1 MAC"),
    "aes128-cbc": ("low", "CBC mode in SSH is vulnerable to plaintext-recovery attacks; prefer CTR/GCM"),
    "aes256-cbc": ("low", "CBC mode in SSH is vulnerable to plaintext-recovery attacks; prefer CTR/GCM"),
    "RC4": ("high", "RC4 cipher suites prohibited (RFC 7465)"),
    "3DES": ("medium", "3DES cipher suites (Sweet32)"),
    "NULL-cipher": ("high", "NULL cipher suites provide no confidentiality"),
    "EXPORT": ("high", "EXPORT-grade cipher suites"),
    "SSLv3": ("high", "SSLv3 prohibited (RFC 7568)"),
    "TLS-CBC-SHA1": ("low", "CBC-SHA1 cipher suites (no AEAD)"),
}
PQC_SAFE = {"sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com", "mlkem768x25519-sha256", "ML-KEM",
            "X25519MLKEM768"}


@dataclass
class CryptoAsset:
    kind: str  # certificate | public-key | private-key | library | algorithm | config
    name: str
    path: str = ""
    owner: str = ""  # installed package owning the file
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class CryptoEvidence:
    assets: list[CryptoAsset] = field(default_factory=list)

    def of(self, kind: str) -> list[CryptoAsset]:
        return [a for a in self.assets if a.kind == kind]


def _key_details(pub) -> dict[str, Any]:
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa, x448, x25519

    if isinstance(pub, rsa.RSAPublicKey):
        return {"algorithm": "RSA", "key_size": pub.key_size}
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return {"algorithm": "ECDSA", "key_size": pub.key_size, "curve": pub.curve.name}
    if isinstance(pub, dsa.DSAPublicKey):
        return {"algorithm": "DSA", "key_size": pub.key_size}
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return {"algorithm": "Ed25519", "key_size": 256}
    if isinstance(pub, ed448.Ed448PublicKey):
        return {"algorithm": "Ed448", "key_size": 456}
    if isinstance(pub, (x25519.X25519PublicKey, x448.X448PublicKey)):
        return {"algorithm": type(pub).__name__.replace("PublicKey", ""), "key_size": 256}
    return {"algorithm": type(pub).__name__}


def _cert_details(cert) -> dict[str, Any]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes

    d = _key_details(cert.public_key())
    try:
        sig_hash = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "none"
    except Exception:
        sig_hash = "unknown"
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        is_ca = bool(bc.ca)
    except x509.ExtensionNotFound:
        is_ca = False
    nb = cert.not_valid_before_utc
    na = cert.not_valid_after_utc
    d.update({
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "serial": format(cert.serial_number, "x"),
        "signature_hash": sig_hash,
        "signature_algorithm_oid": cert.signature_algorithm_oid.dotted_string,
        "not_before": nb.isoformat(),
        "not_after": na.isoformat(),
        "self_signed": cert.subject == cert.issuer,
        "is_ca": is_ca,
        "sha256_fingerprint": cert.fingerprint(hashes.SHA256()).hex(),
    })
    return d


def _scan_pem(fs: FirmwareFS, path: str, data: bytes, owner: str, out: CryptoEvidence) -> None:
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    for m in PEM_RE.finditer(data):
        label = m.group(1).decode()
        block = m.group(0)
        if label == "CERTIFICATE":
            try:
                cert = x509.load_pem_x509_certificate(block)
                det = _cert_details(cert)
            except Exception as exc:  # malformed DER/extension: record it instead of aborting the scan
                out.assets.append(CryptoAsset("certificate", "unparseable certificate", path, owner, {
                    "parse_error": str(exc)[:160], "sha256_fingerprint": hashlib.sha256(block).hexdigest(),
                    "algorithm": "unknown", "not_after": "9999-12-31T00:00:00+00:00"}))
                continue
            out.assets.append(CryptoAsset("certificate", det["subject"] or "certificate", path, owner, det))
        elif label == "PUBLIC KEY":
            try:
                det = _key_details(load_pem_public_key(block))
            except Exception:
                continue
            det["sha256_fingerprint"] = hashlib.sha256(block).hexdigest()
            out.assets.append(CryptoAsset("public-key", f"{det.get('algorithm')} public key", path, owner, det))
        elif "PRIVATE KEY" in label:
            out.assets.append(CryptoAsset("private-key", label.title(), path, owner, {
                "pem_label": label, "file_sha256": hashlib.sha256(data).hexdigest(),
                "algorithm": label.replace(" PRIVATE KEY", "").replace("PRIVATE KEY", "").strip() or "PKCS#8",
            }))


def _scan_usign(path: str, data: bytes, owner: str, out: CryptoEvidence) -> None:
    lines = data.decode("ascii", "replace").strip().splitlines()
    if len(lines) != 2 or not lines[0].startswith("untrusted comment:"):
        return
    try:
        raw = base64.b64decode(lines[1].strip())
    except Exception:
        return
    if raw[:2] != b"Ed":
        return
    kind = "public-key" if len(raw) == 42 else "private-key" if len(raw) > 42 else ""
    if not kind:
        return
    out.assets.append(CryptoAsset(kind, "usign/signify Ed25519 key", path, owner, {
        "algorithm": "Ed25519", "key_size": 256, "key_id": raw[2:10].hex(), "format": "signify",
        "comment": lines[0][len("untrusted comment:"):].strip(),
        "sha256_fingerprint": hashlib.sha256(raw).hexdigest(),
    }))


def _parse_uci(text: str) -> list[tuple[str, str, dict[str, str]]]:
    sections, cur = [], None
    for ln in text.splitlines():
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        parts = ln.split(None, 2)
        if parts[0] == "config":
            cur = (parts[1] if len(parts) > 1 else "", parts[2].strip("'\"") if len(parts) > 2 else "", {})
            sections.append(cur)
        elif parts[0] == "option" and cur is not None and len(parts) == 3:
            cur[2][parts[1]] = parts[2].strip("'\"")
    return sections


def extract_crypto(fs: FirmwareFS, elves: list[ElfInfo], owner: dict[str, str]) -> CryptoEvidence:
    out = CryptoEvidence()
    # 1. PEM material, signify keys and binary host keys
    for e in fs.files():
        if e.size == 0 or e.size > MAX_TEXT_SCAN or e.path.startswith(("/proc", "/sys")):
            continue
        if "/opkg/keys/" in e.path or "/usign/" in e.path:
            data = fs.read(e.path)
            if data:
                _scan_usign(e.path, data, owner.get(e.path, ""), out)
            continue
        name = e.path.rsplit("/", 1)[-1]
        if re.search(r"(dropbear_(rsa|dss|ecdsa|ed25519)_host_key|ssh_host_\w+_key)$", name):
            data = fs.read(e.path) or b""
            out.assets.append(CryptoAsset("private-key", f"SSH host key {name}", e.path, owner.get(e.path, ""), {
                "algorithm": re.sub(r".*_(rsa|dss|ecdsa|ed25519)_.*", r"\1", name).upper(),
                "file_sha256": hashlib.sha256(data).hexdigest(), "format": "binary host key"}))
            continue
        head = fs.read_head(e.path, 4) or b""
        if head == b"\x7fELF":
            continue
        data = fs.read(e.path)
        if data and b"-----BEGIN " in data:
            _scan_pem(fs, e.path, data, owner.get(e.path, ""), out)

    # 2. Crypto libraries (dynamic + statically embedded)
    seen_lib: set[tuple[str, str]] = set()
    for e in elves:
        if e.soname:
            base = e.soname.split(".so", 1)[0]
            comp = CRYPTO_SONAMES.get(base)
            if comp and (comp, e.path) not in seen_lib:
                seen_lib.add((comp, e.path))
                ver = next((h.version for h in e.hits if h.component == comp and h.version), "")
                out.assets.append(CryptoAsset("library", comp, e.path, owner.get(e.path, ""),
                                              {"soname": e.soname, "version": ver, "linkage": "shared"}))
        for h in e.hits:
            sig = signature_for(h.component)
            if not sig or not sig.crypto:
                continue
            own = owner.get(e.path, "")
            if canonical_component(own) == h.component or (h.component, e.path) in seen_lib:
                continue
            if any(CRYPTO_SONAMES.get(n.split(".so", 1)[0]) == h.component for n in e.needed):
                continue
            seen_lib.add((h.component, e.path))
            out.assets.append(CryptoAsset("library", h.component, e.path, own,
                                          {"version": h.version, "linkage": "static", "evidence": h.match}))

    # 3. Kernel crypto modules
    for e in elves:
        if e.is_kernel_module and ("/crypto/" in e.path or re.search(r"/(sha\d*|md\d|des|aes|arc4|ecb|cbc|ccm|gcm|"
                                                                     r"ghash|crc32c|hmac|seqiv|ctr)[\w-]*\.ko$", e.path)):
            mod = e.path.rsplit("/", 1)[-1][:-3]
            out.assets.append(CryptoAsset("algorithm", f"kernel:{mod}", e.path, owner.get(e.path, ""),
                                          {"source": "kernel module"}))

    # 4. Algorithms compiled into protocol daemons / TLS libraries
    for e in elves:
        if e.is_kernel_module:
            continue
        data = None
        own = owner.get(e.path, "")
        is_ssh = any(h.component == "dropbear" for h in e.hits) or e.path.endswith(("/sshd", "/ssh", "/dropbear"))
        is_tls = bool(e.soname and CRYPTO_SONAMES.get(e.soname.split(".so", 1)[0]))
        if not (is_ssh or is_tls):
            continue
        data = fs.read(e.path) or b""
        if is_ssh:
            for alg in SSH_ALGOS:
                if re.search(rb"(?<![\w@.-])" + re.escape(alg.encode()) + rb"(?![\w@.-])", data):
                    out.assets.append(CryptoAsset("algorithm", alg, e.path, own, {"protocol": "ssh",
                                                                                  "source": "compiled-in"}))
        if is_tls:
            for name, rx in TLS_PATTERNS.items():
                if re.search(rx, data):
                    out.assets.append(CryptoAsset("algorithm", name, e.path, own, {"protocol": "tls",
                                                                                   "source": "compiled-in"}))

    # 5. Crypto-relevant configuration
    uh = fs.read_text("/etc/config/uhttpd")
    if uh:
        for stype, sname, opts in _parse_uci(uh):
            if stype == "cert":
                out.assets.append(CryptoAsset("config", "uhttpd certificate generation defaults", "/etc/config/uhttpd",
                                              owner.get("/etc/config/uhttpd", ""), dict(opts)))
            if stype == "uhttpd" and opts.get("cert"):
                out.assets.append(CryptoAsset("config", "uhttpd TLS endpoint", "/etc/config/uhttpd",
                                              owner.get("/etc/config/uhttpd", ""),
                                              {k: v for k, v in opts.items() if k in ("cert", "key", "redirect_https")}))
    sshd = fs.read_text("/etc/ssh/sshd_config")
    if sshd:
        opts = {}
        for ln in sshd.splitlines():
            m = re.match(r"\s*(Ciphers|MACs|KexAlgorithms|HostKeyAlgorithms|PubkeyAcceptedAlgorithms)\s+(\S+)", ln)
            if m:
                opts[m.group(1)] = m.group(2)
        out.assets.append(CryptoAsset("config", "OpenSSH server crypto policy", "/etc/ssh/sshd_config",
                                      owner.get("/etc/ssh/sshd_config", ""), opts))
    return out


def now_utc() -> datetime:
    return datetime.now(timezone.utc)
