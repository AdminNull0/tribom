"""CBOM claims vs cryptographic evidence, plus crypto risk rules (NIST SP 800-131A Rev. 2 / SP 800-57)."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone

from ..bom import DeclaredBOM
from ..evidence.binary import canonical_component
from ..evidence.crypto import DEPRECATED, PQC_SAFE, CryptoEvidence
from ..findings import Finding, make

MIN_RSA = 2048
MIN_EC = 224
SUPPORT_WINDOW_DAYS = 5 * 365  # typical consumer-router support horizon used for "expires soon"


def _declared_crypto_names(cbom: DeclaredBOM | None) -> set[str]:
    if cbom is None:
        return set()
    names = set()
    for c in cbom.components:
        if c.kind == "cryptographic-asset":
            names.add(c.name.lower())
            oid = (c.crypto or {}).get("oid")
            if oid:
                names.add(oid)
            fp = ((c.crypto or {}).get("certificateProperties") or {}).get("sha256Fingerprint")
            if fp:
                names.add(fp.lower())
            for h in c.hashes.values():
                names.add(h.lower())
    return names


def verify_cbom(ev: CryptoEvidence, cbom: DeclaredBOM | None, sbom: DeclaredBOM, sbom_ctx,
                analysis_time: float | None = None) -> list[Finding]:
    out: list[Finding] = []
    now = datetime.fromtimestamp(analysis_time, timezone.utc) if analysis_time else datetime.now(timezone.utc)
    declared = _declared_crypto_names(cbom)

    if cbom is None or not cbom.by_kind("cryptographic-asset"):
        counts = Counter(a.kind for a in ev.assets)
        if ev.assets:
            out.append(make("CBOM-ABSENT", "bom",
                            "No CBOM was supplied although the image contains "
                            + ", ".join(f"{n} {k}(s)" for k, n in sorted(counts.items())),
                            observed=dict(counts)))

    # Crypto libraries must appear in the SBOM (cross-BOM consistency)
    sbom_canon = {canonical_component(c.name) for c in sbom.components}
    for c in sbom.components:
        if c.cpe:
            parts = c.cpe.split(":")
            if len(parts) > 4:
                sbom_canon.add(parts[4 if c.cpe.startswith("cpe:2.3") else 3].lower())
    for a in ev.of("library"):
        if a.name not in sbom_canon:
            out.append(make("CBOM-UNDECLARED-CRYPTO-LIBRARY", a.name,
                            f"{a.name} {a.details.get('version') or ''} ({a.details.get('linkage')}) in {a.path} is "
                            "not declared in the SBOM", observed=a.details, evidence=[a.path]))

    # Declared CBOM coverage (only meaningful when a CBOM exists)
    if cbom is not None and cbom.by_kind("cryptographic-asset"):
        for a in ev.assets:
            keys = {a.name.lower(), str(a.details.get("sha256_fingerprint", "")).lower()}
            if not keys & declared and a.kind in ("certificate", "private-key", "public-key", "algorithm"):
                out.append(make("CBOM-UNDECLARED-ASSET", a.name, f"{a.kind} '{a.name}' ({a.path}) is not in the CBOM",
                                observed=a.details, evidence=[a.path]))
        found = {a.name.lower() for a in ev.assets} | {str(a.details.get("sha256_fingerprint", "")).lower()
                                                        for a in ev.assets}
        for c in cbom.by_kind("cryptographic-asset"):
            if c.name.lower() not in found and not any(h.lower() in found for h in c.hashes.values()):
                out.append(make("CBOM-PHANTOM-ASSET", c.name, f"Declared crypto asset '{c.name}' not found in the image",
                                status="needs-review"))

    # Risk rules -------------------------------------------------------------------------------
    for a in ev.of("private-key"):
        out.append(make("CBOM-HARDCODED-PRIVATE-KEY", a.path,
                        f"{a.name} shipped in the firmware image: every device shares this secret",
                        observed={k: v for k, v in a.details.items() if k != "pem"}, evidence=[a.path]))

    roots_sha1 = 0
    expired_roots: list[str] = []
    soon_roots: list[str] = []
    for a in ev.of("certificate"):
        d = a.details
        alg, size = d.get("algorithm"), d.get("key_size", 0)
        if (alg == "RSA" and size < MIN_RSA) or (alg == "ECDSA" and size < MIN_EC) or alg == "DSA":
            out.append(make("CBOM-WEAK-KEY", d.get("subject", a.name), f"{alg}-{size} certificate key in {a.path}",
                            observed={"algorithm": alg, "key_size": size}, evidence=[a.path]))
        trust_anchor = d.get("self_signed") and d.get("is_ca")
        if d.get("signature_hash") in ("sha1", "md5"):
            if trust_anchor:
                roots_sha1 += 1  # self-signature of a trust anchor is not relied upon by RFC 5280 validation
            else:
                out.append(make("CBOM-WEAK-SIGNATURE-HASH", d.get("subject", a.name),
                                f"certificate signed with {d['signature_hash'].upper()} in {a.path}",
                                observed=d.get("signature_hash"), evidence=[a.path]))
        na = datetime.fromisoformat(d["not_after"])
        if na < now:
            if trust_anchor:
                expired_roots.append(d.get("subject", ""))
            else:
                out.append(make("CBOM-CERT-EXPIRED", d.get("subject", a.name), f"expired {na.date()} ({a.path})",
                                observed=d["not_after"], evidence=[a.path]))
        elif na < now + timedelta(days=SUPPORT_WINDOW_DAYS) and trust_anchor:
            soon_roots.append(f"{d.get('subject', '')} (until {na.date()})")
        if d.get("self_signed") and not d.get("is_ca"):
            out.append(make("CBOM-SELF-SIGNED-LEAF", d.get("subject", a.name),
                            f"self-signed end-entity certificate in {a.path}", evidence=[a.path]))
    if expired_roots:
        out.append(make("CBOM-CERT-EXPIRED", f"{len(expired_roots)} trust anchors",
                        f"{len(expired_roots)} root CA certificates in the trust store are already expired",
                        observed=expired_roots[:25]))
    if soon_roots:
        out.append(make("CBOM-CERT-EXPIRES-SOON", f"{len(soon_roots)} trust anchors",
                        f"{len(soon_roots)} root CAs expire within a {SUPPORT_WINDOW_DAYS // 365}-year device support "
                        "window; devices without trust-store updates will lose TLS validation", observed=soon_roots[:25],
                        status="needs-review"))
    if roots_sha1:
        out.append(make("CBOM-WEAK-SIGNATURE-HASH", f"{roots_sha1} trust anchors",
                        f"{roots_sha1} root CAs carry SHA-1 self-signatures (informational: self-signatures of trust "
                        "anchors are not verified during path validation)", severity="info"))

    for a in ev.of("public-key"):
        d = a.details
        if (d.get("algorithm") == "RSA" and d.get("key_size", 0) < MIN_RSA) or d.get("algorithm") == "DSA":
            out.append(make("CBOM-WEAK-KEY", a.path, f"{d.get('algorithm')}-{d.get('key_size')} public key in {a.path}",
                            observed=d, evidence=[a.path]))

    for a in ev.of("config"):
        d = a.details
        if d.get("key_type") == "rsa" and int(d.get("bits") or 0) < MIN_RSA:
            out.append(make("CBOM-WEAK-KEY", a.path, f"{a.name}: RSA-{d.get('bits')} generated on first boot",
                            observed=d, evidence=[a.path]))

    reported: set[str] = set()
    for a in ev.of("algorithm"):
        verdict = DEPRECATED.get(a.name)
        if not verdict or a.name in reported:
            continue
        reported.add(a.name)
        sev, why = verdict
        where = sorted({x.path for x in ev.of("algorithm") if x.name == a.name})
        out.append(make("CBOM-DEPRECATED-PRIMITIVE", a.name,
                        f"{a.name} is compiled into {', '.join(where)}: {why}. Whether it is negotiated depends on "
                        "runtime configuration", status="needs-review", severity=sev, evidence=where))

    # PQC inventory: one informational summary finding
    asym = Counter()
    for a in ev.of("certificate") + ev.of("public-key") + ev.of("private-key"):
        asym[a.details.get("algorithm", "?")] += 1
    kex = sorted({a.name for a in ev.of("algorithm") if a.details.get("protocol") in ("ssh", "tls")})
    pq = sorted(set(kex) & PQC_SAFE)
    if asym or kex:
        out.append(make("CBOM-QUANTUM-VULNERABLE", "inventory",
                        "Quantum-vulnerable asymmetric assets: " + ", ".join(f"{k}={v}" for k, v in sorted(asym.items()))
                        + (f". Post-quantum key exchange available: {', '.join(pq)}" if pq else
                           ". No post-quantum key exchange found"),
                        observed={"asymmetric": dict(asym), "pq_kex": pq}))
    return out
