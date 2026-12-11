"""Finding model shared by every verifier."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low", "info")
# confirmed: proven automatically from image evidence
# needs-review: strong signal, a human must confirm (e.g. license inferred from a binary signature)
# unverifiable: the claim cannot be checked from this artifact (e.g. bootloader not in rootfs)
STATUSES = ("confirmed", "needs-review", "unverifiable")


@dataclass
class Finding:
    rule: str  # e.g. "SBOM-MISSING-COMPONENT"
    bom: str  # "SBOM" | "CBOM" | "AIBOM" | "CROSS"
    severity: str
    status: str
    component: str
    message: str
    declared: Any = None
    observed: Any = None
    evidence: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"bad severity {self.severity}")
        if self.status not in STATUSES:
            raise ValueError(f"bad status {self.status}")

    def key(self) -> tuple[str, str]:
        return (self.rule, self.component)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# Rule catalogue: id -> (bom, default severity, short title). Used for reports and SARIF rule metadata.
RULES: dict[str, tuple[str, str, str]] = {
    # SBOM
    "SBOM-MISSING-COMPONENT": ("SBOM", "high", "Installed component not declared in the SBOM"),
    "SBOM-PHANTOM-COMPONENT": ("SBOM", "medium", "Declared component has no evidence in the image"),
    "SBOM-UNVERIFIABLE-COMPONENT": ("SBOM", "info", "Declared component lives outside the analysed filesystem"),
    "SBOM-VERSION-MISMATCH": ("SBOM", "high", "Declared version differs from the installed version"),
    "SBOM-BINARY-VERSION-MISMATCH": ("SBOM", "high", "Version embedded in the binary differs from the declaration"),
    "SBOM-UNDECLARED-EMBEDDED": ("SBOM", "high", "Statically embedded third-party component is not declared"),
    "SBOM-UNDECLARED-DEPENDENCY": ("SBOM", "medium", "Runtime dependency edge missing from the SBOM"),
    "SBOM-LICENSE-MISMATCH": ("SBOM", "medium", "Declared license differs from package metadata"),
    "SBOM-LICENSE-EVIDENCE-CONFLICT": ("SBOM", "medium", "Declared license conflicts with the identified upstream project"),
    "SBOM-LICENSE-MISSING": ("SBOM", "low", "Component declares no license"),
    "SBOM-LICENSE-NOT-SPDX": ("SBOM", "low", "License is not a valid, current SPDX identifier"),
    "SBOM-NO-IDENTIFIER": ("SBOM", "medium", "Component has neither purl nor CPE: vulnerability matching impossible"),
    "SBOM-NO-HASH": ("SBOM", "low", "Component declares no cryptographic hash"),
    "SBOM-NTIA-SUPPLIER": ("SBOM", "low", "NTIA minimum element missing: supplier name"),
    "SBOM-NTIA-DEPENDENCIES": ("SBOM", "medium", "NTIA minimum element missing: dependency relationships"),
    "SBOM-NTIA-AUTHOR": ("SBOM", "low", "NTIA minimum element missing: author of SBOM data"),
    "SBOM-NTIA-PRIMARY": ("SBOM", "low", "SBOM does not identify the primary component (the device image)"),
    "SBOM-FILE-INTEGRITY": ("SBOM", "high", "File content differs from the digest recorded by the package manager"),
    "SBOM-UNOWNED-EXECUTABLE": ("SBOM", "medium", "Executable code not owned by any declared or installed package"),
    # CBOM
    "CBOM-ABSENT": ("CBOM", "medium", "No CBOM declared although the image contains cryptographic assets"),
    "CBOM-UNDECLARED-CRYPTO-LIBRARY": ("CBOM", "high", "Cryptographic library present but not declared"),
    "CBOM-UNDECLARED-ASSET": ("CBOM", "medium", "Cryptographic asset present but not declared in the CBOM"),
    "CBOM-PHANTOM-ASSET": ("CBOM", "low", "Declared cryptographic asset not found in the image"),
    "CBOM-DEPRECATED-PRIMITIVE": ("CBOM", "medium", "Deprecated cryptographic primitive compiled in / enabled"),
    "CBOM-WEAK-KEY": ("CBOM", "high", "Key size below current NIST minimum"),
    "CBOM-WEAK-SIGNATURE-HASH": ("CBOM", "medium", "Certificate signed with SHA-1 or MD5"),
    "CBOM-CERT-EXPIRED": ("CBOM", "medium", "Certificate expired at analysis time"),
    "CBOM-CERT-EXPIRES-SOON": ("CBOM", "low", "Certificate expires within the device support window"),
    "CBOM-SELF-SIGNED-LEAF": ("CBOM", "medium", "Self-signed non-CA certificate shipped in the image"),
    "CBOM-HARDCODED-PRIVATE-KEY": ("CBOM", "critical", "Private key material shipped inside the image"),
    "CBOM-QUANTUM-VULNERABLE": ("CBOM", "info", "Asymmetric primitive is not post-quantum safe (inventory for PQC migration)"),
    # AI-BOM
    "AIBOM-UNDECLARED-MODEL": ("AIBOM", "high", "AI model file present but not declared"),
    "AIBOM-PHANTOM-MODEL": ("AIBOM", "low", "Declared AI model not found in the image"),
    "AIBOM-MODEL-METADATA-MISSING": ("AIBOM", "medium", "AI model lacks hash, version, license or provenance metadata"),
    "AIBOM-UNDECLARED-RUNTIME": ("AIBOM", "medium", "AI inference runtime present but not declared"),
    "AIBOM-MODEL-RUNTIME-INCONSISTENT": ("AIBOM", "medium", "Model format has no matching runtime in the image"),
    "AIBOM-HASH-MISMATCH": ("AIBOM", "high", "Declared model hash differs from the shipped model file"),
}


def make(rule: str, component: str, message: str, status: str = "confirmed", severity: str | None = None,
         **kw: Any) -> Finding:
    bom, sev, _ = RULES[rule]
    return Finding(rule=rule, bom=bom, severity=severity or sev, status=status, component=component,
                   message=message, **kw)
