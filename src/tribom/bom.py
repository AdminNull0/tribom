"""Load declared BOMs (CycloneDX 1.4-1.6 JSON, SPDX 2.3 JSON) into one normalized model."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class DeclaredComponent:
    name: str
    version: str = ""
    kind: str = "library"  # library | application | operating-system | firmware | cryptographic-asset | machine-learning-model | ...
    bom_ref: str = ""
    purl: str = ""
    cpe: str = ""
    licenses: list[str] = field(default_factory=list)  # raw strings as declared (id or name or expression)
    license_fields: list[str] = field(default_factory=list)  # "id" | "name" | "expression" per entry
    hashes: dict[str, str] = field(default_factory=dict)
    supplier: str = ""
    crypto: dict[str, Any] = field(default_factory=dict)  # CycloneDX cryptoProperties
    model_card: dict[str, Any] = field(default_factory=dict)
    raw: dict[str, Any] = field(default_factory=dict, repr=False)


@dataclass
class DeclaredBOM:
    path: str
    fmt: str  # "cyclonedx" | "spdx"
    spec_version: str
    components: list[DeclaredComponent]
    has_dependency_graph: bool = False
    dependency_edges: int = 0
    timestamp: str = ""
    authors: list[str] = field(default_factory=list)
    primary_component: str = ""
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    def by_kind(self, *kinds: str) -> list[DeclaredComponent]:
        return [c for c in self.components if c.kind in kinds]


def _cdx_licenses(entry: dict[str, Any]) -> tuple[list[str], list[str]]:
    vals, fields = [], []
    for lic in entry.get("licenses", []) or []:
        if "expression" in lic:
            vals.append(lic["expression"])
            fields.append("expression")
            continue
        inner = lic.get("license", {})
        if "id" in inner:
            vals.append(inner["id"])
            fields.append("id")
        elif "name" in inner:
            vals.append(inner["name"])
            fields.append("name")
    return vals, fields


def _cdx_component(c: dict[str, Any], out: list[DeclaredComponent]) -> None:
    lic, lf = _cdx_licenses(c)
    hashes = {h.get("alg", "").lower(): h.get("content", "") for h in c.get("hashes", []) or []}
    supplier = (c.get("supplier") or {}).get("name", "") or c.get("publisher", "") or c.get("author", "")
    out.append(
        DeclaredComponent(
            name=c.get("name", ""),
            version=str(c.get("version", "")),
            kind=c.get("type", "library"),
            bom_ref=c.get("bom-ref", ""),
            purl=c.get("purl", ""),
            cpe=c.get("cpe", ""),
            licenses=lic,
            license_fields=lf,
            hashes=hashes,
            supplier=supplier,
            crypto=c.get("cryptoProperties", {}) or {},
            model_card=c.get("modelCard", {}) or {},
            raw=c,
        )
    )
    for sub in c.get("components", []) or []:
        _cdx_component(sub, out)


def load_cyclonedx(doc: dict[str, Any], path: str) -> DeclaredBOM:
    comps: list[DeclaredComponent] = []
    for c in doc.get("components", []) or []:
        _cdx_component(c, comps)
    deps = doc.get("dependencies", []) or []
    edges = sum(len(d.get("dependsOn", []) or []) for d in deps)
    meta = doc.get("metadata", {}) or {}
    authors = [a.get("name", "") for a in meta.get("authors", []) or [] if a.get("name")]
    tools = meta.get("tools", [])
    if isinstance(tools, dict):
        tools = tools.get("components", []) or []
    for t in tools or []:
        if t.get("name"):
            authors.append(f"tool:{t.get('name')}")
    primary = (meta.get("component") or {}).get("name", "")
    return DeclaredBOM(
        path=path,
        fmt="cyclonedx",
        spec_version=str(doc.get("specVersion", "")),
        components=comps,
        has_dependency_graph=edges > 0,
        dependency_edges=edges,
        timestamp=meta.get("timestamp", ""),
        authors=authors,
        primary_component=primary,
        raw=doc,
    )


def load_spdx(doc: dict[str, Any], path: str) -> DeclaredBOM:
    comps = []
    for p in doc.get("packages", []) or []:
        purl, cpe = "", ""
        for ref in p.get("externalRefs", []) or []:
            t = ref.get("referenceType", "")
            if t == "purl":
                purl = ref.get("referenceLocator", "")
            elif t.startswith("cpe"):
                cpe = ref.get("referenceLocator", "")
        lic = p.get("licenseDeclared") or p.get("licenseConcluded") or ""
        lics = [] if lic in ("", "NOASSERTION", "NONE") else [lic]
        hashes = {c.get("algorithm", "").lower(): c.get("checksumValue", "") for c in p.get("checksums", []) or []}
        purpose = (p.get("primaryPackagePurpose") or "LIBRARY").lower().replace("_", "-")
        comps.append(
            DeclaredComponent(
                name=p.get("name", ""),
                version=p.get("versionInfo", ""),
                kind=purpose,
                bom_ref=p.get("SPDXID", ""),
                purl=purl,
                cpe=cpe,
                licenses=lics,
                license_fields=["expression"] * len(lics),
                hashes=hashes,
                supplier=(p.get("supplier") or "").replace("Organization: ", "").replace("NOASSERTION", ""),
                raw=p,
            )
        )
    rels = [r for r in doc.get("relationships", []) or [] if r.get("relationshipType") in ("DEPENDS_ON", "CONTAINS")]
    ci = doc.get("creationInfo", {}) or {}
    return DeclaredBOM(
        path=path,
        fmt="spdx",
        spec_version=doc.get("spdxVersion", ""),
        components=comps,
        has_dependency_graph=len(rels) > 0,
        dependency_edges=len(rels),
        timestamp=ci.get("created", ""),
        authors=[a for a in ci.get("creators", []) or []],
        raw=doc,
    )


def load_bom(path: str | Path) -> DeclaredBOM:
    p = Path(path)
    doc = json.loads(p.read_text(encoding="utf-8"))
    if doc.get("bomFormat") == "CycloneDX":
        return load_cyclonedx(doc, str(p))
    if "spdxVersion" in doc:
        return load_spdx(doc, str(p))
    raise ValueError(f"{p.name}: not a CycloneDX or SPDX JSON document")


def empty_bom(label: str) -> DeclaredBOM:
    return DeclaredBOM(path=label, fmt="none", spec_version="", components=[])
