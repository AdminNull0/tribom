"""Report writers: JSON, Markdown, SARIF 2.1.0 and an enriched unified CycloneDX 1.6 BOM."""

from __future__ import annotations

import json
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import TOOL_NAME, TOOL_URI, __version__, spdx
from .evidence.binary import canonical_component, signature_for
from .findings import RULES, SEVERITIES
from .pipeline import Result

SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def summary(r: Result) -> dict[str, Any]:
    by_bom = Counter(f.bom for f in r.findings)
    by_sev = Counter(f.severity for f in r.findings)
    by_status = Counter(f.status for f in r.findings)
    by_rule = Counter(f.rule for f in r.findings)
    return {
        "firmware": Path(r.firmware).name,
        "sbom": Path(r.sbom_path).name if r.sbom_path else "",
        "package_manager": r.manager or "none",
        "installed_packages": len(r.installed),
        "elf_files": len(r.elves),
        "sbom_stats": r.sbom_ctx.stats,
        "crypto_assets": dict(Counter(a.kind for a in r.crypto.assets)) if r.crypto else {},
        "ai_models": len(r.ai.models) if r.ai else 0,
        "ai_runtimes": sorted(r.ai.runtimes) if r.ai else [],
        "findings_total": len(r.findings),
        "by_bom": dict(by_bom),
        "by_severity": {s: by_sev.get(s, 0) for s in SEVERITIES},
        "by_status": dict(by_status),
        "by_rule": dict(sorted(by_rule.items())),
        "timings": r.timings,
    }


def to_json(r: Result) -> dict[str, Any]:
    return {
        "tool": {"name": TOOL_NAME, "version": __version__, "uri": TOOL_URI},
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "summary": summary(r),
        "findings": [f.to_dict() for f in r.findings],
    }


def to_markdown(r: Result, max_per_rule: int = 12) -> str:
    s = summary(r)
    lines = [
        f"# TriBOM verification report: `{s['firmware']}`",
        "",
        f"- Declared SBOM: `{s['sbom'] or 'none'}`",
        f"- Package manager evidence: **{s['package_manager']}** ({s['installed_packages']} packages), "
        f"{s['elf_files']} ELF files",
        f"- Crypto assets: {', '.join(f'{k}={v}' for k, v in sorted(s['crypto_assets'].items())) or 'none'}",
        f"- AI models: {s['ai_models']}, AI runtimes: {', '.join(s['ai_runtimes']) or 'none'}",
        f"- Findings: **{s['findings_total']}** "
        f"({', '.join(f'{k}={v}' for k, v in s['by_severity'].items() if v)}) · status "
        f"{', '.join(f'{k}={v}' for k, v in sorted(s['by_status'].items()))}",
        f"- Runtime: {s['timings'].get('total_s', 0)} s",
        "",
        "Status legend: **confirmed** = proven from image evidence; **needs-review** = strong signal, a human "
        "must confirm; **unverifiable** = the claim cannot be checked from this artifact.",
        "",
        "| Rule | BOM | Count | Title |",
        "|---|---|---:|---|",
    ]
    for rule, n in sorted(s["by_rule"].items(), key=lambda kv: (-kv[1], kv[0])):
        lines.append(f"| `{rule}` | {RULES[rule][0]} | {n} | {RULES[rule][2]} |")
    order = {sev: i for i, sev in enumerate(SEVERITIES)}
    grouped: dict[str, list] = {}
    for f in sorted(r.findings, key=lambda f: (order[f.severity], f.rule, f.component)):
        grouped.setdefault(f.rule, []).append(f)
    for rule, items in grouped.items():
        lines += ["", f"## {rule} — {RULES[rule][2]} ({len(items)})", ""]
        for f in items[:max_per_rule]:
            lines.append(f"- **{f.severity} / {f.status}** `{f.component}`: {f.message}")
            for ev in f.evidence[:2]:
                lines.append(f"  - evidence: `{ev}`")
        if len(items) > max_per_rule:
            lines.append(f"- … {len(items) - max_per_rule} more in the JSON report")
    return "\n".join(lines) + "\n"


def to_sarif(r: Result) -> dict[str, Any]:
    used = sorted({f.rule for f in r.findings})
    rules = [{
        "id": rid, "name": rid.title().replace("-", ""),
        "shortDescription": {"text": RULES[rid][2]},
        "defaultConfiguration": {"level": SARIF_LEVEL[RULES[rid][1]]},
        "properties": {"bom": RULES[rid][0], "tags": ["iot", "supply-chain", RULES[rid][0].lower()]},
    } for rid in used]
    artifact = Path(r.firmware).name
    results = []
    for f in r.findings:
        loc_path = f.component if f.component.startswith("/") else (f.evidence[0].split(":", 1)[0]
                                                                   if f.evidence and f.evidence[0].startswith("/") else "")
        res = {
            "ruleId": f.rule, "level": SARIF_LEVEL[f.severity], "message": {"text": f.message},
            "properties": {"severity": f.severity, "status": f.status, "component": f.component},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact}},
                           "logicalLocations": [{"name": loc_path or f.component, "kind": "member"}]}],
        }
        results.append(res)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": TOOL_NAME, "version": __version__, "informationUri": TOOL_URI,
                                      "rules": rules}},
                  "artifacts": [{"location": {"uri": artifact}}],
                  "results": results}],
    }


def _crypto_component(a, idx: int) -> dict[str, Any]:
    d = a.details
    ref = f"crypto-{idx}"
    comp: dict[str, Any] = {"type": "cryptographic-asset", "bom-ref": ref, "name": a.name[:200],
                            "evidence": {"occurrences": [{"location": a.path}]} if a.path else {}}
    if a.kind == "certificate":
        comp["cryptoProperties"] = {"assetType": "certificate", "certificateProperties": {
            "subjectName": d.get("subject"), "issuerName": d.get("issuer"), "notValidBefore": d.get("not_before"),
            "notValidAfter": d.get("not_after"), "certificateFormat": "X.509",
            "signatureAlgorithmRef": d.get("signature_algorithm_oid")}}
        comp["hashes"] = [{"alg": "SHA-256", "content": d.get("sha256_fingerprint", "")}]
    elif a.kind in ("public-key", "private-key"):
        comp["cryptoProperties"] = {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {
            "type": a.kind, "size": d.get("key_size"), "format": d.get("format", "PEM")}}
        comp["properties"] = [{"name": "tribom:algorithm", "value": str(d.get("algorithm", ""))}]
    elif a.kind == "algorithm":
        comp["cryptoProperties"] = {"assetType": "algorithm", "algorithmProperties": {
            "executionEnvironment": "software-plain-ram",
            "implementationPlatform": "generic"}}
        comp["properties"] = [{"name": "tribom:protocol", "value": str(d.get("protocol", d.get("source", "")))}]
    elif a.kind == "library":
        comp["type"] = "library"
        comp["version"] = d.get("version") or None
        comp["properties"] = [{"name": "tribom:crypto-library", "value": "true"},
                              {"name": "tribom:linkage", "value": str(d.get("linkage", ""))}]
    else:
        comp["cryptoProperties"] = {"assetType": "protocol"}
        comp["properties"] = [{"name": f"tribom:{k}", "value": str(v)} for k, v in d.items()][:20]
    return {k: v for k, v in comp.items() if v not in (None, {}, [])}


def enriched_cyclonedx(r: Result) -> dict[str, Any]:
    """Unified CycloneDX 1.6 BOM built from image evidence (SBOM + CBOM + AI-BOM, with dependency graph)."""
    comps, deps = [], []
    ref_of: dict[str, str] = {}
    declared_of: dict[str, Any] = {}  # installed package name -> matching declared component
    sbom = r.boms.get("sbom")
    if sbom is not None:
        by_name = {c.name: c for c in sbom.components}
        for dname, pkg in r.sbom_ctx.matched.items():
            if dname in by_name:
                declared_of[pkg.name] = by_name[dname]
    for p in r.installed:
        ref = f"pkg:{p.name}"
        ref_of[p.name] = ref
        canon = canonical_component(p.name)
        sig = signature_for(canon)
        c: dict[str, Any] = {"type": "library" if p.name.startswith("lib") else "application", "bom-ref": ref,
                             "name": p.name, "version": p.version,
                             "purl": f"pkg:openwrt/{p.name}@{p.version}" + (f"?arch={p.arch}" if p.arch else "")}
        if p.license:
            norm = spdx.normalize(p.license)
            ok = not spdx.check_expression(norm)
            c["licenses"] = [{"expression": norm}] if ok and " " in norm else (
                [{"license": {"id": norm}}] if ok else [{"license": {"name": p.license}}])
        dc = declared_of.get(p.name)
        if sig and sig.cpe:
            c["cpe"] = sig.cpe.replace("{version}", p.upstream_version.split("~", 1)[0])
        elif dc is not None and dc.cpe and canon != "linux-kernel" and not p.name.startswith("kmod-"):
            # keep the vendor-declared identifier when the image offers no better one; kernel modules are
            # covered by the single kernel component instead of repeating the kernel CPE per module
            c["cpe"] = dc.cpe
        if dc is not None and dc.purl and "purl" not in c:
            c["purl"] = dc.purl
        props = [{"name": "tribom:origin", "value": p.origin}] if p.origin else []
        if props:
            c["properties"] = props
        comps.append(c)
    for p in r.installed:
        dd = sorted({ref_of[d] for d in p.depends if d in ref_of})
        deps.append({"ref": ref_of[p.name], "dependsOn": dd})
    seen = set()
    for e in r.elves:
        for h in e.hits:
            if (h.component, h.path) in seen or not h.inferred and canonical_component(
                    next((p.name for p in r.installed if e.path in p.files), "")) == h.component:
                continue
            if h.inferred or h.component in ("libtomcrypt", "libtommath"):
                seen.add((h.component, h.path))
                sig = signature_for(h.component)
                comps.append({"type": "library", "bom-ref": f"embedded:{h.component}@{h.path}", "name": h.component,
                              "version": h.version or None,
                              "evidence": {"occurrences": [{"location": h.path}]},
                              "properties": [{"name": "tribom:linkage", "value": "static"},
                                             {"name": "tribom:evidence", "value": h.match}],
                              **({"licenses": [{"expression": sig.license}]} if sig and sig.license else {})})
    if r.crypto:
        for i, a in enumerate(r.crypto.assets):
            comps.append(_crypto_component(a, i))
    if r.ai:
        for i, m in enumerate(r.ai.models):
            comps.append({"type": "machine-learning-model", "bom-ref": f"model-{i}", "name": Path(m.path).name,
                          "hashes": [{"alg": "SHA-256", "content": m.sha256}],
                          "evidence": {"occurrences": [{"location": m.path}]},
                          "properties": [{"name": "tribom:format", "value": m.fmt}]
                          + [{"name": f"tribom:meta:{k}", "value": str(v)[:200]} for k, v in m.metadata.items()]})
    clean = [{k: v for k, v in c.items() if v is not None} for c in comps]
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "tools": {"components": [{"type": "application", "name": TOOL_NAME, "version": __version__}]},
            "authors": [{"name": f"{TOOL_NAME} (evidence-derived)"}],
            "component": {"type": "firmware", "bom-ref": "firmware", "name": Path(r.firmware).name},
        },
        "components": clean,
        "dependencies": [{"ref": "firmware", "dependsOn": [ref_of[p.name] for p in r.installed]}] + deps,
    }


def write_all(r: Result, out_dir: str | Path) -> dict[str, str]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    files = {
        "json": out / "findings.json",
        "markdown": out / "report.md",
        "sarif": out / "findings.sarif",
        "cyclonedx": out / "tribom.cdx.json",
    }
    files["json"].write_text(json.dumps(to_json(r), indent=2, default=str), encoding="utf-8")
    files["markdown"].write_text(to_markdown(r), encoding="utf-8")
    files["sarif"].write_text(json.dumps(to_sarif(r), indent=2, default=str), encoding="utf-8")
    files["cyclonedx"].write_text(json.dumps(enriched_cyclonedx(r), indent=2, default=str), encoding="utf-8")
    return {k: str(v) for k, v in files.items()}
