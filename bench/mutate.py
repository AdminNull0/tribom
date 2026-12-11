"""Seeded fault injection into real vendor SBOMs (ground truth for precision / recall).

Each mutation records the exact (rule, component) pair a correct verifier must report.
"""

from __future__ import annotations

import copy
import random
from dataclasses import dataclass
from typing import Any

FAULTS = ("drop", "phantom", "version", "license", "identifier")
RULE_OF = {
    "drop": "SBOM-MISSING-COMPONENT",
    "phantom": "SBOM-PHANTOM-COMPONENT",
    "version": "SBOM-VERSION-MISMATCH",
    "license": "SBOM-LICENSE-MISMATCH",
    "identifier": "SBOM-NO-IDENTIFIER",
}
# Licenses used to replace a declared license (valid SPDX ids, different family from GPL/LGPL/ISC/MIT defaults)
REPLACEMENT_LICENSES = ["Apache-2.0", "BSD-2-Clause", "MPL-2.0", "EPL-2.0", "Unlicense", "Zlib"]


@dataclass
class Injected:
    fault: str
    rule: str
    component: str  # component name the verifier must report
    detail: str


def _bump(version: str, rng: random.Random) -> str:
    parts = version.split(".")
    for i in range(len(parts) - 1, -1, -1):
        head = "".join(ch for ch in parts[i] if ch.isdigit())
        if head:
            parts[i] = str(int(head) + rng.randint(1, 3)) + parts[i][len(head):]
            return ".".join(parts)
    return version + ".1"


def mutate(doc: dict[str, Any], installed_of: dict[str, str], phantom_pool: list[str], fault: str, k: int,
           rng: random.Random, preexisting: set[tuple[str, str]] | None = None) -> tuple[dict[str, Any], list[Injected]]:
    """installed_of maps declared component name -> installed package name (from the clean run).

    preexisting holds (rule, component) findings of the unmodified SBOM; a fault is never injected into a
    component that already exhibits it, so every injected fault is observable.
    """
    d = copy.deepcopy(doc)
    pre = preexisting or set()
    d["components"] = [c for c in d["components"]]
    comps = d["components"]
    if fault in ("version", "license", "identifier"):
        rule = RULE_OF[fault]
        installed_of = {n: v for n, v in installed_of.items() if (rule, n) not in pre}
        if fault == "identifier":
            comps_ok = {c["name"] for c in comps if ("SBOM-NO-IDENTIFIER", c["name"]) not in pre}
            installed_of = {n: v for n, v in installed_of.items() if n in comps_ok}
    inj: list[Injected] = []
    if fault == "drop":
        cands = [i for i, c in enumerate(comps) if c["name"] in installed_of]
        for i in sorted(rng.sample(cands, min(k, len(cands))), reverse=True):
            name = comps[i]["name"]
            inj.append(Injected(fault, RULE_OF[fault], installed_of[name], f"removed {name}"))
            del comps[i]
    elif fault == "phantom":
        present = {c["name"] for c in comps}
        pool = [p for p in phantom_pool if p not in present and p not in installed_of.values()]
        for name in rng.sample(pool, min(k, len(pool))):
            comps.append({"type": "application", "name": name, "version": "1.0.0",
                          "licenses": [{"license": {"id": "MIT"}}]})
            inj.append(Injected(fault, RULE_OF[fault], name, "added phantom"))
    elif fault == "version":
        cands = [c for c in comps if c.get("version") and c["name"] in installed_of]
        for c in rng.sample(cands, min(k, len(cands))):
            old = c["version"]
            c["version"] = _bump(old, rng)
            inj.append(Injected(fault, RULE_OF[fault], c["name"], f"{old} -> {c['version']}"))
    elif fault == "license":
        cands = [c for c in comps if c.get("licenses") and c["name"] in installed_of]
        for c in rng.sample(cands, min(k, len(cands))):
            old = [x.get("license", {}).get("name") or x.get("license", {}).get("id") for x in c["licenses"]]
            new = rng.choice([x for x in REPLACEMENT_LICENSES if x not in old])
            c["licenses"] = [{"license": {"id": new}}]
            inj.append(Injected(fault, RULE_OF[fault], c["name"], f"{old} -> {new}"))
    elif fault == "identifier":
        cands = [c for c in comps if (c.get("cpe") or c.get("purl")) and c["name"] in installed_of]
        for c in rng.sample(cands, min(k, len(cands))):
            c.pop("cpe", None)
            c.pop("purl", None)
            inj.append(Injected(fault, RULE_OF[fault], c["name"], "removed cpe/purl"))
    else:
        raise ValueError(fault)
    return d, inj
