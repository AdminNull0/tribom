"""SPDX license identifier validation.

Uses a compact snapshot of the official SPDX License List (identifiers + deprecation flags only),
regenerated with ``python tools/update_spdx.py``. Source: https://github.com/spdx/license-list-data
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from importlib import resources

# Common non-SPDX spellings seen in firmware metadata -> current SPDX id
ALIASES = {
    "GPL-2.0+": "GPL-2.0-or-later",
    "GPL-2.0": "GPL-2.0-only",
    "GPLv2": "GPL-2.0-only",
    "GPL-2": "GPL-2.0-only",
    "GPL-3.0+": "GPL-3.0-or-later",
    "GPL-3.0": "GPL-3.0-only",
    "LGPL-2.1+": "LGPL-2.1-or-later",
    "LGPL-2.1": "LGPL-2.1-only",
    "LGPL-2.0+": "LGPL-2.0-or-later",
    "LGPL-3.0+": "LGPL-3.0-or-later",
    "BSD": "BSD-3-Clause",
    "GPL-3.0-with-GCC-exception": "GPL-3.0-only WITH GCC-exception-3.1",
}


@lru_cache(maxsize=1)
def _data() -> dict:
    with resources.files("tribom").joinpath("data/spdx_ids.json").open("r", encoding="utf-8") as f:
        return json.load(f)


def list_version() -> str:
    return _data()["licenseListVersion"]


def check_expression(expr: str) -> list[tuple[str, str]]:
    """Return a list of (token, problem) for every identifier that is unknown or deprecated.

    problem is "unknown" or "deprecated".
    """
    d = _data()
    lic, dep, exc = d["licenses"], d["deprecated"], d["exceptions"]
    problems = []
    tokens = [t for t in re.split(r"[\s()]+", expr.strip()) if t]
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t.upper() in ("AND", "OR"):
            i += 1
            continue
        if t.upper() == "WITH" and i + 1 < len(tokens):
            e = tokens[i + 1]
            if e not in exc:
                problems.append((e, "unknown"))
            i += 2
            continue
        base = t[:-1] if t.endswith("+") else t
        if base.startswith("LicenseRef-") or base.startswith("DocumentRef-"):
            pass
        elif t in dep or base in dep:
            problems.append((t, "deprecated"))
        elif base not in lic:
            problems.append((t, "unknown"))
        i += 1
    return problems


def suggest(token: str) -> str:
    return ALIASES.get(token, "")


def normalize(expr: str) -> str:
    """Best-effort mapping of a declared license string to a current SPDX expression."""
    out = []
    for t in re.split(r"(\s+|\(|\))", expr.strip()):
        out.append(ALIASES.get(t, t))
    return "".join(out).strip()


def same_license(a: str, b: str) -> bool:
    return normalize(a).replace(" ", "").lower() == normalize(b).replace(" ", "").lower()
