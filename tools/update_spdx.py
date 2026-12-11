"""Regenerate src/tribom/data/spdx_ids.json from the official SPDX license-list-data repository.

Only identifiers and deprecation flags are stored (no license texts).
"""

import json
import sys
import urllib.request
from pathlib import Path

BASE = "https://raw.githubusercontent.com/spdx/license-list-data/main/json/"
OUT = Path(__file__).resolve().parents[1] / "src" / "tribom" / "data" / "spdx_ids.json"


def fetch(name: str) -> dict:
    req = urllib.request.Request(BASE + name, headers={"User-Agent": "tribom-update-spdx"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def main(local_dir: str | None = None) -> None:
    if local_dir:
        lic = json.loads((Path(local_dir) / "spdx_licenses.json").read_text(encoding="utf-8"))
        exc = json.loads((Path(local_dir) / "spdx_exceptions.json").read_text(encoding="utf-8"))
    else:
        lic, exc = fetch("licenses.json"), fetch("exceptions.json")
    data = {
        "source": "https://github.com/spdx/license-list-data",
        "licenseListVersion": lic["licenseListVersion"],
        "licenses": sorted(x["licenseId"] for x in lic["licenses"] if not x.get("isDeprecatedLicenseId")),
        "deprecated": sorted(x["licenseId"] for x in lic["licenses"] if x.get("isDeprecatedLicenseId")),
        "exceptions": sorted(x["licenseExceptionId"] for x in exc["exceptions"]),
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(data, indent=0) + "\n", encoding="utf-8")
    print(f"wrote {OUT} (SPDX {data['licenseListVersion']}, {len(data['licenses'])} ids)")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else None)
