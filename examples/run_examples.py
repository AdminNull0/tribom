"""Run the example CBOM / AI-BOM declarations against the real images and check the expected findings."""

import argparse
import json
import sys
import time
import warnings
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))
warnings.filterwarnings("ignore")

from tribom.pipeline import run  # noqa: E402
from tribom.report import summary, write_all  # noqa: E402

EXPECT = {
    "cbom-x86": {"CBOM-UNDECLARED-ASSET", "CBOM-PHANTOM-ASSET", "CBOM-UNDECLARED-CRYPTO-LIBRARY"},
    "aibom-wyoming": {"AIBOM-HASH-MISMATCH", "AIBOM-MODEL-METADATA-MISSING", "AIBOM-PHANTOM-MODEL",
                      "AIBOM-UNDECLARED-MODEL"},
}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", default="corpus")
    a = ap.parse_args()
    c = Path(a.corpus)
    cases = {
        "cbom-x86": dict(firmware=c / "x86-64_25.12.6" / "openwrt-25.12.6-x86-64-rootfs.tar.gz",
                         sbom=c / "x86-64_25.12.6" / "openwrt-25.12.6-x86-64.bom.cdx.json",
                         cbom=HERE / "openwrt-x86-64-25.12.6.declared.cbom.json"),
        "aibom-wyoming": dict(firmware=c / "ai" / "wyoming-openwakeword" / "rootfs.tar",
                              sbom=c / "ai" / "wyoming-openwakeword" / "syft.cdx.json",
                              aibom=HERE / "wyoming-openwakeword.declared.aibom.json"),
    }
    ok = True
    report = {}
    for name, kw in cases.items():
        if not Path(kw["firmware"]).exists():
            print(f"skip {name}: {kw['firmware']} missing (run the bench download first)")
            continue
        r = run(analysis_time=time.time(), cache_dir=c / ".cache", **kw)
        write_all(r, HERE / "out" / name)
        rules = Counter(f.rule for f in r.findings)
        sel = {k: v for k, v in rules.items() if k.startswith(name.split("-")[0].upper())}
        missing = EXPECT[name] - set(rules)
        report[name] = {"rules": sel, "missing_expected": sorted(missing)}
        detail = [f"{f.rule}: {f.component}: {f.message}" for f in r.findings
                  if f.rule in EXPECT[name] and f.rule != "CBOM-UNDECLARED-ASSET"][:12]
        report[name]["examples"] = detail
        ok &= not missing
    (HERE / "out").mkdir(exist_ok=True)
    (HERE / "out" / "summary.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
