"""Command-line interface.

    tribom verify FIRMWARE --sbom S.cdx.json [--cbom C.json] [--aibom A.json] --out DIR [--fail-on high]
    tribom generate FIRMWARE --out bom.cdx.json
"""

from __future__ import annotations

import argparse
import json
import sys
import warnings
from pathlib import Path

from . import __version__
from .findings import SEVERITIES


def _cmd_verify(a: argparse.Namespace) -> int:
    from .pipeline import run
    from .report import summary, write_all

    r = run(a.firmware, a.sbom, a.cbom, a.aibom, check_integrity=not a.no_integrity, cache_dir=a.cache)
    files = write_all(r, a.out)
    s = summary(r)
    print(f"tribom {__version__}: {s['firmware']}: {s['findings_total']} findings "
          f"{json.dumps(s['by_severity'])} in {s['timings']['total_s']} s")
    for k, v in files.items():
        print(f"  {k:9s} {v}")
    if a.fail_on:
        limit = SEVERITIES.index(a.fail_on)
        bad = [f for f in r.findings if SEVERITIES.index(f.severity) <= limit and f.status == "confirmed"]
        if bad:
            print(f"FAIL: {len(bad)} confirmed findings at or above '{a.fail_on}'", file=sys.stderr)
            return 2
    return 0


def _cmd_generate(a: argparse.Namespace) -> int:
    from .pipeline import run
    from .report import enriched_cyclonedx

    r = run(a.firmware, None, check_integrity=False, cache_dir=a.cache)
    Path(a.out).write_text(json.dumps(enriched_cyclonedx(r), indent=2, default=str), encoding="utf-8")
    print(f"wrote {a.out}")
    return 0


def main(argv: list[str] | None = None) -> int:
    warnings.filterwarnings("ignore", module="cryptography")
    p = argparse.ArgumentParser(prog="tribom", description=__doc__.split("\n")[0])
    p.add_argument("--version", action="version", version=f"tribom {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify", help="verify declared BOMs against a firmware image")
    v.add_argument("firmware", help="rootfs tar/tar.gz, directory, squashfs or OpenWrt *-squashfs-*.bin")
    v.add_argument("--sbom", help="declared SBOM (CycloneDX or SPDX JSON)")
    v.add_argument("--cbom", help="declared CBOM (CycloneDX JSON with cryptographic-asset components)")
    v.add_argument("--aibom", help="declared AI-BOM (CycloneDX JSON with machine-learning-model components)")
    v.add_argument("--out", required=True, help="output directory")
    v.add_argument("--cache", help="cache directory for unpacked squashfs images")
    v.add_argument("--no-integrity", action="store_true", help="skip per-file digest verification")
    v.add_argument("--fail-on", choices=SEVERITIES, help="exit 2 if a confirmed finding has this severity or worse")
    v.set_defaults(fn=_cmd_verify)
    g = sub.add_parser("generate", help="generate an evidence-based unified CycloneDX 1.6 BOM")
    g.add_argument("firmware")
    g.add_argument("--out", required=True)
    g.add_argument("--cache")
    g.set_defaults(fn=_cmd_generate)
    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
