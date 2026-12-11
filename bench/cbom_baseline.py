"""CBOM baseline: CBOMkit-theia (PQCA / IBM Research) on the same root filesystems.

The rootfs is unpacked inside a network-less container into a Docker volume and scanned read-only with
`cbomkit-theia dir`. We compare the cryptographic assets each tool inventories.

    python bench/cbom_baseline.py --corpus corpus --only x86-64@25.12.6 ramips-netgear_r6220@25.12.6
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import warnings
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))
warnings.filterwarnings("ignore")

from tribom.fs import open_firmware  # noqa: E402

THEIA = "ghcr.io/cbomkit/cbomkit-theia:latest"
HELPER = "tribom-unsquashfs:1"


def sh(cmd, timeout=1800):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, encoding="utf-8", errors="replace")


def theia_counts(doc: dict) -> dict:
    c = Counter()
    for comp in doc.get("components", []) or []:
        cp = comp.get("cryptoProperties") or {}
        at = cp.get("assetType", comp.get("type", "?"))
        if at == "related-crypto-material":
            at = "key:" + str((cp.get("relatedCryptoMaterialProperties") or {}).get("type", "?"))
        c[at] += 1
    return dict(c)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", default="corpus")
    ap.add_argument("--results", default=str(HERE / "results"))
    ap.add_argument("--only", nargs="*")
    a = ap.parse_args()
    corpus, results = Path(a.corpus).resolve(), Path(a.results)
    sh(["docker", "pull", "-q", THEIA])
    dig = sh(["docker", "image", "inspect", "--format", "{{index .RepoDigests 0}}", THEIA]).stdout.strip()
    manifest = json.loads((corpus / "manifest.json").read_text(encoding="utf-8"))
    if a.only:
        manifest = [m for m in manifest if m["id"] in a.only]
    rows = []
    for m in manifest:
        fs = open_firmware(corpus / m["image"], cache_dir=corpus / ".cache")
        tar = Path(getattr(fs, "path", corpus / m["image"])).resolve()
        vol = "tribom-theia-" + m["id"].replace("@", "-").replace(".", "-").lower()
        sh(["docker", "volume", "rm", "-f", vol])
        sh(["docker", "volume", "create", vol])
        p = sh(["docker", "run", "--rm", "--network", "none", "-v", f"{tar.parent}:/in:ro", "-v", f"{vol}:/root",
                HELPER, "sh", "-c", f"tar -xf /in/{tar.name} -C /root 2>/dev/null; ls /root | wc -l"])
        p = sh(["docker", "run", "--rm", "--network", "none", "--mount", f"type=volume,source={vol},target=/scan,readonly",
                THEIA, "dir", "/scan", "--spec-version", "1.6"])
        sh(["docker", "volume", "rm", "-f", vol])
        try:
            doc = json.loads(p.stdout[p.stdout.index("{"):])
        except Exception:
            rows.append({"id": m["id"], "error": (p.stderr or p.stdout)[-600:]})
            continue
        out = results / m["id"].replace("@", "_") / "cbomkit-theia.cbom.json"
        out.write_text(json.dumps(doc, indent=1), encoding="utf-8")
        tri = json.loads((results / m["id"].replace("@", "_") / "findings.json").read_text(encoding="utf-8"))
        rows.append({"id": m["id"], "theia_components": len(doc.get("components", []) or []),
                     "theia_by_type": theia_counts(doc), "tribom_crypto_assets": tri["summary"]["crypto_assets"]})
        print(json.dumps(rows[-1]), file=sys.stderr)
    (results / "cbom_baseline.json").write_text(json.dumps({"theia_image": dig, "images": rows}, indent=2),
                                                encoding="utf-8")


if __name__ == "__main__":
    main()
