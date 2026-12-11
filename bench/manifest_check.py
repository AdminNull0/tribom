"""Independent check of evidence extraction against the official OpenWrt build manifests.

OpenWrt publishes, next to every image, a `.manifest` file (package name + version) written by the build
system. It is independent of both the image's package database parser and the vendor SBOM, so it measures
whether TriBOM's package extraction is correct.

    python bench/manifest_check.py --corpus corpus --out bench/results/manifest_check.json
"""

from __future__ import annotations

import argparse
import json
import sys
import warnings
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))
sys.path.insert(0, str(HERE))
warnings.filterwarnings("ignore")

from fetch import get_any, parse_sums  # noqa: E402

from tribom.evidence.pkgdb import load_installed  # noqa: E402
from tribom.fs import open_firmware  # noqa: E402


def manifest_name(m: dict) -> str:
    img = Path(m["image"]).name
    for suf in ("-squashfs-sysupgrade.bin", "-rootfs.tar.gz", "-generic-targz-rootfs.tar.gz"):
        if img.endswith(suf):
            return img[: -len(suf)] + ".manifest"
    return img.rsplit(".", 1)[0] + ".manifest"


def parse_manifest(text: str) -> dict[str, str]:
    out = {}
    for ln in text.splitlines():
        if " - " in ln:
            n, v = ln.split(" - ", 1)
            out[n.strip()] = v.strip()
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", default="corpus")
    ap.add_argument("--out", default=str(HERE / "results" / "manifest_check.json"))
    a = ap.parse_args()
    corpus = Path(a.corpus)
    manifest = json.loads((corpus / "manifest.json").read_text(encoding="utf-8"))
    rows, tot = [], {"manifest": 0, "extracted": 0, "agree": 0, "name_only": 0, "only_manifest": 0,
                     "only_extracted": 0}
    for m in manifest:
        base = m["image_url"].rsplit("/", 1)[0] + "/"
        bases = [base, base.replace("downloads.openwrt.org", "archive.openwrt.org")]
        sums = parse_sums(get_any(bases, "sha256sums")[0].decode())
        img = Path(m["image"]).name
        stem = img.split("-squashfs-")[0].split("-rootfs")[0].split("-generic-targz")[0]
        # per-image manifest if published, else the longest target-level manifest whose prefix matches
        tops = sorted((n for n in sums if n.endswith(".manifest") and "/" not in n and stem.startswith(n[:-9])),
                      key=len, reverse=True)
        cands = [manifest_name(m), stem + ".manifest"] + tops
        name = next((c for c in cands if c in sums), None)
        level = "image" if name in (manifest_name(m), stem + ".manifest") else "target"
        if name is None:
            rows.append({"id": m["id"], "error": "no manifest published"})
            continue
        mf = parse_manifest(get_any(bases, name)[0].decode())
        fs = open_firmware(corpus / m["image"], cache_dir=corpus / ".cache")
        _, inst = load_installed(fs)
        ex = {p.name: p.version for p in inst}
        both = set(mf) & set(ex)
        agree = sum(1 for n in both if mf[n] == ex[n])
        fj = HERE / "results" / m["id"].replace("@", "_") / "findings.json"
        missing = set()
        if fj.exists():
            missing = {f["component"] for f in json.loads(fj.read_text(encoding="utf-8"))["findings"]
                       if f["rule"] == "SBOM-MISSING-COMPONENT"}
        only_ex = set(ex) - set(mf)
        row = {"id": m["id"], "manifest_level": level,
               "device_only_packages_equal_missing_findings": only_ex == missing,
               "manifest_file": name, "manifest_packages": len(mf), "extracted_packages": len(ex),
               "name_and_version_agree": agree, "name_only_agree": len(both) - agree,
               "only_in_manifest": sorted(set(mf) - set(ex)), "only_extracted": sorted(set(ex) - set(mf)),
               "version_disagreements": {n: [mf[n], ex[n]] for n in sorted(both) if mf[n] != ex[n]}}
        rows.append(row)
        tot.setdefault("target_level_images", 0)
        tot.setdefault("target_level_missing_match", 0)
        if level == "target":
            tot["target_level_images"] += 1
            tot["target_level_missing_match"] += int(only_ex == missing)
            continue  # device images legitimately add packages beyond the target manifest
        tot["manifest"] += len(mf)
        tot["extracted"] += len(ex)
        tot["agree"] += agree
        tot["name_only"] += len(both) - agree
        tot["only_manifest"] += len(set(mf) - set(ex))
        tot["only_extracted"] += len(set(ex) - set(mf))
        print(f"{m['id']}: manifest={len(mf)} extracted={len(ex)} agree={agree} "
              f"only_manifest={len(set(mf) - set(ex))} only_extracted={len(set(ex) - set(mf))}", file=sys.stderr)
    out = {"totals": tot, "images": rows}
    Path(a.out).write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps(tot), file=sys.stderr)


if __name__ == "__main__":
    main()
