"""Download the benchmark corpus and verify every file against the official OpenWrt sha256sums.

    python bench/fetch.py --dest corpus
Writes corpus/manifest.json listing image, SBOM, sha256 and source URL for each entry.
Both base URLs are operated by the OpenWrt project (downloads.openwrt.org and archive.openwrt.org).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
UA = {"User-Agent": "tribom-bench/0.1 (+https://github.com/AdminNull0/tribom)"}


def get(url: str, attempts: int = 3) -> bytes:
    for i in range(attempts):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=300) as r:
                return r.read()
        except Exception as exc:  # transient mirror errors (503/timeout) are common
            if i == attempts - 1:
                raise
            wait = 5 * (2 ** i)
            print(f"retry {url} in {wait}s ({exc})", file=sys.stderr)
            time.sleep(wait)
    raise RuntimeError("unreachable")


def get_any(bases: list[str], name: str) -> tuple[bytes, str]:
    last: Exception | None = None
    for b in bases:
        try:
            return get(b + name), b
        except Exception as exc:
            last = exc
            print(f"fallback: {b}{name} failed ({exc})", file=sys.stderr)
    raise SystemExit(f"all mirrors failed for {name}: {last}")


def parse_sums(text: str) -> dict[str, str]:
    out = {}
    for ln in text.splitlines():
        parts = ln.split()
        if len(parts) == 2:
            out[parts[1].lstrip("*")] = parts[0]
    return out


def fetch(dest: Path, only: set[str] | None = None) -> list[dict]:
    spec = json.loads((HERE / "datasets.json").read_text(encoding="utf-8"))
    templates = spec.get("base_urls") or [spec["base_url"]]
    manifest = []
    for rel in spec["releases"]:
        for img in spec["images"]:
            eid = f"{img['id']}@{rel}"
            if only and img["id"] not in only and eid not in only:
                continue
            bases = [t.format(release=rel, target=img["target"]) for t in templates]
            raw, _ = get_any(bases, "sha256sums")
            sums = parse_sums(raw.decode())
            name = next((n.format(release=rel) for n in img["image"] if n.format(release=rel) in sums), None)
            sbom = img["sbom"].format(release=rel)
            if name is None or sbom not in sums:
                print(f"skip {eid}: not published", file=sys.stderr)
                continue
            d = dest / eid.replace("@", "_")
            d.mkdir(parents=True, exist_ok=True)
            entry = {"id": eid, "release": rel, "target": img["target"], "kind": img["kind"]}
            for role, fname in (("image", name), ("sbom", sbom)):
                path = d / fname
                src = bases[0]
                if not path.exists() or hashlib.sha256(path.read_bytes()).hexdigest() != sums[fname]:
                    print(f"download {fname}", file=sys.stderr)
                    data, src = get_any(bases, fname)
                    path.write_bytes(data)
                got = hashlib.sha256(path.read_bytes()).hexdigest()
                if got != sums[fname]:
                    raise SystemExit(f"sha256 mismatch for {fname}: {got} != {sums[fname]}")
                entry[role] = str(path.relative_to(dest).as_posix())
                entry[f"{role}_sha256"] = got
                entry[f"{role}_url"] = bases[0] + fname
            manifest.append(entry)
    (dest / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--dest", default="corpus")
    ap.add_argument("--only", nargs="*")
    a = ap.parse_args()
    m = fetch(Path(a.dest), set(a.only) if a.only else None)
    print(f"{len(m)} entries verified -> {a.dest}/manifest.json")
