"""Baseline comparisons with widely used open-source tools (all run in Docker; image digests are recorded).

    python bench/baselines.py --corpus corpus --results bench/results

1. Generation coverage: Syft and Trivy SBOMs of each rootfs vs the package-manager ground truth.
2. Vulnerability visibility: Grype on the vendor SBOM vs Grype on TriBOM's evidence-derived SBOM.
3. Format-only quality: sbomqs score of the vendor SBOM vs the TriBOM SBOM.
Writes bench/results/baselines.json.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
import warnings
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))
warnings.filterwarnings("ignore", module="cryptography")

from tribom.evidence.pkgdb import load_installed  # noqa: E402
from tribom.fs import open_firmware  # noqa: E402

IMAGES = {
    "syft": "anchore/syft:latest",
    "trivy": "aquasec/trivy:latest",
    "grype": "anchore/grype:latest",
    "sbomqs": "ghcr.io/interlynk-io/sbomqs:latest",
}


def sh(cmd: list[str], timeout: int = 1800) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, encoding="utf-8", errors="replace")


def digest(image: str) -> str:
    sh(["docker", "pull", "-q", image], timeout=1800)
    p = sh(["docker", "image", "inspect", "--format", "{{index .RepoDigests 0}}", image])
    return p.stdout.strip()


def norm(name: str) -> str:
    return re.sub(r"(?<=[a-z])\d{1,8}$", "", name.lower())


def coverage(found: list[str], truth: list[str]) -> dict:
    t = {norm(x) for x in truth}
    f = {norm(x) for x in found}
    hit = t & f
    return {"ground_truth_packages": len(t), "tool_components": len(f), "matched": len(hit),
            "recall": round(len(hit) / len(t), 4) if t else 0.0}


def cdx_names(doc: dict) -> list[str]:
    out = []

    def walk(cs):
        for c in cs or []:
            out.append(c.get("name", ""))
            walk(c.get("components"))
    walk(doc.get("components"))
    return out


def run_tool_on_rootfs(tool: str, archive: Path, work: Path) -> dict:
    if tool == "syft":
        p = sh(["docker", "run", "--rm", "--network", "none", "-v", f"{work}:/w", IMAGES["syft"],
                "docker-archive:/w/img.tar", "-o", "cyclonedx-json=/w/syft.cdx.json", "-q"])
        f = work / "syft.cdx.json"
    else:
        p = sh(["docker", "run", "--rm", "-v", f"{work}:/w", "-v", "tribom-trivy-cache:/root/.cache",
                IMAGES["trivy"], "image", "--input", "/w/img.tar", "--format", "cyclonedx", "--output",
                "/w/trivy.cdx.json", "--quiet", "--scanners", "vuln"])
        f = work / "trivy.cdx.json"
    if not f.exists():
        return {"error": (p.stderr or p.stdout)[-400:]}
    return json.loads(f.read_text(encoding="utf-8"))


def grype_count(sbom: Path) -> dict:
    p = sh(["docker", "run", "--rm", "-v", f"{sbom.parent}:/w", "-v", "tribom-grype-cache:/root/.cache",
            IMAGES["grype"], f"sbom:/w/{sbom.name}", "-o", "json", "-q"])
    try:
        doc = json.loads(p.stdout)
    except json.JSONDecodeError:
        return {"error": (p.stderr or p.stdout)[-400:]}
    ids = {m["vulnerability"]["id"] for m in doc.get("matches", [])}
    comps = {m["artifact"]["name"] for m in doc.get("matches", [])}
    sev: dict[str, int] = {}
    for m in doc.get("matches", []):
        s = m["vulnerability"].get("severity", "Unknown")
        sev[s] = sev.get(s, 0) + 1
    return {"matches": len(doc.get("matches", [])), "unique_vulns": len(ids), "affected_components": sorted(comps),
            "by_severity": sev}


def sbomqs_score(sbom: Path) -> dict:
    p = sh(["docker", "run", "--rm", "--network", "none", "-v", f"{sbom.parent}:/w", IMAGES["sbomqs"], "score",
            f"/w/{sbom.name}", "--json"])
    try:
        doc = json.loads(p.stdout)
        f = doc["files"][0]
        score = f.get("sbom_quality_score", f.get("avg_score"))
        return {"avg_score": score, "grade": f.get("grade"), "num_components": f.get("num_components"),
                "sbomqs_version": doc.get("creation_info", {}).get("version")}
    except Exception:
        return {"error": (p.stderr or p.stdout)[-400:]}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", default="corpus")
    ap.add_argument("--results", default=str(HERE / "results"))
    ap.add_argument("--only", nargs="*")
    a = ap.parse_args()
    if shutil.which("docker") is None:
        raise SystemExit("docker required")
    corpus, results = Path(a.corpus), Path(a.results)
    manifest = json.loads((corpus / "manifest.json").read_text(encoding="utf-8"))
    if a.only:
        manifest = [m for m in manifest if m["id"] in a.only or m["id"].split("@")[0] in a.only]
    out = {"tool_images": {k: digest(v) for k, v in IMAGES.items()}, "images": []}
    for m in manifest:
        fs = open_firmware(corpus / m["image"], cache_dir=corpus / ".cache")
        _, inst = load_installed(fs)
        truth = [p.name for p in inst]
        tar = getattr(fs, "path", corpus / m["image"])
        row: dict = {"id": m["id"]}
        with tempfile.TemporaryDirectory(prefix="tribom-bl-") as tmp:
            work = Path(tmp)
            tag = "tribom-fw:" + re.sub(r"[^a-z0-9._-]", "-", m["id"].lower())
            sh(["docker", "import", str(tar), tag])
            sh(["docker", "save", "-o", str(work / "img.tar"), tag])
            for tool in ("syft", "trivy"):
                doc = run_tool_on_rootfs(tool, Path(tar), work)
                row[tool] = coverage(cdx_names(doc), truth) if "error" not in doc else doc
            sh(["docker", "rmi", "-f", tag])
        vendor = corpus / m["sbom"]
        tri = results / m["id"].replace("@", "_") / "tribom.cdx.json"
        row["grype_vendor_sbom"] = grype_count(vendor.resolve())
        row["grype_tribom_sbom"] = grype_count(tri.resolve()) if tri.exists() else {"error": "run run_bench.py first"}
        row["sbomqs_vendor"] = sbomqs_score(vendor.resolve())
        row["sbomqs_tribom"] = sbomqs_score(tri.resolve()) if tri.exists() else {}
        out["images"].append(row)
        print(json.dumps(row)[:400], file=sys.stderr)
    (results / "baselines.json").write_text(json.dumps(out, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
