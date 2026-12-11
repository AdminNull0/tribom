"""AI-BOM evaluation on public edge-AI container images used in smart-home / camera IoT deployments.

    python bench/aibom_eval.py --work corpus/ai --results bench/results

For each image: export its filesystem, generate the status-quo SBOM with Syft (what an integrator would ship),
then run TriBOM with that SBOM as the declared BOM. Reports how many on-device models and AI runtimes the
declared SBOM covers versus what TriBOM finds in the image. Image digests are recorded.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
import warnings
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))
warnings.filterwarnings("ignore", module="cryptography")

TARGETS = [
    {"id": "wyoming-openwakeword", "image": "rhasspy/wyoming-openwakeword:latest",
     "role": "Home Assistant on-device wake-word detection"},
    {"id": "frigate", "image": "ghcr.io/blakeblackshear/frigate:stable",
     "role": "Frigate NVR object detection for IP cameras"},
]
SYFT = "anchore/syft:latest"


def sh(cmd, timeout=3600):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, encoding="utf-8", errors="replace")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", default="corpus/ai")
    ap.add_argument("--results", default=str(HERE / "results"))
    ap.add_argument("--only", nargs="*")
    a = ap.parse_args()
    from tribom.pipeline import run
    from tribom.report import summary, write_all

    work, results = Path(a.work).resolve(), Path(a.results)
    work.mkdir(parents=True, exist_ok=True)
    rows = []
    for t in TARGETS:
        if a.only and t["id"] not in a.only:
            continue
        d = work / t["id"]
        d.mkdir(exist_ok=True)
        sh(["docker", "pull", "-q", t["image"]])
        dig = sh(["docker", "image", "inspect", "--format", "{{index .RepoDigests 0}}", t["image"]]).stdout.strip()
        fs_tar = d / "rootfs.tar"
        if not fs_tar.exists():
            cid = sh(["docker", "create", t["image"]]).stdout.strip()
            sh(["docker", "export", "-o", str(fs_tar), cid])
            sh(["docker", "rm", cid])
        syft_sbom = d / "syft.cdx.json"
        if not syft_sbom.exists():
            sh(["docker", "save", "-o", str(d / "img.tar"), t["image"]])
            p = sh(["docker", "run", "--rm", "--network", "none", "-v", f"{d}:/w", SYFT, "docker-archive:/w/img.tar",
                    "-o", "cyclonedx-json=/w/syft.cdx.json", "-q"])
            (d / "img.tar").unlink(missing_ok=True)
            if not syft_sbom.exists():
                print(f"syft failed for {t['id']}: {p.stderr[-300:]}", file=sys.stderr)
                continue
        att = sh(["docker", "buildx", "imagetools", "inspect", t["image"], "--format", "{{json .SBOM}}"]).stdout.strip()
        t0 = time.perf_counter()
        r = run(fs_tar, syft_sbom, analysis_time=time.time())
        dt = time.perf_counter() - t0
        out = results / f"ai_{t['id']}"
        write_all(r, out)
        syft_doc = json.loads(syft_sbom.read_text(encoding="utf-8"))
        syft_ml = [c for c in syft_doc.get("components", []) if c.get("type") == "machine-learning-model"]
        syft_names = {c.get("name", "").lower() for c in syft_doc.get("components", [])}
        rt_declared = {}
        from tribom.verify.aibom import RUNTIME_SBOM_NAMES
        for rt in r.ai.runtimes:
            rt_declared[rt] = bool(RUNTIME_SBOM_NAMES.get(rt, {rt}) & syft_names)
        s = summary(r)
        rows.append({
            "id": t["id"], "image": t["image"], "digest": dig, "role": t["role"],
            "image_has_sbom_attestation": att not in ("", "null", "{}") and "error" not in att.lower(),
            "models_found_by_tribom": [{"path": m.path, "format": m.fmt, "size": m.size, "sha256": m.sha256,
                                        "metadata": m.metadata} for m in r.ai.models],
            "deployed_models": sum(1 for m in r.ai.models if not m.is_fixture),
            "fixture_models": sum(1 for m in r.ai.models if m.is_fixture),
            "deployed_model_formats": sorted({m.fmt for m in r.ai.models if not m.is_fixture}),
            "ml_components_in_syft_sbom": len(syft_ml),
            "syft_components": len(syft_doc.get("components", [])),
            "runtimes_found_by_tribom": {k: sorted(v)[:5] for k, v in r.ai.runtimes.items()},
            "runtime_declared_in_syft_sbom": rt_declared,
            "aibom_findings": {k: v for k, v in s["by_rule"].items() if k.startswith("AIBOM")},
            "wall_s": round(dt, 2),
        })
        print(json.dumps(rows[-1])[:500], file=sys.stderr)
    (results / "aibom_eval.json").write_text(json.dumps(rows, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
