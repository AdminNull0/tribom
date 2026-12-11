"""Run TriBOM over the real OpenWrt corpus and the mutation benchmark.

    python bench/run_bench.py --corpus corpus --out bench/results [--trials 5 --k 8]

Outputs (all committed under bench/results/):
  <id>/report.md, findings.json, findings.sarif, tribom.cdx.json   per image, vendor SBOM as declared
  corpus_summary.json        per-image counts by rule, runtime, evidence sizes
  mutation_results.json      precision / recall / FPR per fault class (TriBOM and the name-diff baseline)
"""

from __future__ import annotations

import argparse
import json
import random
import sys
import tempfile
import time
import warnings
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))
sys.path.insert(0, str(HERE))
warnings.filterwarnings("ignore", module="cryptography")

from mutate import FAULTS, RULE_OF, mutate  # noqa: E402

from tribom.bom import load_bom  # noqa: E402
from tribom.evidence.binary import scan_binaries  # noqa: E402
from tribom.evidence.pkgdb import load_installed, strip_revision  # noqa: E402
from tribom.fs import open_firmware  # noqa: E402
from tribom.report import summary, write_all  # noqa: E402
from tribom.verify.sbom import match_declared, verify_sbom  # noqa: E402


TARGET_RULES = set(RULE_OF.values())


def name_diff_baseline(declared: list, installed: list) -> set[tuple[str, str]]:
    """What a plain 'generate an SBOM and diff by name/version' workflow reports.

    Exact-name comparison with no ABI-suffix or provides handling, no license or identifier checks.
    """
    out = set()
    inst = {p.name: p for p in installed}
    dec = {c.name: c for c in declared}
    for n, p in inst.items():
        if n not in dec:
            out.add(("SBOM-MISSING-COMPONENT", n))
    for n, c in dec.items():
        if n not in inst:
            out.add(("SBOM-PHANTOM-COMPONENT", n))
        elif c.version and strip_revision(c.version) != strip_revision(inst[n].version):
            out.add(("SBOM-VERSION-MISMATCH", n))
    return out


def prf(tp: int, fp: int, fn: int) -> dict[str, float]:
    p = tp / (tp + fp) if tp + fp else 1.0
    r = tp / (tp + fn) if tp + fn else 1.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": round(p, 4), "recall": round(r, 4),
            "f1": round(2 * p * r / (p + r), 4) if p + r else 0.0}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", default="corpus")
    ap.add_argument("--out", default=str(HERE / "results"))
    ap.add_argument("--trials", type=int, default=5)
    ap.add_argument("--k", type=int, default=8)
    ap.add_argument("--seed", type=int, default=20261213)
    ap.add_argument("--only", nargs="*")
    a = ap.parse_args()
    corpus = Path(a.corpus)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    manifest = json.loads((corpus / "manifest.json").read_text(encoding="utf-8"))
    if a.only:
        manifest = [m for m in manifest if m["id"] in a.only or m["id"].split("@")[0] in a.only]

    from tribom.pipeline import run

    corpus_rows = []
    all_names: set[str] = set()
    cache = corpus / ".cache"
    loaded = []
    for m in manifest:
        fs = open_firmware(corpus / m["image"], cache_dir=cache)
        mgr, inst = load_installed(fs)
        all_names |= {p.name for p in inst}
        loaded.append((m, fs, mgr, inst))

    agg: dict[str, Counter] = {"tribom": Counter(), "baseline": Counter()}
    per_fault: dict[str, dict[str, Counter]] = {t: defaultdict(Counter) for t in agg}
    rng = random.Random(a.seed)
    for m, fs, mgr, inst in loaded:
        t0 = time.perf_counter()
        r = run(corpus / m["image"], corpus / m["sbom"], fs=fs, analysis_time=time.time())
        dt = time.perf_counter() - t0
        d = out / m["id"].replace("@", "_")
        write_all(r, d)
        s = summary(r)
        s.update({"id": m["id"], "release": m["release"], "target": m["target"], "kind": m["kind"],
                  "image_sha256": m["image_sha256"], "sbom_sha256": m["sbom_sha256"], "wall_s": round(dt, 2)})
        corpus_rows.append(s)
        print(f"{m['id']}: {s['findings_total']} findings, {s['installed_packages']} pkgs, {dt:.1f}s", file=sys.stderr)

        # ---- mutation benchmark on this image (SBOM layer only, integrity off for speed) ----
        doc = json.loads((corpus / m["sbom"]).read_text(encoding="utf-8"))
        elves = r.elves
        clean_bom = load_bom(corpus / m["sbom"])
        sw = [c for c in clean_bom.components]
        matched, _, _ = match_declared(sw, inst)
        installed_of = {n: p.name for n, p in matched.items()}
        base_t = {f.key() for f in verify_sbom(fs, clean_bom, mgr, inst, elves, check_integrity=False)[0]}
        base_b = name_diff_baseline(sw, inst)
        phantom_pool = sorted(all_names - {p.name for p in inst})
        if len(phantom_pool) < a.k:
            phantom_pool += [f"vendor-blob-{i}" for i in range(a.k * 2)]
        for trial in range(a.trials):
            for fault in FAULTS:
                mdoc, inj = mutate(doc, installed_of, phantom_pool, fault, a.k, rng, preexisting=base_t)
                with tempfile.NamedTemporaryFile("w", suffix=".cdx.json", delete=False, encoding="utf-8") as tf:
                    json.dump(mdoc, tf)
                mb = load_bom(tf.name)
                Path(tf.name).unlink()
                expect = {(i.rule, i.component) for i in inj}
                got_t = {f.key() for f in verify_sbom(fs, mb, mgr, inst, elves, check_integrity=False)[0]} - base_t
                got_b = name_diff_baseline(mb.components, inst) - base_b
                # a phantom entry without purl/CPE also (correctly) triggers SBOM-NO-IDENTIFIER: not a false positive
                collateral = {("SBOM-NO-IDENTIFIER", i.component) for i in inj if i.fault == "phantom"}
                for tool, got in (("tribom", got_t), ("baseline", got_b)):
                    rule = RULE_OF[fault]
                    relevant = {g for g in got if g[0] == rule}
                    tp = len(relevant & expect)
                    # every new finding in the five target classes that no injected fault explains
                    fp = len({g for g in got if g[0] in TARGET_RULES} - expect - collateral)
                    fn = len(expect - relevant)
                    per_fault[tool][fault].update({"tp": tp, "fp": fp, "fn": fn, "injected": len(expect)})
                    agg[tool].update({"tp": tp, "fp": fp, "fn": fn})

    res = {
        "seed": a.seed, "trials_per_image": a.trials, "faults_per_mutation": a.k, "images": len(loaded),
        "tribom": {"overall": prf(agg["tribom"]["tp"], agg["tribom"]["fp"], agg["tribom"]["fn"]),
                   "per_fault": {f: {**prf(c["tp"], c["fp"], c["fn"]), "injected": c["injected"]}
                                 for f, c in per_fault["tribom"].items()}},
        "baseline_name_diff": {"overall": prf(agg["baseline"]["tp"], agg["baseline"]["fp"], agg["baseline"]["fn"]),
                               "per_fault": {f: {**prf(c["tp"], c["fp"], c["fn"]), "injected": c["injected"]}
                                             for f, c in per_fault["baseline"].items()}},
    }
    (out / "corpus_summary.json").write_text(json.dumps(corpus_rows, indent=2), encoding="utf-8")
    (out / "mutation_results.json").write_text(json.dumps(res, indent=2), encoding="utf-8")
    print(json.dumps(res["tribom"]["overall"]), json.dumps(res["baseline_name_diff"]["overall"]), file=sys.stderr)


if __name__ == "__main__":
    main()
