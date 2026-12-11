"""AI-BOM claims vs AI evidence."""

from __future__ import annotations

import posixpath

from ..bom import DeclaredBOM, DeclaredComponent
from ..evidence.ai import FORMAT_RUNTIMES, AIEvidence
from ..findings import Finding, make

RUNTIME_SBOM_NAMES = {
    "tensorflow-lite": {"tensorflow-lite", "tflite", "tflite-runtime", "tflite_runtime", "tensorflow", "libtensorflowlite"},
    "onnxruntime": {"onnxruntime", "onnxruntime-gpu", "onnxruntime-openvino", "microsoft.onnxruntime"},
    "openvino": {"openvino", "openvino-runtime"},
    "tensorrt": {"tensorrt", "libnvinfer", "nvidia-tensorrt"},
    "edgetpu": {"libedgetpu", "edgetpu", "pycoral", "libedgetpu1-std"},
    "hailort": {"hailort", "libhailort"},
    "rknn": {"rknn-toolkit-lite2", "librknnrt", "rknn"},
    "ncnn": {"ncnn"},
    "pytorch": {"torch", "pytorch", "libtorch"},
    "ggml": {"ggml", "llama.cpp", "llama-cpp-python", "whisper.cpp"},
    "tensorflow": {"tensorflow", "tensorflow-cpu", "tensorflow-aarch64"},
}


def _models_declared(*boms: DeclaredBOM | None) -> list[DeclaredComponent]:
    out = []
    for b in boms:
        if b is not None:
            out += b.by_kind("machine-learning-model", "data")
    return [c for c in out if c.kind == "machine-learning-model"]


def verify_aibom(ev: AIEvidence, aibom: DeclaredBOM | None, sbom: DeclaredBOM) -> list[Finding]:
    out: list[Finding] = []
    declared = _models_declared(aibom, sbom)
    by_hash = {h.lower(): c for c in declared for a, h in c.hashes.items() if "256" in a}
    by_name = {c.name.lower(): c for c in declared}
    matched: set[int] = set()

    for m in ev.models:
        base = posixpath.basename(m.path).lower()
        c = by_hash.get(m.sha256) or by_name.get(base) or by_name.get(base.rsplit(".", 1)[0])
        if c is None:
            fixture = m.is_fixture
            out.append(make("AIBOM-UNDECLARED-MODEL", m.path,
                            f"{m.fmt} model {m.path} ({m.size:,} bytes) is not declared in any BOM"
                            + (" (library test fixture, not a deployed model)" if fixture else ""),
                            status="needs-review" if fixture else "confirmed",
                            severity="info" if fixture else None,
                            observed={"format": m.fmt, "sha256": m.sha256, "metadata": m.metadata,
                                      "fixture": fixture},
                            evidence=[f"{m.path} sha256={m.sha256}"]))
            continue
        matched.add(id(c))
        sha = next((h for a, h in c.hashes.items() if "256" in a), "")
        if sha and sha.lower() != m.sha256:
            out.append(make("AIBOM-HASH-MISMATCH", c.name, f"declared sha256 {sha[:16]}… differs from {m.path}",
                            declared=sha, observed=m.sha256, evidence=[m.path]))
        missing = [k for k, ok in (("hash", bool(c.hashes)), ("version", bool(c.version)),
                                   ("license", bool(c.licenses)), ("modelCard", bool(c.model_card)),
                                   ("supplier", bool(c.supplier))) if not ok]
        if missing:
            out.append(make("AIBOM-MODEL-METADATA-MISSING", c.name, f"declared model lacks: {', '.join(missing)}",
                            declared=missing, evidence=[m.path]))
    for c in declared:
        if id(c) not in matched:
            out.append(make("AIBOM-PHANTOM-MODEL", c.name, f"declared model '{c.name}' not found in the image",
                            status="needs-review"))

    sbom_names = {c.name.lower() for c in sbom.components}
    if aibom is not None:
        sbom_names |= {c.name.lower() for c in aibom.components}
    for rt, paths in sorted(ev.runtimes.items()):
        if not (RUNTIME_SBOM_NAMES.get(rt, {rt}) & sbom_names):
            out.append(make("AIBOM-UNDECLARED-RUNTIME", rt, f"{rt} inference runtime present but not declared",
                            evidence=sorted(paths)[:5]))
    for m in ev.models:
        need = FORMAT_RUNTIMES.get(m.fmt)
        if m.is_fixture:
            continue
        if need and not (need & set(ev.runtimes)):
            out.append(make("AIBOM-MODEL-RUNTIME-INCONSISTENT", m.path,
                            f"{m.fmt} model but no compatible runtime ({', '.join(sorted(need))}) found in the image",
                            status="needs-review", evidence=[m.path]))
    return out
