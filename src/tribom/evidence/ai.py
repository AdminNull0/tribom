"""AI evidence for the AI-BOM: model files (by magic bytes) and inference runtimes."""

from __future__ import annotations

import json
import re
import struct
from dataclasses import dataclass, field
from typing import Any

from ..fs import FirmwareFS
from .binary import ElfInfo

MAX_MODEL_BYTES = 8 * 1024 * 1024 * 1024

RUNTIME_PATTERNS = {
    "tensorflow-lite": r"libtensorflowlite[\w.-]*\.so|libtensorflow-lite[\w.-]*\.so|/tflite_runtime/|_pywrap_tensorflow_interpreter",
    "onnxruntime": r"libonnxruntime[\w.-]*\.so|/onnxruntime/capi/",
    "openvino": r"libopenvino[\w.-]*\.so|/openvino/",
    "tensorrt": r"libnvinfer[\w.-]*\.so",
    "edgetpu": r"libedgetpu[\w.-]*\.so|/pycoral/",
    "hailort": r"libhailort[\w.-]*\.so",
    "rknn": r"librknnrt[\w.-]*\.so|librknn_api[\w.-]*\.so",
    "ncnn": r"libncnn[\w.-]*\.so",
    "pytorch": r"libtorch[\w.-]*\.so|libc10\.so",
    "ggml": r"libggml[\w.-]*\.so|libllama[\w.-]*\.so",
    "tensorflow": r"libtensorflow_framework[\w.-]*\.so|_pywrap_tensorflow_internal",
}
FORMAT_RUNTIMES = {
    "tflite": {"tensorflow-lite", "edgetpu", "tensorflow"},
    "onnx": {"onnxruntime", "openvino", "tensorrt"},
    "gguf": {"ggml"},
    "openvino-ir": {"openvino"},
    "tensorrt-plan": {"tensorrt"},
    "rknn": {"rknn"},
    "hef": {"hailort"},
    "pytorch": {"pytorch"},
    "ncnn": {"ncnn"},
    "safetensors": {"pytorch", "ggml", "onnxruntime"},
    "keras-h5": {"tensorflow", "tensorflow-lite"},
}


FIXTURE_RE = re.compile(r"/(?:tests?|testing|test_data|testdata|fixtures?|examples?|samples?)/|/backend/test/"
                        r"|/site-packages/[^/]+/datasets/|/dist-packages/[^/]+/datasets/|_test\.\w+$")


@dataclass
class ModelFile:
    path: str
    fmt: str
    size: int
    sha256: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def is_fixture(self) -> bool:
        """Model files shipped as library test fixtures rather than deployed inference models."""
        return bool(FIXTURE_RE.search(self.path))


@dataclass
class AIEvidence:
    models: list[ModelFile] = field(default_factory=list)
    runtimes: dict[str, list[str]] = field(default_factory=dict)  # runtime -> paths


def _varint(buf: bytes, i: int) -> tuple[int, int]:
    shift = val = 0
    while i < len(buf):
        b = buf[i]
        i += 1
        val |= (b & 0x7F) << shift
        if not b & 0x80:
            return val, i
        shift += 7
    raise ValueError("truncated varint")


def onnx_metadata(head: bytes) -> dict[str, Any]:
    """Walk top-level ModelProto fields (graph field 7 is skipped by length)."""
    md: dict[str, Any] = {}
    i = 0
    names = {1: "ir_version", 2: "producer_name", 3: "producer_version", 4: "domain", 5: "model_version",
             6: "doc_string"}
    opsets = []
    try:
        while i < len(head):
            key, i = _varint(head, i)
            fno, wt = key >> 3, key & 7
            if wt == 0:
                v, i = _varint(head, i)
                if fno in names:
                    md[names[fno]] = v
            elif wt == 2:
                ln, i = _varint(head, i)
                chunk = head[i:i + ln]
                i += ln
                if fno in (2, 3, 4, 6):
                    md[names[fno]] = chunk.decode("utf-8", "replace")[:200]
                elif fno == 8:  # OperatorSetIdProto
                    j, dom, ver = 0, "", 0
                    while j < len(chunk):
                        k, j = _varint(chunk, j)
                        if k & 7 == 2:
                            l2, j = _varint(chunk, j)
                            dom = chunk[j:j + l2].decode("utf-8", "replace")
                            j += l2
                        elif k & 7 == 0:
                            ver, j = _varint(chunk, j)
                        else:
                            break
                    opsets.append(f"{dom or 'ai.onnx'}:{ver}")
            elif wt == 5:
                i += 4
            elif wt == 1:
                i += 8
            else:
                break
    except (ValueError, IndexError):
        pass
    if opsets:
        md["opset"] = opsets
    return md


def gguf_metadata(head: bytes) -> dict[str, Any]:
    md: dict[str, Any] = {}
    if head[:4] != b"GGUF":
        return md
    try:
        version, = struct.unpack_from("<I", head, 4)
        n_tensors, n_kv = struct.unpack_from("<QQ", head, 8)
        md.update({"gguf_version": version, "tensor_count": n_tensors})
        off = 24
        for _ in range(min(n_kv, 64)):
            klen, = struct.unpack_from("<Q", head, off)
            off += 8
            key = head[off:off + klen].decode("utf-8", "replace")
            off += klen
            vtype, = struct.unpack_from("<I", head, off)
            off += 4
            if vtype == 8:  # string
                slen, = struct.unpack_from("<Q", head, off)
                off += 8
                val = head[off:off + slen].decode("utf-8", "replace")
                off += slen
            elif vtype in (4, 5):
                val, = struct.unpack_from("<I" if vtype == 4 else "<i", head, off)
                off += 4
            elif vtype in (10, 11):
                val, = struct.unpack_from("<Q" if vtype == 10 else "<q", head, off)
                off += 8
            elif vtype == 6:
                val, = struct.unpack_from("<f", head, off)
                off += 4
            elif vtype == 7:
                val = bool(head[off])
                off += 1
            elif vtype in (0, 1):
                val = head[off]
                off += 1
            elif vtype in (2, 3):
                val, = struct.unpack_from("<H", head, off)
                off += 2
            else:
                break  # arrays and others: stop parsing, enough metadata collected
            if key.startswith("general.") or key.endswith(".context_length"):
                md[key] = val
    except struct.error:
        pass
    return md


def detect_format(path: str, head: bytes) -> str:
    low = path.lower()
    if len(head) >= 8 and head[4:8] == b"TFL3":
        return "tflite"
    if head[:4] == b"GGUF":
        return "gguf"
    if head[:4] == b"RKNN":
        return "rknn"
    if low.endswith(".onnx") and head[:1] == b"\x08":
        return "onnx"
    if low.endswith(".safetensors") and len(head) > 9:
        n = struct.unpack_from("<Q", head, 0)[0]
        if 0 < n < 100_000_000 and head[8:10] == b'{"':
            return "safetensors"
    if low.endswith((".pt", ".pth", ".ptl")) and head[:2] == b"PK":
        return "pytorch"
    if low.endswith((".h5", ".keras")) and head[:8] == b"\x89HDF\r\n\x1a\n":
        return "keras-h5"
    if low.endswith(".hef"):
        return "hef"
    if low.endswith((".engine", ".plan", ".trt")):
        return "tensorrt-plan"
    if low.endswith(".xml") and b"<net " in head:
        return "openvino-ir"
    if low.endswith(".param") and head.startswith(b"7767517"):
        return "ncnn"
    if low.endswith(".caffemodel"):
        return "caffe"
    if low.endswith(".mlmodel"):
        return "coreml"
    return ""


def extract_ai(fs: FirmwareFS, elves: list[ElfInfo]) -> AIEvidence:
    ev = AIEvidence()
    rx = {k: re.compile(v) for k, v in RUNTIME_PATTERNS.items()}
    for e in fs.entries():
        for name, r in rx.items():
            if e.kind in ("file", "dir") and r.search(e.path + ("/" if e.kind == "dir" else "")):
                ev.runtimes.setdefault(name, []).append(e.path)
    for e in fs.files():
        if e.size < 64 or e.size > MAX_MODEL_BYTES:
            continue
        low = e.path.lower()
        cheap = low.endswith((".tflite", ".onnx", ".gguf", ".rknn", ".safetensors", ".pt", ".pth", ".ptl", ".h5",
                              ".keras", ".hef", ".engine", ".plan", ".trt", ".xml", ".param", ".caffemodel", ".mlmodel",
                              ".bin", ".model", ".lite"))
        if not cheap and e.size < 4096:
            continue
        head = fs.read_head(e.path, 1 << 16) or b""
        if not cheap and not (head[4:8] == b"TFL3" or head[:4] in (b"GGUF", b"RKNN")):
            continue
        fmt = detect_format(e.path, head)
        if not fmt:
            continue
        if fmt == "keras-h5":  # plain HDF5 data files are not models: require Keras model attributes
            blob = fs.read_head(e.path, 2 << 20) or b""
            if b"model_config" not in blob and b"keras_version" not in blob:
                continue
        mf = ModelFile(e.path, fmt, e.size, fs.sha256(e.path) or "")
        if fmt == "onnx":
            mf.metadata = onnx_metadata(head)
        elif fmt == "gguf":
            mf.metadata = gguf_metadata(head)
        elif fmt == "safetensors":
            n = struct.unpack_from("<Q", head, 0)[0]
            try:
                hdr = json.loads((fs.read_head(e.path, 8 + n) or b"")[8:8 + n])
                mf.metadata = {"metadata": hdr.get("__metadata__", {}), "tensors": len(hdr) - ("__metadata__" in hdr)}
            except Exception:
                pass
        elif fmt == "tflite":
            m = re.search(rb"min_runtime_version\x00?[\s\S]{0,64}?(\d+\.\d+(?:\.\d+)?)", head)
            if m:
                mf.metadata["min_runtime_version"] = m.group(1).decode()
        ev.models.append(mf)
    return ev
