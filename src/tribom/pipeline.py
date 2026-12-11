"""End-to-end verification pipeline."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .bom import DeclaredBOM, empty_bom, load_bom
from .evidence.binary import ElfInfo, scan_binaries
from .evidence.pkgdb import InstalledPackage, load_installed
from .findings import Finding
from .fs import FirmwareFS, open_firmware
from .verify.sbom import SbomContext, verify_sbom


@dataclass
class Result:
    firmware: str
    sbom_path: str
    manager: str
    installed: list[InstalledPackage]
    elves: list[ElfInfo]
    findings: list[Finding]
    sbom_ctx: SbomContext
    crypto: Any = None
    ai: Any = None
    boms: dict[str, DeclaredBOM] = field(default_factory=dict)
    timings: dict[str, float] = field(default_factory=dict)


def run(firmware: str | Path, sbom: str | Path | None = None, cbom: str | Path | None = None,
        aibom: str | Path | None = None, check_integrity: bool = True, analysis_time: float | None = None,
        cache_dir: str | Path | None = None, fs: FirmwareFS | None = None) -> Result:
    t0 = time.perf_counter()
    fs = fs or open_firmware(firmware, cache_dir=cache_dir)
    t_open = time.perf_counter()
    boms = {
        "sbom": load_bom(sbom) if sbom else empty_bom("none"),
        "cbom": load_bom(cbom) if cbom else None,
        "aibom": load_bom(aibom) if aibom else None,
    }
    manager, installed = load_installed(fs)
    elves = scan_binaries(fs)
    t_ev = time.perf_counter()
    findings, ctx = verify_sbom(fs, boms["sbom"], manager, installed, elves, check_integrity=check_integrity)
    t_sbom = time.perf_counter()

    from .evidence.crypto import extract_crypto
    from .verify.cbom import verify_cbom

    crypto = extract_crypto(fs, elves, ctx.owner)
    findings += verify_cbom(crypto, boms["cbom"], boms["sbom"], ctx, analysis_time=analysis_time)
    t_cbom = time.perf_counter()

    from .evidence.ai import extract_ai
    from .verify.aibom import verify_aibom

    ai = extract_ai(fs, elves)
    findings += verify_aibom(ai, boms["aibom"], boms["sbom"])
    t_ai = time.perf_counter()

    return Result(
        firmware=str(firmware), sbom_path=str(sbom or ""), manager=manager, installed=installed, elves=elves,
        findings=findings, sbom_ctx=ctx, crypto=crypto, ai=ai,
        boms={k: v for k, v in boms.items() if v is not None},
        timings={
            "open_s": round(t_open - t0, 3),
            "evidence_s": round(t_ev - t_open, 3),
            "sbom_s": round(t_sbom - t_ev, 3),
            "cbom_s": round(t_cbom - t_sbom, 3),
            "aibom_s": round(t_ai - t_cbom, 3),
            "total_s": round(t_ai - t0, 3),
        },
    )
