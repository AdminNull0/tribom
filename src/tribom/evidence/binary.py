"""Binary-level evidence: ELF metadata and embedded version signatures."""

from __future__ import annotations

import io
import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources

from ..fs import FirmwareFS

ELF_MAGIC = b"\x7fELF"
MAX_ELF_BYTES = 48 * 1024 * 1024


@dataclass
class Signature:
    component: str
    identify: re.Pattern | None  # bytes regex that must match for the component to be present
    version: re.Pattern | None  # bytes regex, group 1 = version
    path: re.Pattern | None  # str regex over the file path; group 1 (optional) = version
    license: str
    cpe: str
    purl: str
    crypto: bool = False


@dataclass
class EmbedRule:
    host: str  # component whose binary may embed others
    embeds: list[str]
    unless_needed: list[str]  # if any DT_NEEDED soname base matches, the library is linked, not embedded
    reason: str


@dataclass
class SignatureHit:
    component: str
    version: str
    path: str
    match: str
    inferred: bool = False  # True when produced by an embed rule rather than a byte signature


@dataclass
class ElfInfo:
    path: str
    machine: str = ""
    soname: str = ""
    needed: list[str] = field(default_factory=list)
    is_kernel_module: bool = False
    hits: list[SignatureHit] = field(default_factory=list)


def _b(rx: str | None) -> re.Pattern | None:
    return re.compile(rx.encode("latin-1")) if rx else None


@lru_cache(maxsize=1)
def signature_db() -> tuple[list[Signature], dict[str, str], list[EmbedRule]]:
    with resources.files("tribom").joinpath("data/signatures.json").open("r", encoding="utf-8") as f:
        raw = json.load(f)
    sigs = []
    for s in raw["signatures"]:
        ident = s.get("identify")
        ver = s.get("version")
        if "regex" in s:  # single-regex form: identification + version group in one pattern
            ident = ident or s["regex"]
            ver = ver or (s["regex"] if "(" in s["regex"].replace("(?:", "") else None)
        sigs.append(Signature(
            component=s["component"], identify=_b(ident), version=_b(ver),
            path=re.compile(s["path"]) if s.get("path") else None,
            license=s.get("license", ""), cpe=s.get("cpe", ""), purl=s.get("purl", ""),
            crypto=bool(s.get("crypto", False)),
        ))
    embeds = [EmbedRule(r["host"], r["embeds"], r.get("unless_needed", []), r.get("reason", ""))
              for r in raw.get("embed_rules", [])]
    return sigs, raw.get("known_component_aliases", {}), embeds


def signature_for(component: str) -> Signature | None:
    for s in signature_db()[0]:
        if s.component == component:
            return s
    return None


def canonical_component(name: str) -> str:
    """Map a package/SBOM name to the canonical upstream component used by the signature DB."""
    aliases = signature_db()[1]
    n = name.lower()
    if n in aliases:
        return aliases[n]
    stripped = re.sub(r"(?<=[a-z])\d{1,8}$", "", n)
    return aliases.get(stripped, stripped)


def soname_base(soname: str) -> str:
    return soname.split(".so", 1)[0]


def _elf_meta(data: bytes, path: str) -> ElfInfo:
    info = ElfInfo(path=path, is_kernel_module=path.endswith(".ko"))
    try:
        from elftools.elf.dynamic import DynamicSection, DynamicSegment
        from elftools.elf.elffile import ELFFile

        elf = ELFFile(io.BytesIO(data))
        info.machine = elf["e_machine"]
        # Firmware builds often run sstrip, which deletes the section header table; the PT_DYNAMIC
        # segment is then the only source of DT_NEEDED / DT_SONAME.
        dyns = [s for s in elf.iter_segments() if isinstance(s, DynamicSegment)]
        if not dyns:
            dyns = [s for s in elf.iter_sections() if isinstance(s, DynamicSection)]
        for dyn in dyns[:1]:
            for tag in dyn.iter_tags():
                if tag.entry.d_tag == "DT_NEEDED":
                    info.needed.append(tag.needed)
                elif tag.entry.d_tag == "DT_SONAME":
                    info.soname = tag.soname
    except Exception:  # malformed or exotic ELF: keep signature scan only
        pass
    return info


def scan_elf(data: bytes, path: str) -> ElfInfo:
    info = _elf_meta(data, path)
    sigs, _, embeds = signature_db()
    for s in sigs:
        pm = s.path.search(path) if s.path else None
        im = s.identify.search(data) if s.identify else None
        if not (pm or im):
            continue
        version = ""
        if pm and pm.groups() and pm.group(1):
            version = pm.group(1)
        if not version and s.version is not None:
            vm = s.version.search(data)
            if vm and vm.groups() and vm.group(1):
                version = vm.group(1).decode("ascii", "replace")
        if s.identify is not None and im is None and not pm:
            continue
        match = (im.group(0).decode("latin-1", "replace") if im else f"path:{path}")[:80]
        info.hits.append(SignatureHit(s.component, version, path, match))
    linked = {soname_base(n) for n in info.needed}
    present = {h.component for h in info.hits}
    for r in embeds:
        if r.host in present and not (linked & set(r.unless_needed)):
            for comp in r.embeds:
                if comp not in present:
                    info.hits.append(SignatureHit(comp, "", path, f"embed-rule:{r.host}", inferred=True))
    return info


def scan_binaries(fs: FirmwareFS) -> list[ElfInfo]:
    out = []
    for e in fs.files():
        if e.size < 52 or e.size > MAX_ELF_BYTES:
            continue
        head = fs.read_head(e.path, 4)
        if head != ELF_MAGIC:
            continue
        data = fs.read(e.path, limit=MAX_ELF_BYTES)
        if data:
            out.append(scan_elf(data, e.path))
    return out
