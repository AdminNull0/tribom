"""Package-manager databases found inside firmware images (apk v3 and opkg)."""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field

from ..fs import FirmwareFS

APK_DB = "/lib/apk/db/installed"
OPKG_STATUS = "/usr/lib/opkg/status"
OPKG_INFO = "/usr/lib/opkg/info"


@dataclass
class InstalledPackage:
    name: str
    version: str
    manager: str  # "apk" | "opkg"
    origin: str = ""  # source package / recipe path, e.g. "feeds/base/system/apk"
    source_name: str = ""  # last path element of origin, e.g. "apk"
    license: str = ""
    arch: str = ""
    depends: list[str] = field(default_factory=list)
    provides: list[str] = field(default_factory=list)
    cpe: str = ""
    url: str = ""
    # path -> expected digest ("sha1:<hex>" or "md5:<hex>"); empty string if the DB has none
    files: dict[str, str] = field(default_factory=dict)

    @property
    def upstream_version(self) -> str:
        """Version without the OpenWrt package revision suffix (``-rN``)."""
        return strip_revision(self.version)


_REV = re.compile(r"-r\d+$")


def strip_revision(version: str) -> str:
    return _REV.sub("", version.strip())


def _apk_digest(z: str) -> str:
    # apk encodes 20-byte file digests as "Q1" + base64. apk-tools v2 uses SHA-1; apk-tools v3 uses SHA-256
    # truncated to 160 bits (APK_DIGEST_SHA256_160) under the same prefix, so the verifier accepts either.
    # "Q2" is a full SHA-256.
    if z.startswith("Q1"):
        return "apk160:" + base64.b64decode(z[2:]).hex()
    if z.startswith("Q2"):
        return "sha256:" + base64.b64decode(z[2:]).hex()
    return ""


def _dep_names(raw: str) -> list[str]:
    out = []
    for tok in re.split(r"[\s,]+", raw.strip()):
        if not tok or tok.startswith("!"):
            continue
        name = re.split(r"[<>=~]", tok, maxsplit=1)[0]
        if name:
            out.append(name)
    return out


def parse_apk_installed(text: str) -> list[InstalledPackage]:
    pkgs: list[InstalledPackage] = []
    cur: InstalledPackage | None = None
    folder = ""
    last_file = ""
    for line in text.splitlines() + [""]:
        if not line.strip():
            if cur is not None:
                pkgs.append(cur)
            cur, folder, last_file = None, "", ""
            continue
        if len(line) < 2 or line[1] != ":":
            continue
        key, val = line[0], line[2:]
        if cur is None:
            cur = InstalledPackage(name="", version="", manager="apk")
        if key == "P":
            cur.name = val
        elif key == "V":
            cur.version = val
        elif key == "A":
            cur.arch = val
        elif key == "L":
            cur.license = val
        elif key == "o":
            cur.origin = val
            cur.source_name = val.rstrip("/").rsplit("/", 1)[-1]
        elif key == "U":
            cur.url = val
        elif key == "D":
            cur.depends = _dep_names(val)
        elif key == "p":
            cur.provides = _dep_names(val)
        elif key == "F":
            folder = "/" + val if val else ""
            last_file = ""
        elif key == "R":
            last_file = f"{folder}/{val}"
            cur.files[last_file] = ""
        elif key == "Z" and last_file:
            cur.files[last_file] = _apk_digest(val)
    return [p for p in pkgs if p.name]


def _parse_control_blocks(text: str) -> list[dict[str, str]]:
    blocks, cur, last = [], {}, None
    for line in text.splitlines() + [""]:
        if not line.strip():
            if cur:
                blocks.append(cur)
            cur, last = {}, None
            continue
        if line[0] in " \t" and last:
            cur[last] += "\n" + line.strip()
            continue
        if ":" in line:
            k, v = line.split(":", 1)
            last = k.strip()
            cur[last] = v.strip()
    return blocks


def parse_opkg(fs: FirmwareFS) -> list[InstalledPackage]:
    status = fs.read_text(OPKG_STATUS) or ""
    pkgs = []
    for b in _parse_control_blocks(status):
        name = b.get("Package", "")
        if not name or "installed" not in b.get("Status", "installed"):
            continue
        ctrl_text = fs.read_text(f"{OPKG_INFO}/{name}.control") or ""
        ctrl = (_parse_control_blocks(ctrl_text) or [{}])[0]
        merged = {**ctrl, **b}
        p = InstalledPackage(
            name=name,
            version=merged.get("Version", ""),
            manager="opkg",
            license=merged.get("License", ""),
            arch=merged.get("Architecture", ""),
            depends=_dep_names(merged.get("Depends", "")),
            provides=_dep_names(merged.get("Provides", "")),
            cpe=merged.get("CPE-ID", ""),
        )
        src = merged.get("SourceName") or merged.get("Source", "")
        p.origin = merged.get("Source", "")
        p.source_name = src.rstrip("/").rsplit("/", 1)[-1] if src else ""
        listing = fs.read_text(f"{OPKG_INFO}/{name}.list") or ""
        for ln in listing.splitlines():
            path = ln.split("\t", 1)[0].strip()
            if path:
                p.files[path] = ""
        for ln in merged.get("Conffiles", "").splitlines():
            parts = ln.split()
            if len(parts) == 2 and re.fullmatch(r"[0-9a-f]{32}", parts[1]):
                p.files[parts[0]] = "md5:" + parts[1]
            elif len(parts) == 2 and re.fullmatch(r"[0-9a-f]{64}", parts[1]):
                p.files[parts[0]] = "sha256:" + parts[1]
        pkgs.append(p)
    return pkgs


def load_installed(fs: FirmwareFS) -> tuple[str, list[InstalledPackage]]:
    """Return (manager, packages). manager is "" when no package DB exists."""
    text = fs.read_text(APK_DB)
    if text:
        return "apk", parse_apk_installed(text)
    if fs.exists(OPKG_STATUS):
        return "opkg", parse_opkg(fs)
    return "", []
