"""SBOM claims vs firmware evidence."""

from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass, field

from .. import spdx
from ..bom import DeclaredBOM, DeclaredComponent
from ..evidence.binary import ElfInfo, canonical_component, signature_for
from ..evidence.pkgdb import InstalledPackage, strip_revision
from ..findings import Finding, make
from ..fs import FirmwareFS

SOFTWARE_KINDS = {"application", "library", "operating-system", "firmware", "framework", "container", "device", "file",
                  "platform", "install", "archive", "source", "other", ""}
PKG_META_PREFIX = ("/lib/apk/packages/", "/usr/lib/opkg/info/")
USER_DB_FILES = {"/etc/passwd", "/etc/group", "/etc/shadow"}


@dataclass
class SbomContext:
    matched: dict[str, InstalledPackage] = field(default_factory=dict)  # declared name -> installed pkg
    owner: dict[str, str] = field(default_factory=dict)  # file path -> installed package name
    soname_owner: dict[str, str] = field(default_factory=dict)
    stats: dict[str, int] = field(default_factory=dict)


def _abi_strip(name: str) -> str:
    """OpenWrt appends an ABI version to library package names (libubox20260213, jansson4)."""
    return re.sub(r"(?<=[a-z])\d{1,8}$", "", name)


def match_declared(declared: list[DeclaredComponent], installed: list[InstalledPackage]
                   ) -> tuple[dict[str, InstalledPackage], list[DeclaredComponent], list[InstalledPackage]]:
    by_name = {p.name: p for p in installed}
    by_abi: dict[str, list[InstalledPackage]] = {}
    by_provides: dict[str, list[InstalledPackage]] = {}
    for p in installed:
        by_abi.setdefault(_abi_strip(p.name), []).append(p)
        for pv in p.provides:
            by_provides.setdefault(pv, []).append(p)
    matched: dict[str, InstalledPackage] = {}
    unmatched: list[DeclaredComponent] = []
    used: set[str] = set()
    for c in declared:
        cand = by_name.get(c.name)
        if cand is None:
            pool = [p for p in by_abi.get(c.name, []) if p.name not in used]
            if len(pool) == 1:
                cand = pool[0]
        if cand is None:
            pool = [p for p in by_provides.get(c.name, []) if p.name not in used]
            if len(pool) == 1:
                cand = pool[0]
        if cand is None and c.purl:
            m = re.match(r"pkg:[^/]+/(?:[^/]+/)?([^@?#]+)", c.purl)
            if m and m.group(1) in by_name:
                cand = by_name[m.group(1)]
        if cand is None:
            unmatched.append(c)
        else:
            matched[c.name] = cand
            used.add(cand.name)
    missing = [p for p in installed if p.name not in used]
    return matched, unmatched, missing


def versions_equal(declared: str, installed: str) -> tuple[bool, str]:
    d, i = strip_revision(declared), strip_revision(installed)
    if d == i:
        return True, ""
    # opkg (OpenWrt <= 24.10) appends PKG_RELEASE as "-N" and the kernel package adds "-<vermagic md5>"
    if re.fullmatch(re.escape(declared.strip()) + r"-r?\d+(?:-[0-9a-f]{32})?", installed.strip()):
        return True, "package-release"
    if i.startswith(d + "~") or d.startswith(i + "~"):
        return True, "build-suffix"  # e.g. kernel 6.12.112 vs 6.12.112~<vermagic-hash>
    return False, ""


def _license_tokens(expr: str) -> set[str]:
    norm = spdx.normalize(expr)
    return {t.lower() for t in re.split(r"[\s()]+|\bAND\b|\bOR\b", norm) if t and t.upper() not in ("AND", "OR", "WITH")}


def _ver_prefix_equal(a: str, b: str) -> bool:
    ka = re.findall(r"\d+", a)[:3]
    kb = re.findall(r"\d+", b)[:3]
    n = min(len(ka), len(kb))
    return n > 0 and ka[:n] == kb[:n]


def verify_sbom(fs: FirmwareFS, bom: DeclaredBOM, manager: str, installed: list[InstalledPackage],
                elves: list[ElfInfo], check_integrity: bool = True) -> tuple[list[Finding], SbomContext]:
    out: list[Finding] = []
    ctx = SbomContext()
    declared = [c for c in bom.components if c.kind in SOFTWARE_KINDS]
    has_db = bool(manager)

    for p in installed:
        for f in p.files:
            ctx.owner[f] = p.name
    for e in elves:
        if e.soname and e.path in ctx.owner:
            ctx.soname_owner[e.soname] = ctx.owner[e.path]

    matched, unmatched, missing = match_declared(declared, installed) if has_db else ({}, declared, [])
    ctx.matched = matched

    # 1. Presence -------------------------------------------------------------------------------
    for c in unmatched:
        if has_db:
            out.append(make("SBOM-PHANTOM-COMPONENT", c.name,
                            f"'{c.name}' {c.version} is declared but not installed according to the {manager} database",
                            declared=c.version, evidence=[f"{manager} database has no package named '{c.name}'"]))
    for p in missing:
        out.append(make("SBOM-MISSING-COMPONENT", p.name,
                        f"'{p.name}' {p.version} is installed but absent from the SBOM",
                        observed=p.version, evidence=[f"{manager} database entry '{p.name}' (origin {p.origin or 'n/a'})"]
                        + sorted(f for f in p.files if not f.startswith(PKG_META_PREFIX))[:3]))

    # 2. Per matched component --------------------------------------------------------------------
    for c in declared:
        p = matched.get(c.name)
        if p is None:
            continue
        payload = [f for f in p.files if not f.startswith(PKG_META_PREFIX)]
        if not payload:
            out.append(make("SBOM-UNVERIFIABLE-COMPONENT", c.name,
                            f"'{c.name}' installs no files into this filesystem (metapackage, or stored in another "
                            "partition such as the bootloader); its content cannot be verified from the rootfs",
                            status="unverifiable", declared=c.version, observed=p.version))
        ok, note = versions_equal(c.version, p.version)
        if c.version and not ok:
            hint = ""
            if strip_revision(p.version).startswith(c.version + "."):
                hint = (" (the installed version embeds a second upstream version, e.g. a backported driver stack, "
                        "that the SBOM hides)")
            out.append(make("SBOM-VERSION-MISMATCH", c.name,
                            f"SBOM declares {c.version} but {p.name} {p.version} is installed{hint}",
                            declared=c.version, observed=p.version, evidence=[f"{manager} database: V:{p.version}"]))
        if p.license and c.licenses:
            if _license_tokens(" ".join(c.licenses)) != _license_tokens(p.license):
                out.append(make("SBOM-LICENSE-MISMATCH", c.name,
                                f"SBOM license '{' AND '.join(c.licenses)}' differs from package metadata '{p.license}'",
                                declared=c.licenses, observed=p.license))

    # 3. Declared-field quality (format-level, also reported by baseline linters) ------------------
    for c in declared:
        if not c.licenses:
            out.append(make("SBOM-LICENSE-MISSING", c.name, f"'{c.name}' declares no license"))
        else:
            bad = []
            for lic in c.licenses:
                bad += spdx.check_expression(lic)
            if bad:
                tips = [f"{t} ({why}{'; use ' + spdx.suggest(t) if spdx.suggest(t) else ''})" for t, why in bad]
                out.append(make("SBOM-LICENSE-NOT-SPDX", c.name, "Non-SPDX license identifier(s): " + ", ".join(tips),
                                declared=c.licenses))
        if not c.purl and not c.cpe:
            out.append(make("SBOM-NO-IDENTIFIER", c.name,
                            f"'{c.name}' has neither purl nor CPE, so vulnerability databases cannot be matched",
                            declared={"purl": c.purl, "cpe": c.cpe}))
    no_hash = [c.name for c in declared if not c.hashes]
    if no_hash:
        out.append(make("SBOM-NO-HASH", f"{len(no_hash)} components",
                        f"{len(no_hash)}/{len(declared)} components declare no hash; integrity cannot be checked by consumers",
                        declared=no_hash[:20]))
    no_sup = [c.name for c in declared if not c.supplier]
    if no_sup:
        out.append(make("SBOM-NTIA-SUPPLIER", f"{len(no_sup)} components",
                        f"{len(no_sup)}/{len(declared)} components have no supplier name", declared=no_sup[:20]))
    if not bom.has_dependency_graph:
        out.append(make("SBOM-NTIA-DEPENDENCIES", "bom",
                        "The SBOM has no dependency relationships; the image's package DB records "
                        f"{sum(len(p.depends) for p in installed)} dependency edges",
                        evidence=[f"{manager} database D: fields"] if has_db else []))
    if not bom.authors:
        out.append(make("SBOM-NTIA-AUTHOR", "bom", "SBOM metadata names no author or generating tool"))
    if not bom.primary_component:
        out.append(make("SBOM-NTIA-PRIMARY", "bom",
                        "SBOM metadata.component is empty: the BOM does not say which device image it describes"))

    # 4. Dependency edges (only when the BOM claims to have a graph) -------------------------------
    if bom.has_dependency_graph and has_db and bom.fmt == "cyclonedx":
        ref_of = {c.name: (c.bom_ref or c.name) for c in declared}
        name_of_installed = {p.name: n for n, p in matched.items()}
        edges = {(d.get("ref"), x) for d in bom.raw.get("dependencies", []) for x in d.get("dependsOn", []) or []}
        for n, p in matched.items():
            for dep in p.depends:
                dn = name_of_installed.get(dep)
                if dn and (ref_of[n], ref_of[dn]) not in edges:
                    out.append(make("SBOM-UNDECLARED-DEPENDENCY", n, f"'{n}' depends on '{dn}' (package DB) "
                                    "but the SBOM has no such edge", observed=dep))

    # 5. Binary evidence ----------------------------------------------------------------------------
    declared_by_canon: dict[str, DeclaredComponent] = {}
    for c in declared:
        declared_by_canon.setdefault(canonical_component(c.name), c)
        if c.cpe:
            prod = re.split(r":", c.cpe)
            if len(prod) > 4:
                declared_by_canon.setdefault(prod[4 if c.cpe.startswith("cpe:2.3") else 3].lower(), c)
    reported_embedded: set[tuple[str, str]] = set()
    reported_ver: set[str] = set()
    reported_lic: set[str] = set()
    for e in elves:
        owner = ctx.owner.get(e.path, "")
        owner_canon = canonical_component(owner) if owner else ""
        linked = {canonical_component(ctx.soname_owner.get(n, n)) for n in e.needed}
        for h in e.hits:
            comp = h.component
            sig = signature_for(comp)
            dc = declared_by_canon.get(comp)
            if dc is not None:
                if h.version and dc.version and not _ver_prefix_equal(h.version, dc.version) and comp not in reported_ver:
                    reported_ver.add(comp)
                    out.append(make("SBOM-BINARY-VERSION-MISMATCH", dc.name,
                                    f"{h.path} embeds {comp} {h.version} but the SBOM declares {dc.version}",
                                    declared=dc.version, observed=h.version, evidence=[f"{h.path}: '{h.match}'"]))
                if sig and sig.license and dc.licenses and comp not in reported_lic and owner_canon == comp:
                    upstream = _license_tokens(sig.license)
                    if not (upstream & _license_tokens(" ".join(dc.licenses))):
                        reported_lic.add(comp)
                        out.append(make("SBOM-LICENSE-EVIDENCE-CONFLICT", dc.name,
                                        f"{h.path} is identified as {comp} (upstream license {sig.license}) but the SBOM "
                                        f"declares {' AND '.join(dc.licenses)}", status="needs-review",
                                        declared=dc.licenses, observed=sig.license,
                                        evidence=[f"{h.path}: '{h.match}'"]))
                continue
            if owner_canon == comp or comp in linked:
                continue  # the binary is the component itself, or links it dynamically
            if owner and declared_by_canon.get(owner_canon) is None and owner not in matched.values():
                pass
            key = (comp, owner or e.path)
            if key in reported_embedded:
                continue
            reported_embedded.add(key)
            out.append(make("SBOM-UNDECLARED-EMBEDDED", comp,
                            f"{h.path}{' (package ' + owner + ')' if owner else ''} "
                            f"{'is expected to bundle' if h.inferred else 'statically embeds'} "
                            f"{comp} {h.version or '(version not embedded)'} which the SBOM does not declare",
                            status="needs-review" if h.inferred else "confirmed",
                            observed=h.version, evidence=[f"{h.path}: '{h.match}'",
                                                          f"DT_NEEDED: {', '.join(e.needed) or 'none'}"]))

    if has_db:
        for e in elves:
            if e.path not in ctx.owner:
                out.append(make("SBOM-UNOWNED-EXECUTABLE", e.path,
                                f"ELF file {e.path} is not owned by any package in the {manager} database",
                                status="needs-review"))

    # 6. File integrity -----------------------------------------------------------------------------
    checked = bad = 0
    rusers = sorted(e.path.rsplit("/", 1)[-1][:-len(".rusers")] for e in fs.files() if e.path.endswith(".rusers"))
    if check_integrity and has_db:
        for p in installed:
            for path, digest in p.files.items():
                if not digest or path.startswith(PKG_META_PREFIX):
                    continue
                ent = fs.lookup(path)
                if ent is None:
                    out.append(make("SBOM-FILE-INTEGRITY", path,
                                    f"{path} is recorded by package '{p.name}' but missing from the image",
                                    status="confirmed", observed="missing", declared=digest))
                    bad += 1
                    continue
                if ent.kind == "symlink":
                    data = ent.link.encode()
                elif ent.kind == "file":
                    data = fs.read(path) or b""
                else:
                    continue
                algo, want = digest.split(":", 1)
                got = file_digest(algo, data)
                checked += 1
                if algo == "apk160" and got != want:
                    got_alt = hashlib.sha1(data).hexdigest()
                    if got_alt == want:
                        got = got_alt
                if got != want:
                    bad += 1
                    if path in USER_DB_FILES and rusers:
                        out.append(make("SBOM-FILE-INTEGRITY", path,
                                        f"{path} differs from the digest recorded for '{p.name}'; consistent with build-"
                                        f"time system-user provisioning by {', '.join(rusers[:6])}"
                                        f"{'…' if len(rusers) > 6 else ''} (*.rusers). Review the added accounts",
                                        status="needs-review", severity="low",
                                        declared=f"{algo}:{want}", observed=f"{algo}:{got}",
                                        evidence=[f"/lib/apk/packages/{r}.rusers" for r in rusers[:6]]))
                    else:
                        out.append(make("SBOM-FILE-INTEGRITY", path,
                                        f"{path} (package '{p.name}') does not match the {algo} digest recorded by "
                                        f"{manager}", status="needs-review",
                                        declared=f"{algo}:{want}", observed=f"{algo}:{got}"))
    ctx.stats = {
        "declared_software": len(declared),
        "installed_packages": len(installed),
        "matched": len(matched),
        "phantom": len(unmatched) if has_db else 0,
        "missing": len(missing),
        "elf_files": len(elves),
        "files_integrity_checked": checked,
        "files_integrity_failed": bad,
    }
    return out, ctx


def file_digest(algo: str, data: bytes) -> str:
    if algo == "apk160":  # apk-tools v3: SHA-256 truncated to 160 bits
        return hashlib.sha256(data).hexdigest()[:40]
    return hashlib.new(algo, data).hexdigest()


def apk_b64_sha1(data: bytes) -> str:  # helper used by tests
    return "Q1" + base64.b64encode(hashlib.sha1(data).digest()).decode()
