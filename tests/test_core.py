"""Unit tests for parsers and verification rules.

These use small hand-written fixtures that exercise one rule each; the end-to-end evaluation on real
OpenWrt images lives in bench/.
"""

import base64
import hashlib
import json
import struct
from datetime import datetime, timedelta, timezone

import pytest

from tribom import spdx
from tribom.bom import load_cyclonedx
from tribom.evidence.ai import detect_format, gguf_metadata, onnx_metadata
from tribom.evidence.binary import canonical_component, scan_elf
from tribom.evidence.pkgdb import parse_apk_installed, strip_revision
from tribom.fs import bytes_fs, find_squashfs_offset
from tribom.pipeline import run
from tribom.verify.sbom import match_declared, versions_equal


def apk_digest(data: bytes) -> str:
    return "Q1" + base64.b64encode(hashlib.sha256(data).digest()[:20]).decode()


def apk_db(pkgs):
    blocks = []
    for name, ver, lic, files, deps in pkgs:
        lines = [f"P:{name}", f"V:{ver}", "A:x86_64", f"L:{lic}", f"o:feeds/base/{name}"]
        if deps:
            lines.append("D:" + " ".join(deps))
        folders = {}
        for path, data in files.items():
            d, f = path.rsplit("/", 1)
            folders.setdefault(d.lstrip("/"), []).append((f, data))
        for d, items in folders.items():
            lines.append(f"F:{d}")
            for f, data in items:
                lines += [f"R:{f}", f"Z:{apk_digest(data)}"]
        blocks.append("\n".join(lines))
    return ("\n\n".join(blocks) + "\n").encode()


def cdx(components, deps=None):
    return {"bomFormat": "CycloneDX", "specVersion": "1.4", "components": components,
            **({"dependencies": deps} if deps else {})}


def write(tmp_path, name, obj):
    p = tmp_path / name
    p.write_text(json.dumps(obj), encoding="utf-8")
    return p


# --- parsers -------------------------------------------------------------------------------------

def test_apk_parser_files_and_digests():
    db = apk_db([("busybox", "1.37.0-r6", "GPL-2.0", {"/bin/busybox": b"x"}, ["libc"])]).decode()
    (p,) = parse_apk_installed(db)
    assert p.name == "busybox" and p.upstream_version == "1.37.0" and p.depends == ["libc"]
    assert p.files["/bin/busybox"] == "apk160:" + hashlib.sha256(b"x").hexdigest()[:40]
    assert p.source_name == "busybox"


def test_strip_revision_and_versions():
    assert strip_revision("2.93-r1") == "2.93"
    assert versions_equal("6.12.112", "6.12.112~b4125196-r1") == (True, "build-suffix")
    assert versions_equal("2.93", "2.94-r1")[0] is False
    assert versions_equal("1.36.1", "1.36.1-1") == (True, "package-release")  # opkg PKG_RELEASE
    assert versions_equal("5.15.189", "5.15.189-1-2754d960da6d6f582d53be94c2d49b0e")[0]
    assert versions_equal("2.4.9.git-2021-01-04", "2.4.9.git-2021-01-04-4")[0]
    assert versions_equal("6.12.112", "6.12.112.6.18.55-r2")[0] is False  # backports version hidden


def test_abi_suffix_matching():
    from tribom.evidence.pkgdb import InstalledPackage
    from tribom.bom import DeclaredComponent

    inst = [InstalledPackage("libubox20260213", "1-r1", "apk"), InstalledPackage("jansson4", "2.14.1-r1", "apk")]
    dec = [DeclaredComponent("libubox"), DeclaredComponent("jansson"), DeclaredComponent("ghost")]
    matched, unmatched, missing = match_declared(dec, inst)
    assert set(matched) == {"libubox", "jansson"} and [c.name for c in unmatched] == ["ghost"] and not missing


def test_spdx_validation():
    assert spdx.check_expression("GPL-2.0") == [("GPL-2.0", "deprecated")]
    assert spdx.check_expression("MIT OR Apache-2.0") == []
    assert spdx.check_expression("GPL-2.0-only WITH Linux-syscall-note") == []
    assert spdx.check_expression("NotALicense")[0][1] == "unknown"
    assert spdx.same_license("GPL-2.0+", "GPL-2.0-or-later")


def test_canonical_names():
    assert canonical_component("libmbedtls21") == "mbedtls"
    assert canonical_component("libc") == "musl"
    assert canonical_component("kernel") == "linux-kernel"


def test_squashfs_offset():
    blob = b"\0" * 100 + b"hsqs" + b"\0" * 24 + b"\x04\x00" + b"\0" * 64
    assert find_squashfs_offset(blob) == 100


# --- signatures ----------------------------------------------------------------------------------

def test_signature_version_and_embed_rule():
    data = b"\x7fELF" + b"\0" * 60 + b"dropbear.pid\0" + b"\x002025.89\x00"
    info = scan_elf(data, "/usr/sbin/dropbear")
    comps = {(h.component, h.version, h.inferred) for h in info.hits}
    assert ("dropbear", "2025.89", False) in comps
    assert ("libtomcrypt", "", True) in comps  # bundled unless linked


def test_signature_path_version():
    info = scan_elf(b"\x7fELF" + b"\0" * 64, "/usr/lib/libmbedtls.so.3.6.7")
    assert [(h.component, h.version) for h in info.hits] == [("mbedtls", "3.6.7")]


# --- AI ------------------------------------------------------------------------------------------

def test_model_magic_detection():
    assert detect_format("/m/x.bin", b"\x18\0\0\0TFL3....") == "tflite"
    assert detect_format("/m/x.gguf", b"GGUF\x03\0\0\0") == "gguf"
    assert detect_format("/m/x.onnx", b"\x08\x07") == "onnx"
    assert detect_format("/m/readme.txt", b"hello") == ""


def test_onnx_and_gguf_metadata():
    prod = b"pytorch"
    onnx = b"\x08\x08" + b"\x12" + bytes([len(prod)]) + prod + b"\x42\x04\x08\x11\x00\x00"
    md = onnx_metadata(onnx)
    assert md["ir_version"] == 8 and md["producer_name"] == "pytorch"
    key, val = b"general.name", b"tiny"
    g = b"GGUF" + struct.pack("<IQQ", 3, 0, 1) + struct.pack("<Q", len(key)) + key + struct.pack("<I", 8) \
        + struct.pack("<Q", len(val)) + val
    assert gguf_metadata(g)["general.name"] == "tiny"


# --- end-to-end rules on a synthetic image -------------------------------------------------------

@pytest.fixture()
def image(tmp_path):
    busybox = b"\x7fELF" + b"\0" * 60 + b"BusyBox v1.36.1 (2026-01-01)"
    files = {"/bin/busybox": busybox, "/etc/hosts": b"127.0.0.1 localhost\n", "/usr/bin/extra": b"#!/bin/sh\n"}
    db = apk_db([
        ("busybox", "1.37.0-r1", "GPL-2.0-only", {"/bin/busybox": busybox}, ["libc"]),
        ("base-files", "1-r1", "GPL-2.0-only", {"/etc/hosts": b"tampered"}, []),
        ("extra", "1.0-r1", "MIT", {"/usr/bin/extra": b"#!/bin/sh\n"}, []),
    ])
    files["/lib/apk/db/installed"] = db
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "leaf.test")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(7).not_valid_before(now - timedelta(days=800)).not_valid_after(now - timedelta(days=1))
            .sign(key, hashes.SHA256()))
    files["/etc/ssl/leaf.pem"] = cert.public_bytes(serialization.Encoding.PEM)
    files["/etc/ssl/leaf.key"] = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                    serialization.NoEncryption())
    files["/usr/share/models/det.tflite"] = b"\x18\0\0\0TFL3" + b"\0" * 200
    files["/usr/lib/python3/site-packages/onnx/tests/m.onnx"] = b"\x08\x07" + b"\0" * 100
    files["/usr/lib/python3/site-packages/h5py/tests/data.h5"] = b"\x89HDF\r\n\x1a\n" + b"\0" * 100
    fs = bytes_fs(files)
    sbom = write(tmp_path, "sbom.json", cdx([
        {"type": "application", "name": "busybox", "version": "1.37.0", "licenses": [{"license": {"name": "GPL-2.0"}}],
         "cpe": "cpe:/a:busybox:busybox:1.37.0"},
        {"type": "application", "name": "base-files", "version": "1", "licenses": [{"license": {"id": "GPL-2.0-only"}}]},
        {"type": "application", "name": "ghost", "version": "9"},
    ]))
    return fs, sbom


def rules(result):
    return {(f.rule, f.component) for f in result.findings}


def test_end_to_end_rules(image):
    fs, sbom = image
    r = run("synthetic.tar", sbom, fs=fs)
    got = rules(r)
    assert ("SBOM-MISSING-COMPONENT", "extra") in got
    assert ("SBOM-PHANTOM-COMPONENT", "ghost") in got
    assert ("SBOM-BINARY-VERSION-MISMATCH", "busybox") in got
    assert ("SBOM-LICENSE-NOT-SPDX", "busybox") in got
    assert ("SBOM-FILE-INTEGRITY", "/etc/hosts") in got
    assert ("SBOM-NTIA-DEPENDENCIES", "bom") in got
    assert ("CBOM-ABSENT", "bom") in got
    assert ("CBOM-HARDCODED-PRIVATE-KEY", "/etc/ssl/leaf.key") in got
    assert ("CBOM-WEAK-KEY", "CN=leaf.test") in got
    assert ("CBOM-CERT-EXPIRED", "CN=leaf.test") in got
    assert ("CBOM-SELF-SIGNED-LEAF", "CN=leaf.test") in got
    assert ("AIBOM-UNDECLARED-MODEL", "/usr/share/models/det.tflite") in got
    assert ("AIBOM-MODEL-RUNTIME-INCONSISTENT", "/usr/share/models/det.tflite") in got
    fx = [f for f in r.findings if f.rule == "AIBOM-UNDECLARED-MODEL" and "/tests/" in f.component]
    assert fx and fx[0].status == "needs-review" and fx[0].severity == "info"
    assert not any(f.rule == "SBOM-FILE-INTEGRITY" and f.component == "/bin/busybox" for f in r.findings)


def test_private_key_material_not_in_report(image):
    from tribom.report import to_json

    fs, sbom = image
    r = run("synthetic.tar", sbom, fs=fs)
    blob = json.dumps(to_json(r), default=str)
    assert "BEGIN PRIVATE KEY" not in blob and "MII" not in blob


def test_enriched_bom_keeps_declared_identifiers(tmp_path):
    from tribom.report import enriched_cyclonedx

    db = apk_db([("grub2", "2.12-r1", "GPL-3.0-or-later", {"/usr/sbin/grub-bios-setup": b"x"}, []),
                 ("kmod-nf-nat", "6.12.112-r1", "GPL-2.0-only", {"/lib/modules/nf_nat.ko": b"y"}, [])])
    fs = bytes_fs({"/lib/apk/db/installed": db, "/usr/sbin/grub-bios-setup": b"x", "/lib/modules/nf_nat.ko": b"y"})
    sbom = write(tmp_path, "s.json", cdx([
        {"type": "application", "name": "grub2", "version": "2.12", "cpe": "cpe:/a:gnu:grub2:2.12"},
        {"type": "application", "name": "kmod-nf-nat", "version": "6.12.112", "cpe": "cpe:/o:linux:linux_kernel:6.12.112"},
    ]))
    bom = enriched_cyclonedx(run("t.tar", sbom, fs=fs))
    by = {c["name"]: c for c in bom["components"]}
    assert by["grub2"]["cpe"] == "cpe:/a:gnu:grub2:2.12"  # vendor identifier preserved
    assert "cpe" not in by["kmod-nf-nat"]  # kernel CPE is not fanned out onto every module


def test_reports_are_valid(image, tmp_path):
    from tribom.report import write_all

    fs, sbom = image
    files = write_all(run("synthetic.tar", sbom, fs=fs), tmp_path / "out")
    sarif = json.loads(open(files["sarif"], encoding="utf-8").read())
    assert sarif["version"] == "2.1.0" and sarif["runs"][0]["results"]
    bom = json.loads(open(files["cyclonedx"], encoding="utf-8").read())
    assert bom["specVersion"] == "1.6"
    kinds = {c["type"] for c in bom["components"]}
    assert {"cryptographic-asset", "machine-learning-model"} <= kinds
    assert load_cyclonedx(bom, "x").has_dependency_graph
