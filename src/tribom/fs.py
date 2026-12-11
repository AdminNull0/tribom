"""Read-only access to firmware root filesystems.

TriBOM never executes firmware code. Every image is opened as data: a tar archive, an
extracted directory, or a squashfs blob that is first converted to a tar archive by
``unsquashfs`` running inside a pinned, network-less Docker container.
"""

from __future__ import annotations

import hashlib
import io
import os
import posixpath
import shutil
import subprocess
import tarfile
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

SQUASHFS_MAGIC_LE = b"hsqs"
SQUASHFS_MAGIC_BE = b"sqsh"
# Image used to unpack squashfs. Pinned by digest in bench/datasets.json at runtime if set.
UNSQUASHFS_IMAGE = os.environ.get("TRIBOM_UNSQUASHFS_IMAGE", "tribom-unsquashfs:1")
MAX_READ_BYTES = 64 * 1024 * 1024  # refuse to read single members larger than 64 MiB into memory


@dataclass(frozen=True)
class Entry:
    path: str  # normalized absolute POSIX path inside the image, e.g. "/usr/sbin/dropbear"
    kind: str  # "file" | "dir" | "symlink" | "other"
    size: int
    mode: int
    link: str = ""


def _norm(name: str) -> str:
    name = name.replace("\\", "/")
    if name.startswith("./"):
        name = name[1:]
    if not name.startswith("/"):
        name = "/" + name
    norm = posixpath.normpath(name)
    return "/" if norm in ("", ".") else norm


class FirmwareFS:
    """Abstract read-only view of a firmware root filesystem."""

    label: str = ""

    def entries(self) -> Iterator[Entry]:  # pragma: no cover - interface
        raise NotImplementedError

    def read(self, path: str, limit: int = MAX_READ_BYTES) -> bytes | None:  # pragma: no cover
        raise NotImplementedError

    # Convenience helpers -------------------------------------------------------------
    def files(self) -> Iterator[Entry]:
        return (e for e in self.entries() if e.kind == "file")

    def exists(self, path: str) -> bool:
        return self.lookup(path) is not None

    def lookup(self, path: str) -> Entry | None:
        return self._index().get(_norm(path))

    def _index(self) -> dict[str, Entry]:
        idx = getattr(self, "_idx", None)
        if idx is None:
            idx = {e.path: e for e in self.entries()}
            self._idx = idx
        return idx

    def resolve(self, path: str, depth: int = 0) -> Entry | None:
        """Follow symlinks inside the image (never outside it)."""
        e = self.lookup(path)
        if e is None or e.kind != "symlink" or depth > 16:
            return e
        target = e.link
        if not target.startswith("/"):
            target = posixpath.join(posixpath.dirname(e.path), target)
        return self.resolve(target, depth + 1)

    def read_text(self, path: str) -> str | None:
        data = self.read(path)
        return None if data is None else data.decode("utf-8", "replace")

    def sha1(self, path: str) -> bytes | None:
        data = self.read(path)
        return None if data is None else hashlib.sha1(data).digest()

    def sha256(self, path: str) -> str | None:
        stream = self.open_stream(path)
        if stream is None:
            return None
        h = hashlib.sha256()
        with stream:
            for chunk in iter(lambda: stream.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()

    def read_head(self, path: str, n: int = 4096) -> bytes | None:
        stream = self.open_stream(path)
        if stream is None:
            return None
        with stream:
            return stream.read(n)

    def open_stream(self, path: str):  # pragma: no cover - interface
        raise NotImplementedError

    def close(self) -> None:
        pass


class TarFS(FirmwareFS):
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.label = self.path.name
        self._tar = tarfile.open(self.path, "r:*")
        self._members: dict[str, tarfile.TarInfo] = {}
        self._entries: list[Entry] = []
        for m in self._tar.getmembers():
            p = _norm(m.name)
            if m.isfile():
                kind = "file"
            elif m.isdir():
                kind = "dir"
            elif m.issym():
                kind = "symlink"
            elif m.islnk():
                kind = "file"
            else:
                kind = "other"
            self._members[p] = m
            self._entries.append(Entry(p, kind, m.size, m.mode, m.linkname if m.issym() else ""))

    def entries(self) -> Iterator[Entry]:
        return iter(self._entries)

    def read(self, path: str, limit: int = MAX_READ_BYTES) -> bytes | None:
        e = self.resolve(path)
        if e is None or e.kind != "file":
            return None
        m = self._members[e.path]
        if m.islnk():
            m = self._members.get(_norm(m.linkname), m)
        if m.size > limit:
            return None
        f = self._tar.extractfile(m)
        return None if f is None else f.read()

    def open_stream(self, path: str):
        e = self.resolve(path)
        if e is None or e.kind != "file":
            return None
        m = self._members[e.path]
        if m.islnk():
            m = self._members.get(_norm(m.linkname), m)
        return self._tar.extractfile(m)

    def close(self) -> None:
        self._tar.close()


class DirFS(FirmwareFS):
    def __init__(self, root: str | Path):
        self.root = Path(root).resolve()
        self.label = self.root.name
        self._entries: list[Entry] = []
        for dirpath, dirnames, filenames in os.walk(self.root, followlinks=False):
            for name in dirnames + filenames:
                full = Path(dirpath) / name
                rel = "/" + full.relative_to(self.root).as_posix()
                st = full.lstat()
                if full.is_symlink():
                    self._entries.append(Entry(rel, "symlink", 0, st.st_mode, os.readlink(full)))
                elif full.is_dir():
                    self._entries.append(Entry(rel, "dir", 0, st.st_mode))
                elif full.is_file():
                    self._entries.append(Entry(rel, "file", st.st_size, st.st_mode))

    def entries(self) -> Iterator[Entry]:
        return iter(self._entries)

    def read(self, path: str, limit: int = MAX_READ_BYTES) -> bytes | None:
        e = self.resolve(path)
        if e is None or e.kind != "file" or e.size > limit:
            return None
        full = self._safe(e.path)
        return None if full is None else full.read_bytes()

    def _safe(self, path: str) -> Path | None:
        full = (self.root / path.lstrip("/")).resolve()
        if self.root not in full.parents and full != self.root:
            return None  # path escaped the image root
        return full

    def open_stream(self, path: str):
        e = self.resolve(path)
        if e is None or e.kind != "file":
            return None
        full = self._safe(e.path)
        return None if full is None else full.open("rb")


def find_squashfs_offset(blob: bytes) -> int:
    for magic in (SQUASHFS_MAGIC_LE, SQUASHFS_MAGIC_BE):
        off = blob.find(magic)
        while off != -1:
            # superblock sanity: major version 4 at offset 28 (little endian u16)
            if blob[off + 28: off + 30] in (b"\x04\x00", b"\x00\x04"):
                return off
            off = blob.find(magic, off + 1)
    return -1


def squashfs_to_tar(image: Path, out_tar: Path) -> Path:
    """Carve the squashfs filesystem out of ``image`` and convert it to a tar archive.

    Runs ``unsquashfs`` inside Docker with networking disabled and the input mounted read-only.
    """
    blob = image.read_bytes()
    off = find_squashfs_offset(blob)
    if off < 0:
        raise ValueError(f"no squashfs v4 superblock found in {image.name}")
    if shutil.which("docker") is None:
        raise RuntimeError("docker is required to unpack squashfs images")
    with tempfile.TemporaryDirectory(prefix="tribom-sq-") as tmp:
        sq = Path(tmp) / "fs.squashfs"
        sq.write_bytes(blob[off:])
        cmd = [
            "docker", "run", "--rm", "--network", "none",
            "-v", f"{Path(tmp).resolve()}:/w",
            UNSQUASHFS_IMAGE,
            "sh", "-c",
            "unsquashfs -no-xattrs -quiet -d /tmp/root /w/fs.squashfs >/dev/null "
            "&& tar -C /tmp/root -cf /w/rootfs.tar .",
        ]
        subprocess.run(cmd, check=True, capture_output=True, timeout=600)
        out_tar.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(Path(tmp) / "rootfs.tar"), out_tar)
    return out_tar


def open_firmware(path: str | Path, cache_dir: str | Path | None = None) -> FirmwareFS:
    """Open a firmware artifact by sniffing its content."""
    p = Path(path)
    if p.is_dir():
        return DirFS(p)
    head = p.open("rb").read(512)
    cache = Path(cache_dir) if cache_dir else p.parent / ".tribom-cache"
    digest = hashlib.sha256(p.read_bytes()).hexdigest()[:16]
    out_tar = cache / f"{p.stem}-{digest}.tar"
    if tarfile.is_tarfile(p) or head[:2] == b"\x1f\x8b":
        try:
            fs = TarFS(p)
        except tarfile.TarError:
            fs = None
        if fs is not None:
            inner = _sysupgrade_root(fs)
            if inner is None:
                return fs
            # OpenWrt "sysupgrade-tar" (NAND devices): sysupgrade-<board>/{kernel,root}; root is squashfs
            if not out_tar.exists():
                with tempfile.TemporaryDirectory(prefix="tribom-sut-") as tmp:
                    blob = Path(tmp) / "root.squashfs"
                    blob.write_bytes(fs.read(inner) or b"")
                    squashfs_to_tar(blob, out_tar)
            fs.close()
            out = TarFS(out_tar)
            out.label = p.name
            return out
    if not out_tar.exists():
        squashfs_to_tar(p, out_tar)
    fs = TarFS(out_tar)
    fs.label = p.name
    return fs


def _sysupgrade_root(fs: FirmwareFS) -> str | None:
    """Return the path of the squashfs 'root' member of an OpenWrt sysupgrade tar, if this is one."""
    if fs.exists("/etc") or fs.exists("/bin"):
        return None
    for e in fs.files():
        if e.path.rsplit("/", 1)[-1] == "root" and "/sysupgrade-" in e.path:
            head = fs.read_head(e.path, 4)
            if head in (SQUASHFS_MAGIC_LE, SQUASHFS_MAGIC_BE):
                return e.path
    return None


def bytes_fs(files: dict[str, bytes]) -> FirmwareFS:
    """Build an in-memory tar-backed FS (used by unit tests)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for name, data in files.items():
            info = tarfile.TarInfo(name.lstrip("/"))
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    tmp = tempfile.NamedTemporaryFile(suffix=".tar", delete=False)
    tmp.write(buf.getvalue())
    tmp.close()
    return TarFS(tmp.name)
