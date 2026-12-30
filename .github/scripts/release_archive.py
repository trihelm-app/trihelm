#!/usr/bin/env python3
"""Create deterministic release archives.

Usage:
  release_archive.py tar <out.tar.gz> <src-dir> [--no-root]
  release_archive.py zip <out.zip> <src-dir> [--no-root]

Timestamps are pinned to SOURCE_DATE_EPOCH (default 0), ownership is normalized, entries are
sorted, and archives are written with normalized permissions so the same tree produces the
same bytes on every runner.
"""
from __future__ import annotations

import gzip
import io
import os
import stat
import sys
import tarfile
import time
import zipfile
from pathlib import Path

EPOCH = int(os.environ.get("SOURCE_DATE_EPOCH", "0") or "0")


def iter_files(root: Path):
    for path in sorted(root.rglob("*"), key=lambda p: p.relative_to(root).as_posix()):
        if path.is_symlink():
            raise SystemExit(f"symlinks are not allowed in release archives: {path}")
        if path.is_file() or path.is_dir():
            yield path


def mode_for(path: Path) -> int:
    if path.is_dir():
        return 0o755
    return 0o755 if os.access(path, os.X_OK) else 0o644


def write_tar(out: Path, root: Path, include_root: bool) -> None:
    root = root.resolve()
    prefix = root.name if include_root else ""

    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as tar:
        if include_root:
            info = tarfile.TarInfo(root.name)
            info.type = tarfile.DIRTYPE
            info.mode = 0o755
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.mtime = EPOCH
            tar.addfile(info)
        for path in iter_files(root):
            rel = path.relative_to(root).as_posix()
            name = f"{prefix}/{rel}" if prefix else rel
            info = tarfile.TarInfo(name)
            info.mode = mode_for(path)
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.mtime = EPOCH
            if path.is_dir():
                info.type = tarfile.DIRTYPE
                tar.addfile(info)
            else:
                info.type = tarfile.REGTYPE
                info.size = path.stat().st_size
                with path.open("rb") as fh:
                    tar.addfile(info, fh)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, compresslevel=9, mtime=EPOCH) as gz:
            gz.write(buffer.getvalue())


def write_zip(out: Path, root: Path, include_root: bool) -> None:
    root = root.resolve()
    prefix = root.name if include_root else ""
    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        entries = []
        if include_root:
            entries.append((root, prefix))
        for path in iter_files(root):
            rel = path.relative_to(root).as_posix()
            entries.append((path, f"{prefix}/{rel}" if prefix else rel))
        for path, name in entries:
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            file_type = stat.S_IFDIR if path.is_dir() else stat.S_IFREG
            info.external_attr = (file_type | mode_for(path)) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            if path.is_dir():
                info.compress_type = zipfile.ZIP_STORED
                zf.writestr(info, b"")
            else:
                zf.writestr(info, path.read_bytes(), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)


def main() -> None:
    args = sys.argv[1:]
    if len(args) < 3 or args[0] not in ("tar", "zip"):
        raise SystemExit(__doc__)
    out = Path(args[1])
    src = Path(args[2])
    if not src.is_dir():
        raise SystemExit(f"not a directory: {src}")
    include_root = "--no-root" not in args[3:]
    if args[0] == "tar":
        write_tar(out, src, include_root)
    else:
        write_zip(out, src, include_root)
    print(f"{out} {out.stat().st_size} bytes")


if __name__ == "__main__":
    main()
