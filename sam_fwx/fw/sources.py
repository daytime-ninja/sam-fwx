"""Firmware inputs: a directory of Odin ``*.tar.md5`` files, or a download zip holding them.

Zips from firmware mirrors (e.g. SamFW) store the tars deflated, so members cannot be
read in place. The needed tars are inflated once into a cache stage keyed by the zip's
fingerprint; later runs reuse them.
"""
from __future__ import annotations

import os
import shutil
import zipfile
from typing import Callable, Iterable, Optional

from .cache import Cache, file_fingerprint

WANTED_SLOTS = ("BL", "AP")


def _slot(name: str) -> str:
    base = os.path.basename(name).upper()
    for s in ("HOME_CSC", "CSC", "BL", "AP", "CP", "USERDATA"):
        if base.startswith(s + "_"):
            return s
    return "UNKNOWN"


def resolve(fw: str, cache: Cache, log: Callable[[str], None],
            slots: Iterable[str] = WANTED_SLOTS) -> str:
    """Return a directory containing the package tars for ``fw`` (a directory or a zip)."""
    if os.path.isdir(fw):
        return fw
    if not zipfile.is_zipfile(fw):
        raise FileNotFoundError("%s is neither a directory nor a zip file" % fw)
    key = file_fingerprint(fw)
    d = cache.stage_dir("zip", key)
    want = set(slots)
    with zipfile.ZipFile(fw) as z:
        members = [i for i in z.infolist() if i.filename.lower().endswith((".tar.md5", ".tar"))
                   and _slot(i.filename) in want]
        if not members:
            raise FileNotFoundError("%s contains no BL/AP .tar.md5 packages" % fw)
        done = cache.stage_done("zip", key) or {}
        have = set(done.get("files", []))
        todo = [i for i in members if os.path.basename(i.filename) not in have
                or not os.path.exists(os.path.join(d, os.path.basename(i.filename)))]
        if not todo:
            log("zip: cached (%s)" % d)
            return d
        os.makedirs(d, exist_ok=True)
        for i in todo:
            name = os.path.basename(i.filename)
            log("zip: inflating %s (%.1f GiB)" % (name, i.file_size / 2 ** 30))
            tmp = os.path.join(d, name + ".part")
            with z.open(i) as src, open(tmp, "wb") as dst:  # zipfile checks the CRC at EOF
                shutil.copyfileobj(src, dst, 16 << 20)
            if os.path.getsize(tmp) != i.file_size:
                raise IOError("%s: inflated size mismatch" % name)
            os.replace(tmp, os.path.join(d, name))
            have.add(name)
        cache.stage_finish("zip", key, {"zip": os.path.abspath(fw), "files": sorted(have)})
    return d
