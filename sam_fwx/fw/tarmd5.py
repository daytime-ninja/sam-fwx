"""Samsung Odin packages: ``*.tar.md5`` (a ustar archive followed by an MD5 text line)."""
from __future__ import annotations

import hashlib
import os
import re
import tarfile
from dataclasses import dataclass
from typing import List, Optional

_MD5_LINE = re.compile(rb"([0-9a-f]{32})  ([^\n]+)\n?$")


@dataclass
class Member:
    name: str        # as stored, e.g. "super.img.lz4"
    offset: int      # file offset of the member data
    size: int        # stored (possibly compressed) size

    @property
    def stem(self) -> str:
        """Name without the transport compression suffix."""
        return self.name[:-4] if self.name.endswith(".lz4") else self.name

    @property
    def compressed(self) -> bool:
        return self.name.endswith(".lz4")


@dataclass
class Package:
    path: str
    slot: str        # BL / AP / CP / CSC / HOME_CSC
    members: List[Member]
    tar_end: int     # end of the tar stream (where the MD5 line starts)
    md5_expected: Optional[str]

    def member(self, name: str) -> Optional[Member]:
        for m in self.members:
            if m.name == name or m.stem == name:
                return m
        return None

    def verify_md5(self, chunk: int = 16 << 20) -> bool:
        if not self.md5_expected:
            return False
        h = hashlib.md5()
        with open(self.path, "rb") as f:
            left = self.tar_end
            while left:
                b = f.read(min(chunk, left))
                if not b:
                    return False
                h.update(b)
                left -= len(b)
        return h.hexdigest() == self.md5_expected


def slot_of(path: str) -> str:
    base = os.path.basename(path).upper()
    for s in ("HOME_CSC", "CSC", "BL", "AP", "CP", "USERDATA"):
        if base.startswith(s + "_"):
            return s
    return "UNKNOWN"


def open_package(path: str) -> Package:
    size = os.path.getsize(path)
    members: List[Member] = []
    with tarfile.open(path, "r:") as t:
        for m in t:
            if m.isfile():
                members.append(Member(m.name, m.offset_data, m.size))
        # tarfile stops at the two zero blocks; the md5 line follows the tar padding
        tar_end = t.offset
    md5 = None
    with open(path, "rb") as f:
        f.seek(max(0, size - 4096))
        tail = f.read()
    m = _MD5_LINE.search(tail)
    if m:
        md5 = m.group(1).decode()
        tar_end = size - (len(tail) - m.start())
    return Package(path, slot_of(path), members, tar_end, md5)


def find_packages(fw_dir: str) -> List[Package]:
    out = []
    for n in sorted(os.listdir(fw_dir)):
        if n.lower().endswith((".tar.md5", ".tar")):
            out.append(open_package(os.path.join(fw_dir, n)))
    return out
