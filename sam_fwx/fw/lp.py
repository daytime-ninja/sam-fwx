"""Android dynamic partitions: LP metadata inside ``super.img`` (liblp format)."""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from typing import Dict, List

LP_RESERVED = 4096
GEOMETRY_MAGIC = 0x616C4467
HEADER_MAGIC = 0x414C5030
SECTOR = 512
TARGET_LINEAR = 0
TARGET_ZERO = 1
ATTR_READONLY = 1


class LpError(ValueError):
    pass


@dataclass
class Extent:
    num_sectors: int
    target_type: int
    target_data: int      # physical sector for linear extents
    target_source: int    # block device index

    @property
    def size(self) -> int:
        return self.num_sectors * SECTOR


@dataclass
class Partition:
    name: str
    attributes: int
    group: str
    extents: List[Extent] = field(default_factory=list)

    @property
    def size(self) -> int:
        return sum(e.size for e in self.extents)


@dataclass
class Metadata:
    geometry: dict
    header: dict
    partitions: List[Partition]
    groups: List[dict]
    block_devices: List[dict]

    def by_name(self) -> Dict[str, Partition]:
        return {p.name: p for p in self.partitions}


def _cstr(b: bytes) -> str:
    return b.split(b"\0", 1)[0].decode("ascii", "replace")


def parse(raw: bytes, slot: int = 0) -> Metadata:
    """Parse LP metadata from the first bytes of a raw (unsparsed) super image."""
    g = raw[LP_RESERVED:LP_RESERVED + 4096]
    magic, gsize, = struct.unpack_from("<II", g, 0)
    if magic != GEOMETRY_MAGIC:
        raise LpError("LP geometry magic not found")
    gck = g[8:40]
    meta_max, slots, lbs = struct.unpack_from("<III", g, 40)
    chk = bytearray(g[:gsize])
    chk[8:40] = bytes(32)
    if hashlib.sha256(chk).digest() != gck:
        raise LpError("LP geometry checksum mismatch")
    geometry = {"metadata_max_size": meta_max, "metadata_slot_count": slots,
                "logical_block_size": lbs}
    base = LP_RESERVED + 2 * 4096 + slot * meta_max
    h = raw[base:base + 256]
    (hmagic, major, minor, hsize) = struct.unpack_from("<IHHI", h, 0)
    if hmagic != HEADER_MAGIC:
        raise LpError("LP header magic not found")
    hck = h[12:44]
    tables_size = struct.unpack_from("<I", h, 44)[0]
    tck = h[48:80]
    tabs = []
    p = 80
    for _ in range(4):
        tabs.append(struct.unpack_from("<III", h, p))
        p += 12
    flags = struct.unpack_from("<I", h, p)[0] if hsize >= p + 4 else 0
    hb = bytearray(raw[base:base + hsize])
    hb[12:44] = bytes(32)
    if hashlib.sha256(hb).digest() != hck:
        raise LpError("LP header checksum mismatch")
    tables = raw[base + hsize:base + hsize + tables_size]
    if hashlib.sha256(tables).digest() != tck:
        raise LpError("LP tables checksum mismatch")
    header = {"major": major, "minor": minor, "header_size": hsize, "tables_size": tables_size,
              "flags": flags}

    def rows(i):
        off, n, esz = tabs[i]
        return [tables[off + k * esz:off + (k + 1) * esz] for k in range(n)]

    extents = []
    for r in rows(1):
        ns, tt, td, ts = struct.unpack_from("<QIQI", r, 0)
        extents.append(Extent(ns, tt, td, ts))
    groups = []
    for r in rows(2):
        groups.append({"name": _cstr(r[:36]), "flags": struct.unpack_from("<I", r, 36)[0],
                       "maximum_size": struct.unpack_from("<Q", r, 40)[0]})
    devs = []
    for r in rows(3):
        fls, align, aoff, size = struct.unpack_from("<QIIQ", r, 0)
        devs.append({"first_logical_sector": fls, "alignment": align, "alignment_offset": aoff,
                     "size": size, "name": _cstr(r[24:60]),
                     "flags": struct.unpack_from("<I", r, 60)[0]})
    parts = []
    for r in rows(0):
        name = _cstr(r[:36])
        attrs, first, num, gi = struct.unpack_from("<IIII", r, 36)
        parts.append(Partition(name, attrs, groups[gi]["name"] if gi < len(groups) else "?",
                               extents[first:first + num]))
    return Metadata(geometry, header, parts, groups, devs)
