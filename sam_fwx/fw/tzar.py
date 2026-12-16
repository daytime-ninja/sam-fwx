"""TEEGRIS ``tzar.img`` (BL package): startup archive of the secure world.

Outer image (A35 / S20 / S22 verified)::

    +0x00  u32  uncompressed archive size
    +0x04  u32  compressed frame size      (newer builds only)
           LZ4 legacy frame (magic 0x184C2102), one block -> the whole archive
           u32 total, u32 count, u8 0x0d, {u32 len, bytes} * count   (rootcert libs)
           char[32] build id
           zero padding, then SignerVer block + 0x210 secure-boot footer

Decompressed archive ("startup.tzar")::

    +0x00  7f a5 'T' 'A'   magic
    +0x04  u32 0x01000000  version
    +0x08  u32 total size
    +0x0c  u32 file count
    { u32 name_len (incl. NUL), u32 data_len, char name[name_len], u8 data[data_len] } * count
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import List, Optional

from . import lz4

TZAR_MAGIC = b"\x7f\xa5TA"


class TzarError(ValueError):
    pass


@dataclass
class TzarEntry:
    path: str
    offset: int  # inside the decompressed archive
    data: bytes


@dataclass
class TzarImage:
    archive_size: int
    compressed_size: Optional[int]
    frame_offset: int
    frame_end: int
    version: int
    entries: List[TzarEntry] = field(default_factory=list)
    extra_records: List[bytes] = field(default_factory=list)
    extra_unknown: Optional[int] = None
    build_id: Optional[str] = None
    signer_offset: Optional[int] = None


def parse_archive(arc: bytes) -> tuple:
    if arc[:4] != TZAR_MAGIC:
        raise TzarError("startup archive magic 7fa55441 not found")
    version, total, count = struct.unpack_from("<III", arc, 4)
    if total != len(arc):
        raise TzarError("archive total size %d != decompressed size %d" % (total, len(arc)))
    p = 16
    entries = []
    for i in range(count):
        if p + 8 > len(arc):
            raise TzarError("entry %d header past end" % i)
        nl, dl = struct.unpack_from("<II", arc, p)
        p += 8
        name = arc[p:p + nl]
        if not nl or name[-1:] != b"\0":
            raise TzarError("entry %d name not NUL-terminated" % i)
        path = name[:-1].decode("utf-8")
        p += nl
        if p + dl > len(arc):
            raise TzarError("entry %d (%s) data past end" % (i, path))
        entries.append(TzarEntry(path, p, arc[p:p + dl]))
        p += dl
    if p != total:
        raise TzarError("entries end at 0x%x, archive total is 0x%x" % (p, total))
    return version, entries


def parse_image(img: bytes) -> TzarImage:
    arc_size = struct.unpack_from("<I", img, 0)[0]
    comp = None
    if struct.unpack_from("<I", img, 4)[0] == lz4.LEGACY_MAGIC:
        fo = 4
    elif struct.unpack_from("<I", img, 8)[0] == lz4.LEGACY_MAGIC:
        comp = struct.unpack_from("<I", img, 4)[0]
        fo = 8
    else:
        raise TzarError("no LZ4 legacy frame at +4 or +8")
    # walk the legacy blocks ourselves so we know exactly where the frame ends
    p = fo + 4
    out = []
    got = 0
    while got < arc_size:
        bsz = struct.unpack_from("<I", img, p)[0]
        if not 0 < bsz <= len(img) - p - 4:
            raise TzarError("bad LZ4 legacy block size at 0x%x" % p)
        blk = lz4.decompress_block(img[p + 4:p + 4 + bsz], max_out=lz4.LEGACY_BLOCK)
        out.append(blk)
        got += len(blk)
        p += 4 + bsz
    arc = b"".join(out)
    if len(arc) != arc_size:
        raise TzarError("archive decompressed to %d, header says %d" % (len(arc), arc_size))
    if comp is not None and comp != p - fo:
        raise TzarError("compressed size field 0x%x != frame length 0x%x" % (comp, p - fo))
    version, entries = parse_archive(arc)
    t = TzarImage(arc_size, comp, fo, p, version, entries)

    # trailing uncompressed section: rootcert libraries + build id
    total, count = struct.unpack_from("<II", img, p)
    if count and total and count < 16:
        q = p + 8
        t.extra_unknown = img[q]
        q += 1
        recs = []
        for _ in range(count):
            ln = struct.unpack_from("<I", img, q)[0]
            if q + 4 + ln > len(img):
                raise TzarError("rootcert record past end")
            recs.append(img[q + 4:q + 4 + ln])
            q += 4 + ln
        if sum(4 + len(r) for r in recs) != total:
            raise TzarError("rootcert section size mismatch")
        t.extra_records = recs
        bid = img[q:q + 32].split(b"\0", 1)[0]
        if bid and bid.isascii():
            t.build_id = bid.decode()
    sv = img.rfind(b"SignerVer")
    if sv != -1:
        t.signer_offset = sv
    return t


def find_archive(blob: bytes) -> Optional[tuple]:
    """Locate an uncompressed startup archive embedded in ``blob`` (e.g. the Exynos 9820
    kernel, where tzdev links startup.tzar in). Returns (offset, version, entries) of the
    first candidate that walks exactly to its declared size, or None."""
    p = blob.find(TZAR_MAGIC)
    while p != -1:
        if p + 16 <= len(blob):
            total = struct.unpack_from("<I", blob, p + 8)[0]
            if 16 < total <= len(blob) - p:
                try:
                    version, entries = parse_archive(blob[p:p + total])
                    return p, version, entries
                except (TzarError, UnicodeDecodeError, struct.error):
                    pass
        p = blob.find(TZAR_MAGIC, p + 1)
    return None


def find_chest(blob: bytes) -> Optional[tuple]:
    """Locate the small file container embedded in a plaintext TEEGRIS kernel image
    (Exynos 9820: holds ``bin/startup_loader``)::

        u32 total, u32 count, u32 0, { u32 data_len, u32 name_len, name (NUL), data } * count

    Returns (offset, [TzarEntry]) for the first 4-byte aligned candidate whose entries sum
    exactly to ``total``; None otherwise."""
    for p in range(0, len(blob) - 20, 4):
        total, count, zero = struct.unpack_from("<III", blob, p)
        if zero or not 0 < count <= 64 or not 32 < total <= len(blob) - p:
            continue
        q = p + 12
        ents = []
        try:
            for _ in range(count):
                dl, nl = struct.unpack_from("<II", blob, q)
                if not 1 < nl <= 256 or blob[q + 8 + nl - 1] != 0:
                    raise TzarError("bad name")
                name = blob[q + 8:q + 8 + nl - 1].decode("ascii")
                if not name.isprintable():
                    raise TzarError("bad name")
                ents.append(TzarEntry(name, q + 8 + nl - p, blob[q + 8 + nl:q + 8 + nl + dl]))
                q += 8 + nl + dl
        except (TzarError, struct.error, UnicodeDecodeError, IndexError):
            continue
        if q - p == total:
            return p, ents
    return None


def elf_soname(data: bytes) -> Optional[str]:
    """DT_SONAME of an ELF, or None (used to name the rootcert records)."""
    from .elf import ElfFile, ElfError
    try:
        e = ElfFile(data)
        return e.soname()
    except ElfError:
        return None
