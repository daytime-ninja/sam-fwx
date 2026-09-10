"""Samsung Exynos secure-boot footer, AVB footer and signer-block parsing.

Every signed sub-image in a modern Exynos ``sboot.bin`` (and most other Exynos
secure-boot partitions) ends with a fixed-size Samsung secure-boot footer::

    +0x00  u32   footer version   (0x0a on current devices)
    +0x04  u32   constant         (0x04)
    +0x08  u32   key flag         (selects one of two signing keys; 0 or 1)
    +0x0c  u32   key id tag       (e.g. 0x0c789d9d / 0xe826f89e, little-endian)
    +0x10  16 b  reserved (zero)
    +0x24  48 b  image digest     (SHA-384 sized; keyed/derived, not a bare file hash)
    +0x68  ...   RSA/ECDSA signature, stored UTF-8 "mangled" (bytes >= 0x80 were
                 widened to c2/c3 xx pairs at build time)

The 4-byte version/constant prefix plus the 16 zero bytes at +0x10 make a
reliable, content-independent anchor, so image boundaries never have to be
hard-coded per SoC.
"""
from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from typing import List, Optional

FOOTER_SIZE = 0x210
#: Matches the footer header: version=0x0a, const=0x04, key_flag in 0..3, a
#: 4-byte key tag, then 16 reserved zero bytes.
FOOTER_RE = re.compile(
    rb"\x0a\x00\x00\x00\x04\x00\x00\x00[\x00-\x03]\x00\x00\x00.{4}\x00{20}", re.S
)


@dataclass
class Footer:
    offset: int
    version: int
    key_flag: int
    key_tag: str  # hex, little-endian as stored
    digest48: str  # hex of the 48-byte image digest

    @classmethod
    def parse(cls, data: bytes, offset: int) -> "Footer":
        f = data[offset:offset + FOOTER_SIZE]
        return cls(
            offset=offset,
            version=struct.unpack_from("<I", f, 0)[0],
            key_flag=struct.unpack_from("<I", f, 8)[0],
            key_tag=f[12:16].hex(),
            digest48=f[0x24:0x54].hex(),
        )

    def to_dict(self) -> dict:
        return {
            "offset": self.offset,
            "version": self.version,
            "key_flag": self.key_flag,
            "key_tag": self.key_tag,
            "digest48": self.digest48,
        }


def find_footers(data: bytes, end: Optional[int] = None) -> List[int]:
    """Return the file offsets of every secure-boot footer in ``data[:end]``."""
    if end is None:
        end = len(data)
    return [m.start() for m in FOOTER_RE.finditer(data, 0, end)]


def _cstr(b: bytes) -> str:
    return b.split(b"\0", 1)[0].decode("latin-1").rstrip()


@dataclass
class SignerBlock:
    """The 0x120-byte Samsung signer-info block that precedes the partition-level
    footer on a packed ``sboot.bin``. Absent on a bare single-stage image."""

    offset: int
    evt_model: str
    signer_ver: str
    build_id: str
    sw_version: str
    date: str
    project: str
    signer_key: str
    filename: str
    footer: Optional[Footer] = None

    @classmethod
    def parse(cls, data: bytes, offset: int) -> Optional["SignerBlock"]:
        blk = data[offset:offset + 0x120]
        if b"SignerVer" not in blk:
            return None
        return cls(
            offset=offset,
            evt_model=_cstr(blk[0:0x20]).replace("\n", " "),
            signer_ver=_cstr(blk[0x20:0x30]),
            build_id=_cstr(blk[0x30:0x40]),
            sw_version=_cstr(blk[0x40:0x60]),
            date=_cstr(blk[0x60:0x70]),
            project=_cstr(blk[0x70:0x90]),
            signer_key=_cstr(blk[0x90:0xA0]),
            filename=_cstr(blk[0xBC:0xD0]),
        )

    def to_dict(self) -> dict:
        d = {
            "offset": self.offset,
            "evt_model": self.evt_model,
            "signer_ver": self.signer_ver,
            "build_id": self.build_id,
            "sw_version": self.sw_version,
            "date": self.date,
            "project": self.project,
            "signer_key": self.signer_key,
            "filename": self.filename,
        }
        if self.footer:
            d["footer"] = self.footer.to_dict()
        return d


@dataclass
class AvbInfo:
    """Android Verified Boot footer (last 64 bytes) plus the embedded vbmeta."""

    version: str
    original_image_size: int
    vbmeta_offset: int
    vbmeta_size: int
    vbmeta_release: str = ""

    @classmethod
    def parse(cls, data: bytes) -> Optional["AvbInfo"]:
        tail = data[-64:]
        if tail[:4] != b"AVBf":
            return None
        vmaj, vmin, orig, voff, vsize = struct.unpack_from(">IIQQQ", tail, 4)
        rel = ""
        if data[voff:voff + 4] == b"AVB0":
            rel = _cstr(data[voff + 128:voff + 176])
        return cls(
            version="%d.%d" % (vmaj, vmin),
            original_image_size=orig,
            vbmeta_offset=voff,
            vbmeta_size=vsize,
            vbmeta_release=rel,
        )

    def to_dict(self) -> dict:
        return {
            "version": self.version,
            "original_image_size": self.original_image_size,
            "vbmeta_offset": self.vbmeta_offset,
            "vbmeta_size": self.vbmeta_size,
            "vbmeta_release": self.vbmeta_release,
        }


def demangle_signature(data: bytes, footer_offset: int) -> bytes:
    """Undo the build-time UTF-8 widening of the signature bytes.

    Samsung's packer stores the signature as UTF-8 text, so every byte >= 0x80
    became a two-byte sequence (0xC2/0xC3 lead byte). This reverses that to
    recover the raw signature bytes from ``[+0x68 .. +0x210)``.
    """
    raw = data[footer_offset + 0x68:footer_offset + FOOTER_SIZE]
    out = bytearray()
    i = 0
    while i < len(raw):
        b = raw[i]
        if b in (0xC2, 0xC3) and i + 1 < len(raw):
            out.append(raw[i + 1] | (0x40 if b == 0xC3 else 0x00))
            i += 2
        else:
            out.append(b)
            i += 1
    return bytes(out)
