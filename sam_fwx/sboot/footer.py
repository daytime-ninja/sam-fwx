"""Samsung Exynos secure-boot footer, AVB footer and signer-block parsing.

Every signed image in a modern Exynos secure-boot partition (``sboot.bin`` and
its sub-images, ``harx.bin``, ``ldfw.img``, ``tzsw.img``, ``keystorage.bin``,
``uh.bin``, ...) ends with a fixed-size Samsung secure-boot footer::

    +0x00  u32   footer version   (0x0a and 0x0b seen; differs per build)
    +0x04  u32   constant         (0x04)
    +0x08  u32   key flag         (selects one of two signing keys; 0 or 1)
    +0x0c  u32   key id tag       (e.g. 0x0c789d9d / 0xe826f89e, little-endian)
    +0x10  16 b  reserved (zero)
    +0x24  48 b  image digest     (SHA-384 sized; keyed/derived, not a bare file hash)
    +0x68  ...   RSA/ECDSA signature, stored UTF-8 "mangled" (bytes >= 0x80 were
                 widened to c2/c3 xx pairs at build time)

Real footers always end either on a 4 KiB boundary (per-image footers inside a
packed partition) or exactly at the signed payload end (the partition-level
footer). That, plus a non-zero key tag and digest, filters out look-alike data.

The partition-level footer is preceded by a 0x100-byte signer-info block that
starts with ``SignerVer0N``; on some partitions (``sboot.bin``, ``fld.bin``) a
0x20-byte ``EVT00\\nSM-xxxx`` model prefix comes before it.
"""
from __future__ import annotations

import re
import struct
from dataclasses import dataclass
from typing import List, Optional

FOOTER_SIZE = 0x210
BLOCK = 0x1000
#: Footer header anchor: version 1..0x3f, const 0x04, key_flag 0..3, 4-byte key tag,
#: then 20 reserved zero bytes.
FOOTER_RE = re.compile(
    rb"[\x01-\x3f]\x00\x00\x00\x04\x00\x00\x00[\x00-\x03]\x00\x00\x00.{4}\x00{20}", re.S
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


def is_valid_footer(data: bytes, offset: int, payload_end: Optional[int] = None) -> bool:
    """Structural sanity check for a footer candidate at ``offset``."""
    end = offset + FOOTER_SIZE
    if end > len(data):
        return False
    if data[offset + 12:offset + 16] == b"\0\0\0\0":
        return False  # key tag never zero
    if data[offset + 0x24:offset + 0x54].count(0) == 48:
        return False  # digest never zero
    if payload_end is not None and end == payload_end:
        return True
    if end % BLOCK == 0:
        return True
    # partition-level footer: always directly preceded by the SignerVer info block
    return offset >= 0x100 and data[offset - 0x100:offset - 0x100 + 9] == b"SignerVer"


def find_footers(data: bytes, end: Optional[int] = None) -> List[int]:
    """Return the file offsets of every plausible secure-boot footer in ``data[:end]``."""
    if end is None:
        end = len(data)
    return [m.start() for m in FOOTER_RE.finditer(data, 0, end)
            if is_valid_footer(data, m.start(), end)]


def _cstr(b: bytes) -> str:
    return b.split(b"\0", 1)[0].decode("latin-1").rstrip()


@dataclass
class SignerBlock:
    """Samsung signer-info block that precedes the partition-level footer.

    ``offset`` is the block start (including the optional 0x20-byte model prefix),
    ``info_offset`` is where ``SignerVerNN`` begins.
    """

    offset: int
    info_offset: int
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
    def find(cls, data: bytes, footer_offset: int) -> Optional["SignerBlock"]:
        """Locate and parse the signer block that ends at ``footer_offset``."""
        lo = max(0, footer_offset - 0x140)
        sv = data.rfind(b"SignerVer", lo, footer_offset)
        if sv == -1 or footer_offset - sv != 0x100:
            return None
        prefix = data[sv - 0x20:sv] if sv >= 0x20 else b""
        # optional 0x20-byte model/EVT prefix: "EVT00\nSM-A356E" or "SM-S901B\nEVT01\n", text
        # in the first 0x1c bytes; the last u32 may hold the offset of the SignerVer block
        text = prefix[:0x1C]
        has_prefix = bool(text.strip(b"\0")) and (b"EVT" in text or text.startswith(b"SM-")) \
            and all(c == 0x0A or 0x20 <= c < 0x7F or c == 0 for c in text)
        b = data[sv:sv + 0x100]
        return cls(
            offset=sv - 0x20 if has_prefix else sv,
            info_offset=sv,
            evt_model=" ".join(_cstr(text).split()) if has_prefix else "",
            signer_ver=_cstr(b[0x00:0x10]),
            build_id=_cstr(b[0x10:0x20]),
            sw_version=_cstr(b[0x20:0x40]),
            date=_cstr(b[0x40:0x50]),
            project=_cstr(b[0x50:0x70]),
            signer_key=_cstr(b[0x70:0x80]),
            filename=_cstr(b[0x9C:0xB0]),
        )

    # kept for backwards compatibility with the 1.0 API
    @classmethod
    def parse(cls, data: bytes, offset: int) -> Optional["SignerBlock"]:
        blk = data[offset:offset + 0x120]
        sv = blk.find(b"SignerVer")
        if sv == -1:
            return None
        return cls.find(data, offset + sv + 0x100)

    def to_dict(self) -> dict:
        d = {
            "offset": self.offset,
            "info_offset": self.info_offset,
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
