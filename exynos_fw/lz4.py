"""LZ4 block, frame and legacy-frame decoding.

The decoder here is a complete, dependency-free reference implementation (it is
what gets ported). When the ``lz4`` wheel is importable it is used for frame
streams purely as an accelerator; both paths produce identical bytes and the
native path also verifies the frame's content checksum.
"""
from __future__ import annotations

import struct
from typing import BinaryIO, Iterator, Optional

from .xxh import xxh32

FRAME_MAGIC = 0x184D2204
LEGACY_MAGIC = 0x184C2102
SKIPPABLE_MASK = 0xFFFFFFF0
SKIPPABLE_MAGIC = 0x184D2A50
LEGACY_BLOCK = 8 << 20
BLOCK_MAX = {4: 64 << 10, 5: 256 << 10, 6: 1 << 20, 7: 4 << 20}

try:  # optional accelerator
    import lz4.frame as _native_frame  # type: ignore
    import lz4.block as _native_block  # type: ignore
except Exception:  # pragma: no cover - depends on the environment
    _native_frame = None
    _native_block = None


class LZ4Error(ValueError):
    pass


def decompress_block(src: bytes, prefix: bytes = b"", max_out: Optional[int] = None) -> bytes:
    """Decode one raw LZ4 block. ``prefix`` is the preceding output for linked blocks."""
    dst = bytearray(prefix)
    base = len(dst)
    i = 0
    n = len(src)
    while i < n:
        tok = src[i]
        i += 1
        lit = tok >> 4
        if lit == 15:
            while True:
                if i >= n:
                    raise LZ4Error("truncated literal length")
                b = src[i]
                i += 1
                lit += b
                if b != 255:
                    break
        if i + lit > n:
            raise LZ4Error("literal run past end of block")
        dst += src[i:i + lit]
        i += lit
        if i >= n:
            break  # last sequence carries literals only
        if i + 2 > n:
            raise LZ4Error("truncated match offset")
        off = src[i] | (src[i + 1] << 8)
        i += 2
        if off == 0 or off > len(dst):
            raise LZ4Error("match offset %d out of range" % off)
        ml = tok & 15
        if ml == 15:
            while True:
                if i >= n:
                    raise LZ4Error("truncated match length")
                b = src[i]
                i += 1
                ml += b
                if b != 255:
                    break
        ml += 4
        start = len(dst) - off
        if off >= ml:
            dst += dst[start:start + ml]
        else:  # overlapping copy: repeat the period
            chunk = bytes(dst[start:])
            reps = ml // off + 1
            dst += (chunk * reps)[:ml]
        if max_out is not None and len(dst) - base > max_out:
            raise LZ4Error("block expands past its declared maximum")
    return bytes(dst[base:])


def _read_exact(f: BinaryIO, n: int) -> bytes:
    b = f.read(n)
    if len(b) != n:
        raise LZ4Error("unexpected end of stream (wanted %d, got %d)" % (n, len(b)))
    return b


class _Limited:
    """File view limited to ``length`` bytes from the current position."""

    def __init__(self, f: BinaryIO, length: Optional[int]):
        self.f = f
        self.left = length

    def read(self, n: int = -1) -> bytes:
        if self.left is None:
            return self.f.read(n)
        if n < 0 or n > self.left:
            n = self.left
        b = self.f.read(n)
        self.left -= len(b)
        return b


def frame_info(head: bytes) -> dict:
    """Parse an LZ4 frame descriptor (no data needed beyond the header)."""
    magic = struct.unpack_from("<I", head, 0)[0]
    if magic == LEGACY_MAGIC:
        return {"format": "lz4-legacy"}
    if magic != FRAME_MAGIC:
        raise LZ4Error("not an LZ4 frame (magic 0x%08x)" % magic)
    flg, bd = head[4], head[5]
    info = {
        "format": "lz4-frame",
        "version": flg >> 6,
        "block_independent": bool(flg & 0x20),
        "block_checksum": bool(flg & 0x10),
        "content_checksum": bool(flg & 0x04),
        "block_max": BLOCK_MAX.get((bd >> 4) & 7),
    }
    p = 6
    if flg & 0x08:
        info["content_size"] = struct.unpack_from("<Q", head, p)[0]
        p += 8
    if flg & 0x01:
        info["dict_id"] = struct.unpack_from("<I", head, p)[0]
        p += 4
    info["header_size"] = p + 1
    return info


def _iter_frame_pure(f, verify_small: int) -> Iterator[bytes]:
    head = _read_exact(f, 6)
    flg, bd = head[4], head[5]
    if flg >> 6 != 1:
        raise LZ4Error("unsupported LZ4 frame version")
    desc = head[4:6]
    if flg & 0x08:
        desc += _read_exact(f, 8)
    if flg & 0x01:
        desc += _read_exact(f, 4)
    hc = _read_exact(f, 1)[0]
    if (xxh32(desc) >> 8) & 0xFF != hc:
        raise LZ4Error("LZ4 frame descriptor checksum mismatch")
    independent = bool(flg & 0x20)
    block_ck = bool(flg & 0x10)
    content_ck = bool(flg & 0x04)
    bmax = BLOCK_MAX.get((bd >> 4) & 7)
    if bmax is None:
        raise LZ4Error("bad block max size")
    window = b""
    total = 0
    hashed = bytearray() if content_ck and verify_small else None
    while True:
        size = struct.unpack("<I", _read_exact(f, 4))[0]
        if size == 0:
            break
        raw = bool(size & 0x80000000)
        size &= 0x7FFFFFFF
        data = _read_exact(f, size)
        if block_ck:
            ck = struct.unpack("<I", _read_exact(f, 4))[0]
            if xxh32(data) != ck:
                raise LZ4Error("LZ4 block checksum mismatch")
        out = data if raw else decompress_block(data, b"" if independent else window, bmax)
        if not independent:
            window = (window + out)[-65536:]
        total += len(out)
        if hashed is not None:
            hashed += out
            if len(hashed) > verify_small:
                hashed = None
        yield out
    if content_ck:
        ck = struct.unpack("<I", _read_exact(f, 4))[0]
        if hashed is not None and xxh32(bytes(hashed)) != ck:
            raise LZ4Error("LZ4 content checksum mismatch")


def _iter_frame_native(f, chunk: int) -> Iterator[bytes]:
    d = _native_frame.LZ4FrameDecompressor()
    while not d.eof:
        b = f.read(chunk)
        if not b:
            raise LZ4Error("unexpected end of LZ4 frame")
        out = d.decompress(b)
        if out:
            yield out
        # keep feeding leftover input after the end mark (unused_data); the frame is done then
    # the native decoder verified the content checksum when the frame carried one


def iter_legacy(f, end_at_eof: bool = True) -> Iterator[bytes]:
    """Legacy frame: magic, then (u32 compressed size, block) pairs, each <= 8 MiB out."""
    magic = struct.unpack("<I", _read_exact(f, 4))[0]
    if magic != LEGACY_MAGIC:
        raise LZ4Error("not an LZ4 legacy frame")
    while True:
        h = f.read(4)
        if len(h) < 4:
            return
        size = struct.unpack("<I", h)[0]
        if size in (FRAME_MAGIC, LEGACY_MAGIC) or size == 0 or size > LEGACY_BLOCK * 2:
            return  # next frame or trailing data
        yield decompress_block(_read_exact(f, size), max_out=LEGACY_BLOCK)


def iter_decompress(f: BinaryIO, length: Optional[int] = None, prefer_native: bool = True,
                    chunk: int = 4 << 20, verify_small: int = 64 << 20) -> Iterator[bytes]:
    """Stream-decompress an LZ4 (frame or legacy) payload of ``length`` bytes from ``f``."""
    lf = _Limited(f, length)
    head = lf.read(4)
    magic = struct.unpack("<I", head)[0]

    class _Pre:
        def __init__(self):
            self.buf = head

        def read(self, n=-1):
            if self.buf:
                if n < 0:
                    b, self.buf = self.buf + lf.read(), b""
                    return b
                b, self.buf = self.buf[:n], self.buf[n:]
                if len(b) < n:
                    b += lf.read(n - len(b))
                return b
            return lf.read(n)

    src = _Pre()
    if magic == LEGACY_MAGIC:
        yield from iter_legacy(src)
    elif magic == FRAME_MAGIC:
        if prefer_native and _native_frame is not None:
            yield from _iter_frame_native(src, chunk)
        else:
            yield from _iter_frame_pure(src, verify_small)
    else:
        raise LZ4Error("not an LZ4 stream (magic 0x%08x)" % magic)


def decompress(data: bytes, prefer_native: bool = True) -> bytes:
    import io
    return b"".join(iter_decompress(io.BytesIO(data), len(data), prefer_native))


def native_available() -> bool:
    return _native_frame is not None
