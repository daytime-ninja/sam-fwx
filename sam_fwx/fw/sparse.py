"""Android sparse image (``simg``) streaming decoder.

Decodes a byte stream into (raw_offset, kind, payload) pieces so callers can route
the expanded image anywhere (e.g. straight into LP partition files) without ever
materialising the full raw image.
"""
from __future__ import annotations

import struct
import zlib
from typing import Iterable, Iterator, Tuple

SPARSE_MAGIC = 0xED26FF3A
CHUNK_RAW = 0xCAC1
CHUNK_FILL = 0xCAC2
CHUNK_DONT_CARE = 0xCAC3
CHUNK_CRC32 = 0xCAC4


class SparseError(ValueError):
    pass


class _Buf:
    """Pull exact byte counts out of an iterator of chunks."""

    def __init__(self, it: Iterable[bytes]):
        self.it = iter(it)
        self.buf = bytearray()
        self.pos = 0

    def _fill(self, n: int) -> None:
        while len(self.buf) - self.pos < n:
            try:
                b = next(self.it)
            except StopIteration:
                raise SparseError("sparse stream truncated")
            if self.pos:
                del self.buf[:self.pos]
                self.pos = 0
            self.buf += b

    def read(self, n: int) -> bytes:
        self._fill(n)
        b = bytes(self.buf[self.pos:self.pos + n])
        self.pos += n
        return b

    def read_pieces(self, n: int, piece: int = 8 << 20) -> Iterator[bytes]:
        while n:
            k = min(n, piece)
            yield self.read(k)
            n -= k


def is_sparse(head: bytes) -> bool:
    return len(head) >= 4 and struct.unpack_from("<I", head, 0)[0] == SPARSE_MAGIC


def iter_sparse(chunks: Iterable[bytes], check_crc: bool = True
                ) -> Iterator[Tuple[int, str, object, int]]:
    """Yield ``(raw_offset, kind, payload, length)``.

    kind is ``"raw"`` (payload: bytes), ``"fill"`` (payload: 4-byte pattern) or
    ``"skip"`` (payload: None). A final ``("end", total_size)`` style piece is
    yielded as ``(total_size, "end", header_dict, 0)``.
    """
    s = _Buf(chunks)
    hdr = s.read(28)
    magic, major, minor, fhs, chs, bs, total_blks, total_chunks, img_crc = \
        struct.unpack("<IHHHHIIII", hdr)
    if magic != SPARSE_MAGIC:
        raise SparseError("not a sparse image")
    if major != 1:
        raise SparseError("unsupported sparse major version %d" % major)
    if fhs > 28:
        s.read(fhs - 28)
    crc = 0
    off = 0
    for _ in range(total_chunks):
        ch = s.read(chs)
        ctype, _r, blks, total = struct.unpack_from("<HHII", ch, 0)
        body = total - chs
        length = blks * bs
        if ctype == CHUNK_RAW:
            if body != length:
                raise SparseError("raw chunk size mismatch")
            for p in s.read_pieces(length):
                if check_crc:
                    crc = zlib.crc32(p, crc)
                yield off, "raw", p, len(p)
                off += len(p)
            continue
        if ctype == CHUNK_FILL:
            if body != 4:
                raise SparseError("fill chunk size mismatch")
            pat = s.read(4)
            if check_crc:
                block = pat * (bs // 4)
                for _b in range(blks):
                    crc = zlib.crc32(block, crc)
            yield off, "fill", pat, length
        elif ctype == CHUNK_DONT_CARE:
            if body:
                s.read(body)
            if check_crc:
                z = bytes(bs)
                for _b in range(blks):
                    crc = zlib.crc32(z, crc)
            yield off, "skip", None, length
        elif ctype == CHUNK_CRC32:
            want = struct.unpack("<I", s.read(4))[0]
            if check_crc and want != (crc & 0xFFFFFFFF):
                raise SparseError("sparse CRC32 chunk mismatch")
            continue
        else:
            raise SparseError("unknown chunk type 0x%x" % ctype)
        off += length
    if off != total_blks * bs:
        raise SparseError("sparse image expands to %d, header says %d" % (off, total_blks * bs))
    info = {"block_size": bs, "total_blocks": total_blks, "chunks": total_chunks,
            "image_crc32": img_crc, "computed_crc32": crc & 0xFFFFFFFF if check_crc else None}
    if check_crc and img_crc and img_crc != info["computed_crc32"]:
        raise SparseError("sparse image CRC mismatch")
    yield off, "end", info, 0
