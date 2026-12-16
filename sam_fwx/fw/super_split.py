"""Stream ``super.img(.lz4)`` straight into per-partition raw images.

The pipeline is lz4 -> sparse -> LP router: the LP metadata is parsed from the first
megabyte of the expanded image, then every later piece is written only to the
partitions whose linear extents it overlaps. The full raw super image is never
written to disk.
"""
from __future__ import annotations

import os
from typing import Callable, Dict, Iterable, List, Optional

from . import lp, sparse

HEAD_NEEDED = lp.LP_RESERVED + 2 * 4096 + 2 * 65536 + 4096


class _Target:
    def __init__(self, part: lp.Partition, path: str):
        self.part = part
        self.path = path
        self.f = open(path + ".part", "wb")
        self.f.truncate(part.size)
        # (physical start, physical end, logical offset)
        self.maps = []
        lo = 0
        for e in part.extents:
            if e.target_type == lp.TARGET_LINEAR:
                ps = e.target_data * lp.SECTOR
                self.maps.append((ps, ps + e.size, lo))
            lo += e.size

    def write(self, off: int, data, length: int, kind: str) -> None:
        end = off + length
        for ps, pe, lo in self.maps:
            a, b = max(off, ps), min(end, pe)
            if a >= b:
                continue
            self.f.seek(lo + (a - ps))
            if kind == "raw":
                self.f.write(memoryview(data)[a - off:b - off])
            elif kind == "fill" and data != b"\0\0\0\0":
                n = b - a
                blk = data * (1 << 18)  # 1 MiB of pattern
                while n:
                    k = min(n, len(blk))
                    self.f.write(blk[:k])
                    n -= k

    def close(self, ok: bool) -> None:
        self.f.close()
        if ok:
            os.replace(self.path + ".part", self.path)
        else:
            try:
                os.remove(self.path + ".part")
            except OSError:
                pass


def expand(chunks: Iterable[bytes], path: str) -> dict:
    """Write a stand-alone partition image (sparse or raw stream) to ``path`` as a raw image.

    Used for pre-dynamic-partition devices where system.img / vendor.img ship on their own.
    """
    it = iter(chunks)
    first = next(it)

    def rest():
        yield first
        yield from it

    tmp = path + ".part"
    info: dict = {}
    with open(tmp, "wb") as f:
        if sparse.is_sparse(first):
            for off, kind, data, length in sparse.iter_sparse(rest()):
                if kind == "end":
                    f.truncate(off)
                    info = {"sparse": data, "raw_size": off}
                    break
                if kind == "raw":
                    f.seek(off)
                    f.write(data)
                elif kind == "fill" and data != b"\0\0\0\0":
                    f.seek(off)
                    blk = data * (1 << 18)
                    n = length
                    while n:
                        k = min(n, len(blk))
                        f.write(blk[:k])
                        n -= k
        else:
            n = 0
            for c in rest():
                f.write(c)
                n += len(c)
            info = {"sparse": None, "raw_size": n}
    os.replace(tmp, path)
    return info


def split(chunks: Iterable[bytes], outdir: str, want: Optional[List[str]] = None,
          progress: Optional[Callable[[int, int], None]] = None) -> dict:
    """Consume a decompressed super image stream; write ``<outdir>/<name>.img``.

    ``chunks`` may be a sparse or a raw image stream. Returns the LP metadata summary.
    """
    os.makedirs(outdir, exist_ok=True)
    it = iter(chunks)
    first = next(it)

    def rest():
        yield first
        yield from it

    if sparse.is_sparse(first):
        pieces = sparse.iter_sparse(rest())
    else:
        def raw_pieces():
            off = 0
            for c in rest():
                yield off, "raw", c, len(c)
                off += len(c)
            yield off, "end", {"block_size": None}, 0
        pieces = raw_pieces()

    head = bytearray()
    pending = []
    meta = None
    targets: Dict[str, _Target] = {}
    total = None
    ok = False
    try:
        for off, kind, data, length in pieces:
            if kind == "end":
                total = off
                sparse_info = data
                break
            if meta is None:
                pending.append((off, kind, data, length))
                if kind == "raw" and off == len(head):
                    head += data
                elif kind == "fill" and off == len(head):
                    head += data * (length // 4)
                elif kind == "skip" and off == len(head):
                    head += bytes(length)
                if len(head) >= HEAD_NEEDED:
                    meta = lp.parse(bytes(head))
                    for p in meta.partitions:
                        if want and p.name not in want:
                            continue
                        if p.size == 0:
                            continue
                        targets[p.name] = _Target(p, os.path.join(outdir, p.name + ".img"))
                    for p_off, p_kind, p_data, p_len in pending:
                        for t in targets.values():
                            t.write(p_off, p_data, p_len, p_kind)
                    pending = []
                continue
            for t in targets.values():
                t.write(off, data, length, kind)
            if progress:
                progress(off + length, 0)
        ok = meta is not None and total is not None
    finally:
        for t in targets.values():
            t.close(ok)
    if meta is None:
        raise lp.LpError("stream ended before LP metadata was complete")
    return {
        "raw_size": total,
        "sparse": sparse_info,
        "geometry": meta.geometry,
        "groups": meta.groups,
        "block_devices": meta.block_devices,
        "partitions": [
            {"name": p.name, "group": p.group, "attributes": p.attributes, "size": p.size,
             "extents": [{"type": e.target_type, "offset": e.target_data * lp.SECTOR,
                          "size": e.size} for e in p.extents],
             "image": (p.name + ".img") if p.name in targets else None}
            for p in meta.partitions
        ],
    }
