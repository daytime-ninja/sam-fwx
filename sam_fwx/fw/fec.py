"""dm-verity / AVB forward error correction (libfec layout), used to explain and correct
blocks that differ from what the hash tree covers.

AVB appends Reed-Solomon parity over (image + hash tree) with RS(255, 255 - roots) over
GF(2^8) (poly 0x11d, fcr 0, prim 1). Codeword ``c`` takes byte ``c`` of each of the
``255 - roots`` interleaved stripes of ``rounds * 4096`` bytes, so every byte of one 4 KiB
block lands in a different codeword. With the usual 2 roots, each codeword corrects one
symbol, which is enough to rebuild any single damaged block.
"""
from __future__ import annotations

from typing import BinaryIO, Dict, List, Optional

BLOCK = 4096
NN = 255

_EXP = [0] * 512
_LOG = [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i] = _x
    _LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _EXP[_i] = _EXP[_i - 255]


class FecError(ValueError):
    pass


def _layout(data_size: int, roots: int):
    rsn = NN - roots
    blocks = (data_size + BLOCK - 1) // BLOCK
    rounds = (blocks + rsn - 1) // rsn
    return rsn, rounds


def correct_block(f: BinaryIO, block: int, data_size: int, fec_offset: int, fec_size: int,
                  roots: int = 2) -> Optional[bytes]:
    """Return the FEC-corrected content of 4 KiB ``block`` of the protected area.

    ``data_size`` is the protected size (image + hash tree = the FEC offset in AVB).
    Supports roots == 2 (single-symbol correction per codeword, AVB's default).
    Returns None if some codeword has an uncorrectable error pattern.
    """
    if roots != 2:
        raise FecError("only 2-root FEC is supported")
    rsn, rounds = _layout(data_size, roots)
    stripe = rounds * BLOCK
    if fec_size < rounds * BLOCK * roots:
        raise FecError("FEC area smaller than the layout requires")
    base = block * BLOCK
    # the block lies in stripe j0 at codewords c0 .. c0+4095
    j0, c0 = divmod(base, stripe)
    f.seek(fec_offset + c0 * roots)
    parity = f.read(BLOCK * roots)
    # gather the other stripes' bytes for these codewords
    cols: List[bytes] = []
    for j in range(rsn):
        off = c0 + j * stripe
        if off >= data_size:
            cols.append(bytes(BLOCK))
            continue
        f.seek(off)
        b = f.read(min(BLOCK, data_size - off))
        cols.append(b + bytes(BLOCK - len(b)))
    out = bytearray(cols[j0])
    for k in range(BLOCK):
        # codeword symbols in order: data[0..rsn-1], parity[0..1]; symbol at index t has
        # power (NN - 1 - t) in Karn's convention
        s0 = 0
        s1 = 0
        for t in range(rsn):
            v = cols[t][k]
            if v:
                s0 ^= v
                s1 ^= _EXP[(_LOG[v] + (NN - 1 - t)) % 255]
        for t, v in ((rsn, parity[2 * k]), (rsn + 1, parity[2 * k + 1])):
            if v:
                s0 ^= v
                s1 ^= _EXP[(_LOG[v] + (NN - 1 - t)) % 255]
        if s0 == 0 and s1 == 0:
            continue
        if s0 == 0 or s1 == 0:
            return None
        power = (_LOG[s1] - _LOG[s0]) % 255
        t = NN - 1 - power
        if not 0 <= t < rsn + roots:
            return None
        if t == j0:
            out[k] ^= s0
    return bytes(out)


def describe_diff(original: bytes, shipped: bytes) -> Dict[str, object]:
    diff = [i for i in range(min(len(original), len(shipped))) if original[i] != shipped[i]]
    return {"differing_bytes": len(diff), "first": diff[0] if diff else None,
            "last": diff[-1] if diff else None}
