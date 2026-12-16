"""Wrap extracted boot-stage images in ELF files at their real load address.

A raw ``bootloader.bin`` has no load address, so a disassembler resolves none of
its absolute pointers.  This module finds the address from the image itself and
writes a minimal ELF (one RWX ``PT_LOAD`` segment, no sections) that IDA, Ghidra
and Binary Ninja open directly.

Nothing is looked up per SoC.  The address comes from, in this order:

* a header that states it (EL3 monitor load descriptor, H-Arx plug-in header,
  Cortex-M vector table of the ACPM firmware);
* otherwise a vote: every absolute pointer stored in the image is paired with
  every plausible target inside the image (start of a string, a function
  prologue, the instruction after an unconditional branch) that shares its low
  12 bits, and each pair votes for ``pointer - target``.  Only the true base
  makes thousands of unrelated pointers agree.

A base is only reported when the vote is decisive; otherwise the image is left
unwrapped rather than given a guessed address.
"""
from __future__ import annotations

import collections
import re
import struct
from typing import Dict, List, Optional, Tuple

from . import classify

EM_ARM = 40
EM_AARCH64 = 183
PAGE = 0x1000

_STR_RE = re.compile(rb"(?:(?<=\x00)|^)[\x09\x0a\x0d\x20-\x7e]{6,}\x00")


# --------------------------------------------------------------------------- ELF

def make_elf(blob: bytes, base: int, entry: int, bits: int = 64) -> bytes:
    """Return ``blob`` wrapped in a little-endian ELF executable.

    One ``PT_LOAD`` maps the whole blob read/write/execute at ``base``; the data
    starts at file offset 0x1000 so file offsets and addresses stay page-congruent.
    """
    off = PAGE
    ident = b"\x7fELF" + bytes([2 if bits == 64 else 1, 1, 1, 0]) + b"\0" * 8
    if bits == 64:
        ehdr = ident + struct.pack("<HHIQQQIHHHHHH", 2, EM_AARCH64, 1, entry, 64, 0, 0,
                                   64, 56, 1, 0, 0, 0)
        phdr = struct.pack("<IIQQQQQQ", 1, 7, off, base, base, len(blob), len(blob), PAGE)
    else:
        # EF_ARM_EABI_VER5; a Thumb entry keeps its low bit set
        ehdr = ident + struct.pack("<HHIIIIIHHHHHH", 2, EM_ARM, 1, entry, 52, 0, 0x05000000,
                                   52, 32, 1, 0, 0, 0)
        phdr = struct.pack("<IIIIIIII", 1, off, base, base, len(blob), len(blob), 7, PAGE)
    head = ehdr + phdr
    return head + b"\0" * (off - len(head)) + blob


# ------------------------------------------------------------------ base finding

def _targets(blob: bytes) -> Tuple[set, set, set]:
    """Offsets a stored absolute pointer is likely to point at."""
    strings = {m.start() for m in _STR_RE.finditer(blob)}
    funcs, after = set(), set()
    n = len(blob) & ~3
    words = struct.unpack_from("<%dI" % (n // 4), blob, 0)
    for i, w in enumerate(words):
        # PACIASP / PACIBSP, or STP x29, x30, [sp, #-N]!
        if w in (0xD503233F, 0xD503237F) or (w & 0xFFC07FFF) == 0xA9807BFD:
            funcs.add(i * 4)
        # RET, BR xN, or unconditional B: the next instruction starts a block
        elif w == 0xD65F03C0 or (w & 0xFFFFFC1F) == 0xD61F0000 or (w & 0xFC000000) == 0x14000000:
            after.add(i * 4 + 4)
    return strings, funcs, after


def _pointers(blob: bytes) -> List[int]:
    """Stored 64-bit values that look like addresses (low 4 GiB or kernel half)."""
    out = []
    n = (len(blob) - 4) & ~3
    if n <= 0:
        return out
    lo = struct.unpack_from("<%dI" % (n // 4 + 1), blob, 0)
    for i in range(len(lo) - 1):
        hi = lo[i + 1]
        if hi == 0:
            if lo[i] >= 0x10000:
                out.append(lo[i])
        elif hi == 0xFFFFFFFF and lo[i] >= 0x01000000:
            out.append((hi << 32) | lo[i])
    return out


def _vote(pointers: List[int], targets: set, code: bool) -> collections.Counter:
    by_low: Dict[int, List[int]] = {}
    for t in targets:
        by_low.setdefault(t & (PAGE - 1), []).append(t)
    votes: collections.Counter = collections.Counter()
    for p in pointers:
        if code and p & 3:
            continue
        for t in by_low.get(p & (PAGE - 1), ()):
            # a "base" below 1 MiB means the value was a size or offset, not an address
            if p - t >= 0x100000:
                votes[p - t] += 1
    return votes


def _decisive(votes: collections.Counter, floor: int, ratio: int) -> Optional[Tuple[int, int, int]]:
    best = votes.most_common(2)
    if not best:
        return None
    base, score = best[0]
    runner = best[1][1] if len(best) > 1 else 0
    if score < floor or score < ratio * runner:
        return None
    return base, score, runner


def vote_base(blob: bytes) -> Optional[dict]:
    """Find the page-aligned load base of a raw AArch64 image by pointer voting.

    Returns ``{"base", "score", "runner_up", "method"}`` or ``None`` when no base
    stands out.  Distinct pointer values are used, so a literal repeated in a
    pool cannot outvote real tables.
    """
    strings, funcs, after = _targets(blob)
    pointers = sorted(set(_pointers(blob)))
    # Thumb or data would only produce chance matches; insist on real AArch64 code
    if not pointers or blob.count(struct.pack("<I", 0xD65F03C0)) < 3:
        return None
    by_string = _vote(pointers, strings, False)
    by_func = _vote(pointers, funcs, True)
    # small early-boot code has no prologues and reaches its strings PC-relatively,
    # but its jump tables still hold absolute block addresses
    by_block = _vote(pointers, after, True)
    # block starts are far more numerous than strings or prologues, so chance
    # agreement is likelier there and the bar is higher
    stages = (
        (by_string + by_func, "pointers to strings and function entries", 4, 2),
        (by_string, "pointers to strings", 4, 2),
        (by_block + by_string, "jump-table targets after unconditional branches", 12, 3),
    )
    for votes, method, floor, ratio in stages:
        hit = _decisive(votes, floor, ratio)
        if hit:
            return {"base": hit[0], "score": hit[1], "runner_up": hit[2], "method": method}
    return None


_BUILD_RE = re.compile(rb"Built : |v\d+\.\d+\((?:release|debug)\)")


def _build_string_base(blob: bytes) -> Optional[int]:
    """Trusted Firmware images keep absolute pointers to their build strings.

    Each build string that some stored pointer could reference gives a set of
    candidate bases; the base is accepted when at least two strings agree on
    exactly one.
    """
    pointers = set(_pointers(blob))
    sets = []
    for m in _BUILD_RE.finditer(blob):
        s = m.start()
        cand = {p - s for p in pointers if p >= s and (p - s) & (PAGE - 1) == 0}
        if cand:
            sets.append(cand)
    if len(sets) < 2:
        return None
    common = set.intersection(*sets)
    return common.pop() if len(common) == 1 else None


def _entry_literal_base(blob: bytes, entry_off: int) -> Optional[int]:
    """An image that publishes its own entry address loads it with ``LDR Xn, =entry``.

    Accept the base only if exactly one such literal ends in the entry offset.
    """
    found = set()
    n = len(blob) & ~3
    for off in range(0, n, 4):
        w = struct.unpack_from("<I", blob, off)[0]
        if (w & 0xFF000000) != 0x58000000:  # LDR Xt, <literal>
            continue
        imm = (w >> 5) & 0x7FFFF
        if imm & 0x40000:
            imm -= 0x80000
        t = off + imm * 4
        if 0 <= t <= len(blob) - 8:
            v = struct.unpack_from("<Q", blob, t)[0]
            if 0x100000 <= v < 1 << 32 and v & (PAGE - 1) == entry_off:
                found.add(v)
    return found.pop() - entry_off if len(found) == 1 else None


def _acpm_vectors(blob: bytes) -> Optional[Tuple[int, int]]:
    """Locate a Cortex-M vector table; return (file offset of the table, reset vector)."""
    start = next((i for i, b in enumerate(blob) if b), None)
    if start is None:
        return None
    start &= ~3
    if start + 16 > len(blob):
        return None
    sp, reset, nmi, hard = struct.unpack_from("<4I", blob, start)
    size = len(blob) - start
    if sp == 0 or sp & 3 or sp > 0x100000 or not reset & 1 or reset >= size:
        return None
    for vec in (nmi, hard):
        if vec and (not vec & 1 or vec >= size):
            return None
    return start, reset


def locate(kind: str, blob: bytes, load: Optional[dict] = None) -> Optional[dict]:
    """Work out how ``blob`` is mapped at run time.

    ``kind`` is the extractor's image name (``bootloader``, ``epbl``, ``bl1``,
    ``bl2``, ``el3_mon``, ``acpm_fw``, ``harx``, ``dtp``, ...); ``load`` is the
    EL3 monitor's parsed load descriptor when there is one.  Returns a dict with
    ``bits``, ``base``, ``entry``, ``skip`` (leading file bytes that are not
    mapped) and ``method``, or ``None`` if the address cannot be established.
    """
    if kind == "acpm_fw":
        found = _acpm_vectors(blob)
        if not found:
            return None
        skip, reset = found
        return {"bits": 32, "base": 0, "entry": reset, "skip": skip,
                "method": "Cortex-M vector table (stack pointer, reset vector)"}

    if load and load.get("ida_base"):
        base = int(load["ida_base"], 16)
        # the image starts with a 0x20-byte header; code begins right after it
        return {"bits": 64, "base": base, "entry": base + 0x20, "skip": 0,
                "method": "EL3 monitor load descriptor"}

    if blob.startswith(b"PLUG-IN-SIP\0") and len(blob) >= 0x18:
        base = struct.unpack_from("<Q", blob, 0x10)[0]
        return {"bits": 64, "base": base, "entry": base + 0x0C, "skip": 0,
                "method": "plug-in header segment table"}

    if len(blob) < 0x40:
        return None
    entry_off = 0
    if kind in ("epbl", "bl1") or classify.is_epbl_header(blob[:0x20])             or classify.is_bl1_header(blob[:0x20]):
        # 16-byte header (size, checksum, optional "head" tag), then the entry branch
        entry_off = 0x10
    elif blob.startswith(b"GREENTEA") and len(blob) >= 0x4C:
        # uH: the hypervisor code follows a header whose size is stored at +0x48
        hdr = struct.unpack_from("<I", blob, 0x48)[0]
        if 0 < hdr < len(blob):
            entry_off = hdr
    # images without stored pointers (encrypted containers, tables) fall through
    found = vote_base(blob)
    if found:
        base = found["base"]
        method = "%s (%d votes, runner-up %d)" % (found["method"], found["score"],
                                                   found["runner_up"])
    else:
        base = _build_string_base(blob)
        method = "pointers to the firmware build strings"
        if base is None and entry_off:
            base = _entry_literal_base(blob, entry_off)
            method = "literal holding the image's own entry address"
        if base is None:
            return None
    return {"bits": 64, "base": base, "entry": base + entry_off, "skip": 0, "method": method}


def wrap(kind: str, blob: bytes, load: Optional[dict] = None) -> Optional[Tuple[bytes, dict]]:
    """Return ``(elf_bytes, info)`` for ``blob`` or ``None`` if it has no known base."""
    info = locate(kind, blob, load)
    if not info:
        return None
    body = blob[info["skip"]:]
    return make_elf(body, info["base"], info["entry"], info["bits"]), info
