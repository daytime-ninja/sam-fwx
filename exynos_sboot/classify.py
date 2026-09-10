"""Content-based identification of Exynos boot stages.

Names are chosen from what is *in* each region (magics and log strings that the
code itself prints), never from fixed offsets, so the same rules work across
Exynos SoCs and firmware versions.
"""
from __future__ import annotations

import re
import struct
from typing import List, Tuple

BLOCK = 0x1000
FDT_MAGIC = b"\xd0\x0d\xfe\xed"
SMAP_MAGIC = 0xDB9C5A1D  # DFD Scan2DRAM table


def _has(body: bytes, *needles: bytes) -> bool:
    return any(n in body for n in needles)


# The first rule that matches wins, so order matters: EPBL carries the
# "[BL2] USB Loading Done" strings too, hence it is tested before BL2.
def classify(data: bytes, start: int, end: int, index: int) -> Tuple[str, str]:
    body = data[start:end]
    w0 = struct.unpack_from("<I", body, 0)[0] if len(body) >= 4 else 0

    if body[:4] == FDT_MAGIC:
        return "dpm", "Debug/Dump Policy Manager device-tree overlay (FDT magic)"
    if w0 == SMAP_MAGIC:
        return "smap", "DFD Scan2DRAM SMAP table (magic DB9C5A1D)"
    if b"EPBL Self" in body or (index == 0 and b"EPBL" in body):
        return "epbl", "EPBL - Exynos Primary Bootloader (iROM-loaded, self-decrypting, EL3 runtime)"
    if _has(body, b"S-BOOT #", b"Odin protocol", b"ODIN MODE", b"Download Mode"):
        return "bootloader", "S-Boot bootloader (BL33: download/Odin mode, AVB, kernel loading)"
    if b"LDFW" in body and not _has(body, b"TEEGRIS", b"S-BOOT #"):
        return "ldfw", "LDFW - Loadable Firmware (secure-world drivers)"
    if _has(body, b"TEEGRIS", b"TZSW", b"SecureOS"):
        return "teegris", "TEEGRIS / TZSW secure OS (TrustZone)"
    if re.search(rb"v\d\.\d+\(release\):", body[:0x4000]) and b"Built : " in body[:0x4000]:
        return "el3_mon", "EL3 Monitor (Trusted Firmware-A based; body typically encrypted)"
    if _has(body, b"BL2 version", b"[BL2]", b"starting lpddr"):
        return "bl2", "BL2 (DRAM init/DMC training; may embed ECT + ACPM firmware)"
    if _has(body, b"ACPM", b"sramgo"):
        return "acpm", "ACPM firmware (Cortex-M power-management controller)"
    if index == 0:
        return "epbl", "first image (assumed EPBL)"
    return "image%d" % index, "unclassified image"


def carve_bl2_subimages(body: bytes, base: int) -> List[Tuple[str, int, bytes, str]]:
    """Pull the ECT table and ACPM firmware out of a BL2 body.

    Returns ``(name, absolute_offset, data, description)`` tuples.
    """
    out: List[Tuple[str, int, bytes, str]] = []

    # ECT: "PARA" magic on a 4 KiB boundary; total size is the u32 at +8.
    m = body.find(b"PARA")
    while m != -1 and (m % BLOCK):
        m = body.find(b"PARA", m + 1)
    if m != -1:
        size = struct.unpack_from("<I", body, m + 8)[0]
        if 0 < size < len(body) - m:
            tag = body[m:m + 8].decode("latin-1")
            out.append(("bl2_ect.bin", base + m, body[m:m + size],
                        'ECT (Exynos Characteristic Table: DVFS/ASV/thermal) - "%s"' % tag))
            ect_end = (m + size + BLOCK - 1) & ~(BLOCK - 1)
            # ACPM firmware: next non-zero block after ECT, trailing zero padding trimmed.
            a = ect_end
            while a < len(body) and body[a:a + BLOCK].count(0) == BLOCK:
                a += BLOCK
            acpm = body[a:].rstrip(b"\0")
            if acpm and b"sramgo" in acpm:
                out.append(("bl2_acpm_fw.bin", base + a, acpm,
                            "ACPM firmware (Cortex-M, Thumb) embedded in BL2"))
    return out
