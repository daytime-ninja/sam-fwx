"""Content-based identification of Exynos boot images.

Names are chosen from what is *in* each region (magics and log strings that the
code itself prints), never from fixed offsets, so the same rules work across
Exynos SoCs, firmware versions and partitions (sboot.bin sub-images as well as
the stand-alone BL-tar partitions such as harx.bin, ldfw.img, tzsw.img, ...).
"""
from __future__ import annotations

import re
import struct
from typing import List, Optional, Tuple

BLOCK = 0x1000
FDT_MAGIC = b"\xd0\x0d\xfe\xed"
SMAP_MAGIC = 0xDB9C5A1D  # DFD Scan2DRAM table


def _has(body: bytes, *needles: bytes) -> bool:
    return any(n in body for n in needles)


def is_epbl_header(b: bytes) -> bool:
    """EPBL image header: u32 0x98, an 8-byte build tag, then a branch to the entry.

    The tag's second half is always ``daeh`` ("head" reversed) on every sample seen
    (Exynos 9820 through 1380), which makes it a usable magic.
    """
    return len(b) >= 0x20 and b[:4] == b"\x98\x00\x00\x00" and b[8:12] == b"daeh"


def is_bl1_header(b: bytes) -> bool:
    """BL1-class header: small u32 at +0, 4-byte tag at +4, zeros to +0x10, then an
    AArch64 ``B`` instruction at +0x10 (seen on Exynos 9820 sboot and Exynos 2200 fld)."""
    if len(b) < 0x14:
        return False
    w0 = struct.unpack_from("<I", b, 0)[0]
    return 0 < w0 <= 0x100 and b[4:8] != b"\0\0\0\0" and b[8:16] == b"\0" * 8 \
        and (b[0x13] & 0xFC) == 0x14


def find_epbl_in_slot(body: bytes) -> int:
    """Offset of an EPBL header on a 4 KiB boundary inside a first-stage slot, or -1.

    Pre-2020 layouts (e.g. Exynos 9820) pack BL1 and EPBL into one signed slot.
    """
    for off in range(0, len(body) - 0x20, BLOCK):
        if is_epbl_header(body[off:off + 0x20]):
            return off
    return -1


# The first rule that matches wins, so order matters: EPBL carries the
# "[BL2] USB Loading Done" strings too, hence it is tested before BL2.
def classify(data: bytes, start: int, end: int, index: int) -> Tuple[str, str]:
    body = data[start:end]
    head = body[:0x40]
    w0 = struct.unpack_from("<I", body, 0)[0] if len(body) >= 4 else 0

    # --- magic-based (exact) ---
    if body[:4] == FDT_MAGIC:
        return "dpm", "Debug/Dump Policy Manager device-tree overlay (FDT magic)"
    if w0 == SMAP_MAGIC:
        return "smap", "DFD Scan2DRAM SMAP table (magic DB9C5A1D)"
    if len(body) >= 0x14 and struct.unpack_from("<III", body, 4) == (1, 1, 1) and 0 < w0 <= 0x100:
        # same record layout without the magic word (Exynos 2200)
        return "smap", "DFD Scan2DRAM SMAP table (record layout, no magic)"
    if body[:4] == b"AVB0":
        return "vbmeta", "Android Verified Boot vbmeta"
    if head[:5] == b"SLSI@":
        return "keystorage", "Keystorage (SLSI@ container of device keys/certs)"
    if head[:8] == b"GREENTEA":
        return "uh", "uH hypervisor / RKP (GREENTEA magic)"
    if head.startswith(b"PLUG-IN-"):
        return "harx_plugin", "H-Arx plug-in (%s)" % head[:12].split(b"\0")[0].decode("latin-1")
    if b"Exynos_H-Arx" in body[:0x100]:
        return "harx", "H-Arx EL2 hypervisor (Exynos_H-Arx magic)"
    if body[0x10:0x14] == b"BiEn":
        nm = body[0x18:0x20].split(b"\0")[0].decode("latin-1") or "bien"
        return nm, "BiEn-encrypted image '%s' (0x1000 plaintext header, then ciphertext)" % nm
    if is_epbl_header(body):
        return "epbl", "EPBL - Exynos Primary Bootloader (iROM-loaded, self-decrypting, EL3 runtime)"
    if b"CryptoManagerV" in body[:0x100]:
        return "ldfw", "LDFW container (CryptoManager; embeds drm_fw, hdcp_fw, srpmb_fw, ...)"

    # --- header-based: EL3 monitor (size, descriptor offset, tag) + "Built :" ---
    if len(body) >= 0x20 and b"Built : " in body[:0x4000]:
        size, desc = struct.unpack_from("<II", body, 0)
        if 0x100 <= size <= len(body) and 0x20 <= desc < size:
            return "el3_mon", "EL3 Monitor (Trusted Firmware-A based; body typically encrypted)"

    # --- structural: first slot holding BL1 followed by an EPBL header (Exynos 9820/990) ---
    if index == 0 and find_epbl_in_slot(body) > 0:
        return "bl1_epbl", "BL1 first loader + EPBL (older layout; EPBL body encrypted)"

    # --- string-based ---
    if _has(body, b"Ready to rx EPBL", b"hostbl1", b"USB Booting v"):
        return "fld", "FLD - first loader (BL1-class; receives EPBL over USB in download mode)"
    if index == 0 and _has(body, b"Loading EPBL", b"EPBL RX"):
        return "bl1_epbl", "BL1 first loader + EPBL (older layout; EPBL body encrypted)"
    if is_bl1_header(body):
        return "bl1", "BL1-class first loader (small header: size word, 4-byte tag, branch at +0x10)"
    if _has(body, b"EPBL Self", b"EPBL: ") or (index == 0 and b"USB Loading Done" in body):
        return "epbl", "EPBL - Exynos Primary Bootloader (iROM-loaded, self-decrypting, EL3 runtime)"
    if _has(body, b"S-BOOT #", b"Odin protocol", b"ODIN MODE", b"Download Mode"):
        return "bootloader", "S-Boot bootloader (BL33: download/Odin mode, AVB, kernel loading)"
    if re.search(rb"v\d\.\d+\(release\):", body[:0x4000]) and b"Built : " in body[:0x4000]:
        return "el3_mon", "EL3 Monitor (Trusted Firmware-A based; body typically encrypted)"
    if _has(body, b"BL2 version", b"[BL2]", b"starting lpddr", b"DRAM INFO", b"dramini", b"DMC init"):
        return "bl2", "BL2 (DRAM init/DMC training; may embed ECT + ACPM firmware)"
    if _has(body, b"TEEGRIS", b"SecureOS"):
        return "teegris", "TEEGRIS / TZSW secure OS (TrustZone)"
    if b"LDFW" in body:
        return "ldfw", "LDFW - Loadable Firmware (secure-world drivers)"
    # Cortex-M firmware for the APM block: both carry the sramgo/dramgo loader strings,
    # the debug-core build also has "bootdbgc". Tested after BL2, which embeds/mentions both.
    if b"bootdbgc" in body:
        return "dbgcore", "DBGCORE firmware (Cortex-M debug core, Thumb code)"
    if _has(body, b"sramgo", b"dramgo"):
        return "acpm", "ACPM firmware (Cortex-M power-management controller)"
    if index == 0 and b"EL3_MON" in body:
        return "epbl", "first image (assumed EPBL)"
    return "", ""


def fallback_name(index: int, stem: Optional[str], single: bool) -> Tuple[str, str]:
    """Name for an image no rule matched: the input file's stem when the file holds a
    single image, ``<stem>_<index>`` for a stand-alone partition holding several, and a
    positional name inside sboot.bin."""
    if single and stem:
        return stem, "unclassified image (named after the input file)"
    if stem and stem != "sboot":
        return "%s_%d" % (stem, index), "unclassified image %d of %s" % (index, stem)
    return "image%d" % index, "unclassified image"


def carve_bl2_subimages(body: bytes, base: int) -> List[Tuple[str, int, bytes, str]]:
    """Pull the ECT table and ACPM firmware out of a BL2 body.

    Returns ``(name, absolute_offset, data, description)`` tuples.
    """
    out: List[Tuple[str, int, bytes, str]] = []

    # ECT: "PARA" magic followed by a 4-char version tag, on a 256-byte boundary (4 KiB on
    # Exynos 1380, 1 KiB on Exynos 9820); total size is the u32 at +8.
    m = body.find(b"PARA")
    while m != -1 and (m % 0x100 or not body[m + 4:m + 8].isalnum()):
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
