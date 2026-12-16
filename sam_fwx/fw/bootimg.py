"""Android boot image (header v0-v4): enough to get at the kernel and ramdisk."""
from __future__ import annotations

import struct

BOOT_MAGIC = b"ANDROID!"


class BootImageError(ValueError):
    pass


def _pages(n: int, page: int) -> int:
    return (n + page - 1) // page * page


def parse(b: bytes) -> dict:
    if b[:8] != BOOT_MAGIC:
        raise BootImageError("no ANDROID! magic")
    version = struct.unpack_from("<I", b, 40)[0]
    if version >= 3:
        ks, rs, _ver_os, hsz = struct.unpack_from("<IIII", b, 8)
        page = 4096
        ko = page
        ro = ko + _pages(ks, page)
    else:
        ks, _ka, rs, _ra, _ss, _sa, _ta, page = struct.unpack_from("<IIIIIIII", b, 8)
        if version > 2 or page not in (2048, 4096, 8192, 16384):
            raise BootImageError("implausible page size %d" % page)
        ko = page
        ro = ko + _pages(ks, page)
    if ko + ks > len(b) or ro + rs > len(b):
        raise BootImageError("kernel/ramdisk extend past the image")
    return {"header_version": version, "page_size": page, "kernel_offset": ko, "kernel_size": ks,
            "ramdisk_offset": ro, "ramdisk_size": rs,
            "kernel": b[ko:ko + ks], "ramdisk": b[ro:ro + rs]}
