"""Split an Exynos ``sboot.bin`` into its signed sub-images.

The layout is discovered, not hard-coded:

1. If present, an AVB footer in the last 64 bytes gives the real payload size
   and points at the embedded vbmeta.
2. If the last secure-boot footer is preceded by a Samsung signer block, that
   pair is the partition-level signature; everything before it is sub-images.
3. Each remaining footer terminates one sub-image. An image starts at the first
   non-zero 4 KiB block after the previous footer.
4. Each region is named from its content (see :mod:`exynos_sboot.classify`).
"""
from __future__ import annotations

import collections
import hashlib
import json
import math
import os
import struct
from dataclasses import dataclass, field
from typing import List, Optional

from . import classify
from .footer import (
    FOOTER_SIZE,
    AvbInfo,
    Footer,
    SignerBlock,
    find_footers,
)

BLOCK = 0x1000


def _entropy(b: bytes) -> float:
    if not b:
        return 0.0
    c = collections.Counter(b)
    n = len(b)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def _first_nonzero_block(data: bytes, start: int, end: int) -> int:
    for o in range(start, end, BLOCK):
        chunk = data[o:o + BLOCK]
        if chunk.count(0) != len(chunk):
            return o
    return end


@dataclass
class Image:
    name: str
    start: int
    end: int  # exclusive; includes the footer if the image has one
    description: str
    footer: Optional[Footer] = None
    data_end: int = 0  # exclusive end of the payload (footer stripped)
    encrypted_range: Optional[List[int]] = None
    extras: dict = field(default_factory=dict)

    def payload(self, data: bytes, keep_footer: bool = False) -> bytes:
        return data[self.start:self.end if keep_footer else self.data_end]

    def to_dict(self) -> dict:
        d = {
            "name": self.name,
            "start": self.start,
            "end": self.end,
            "data_end": self.data_end,
            "size": self.data_end - self.start,
            "slot_size": self.end - self.start,
            "description": self.description,
            "footer": self.footer.to_dict() if self.footer else None,
        }
        if self.encrypted_range:
            d["encrypted_range"] = self.encrypted_range
        d.update(self.extras)
        return d


@dataclass
class Layout:
    path: str
    size: int
    images: List[Image] = field(default_factory=list)
    avb: Optional[AvbInfo] = None
    signer: Optional[SignerBlock] = None
    notes: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "input": os.path.abspath(self.path),
            "size": self.size,
            "avb": self.avb.to_dict() if self.avb else None,
            "signer": self.signer.to_dict() if self.signer else None,
            "images": [i.to_dict() for i in self.images],
            "notes": self.notes,
        }


def _mark_encrypted(data: bytes, img: Image) -> None:
    """Flag high-entropy (likely encrypted) sub-ranges of self-decrypting stages."""
    if img.name not in ("epbl", "el3_mon"):
        return
    hi = [o for o in range(img.start, img.data_end, BLOCK)
          if _entropy(data[o:o + BLOCK]) > 7.9]
    if hi:
        img.encrypted_range = [hi[0], hi[-1] + BLOCK]
    if img.name == "epbl":
        # Exact range from EPBL's own self-decrypt block (the routine called first thing from the
        # cold-boot entry, at +0x158 in the plaintext head). Layout of the block:
        #   marker-0x7c  34-byte SSS key blob ("SS" ... "SEKS")
        #   marker-0x20  32-byte expected digest of the decrypted body
        #   marker       "EBHEEBRS" + 4-byte state tag, one of FAIL / EL3F / STAR / SUCC (table at +0x760)
        #   marker+0x1c  start of the AES-encrypted body, decrypted in place by the SSS engine
        m = data.find(b"EBHEEBRS", img.start, img.data_end)
        if m != -1:
            enc_start = m + 0x1c
            # the body is followed by zero padding; later plaintext tables (e.g. the block at +0xf000)
            # are not part of the ciphertext, so stop at the first 32-byte zero run
            z = data.find(b"\0" * 32, enc_start, img.data_end)
            enc_end = z if z != -1 else img.data_end
            img.encrypted_range = [enc_start, enc_end]
            img.extras["self_decrypt"] = {
                "key_blob": m - 0x7c,
                "expected_digest": m - 0x20,
                "marker": m,
                "state_tag": data[m + 8:m + 12].hex(),
            }


def analyze(path: str) -> Layout:
    """Parse ``path`` and return its :class:`Layout` without writing anything."""
    with open(path, "rb") as f:
        data = f.read()

    layout = Layout(path=path, size=len(data))

    layout.avb = AvbInfo.parse(data)
    payload_end = layout.avb.original_image_size if layout.avb else len(data)
    if payload_end <= 0 or payload_end > len(data):
        payload_end = len(data)

    footers = find_footers(data, payload_end)
    if not footers:
        raise ValueError(
            "no Samsung secure-boot footers found - is this really an Exynos sboot image?"
        )

    # Partition-level signer block + footer (packed sboot.bin only).
    last = footers[-1]
    signer = None
    if last + FOOTER_SIZE == payload_end:
        signer = SignerBlock.parse(data, last - 0x120)
    if signer:
        signer.footer = Footer.parse(data, last)
        layout.signer = signer
        image_footers = footers[:-1]
        last_end = last - 0x120
    else:
        image_footers = footers
        last_end = payload_end

    # One region per footer; start = first non-zero block after the previous footer.
    prev = 0
    regions = []  # (start, end, footer_offset_or_None)
    for fo in image_footers:
        start = _first_nonzero_block(data, prev, fo)
        regions.append((start, fo + FOOTER_SIZE, fo))
        prev = fo + FOOTER_SIZE
    # A trailing slot with no footer of its own (covered by the partition signature).
    if prev < last_end:
        start = _first_nonzero_block(data, prev, last_end)
        if start < last_end:
            regions.append((start, last_end, None))

    for index, (start, end, fo) in enumerate(regions):
        name, desc = classify.classify(data, start, end, index)
        data_end = fo if fo is not None else end
        img = Image(name=name, start=start, end=end, description=desc, data_end=data_end)
        if fo is not None:
            img.footer = Footer.parse(data, fo)
        else:
            img.extras["note"] = "no own footer - covered by the partition-level signature"
        _mark_encrypted(data, img)
        if name == "el3_mon" and data_end - start >= 12:
            w = struct.unpack_from("<III", data, start)
            img.extras["header"] = {"plain_size": w[0], "field1": w[1], "tag": "0x%x" % w[2]}
        if name == "dpm" and data_end - start >= 8:
            # trim the payload to the FDT's own totalsize (big-endian u32 at +4)
            fdt_size = struct.unpack_from(">I", data, start + 4)[0]
            if 0 < fdt_size <= data_end - start:
                img.data_end = start + fdt_size
                img.extras["fdt_size"] = fdt_size
        layout.images.append(img)

    return layout


def extract(path: str, outdir: str, keep_footer: bool = False,
            sub_images: bool = True, demangle_sig: bool = False) -> Layout:
    """Analyze ``path`` and write every image (and optional extras) to ``outdir``."""
    from .footer import demangle_signature

    layout = analyze(path)
    with open(path, "rb") as f:
        data = f.read()
    os.makedirs(outdir, exist_ok=True)

    manifest = layout.to_dict()
    manifest["files"] = files = []

    def _write(name: str, blob: bytes, off: int, desc: str) -> None:
        with open(os.path.join(outdir, name), "wb") as fh:
            fh.write(blob)
        files.append({
            "file": name, "offset": off, "size": len(blob),
            "sha256": hashlib.sha256(blob).hexdigest(), "desc": desc,
        })

    if layout.avb:
        a = layout.avb
        _write("vbmeta_sboot.bin", data[a.vbmeta_offset:a.vbmeta_offset + a.vbmeta_size],
               a.vbmeta_offset, "embedded AVB vbmeta for the sboot partition")
    if layout.signer:
        s = layout.signer
        _write("sboot_signature.bin", data[s.offset:layout.avb.original_image_size if layout.avb else layout.size],
               s.offset, "Samsung signer block + partition-level secure-boot footer")

    for img in layout.images:
        _write(img.name + ".bin", img.payload(data, keep_footer), img.start, img.description)
        if img.footer is not None:
            with open(os.path.join(outdir, img.name + ".sig"), "wb") as fh:
                fh.write(data[img.footer.offset:img.footer.offset + FOOTER_SIZE])
            if demangle_sig:
                _write(img.name + ".sig.raw", demangle_signature(data, img.footer.offset),
                       img.footer.offset + 0x68, "de-mangled raw signature bytes")
        if sub_images and img.name == "bl2":
            for sname, soff, sblob, sdesc in classify.carve_bl2_subimages(
                    data[img.start:img.data_end], img.start):
                _write(sname, sblob, soff, sdesc)

    with open(os.path.join(outdir, "layout.json"), "w") as f:
        json.dump(manifest, f, indent=2)
    layout._manifest = manifest  # type: ignore[attr-defined]
    return layout
