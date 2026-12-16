"""Split an Exynos ``sboot.bin`` into its signed sub-images.

The layout is discovered, not hard-coded:

1. If present, an AVB footer in the last 64 bytes gives the real payload size
   and points at the embedded vbmeta.
2. If the last secure-boot footer is preceded by a Samsung signer block, that
   pair is the partition-level signature; everything before it is sub-images.
3. Each remaining footer terminates one sub-image. An image starts at the first
   non-zero 4 KiB block after the previous footer.
4. Each region is named from its content (see :mod:`sam_fwx.sboot.classify`).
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

from . import classify, elfwrap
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
    data_end: int = 0  # exclusive end of the signed payload (footer stripped)
    content_end: int = 0  # exclusive end of the last non-zero byte (zero padding stripped)
    encrypted_range: Optional[List[int]] = None
    extras: dict = field(default_factory=dict)

    def payload(self, data: bytes, keep_footer: bool = False, trim: bool = True) -> bytes:
        if keep_footer:
            return data[self.start:self.end]
        return data[self.start:self.content_end if trim else self.data_end]

    def to_dict(self) -> dict:
        d = {
            "name": self.name,
            "start": self.start,
            "end": self.end,
            "data_end": self.data_end,
            "content_end": self.content_end,
            "size": self.data_end - self.start,
            "content_size": self.content_end - self.start,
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


def _cstr(data: bytes, off: int, limit: int = 0x100) -> str:
    end = data.find(b"\0", off, off + limit)
    if end == -1:
        end = off + limit
    return data[off:end].decode("ascii", "replace")


def _parse_el3_mon(data: bytes, img: Image) -> None:
    """Parse the EL3 monitor's own header and its load descriptor.

    Layout of the image (Exynos 1380 reference, TF-A based):
      +0x00  u32  size of the loaded image (header + plaintext head + ciphertext)
      +0x04  u32  offset of the load descriptor inside the image
      +0x08  u32  unknown tag (0x7600000 on the reference device)
      +0x20       plaintext TF-A ``bl31_entrypoint`` and a few helpers, build string at +0x210
      descriptor:
        +0x00  u32   version (0x10000)
        +0x04  u32   link/load base            (0xbff80000)
        +0x08  u32   entry                     (== base)
        +0x0c  u32   start of the encrypted body (base + 0x580)
        +0x10  u32   end of the image           (base + size)
        +0x14  32 B  expected digest of the decrypted body
        +0x34  u32   address of the build string
    Everything from the encrypted-body start up to the image end is AES ciphertext
    decrypted in place by EPBL before the entry point is taken. Anything stored in
    the flash slot *after* the image size (a small pointer/string table on the
    reference device) is plaintext and is not part of the loaded image: the entry
    code zeroes that address range as .bss.
    """
    size = img.data_end - img.start
    if size < 0x40:
        return
    image_size, desc_off, tag = struct.unpack_from("<III", data, img.start)
    img.extras["header"] = {"image_size": image_size, "descriptor_offset": desc_off,
                            "tag": "0x%x" % tag}
    if not (0x20 <= desc_off <= image_size - 0x38 <= size - 0x38):
        return
    d = img.start + desc_off
    version, base, entry, enc_start, end = struct.unpack_from("<5I", data, d)
    digest = data[d + 0x14:d + 0x34]
    build_ptr = struct.unpack_from("<I", data, d + 0x34)[0]

    # Older descriptors (Exynos 9820) store the base with a different high nibble than the
    # entry/end (0x0ff80000 vs 0xbff80000), so compare offsets on the low 28 bits only.
    def rel(addr: int) -> int:
        return (addr - base) & 0x0FFFFFFF

    enc_rel, end_rel = rel(enc_start), rel(end)
    if not (0x20 <= enc_rel < end_rel <= size):
        return
    if end_rel != image_size:
        img.extras.setdefault("notes", []).append(
            "descriptor end (0x%x) differs from header image_size (0x%x); using descriptor"
            % (end_rel, image_size))
        image_size = end_rel
    img.encrypted_range = [img.start + enc_rel, img.start + end_rel]
    load = {
        "version": "0x%x" % version,
        "base": "0x%x" % base,
        # the address to load the image at in a disassembler (entry-derived, so it is
        # right even when the descriptor's base field carries a different high nibble)
        "ida_base": "0x%x" % (entry - rel(entry)),
        "entry": "0x%x" % entry,
        "encrypted_start": "0x%x" % enc_start,
        "encrypted_end": "0x%x" % end,
        "digest": digest.hex(),
    }
    if rel(build_ptr) < enc_rel:
        load["build_string_addr"] = "0x%x" % build_ptr
        b = img.start + rel(build_ptr)
        first = _cstr(data, b)
        second = _cstr(data, b + len(first) + 1)
        img.extras["build"] = [s for s in (first, second) if s]
    img.extras["load"] = load
    # plaintext data stored after the loaded image inside the same slot
    tail = data[img.start + image_size:img.data_end]
    tail_end = len(tail.rstrip(b"\0"))
    if tail_end:
        img.extras["trailer"] = {
            "offset": img.start + image_size,
            "end": img.start + image_size + tail_end,
            "desc": "plaintext table after the loaded image (not covered by the encryption)",
        }


def _parse_bien(data: bytes, img: Image) -> None:
    """Parse the ``BiEn`` encryption wrapper used for TEEGRIS (tzsw.img) since Exynos 990.

    Layout (all little-endian, header page is plaintext, ciphertext follows at +0x1000)::

      +0x10  "BiEn"           magic
      +0x14  u32 0x20190919   format tag (a date: 2019-09-19)
      +0x18  char[8]          image name ("teegris")
      +0x20  u32 1            version
      +0x24  u32              SoC id (8835 = S5E8835 / Exynos 1380, 9830 = Exynos 990, 9925 = Exynos 2200)
      +0x28  u32 0x1000       header size = ciphertext offset
      +0x2c  u32              total image size
      +0x30  u32              ciphertext size (= total - 0x1000)
      +0x34  u32              plaintext size (= ciphertext size - pad)
      +0x38  u32              pad (4 or 8)
      +0x40  80 bytes         key/IV/digest material (opaque)
      +0x90  char[26]         build timestamp "YYYY-MM-DD HH:MM:SS.ffffff"
    """
    s = img.start
    if data[s + 0x10:s + 0x14] != b"BiEn" or img.data_end - s < 0x100:
        return
    fmt, = struct.unpack_from("<I", data, s + 0x14)
    name = data[s + 0x18:s + 0x20].split(b"\0")[0].decode("latin-1")
    ver, soc_id, hdr, total, enc, plain, pad = struct.unpack_from("<7I", data, s + 0x20)
    if not (hdr and hdr <= total <= img.data_end - s and enc == total - hdr):
        return
    ts = data[s + 0x90:s + 0xAA].split(b"\0")[0].decode("latin-1")
    img.extras["bien"] = {
        "format_tag": "0x%x" % fmt, "name": name, "version": ver, "soc_id": soc_id,
        "header_size": hdr, "total_size": total, "ciphertext_size": enc,
        "plaintext_size": plain, "pad": pad, "material": data[s + 0x40:s + 0x90].hex(),
        "build_timestamp": ts,
    }
    img.encrypted_range = [s + hdr, s + total]
    img.content_end = s + total


def _mark_encrypted(data: bytes, img: Image) -> None:
    """Flag high-entropy (likely encrypted) sub-ranges of self-decrypting stages."""
    if img.name not in ("epbl", "el3_mon"):
        return
    if img.encrypted_range is None:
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


def analyze(path: str, data: Optional[bytes] = None) -> Layout:
    """Parse ``path`` and return its :class:`Layout` without writing anything.

    Pass ``data`` when the image is already in memory (for example after
    decompressing an ``.lz4`` member); ``path`` then only supplies the name.
    """
    if data is None:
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
            "no Samsung secure-boot footers found - not a signed Exynos image "
            "(ssp.img-style containers use a different format)"
        )

    # Partition-level signer block + footer: the last footer ends exactly at the
    # payload end and is preceded by a SignerVer info block.
    last = footers[-1]
    signer = None
    if last + FOOTER_SIZE == payload_end:
        signer = SignerBlock.find(data, last)
    if signer:
        signer.footer = Footer.parse(data, last)
        layout.signer = signer
        image_footers = footers[:-1]
        last_end = signer.offset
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

    stem = os.path.splitext(os.path.basename(path))[0]
    for index, (start, end, fo) in enumerate(regions):
        name, desc = classify.classify(data, start, end, index)
        kind = name  # what the content is; the display name may differ for stand-alone files
        if len(regions) == 1 and stem:
            # a stand-alone partition file (harx.bin, ldfw.img, ...): the file name is
            # authoritative, the content rule only supplies the description
            desc = desc or "stand-alone signed partition image"
            name = stem
        elif not name:
            name, desc = classify.fallback_name(index, stem, single=False)
        elif stem and stem != "sboot" and len(regions) > 1 and name != stem:
            # a multi-image stand-alone partition (fld.bin on Exynos 2200): keep the file
            # identity in the name so outputs from different partitions do not collide
            name = "%s_%s" % (stem, name)
        data_end = fo if fo is not None else end
        img = Image(name=name, start=start, end=end, description=desc, data_end=data_end)
        if kind:
            img.extras["kind"] = kind
        if fo is not None:
            img.footer = Footer.parse(data, fo)
        else:
            img.extras["note"] = "no own footer - covered by the partition-level signature"
        if name == "el3_mon":
            _parse_el3_mon(data, img)
        _mark_encrypted(data, img)
        if name == "dpm" and data_end - start >= 8:
            # trim the payload to the FDT's own totalsize (big-endian u32 at +4)
            fdt_size = struct.unpack_from(">I", data, start + 4)[0]
            if 0 < fdt_size <= data_end - start:
                img.data_end = start + fdt_size
                img.extras["fdt_size"] = fdt_size
        # real content ends at the last non-zero byte; the rest of the slot is padding
        stripped = len(data[start:img.data_end].rstrip(b"\0"))
        img.content_end = start + max(stripped, min(0x40, img.data_end - start))
        _parse_bien(data, img)  # may refine content_end / encrypted_range from its header
        layout.images.append(img)

    return layout


def extract(path: str, outdir: str, keep_footer: bool = False,
            sub_images: bool = True, demangle_sig: bool = False, trim: bool = True,
            elf: bool = False, data: Optional[bytes] = None) -> Layout:
    """Analyze ``path`` and write every image (and optional extras) to ``outdir``.

    ``elf`` also writes ``NAME.elf`` next to every code image whose load address
    can be established from the image itself (see :mod:`sam_fwx.sboot.elfwrap`),
    ready to open in a disassembler.  Tables, device trees and encrypted
    containers have no such address and get no ELF.

    ``trim`` (default) drops the zero padding between the last non-zero byte and the
    footer, so a 2 MiB partition slot holding a 13 KiB plug-in yields a 13 KiB file.
    Pass ``trim=False`` for the exact signed payload.
    """
    from .footer import demangle_signature

    if data is None:
        with open(path, "rb") as f:
            data = f.read()
    layout = analyze(path, data)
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

    def _write_elf(name: str, kind: str, blob: bytes, off: int, load=None):
        if not elf:
            return None
        wrapped = elfwrap.wrap(kind, blob, load)
        if not wrapped:
            return None
        image, info = wrapped
        _write(name + ".elf", image, off + info["skip"],
               "%s wrapped as ELF%d at 0x%x" % (name, info["bits"], info["base"]))
        files[-1].update({
            "load_base": "0x%x" % info["base"], "entry": "0x%x" % info["entry"],
            "base_from": info["method"],
        })
        return files[-1]

    stem = os.path.splitext(os.path.basename(path))[0]
    if layout.avb:
        a = layout.avb
        _write("vbmeta_%s.bin" % stem, data[a.vbmeta_offset:a.vbmeta_offset + a.vbmeta_size],
               a.vbmeta_offset, "embedded AVB vbmeta for the %s partition" % stem)
    if layout.signer:
        s = layout.signer
        _write("%s_signature.bin" % stem,
               data[s.offset:layout.avb.original_image_size if layout.avb else layout.size],
               s.offset, "Samsung signer block + partition-level secure-boot footer")

    for img in layout.images:
        _write(img.name + ".bin", img.payload(data, keep_footer, trim), img.start, img.description)
        if img.footer is not None:
            with open(os.path.join(outdir, img.name + ".sig"), "wb") as fh:
                fh.write(data[img.footer.offset:img.footer.offset + FOOTER_SIZE])
            if demangle_sig:
                _write(img.name + ".sig.raw", demangle_signature(data, img.footer.offset),
                       img.footer.offset + 0x68, "de-mangled raw signature bytes")
        kind = img.extras.get("kind", img.name)
        if kind != "bl1_epbl":  # that slot holds two images with two bases; see below
            _write_elf(img.name, kind, img.payload(data, False, trim), img.start,
                       img.extras.get("load"))
        if sub_images and kind == "bl2":
            for sname, soff, sblob, sdesc in classify.carve_bl2_subimages(
                    data[img.start:img.data_end], img.start):
                _write(sname, sblob, soff, sdesc)
                if sname == "bl2_acpm_fw.bin":
                    _write_elf("bl2_acpm_fw", "acpm_fw", sblob, soff)
        if sub_images and kind == "bl1_epbl":
            body = data[img.start:img.content_end]
            e = classify.find_epbl_in_slot(body)
            if e > 0:
                _write("bl1.bin", body[:e].rstrip(b"\0") or body[:e], img.start,
                       "BL1 first loader (loads/receives EPBL), carved from the first slot")
                _write("epbl.bin", body[e:], img.start + e,
                       "EPBL carved from the first slot (encrypted body after the self-decrypt block)")
                _write_elf("bl1", "bl1", body[:e].rstrip(b"\0") or body[:e], img.start)
                _write_elf("epbl", "epbl", body[e:], img.start + e)

    with open(os.path.join(outdir, "layout.json"), "w") as f:
        json.dump(manifest, f, indent=2)
    layout._manifest = manifest  # type: ignore[attr-defined]
    return layout
