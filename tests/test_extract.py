"""Tests run against a synthetic sboot image so no proprietary firmware is needed.

The synthetic image reproduces the real structure: three 4 KiB-aligned stages
each terminated by a Samsung secure-boot footer, a zero gap, a trailing slot with
no footer, a signer block + partition footer, then an AVB vbmeta and AVB footer.
"""
import os
import struct
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from exynos_sboot import analyze, extract, find_footers, demangle_signature  # noqa: E402
from exynos_sboot.footer import FOOTER_SIZE  # noqa: E402

BLK = 0x1000


def footer(key_flag: int, tag: bytes) -> bytes:
    f = bytearray(FOOTER_SIZE)
    struct.pack_into("<III", f, 0, 0x0A, 0x04, key_flag)
    f[12:16] = tag
    f[0x24:0x54] = bytes(range(48))
    # a signature with a couple of "mangled" high bytes
    f[0x68:0x6C] = b"\xc2\x80\xc3\xbf"
    return bytes(f)


def pad(b: bytes, size: int) -> bytes:
    assert len(b) <= size
    return b + b"\0" * (size - len(b))


def build_image() -> bytes:
    out = bytearray()

    # stage 0: EPBL-like (has the EPBL marker), 2 blocks + footer
    epbl = pad(b"\x00\x00\x00\x14EPBL Self Decryption success\0[BL2] USB Loading Done\0", 2 * BLK - FOOTER_SIZE)
    out += epbl + footer(0, b"\x0c\x78\x9d\x9d")

    # stage 1: BL2-like with an embedded ECT and ACPM blob
    bl2 = bytearray(pad(b"\x01\x00\x00\x14BL2 version: x\0", BLK))
    ect = b"PARA0012" + struct.pack("<I", 0x40) + b"\0" * (0x40 - 12)
    bl2 += pad(ect, BLK)
    bl2 += pad(b"sramgo\0dramgo\0", BLK - FOOTER_SIZE)
    out += bytes(bl2) + footer(1, b"\xe8\x26\xf8\x9e")

    # zero gap that belongs to nobody
    out += b"\0" * (3 * BLK)

    # stage 2: FDT overlay (dpm)
    fdt = b"\xd0\x0d\xfe\xed" + struct.pack(">I", 0x30) + b"\0" * 0x28
    out += pad(fdt, BLK - FOOTER_SIZE) + footer(0, b"\x0c\x78\x9d\x9d")

    # stage 3: bootloader-like
    bl = pad(b"\x44\x0a\x00\x94S-BOOT # \0Odin protocol version error!\0", 4 * BLK - FOOTER_SIZE)
    out += bl + footer(1, b"\xe8\x26\xf8\x9e")

    # trailing slot: SMAP magic, no own footer
    out += pad(struct.pack("<I", 0xDB9C5A1D) + b"\0" * 28 + b"\x01\x00\x00\x00", 2 * BLK)

    # signer block + partition-level footer
    signer = bytearray(0x120)
    signer[0:0x20] = pad(b"EVT00\nSM-TEST", 0x20)
    signer[0x20:0x30] = pad(b"SignerVer03", 0x10)
    signer[0x30:0x40] = pad(b"123456789R", 0x10)
    signer[0x40:0x60] = pad(b"TESTXXU1AAA1", 0x20)
    signer[0x60:0x70] = pad(b"20260101000000", 0x10)
    signer[0x70:0x90] = pad(b"SM-TEST_PROJ", 0x20)
    signer[0x90:0xA0] = pad(b"SRPKEY", 0x10)
    signer[0xBC:0xD0] = pad(b"sboot.bin", 0x14)
    out += bytes(signer) + footer(1, b"\xe8\x26\xf8\x9e")
    payload_size = len(out)

    # pad to 4 KiB, then vbmeta, then pad, then AVB footer
    out += b"\0" * ((-len(out)) % BLK)
    vb_off = len(out)
    vb = bytearray(0x100)
    vb[0:4] = b"AVB0"
    vb[128:128 + 13] = b"avbtool 1.2.0"
    out += bytes(vb)
    out += b"\0" * (0x800 - len(out) % 0x800)
    total = len(out) + 0x1000
    out += b"\0" * (0x1000 - 64)
    avbf = bytearray(64)
    avbf[0:4] = b"AVBf"
    struct.pack_into(">IIQQQ", avbf, 4, 1, 0, payload_size, vb_off, len(vb))
    out += bytes(avbf)
    assert len(out) == total
    return bytes(out)


@pytest.fixture
def image_path(tmp_path):
    p = tmp_path / "sboot.bin"
    p.write_bytes(build_image())
    return str(p)


def test_find_footers_counts(image_path):
    data = open(image_path, "rb").read()
    assert len(find_footers(data)) == 5  # 4 stages + partition-level


def test_analyze_layout(image_path):
    layout = analyze(image_path)
    names = [i.name for i in layout.images]
    assert names == ["epbl", "bl2", "dpm", "bootloader", "smap"]
    assert layout.signer is not None and layout.signer.evt_model == "EVT00 SM-TEST"
    assert layout.avb is not None and layout.avb.vbmeta_release == "avbtool 1.2.0"
    # gap after BL2 is skipped: dpm starts on the first non-zero block
    bl2, dpm = layout.images[1], layout.images[2]
    assert dpm.start == bl2.end + 3 * BLK
    # smap has no footer and runs up to the signer block
    smap = layout.images[-1]
    assert smap.footer is None and smap.end == layout.signer.offset
    # footer fields
    assert layout.images[0].footer.key_tag == "0c789d9d"
    assert layout.images[1].footer.key_flag == 1


def test_extract_writes_expected_files(image_path, tmp_path):
    out = tmp_path / "out"
    extract(image_path, str(out), demangle_sig=True)
    files = {p.name for p in out.iterdir()}
    for n in ("epbl.bin", "bl2.bin", "dpm.bin", "bootloader.bin", "smap.bin",
              "epbl.sig", "bl2.sig", "bl2_ect.bin", "bl2_acpm_fw.bin",
              "sboot_signature.bin", "vbmeta_sboot.bin", "layout.json", "epbl.sig.raw"):
        assert n in files, n
    # footer is stripped by default
    data = open(image_path, "rb").read()
    epbl = (out / "epbl.bin").read_bytes()
    assert len(epbl) == 2 * BLK - FOOTER_SIZE
    assert epbl == data[:len(epbl)]
    # ECT carved with header size
    assert (out / "bl2_ect.bin").read_bytes()[:8] == b"PARA0012"
    assert len((out / "bl2_ect.bin").read_bytes()) == 0x40


def test_keep_footer(image_path, tmp_path):
    out = tmp_path / "out"
    extract(image_path, str(out), keep_footer=True)
    assert len((out / "epbl.bin").read_bytes()) == 2 * BLK


def test_demangle_signature(image_path):
    data = open(image_path, "rb").read()
    fo = find_footers(data)[0]
    raw = demangle_signature(data, fo)
    assert raw[:2] == b"\x80\xff"


def test_rejects_non_sboot(tmp_path):
    p = tmp_path / "junk.bin"
    p.write_bytes(os.urandom(0x4000))
    with pytest.raises(ValueError):
        analyze(str(p))
