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

from sam_fwx.sboot import analyze, extract, find_footers, demangle_signature  # noqa: E402
from sam_fwx.sboot.footer import FOOTER_SIZE  # noqa: E402

BLK = 0x1000


def footer(key_flag: int, tag: bytes, version: int = 0x0A) -> bytes:
    f = bytearray(FOOTER_SIZE)
    struct.pack_into("<III", f, 0, version, 0x04, key_flag)
    f[12:16] = tag
    f[0x24:0x54] = bytes(range(1, 49))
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

    # stage 4: EL3-monitor-like: header + load descriptor + build string, encrypted body
    # from +0x580 up to the image size, then a plaintext trailer table in the same slot
    el3_size = 3 * BLK
    el3 = bytearray(el3_size)
    struct.pack_into("<III", el3, 0, el3_size, 0x37C, 0x7600000)
    el3[0x20:0x24] = b"\xf4\x03\x00\xaa"  # mov x20, x0
    build = b"Built : 00:00:00, Jan  1 2026\0v2.6(release):t\0"
    el3[0x210:0x210 + len(build)] = build
    struct.pack_into("<5I", el3, 0x37C, 0x10000, 0xBFF80000, 0xBFF80000,
                     0xBFF80580, 0xBFF80000 + el3_size)
    el3[0x37C + 0x14:0x37C + 0x34] = bytes(range(32))
    struct.pack_into("<I", el3, 0x37C + 0x34, 0xBFF80210)
    el3[0x580:el3_size] = os.urandom(el3_size - 0x580)
    trailer = struct.pack("<QQ", 1, 0xBFF8D698)
    out += pad(bytes(el3) + trailer, 4 * BLK - FOOTER_SIZE) + footer(0, b"\x0c\x78\x9d\x9d")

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
    assert len(find_footers(data)) == 6  # 5 stages + partition-level


def test_analyze_layout(image_path):
    layout = analyze(image_path)
    names = [i.name for i in layout.images]
    assert names == ["epbl", "bl2", "dpm", "bootloader", "el3_mon", "smap"]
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


def test_el3_mon_descriptor(image_path):
    layout = analyze(image_path)
    el3 = [i for i in layout.images if i.name == "el3_mon"][0]
    assert el3.extras["header"] == {"image_size": 3 * BLK, "descriptor_offset": 0x37C,
                                    "tag": "0x7600000"}
    # the encrypted range comes from the descriptor, not from block entropy
    assert el3.encrypted_range == [el3.start + 0x580, el3.start + 3 * BLK]
    load = el3.extras["load"]
    assert load["base"] == "0xbff80000" and load["entry"] == "0xbff80000"
    assert load["encrypted_start"] == "0xbff80580"
    assert load["digest"] == bytes(range(32)).hex()
    assert load["build_string_addr"] == "0xbff80210"
    assert el3.extras["build"] == ["Built : 00:00:00, Jan  1 2026", "v2.6(release):t"]
    tr = el3.extras["trailer"]
    # end is trimmed to the last non-zero byte (the high half of the pointer is zero)
    assert tr["offset"] == el3.start + 3 * BLK and tr["end"] == tr["offset"] + 12


def test_extract_writes_expected_files(image_path, tmp_path):
    out = tmp_path / "out"
    extract(image_path, str(out), demangle_sig=True)
    files = {p.name for p in out.iterdir()}
    for n in ("epbl.bin", "bl2.bin", "dpm.bin", "bootloader.bin", "el3_mon.bin", "smap.bin",
              "epbl.sig", "bl2.sig", "el3_mon.sig", "bl2_ect.bin", "bl2_acpm_fw.bin",
              "sboot_signature.bin", "vbmeta_sboot.bin", "layout.json", "epbl.sig.raw"):
        assert n in files, n
    # footer and trailing zero padding are stripped by default
    data = open(image_path, "rb").read()
    epbl = (out / "epbl.bin").read_bytes()
    # trimmed to the last non-zero byte, with a 0x40-byte floor so tiny images keep a header
    assert len(epbl) == max(len(data[:2 * BLK - FOOTER_SIZE].rstrip(b"\0")), 0x40)
    assert epbl == data[:len(epbl)]
    # --no-trim gives the exact signed payload
    out2 = tmp_path / "out2"
    extract(image_path, str(out2), trim=False)
    epbl2 = (out2 / "epbl.bin").read_bytes()
    assert len(epbl2) == 2 * BLK - FOOTER_SIZE and epbl2 == data[:len(epbl2)]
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


def build_partition(name: bytes, body: bytes, version: int, evt_prefix: bool,
                    per_image_footer: bool, avb: bool) -> bytes:
    """A stand-alone BL-tar partition: image [+ footer] + signer info + footer [+ AVB]."""
    out = bytearray()
    if per_image_footer:
        out += pad(body, 2 * BLK - FOOTER_SIZE) + footer(1, b"\xe8\x26\xf8\x9e", version)
    else:
        out += body  # unaligned, like uh.bin
    if evt_prefix:
        out += pad(b"EVT00\nSM-TEST", 0x20)
    info = bytearray(0x100)
    info[0x00:0x10] = pad(b"SignerVer03", 0x10)
    info[0x10:0x20] = pad(b"123456789R", 0x10)
    info[0x20:0x40] = pad(b"TESTXXU1AAA1", 0x20)
    info[0x40:0x50] = pad(b"20260101000000", 0x10)
    info[0x50:0x70] = pad(b"SM-TEST_PROJ", 0x20)
    info[0x70:0x80] = pad(b"SRPKEY", 0x10)
    info[0x9C:0xB0] = pad(name, 0x14)
    out += bytes(info) + footer(1, b"\xe8\x26\xf8\x9e", version)
    payload = len(out)
    if avb:
        out += b"\0" * ((-len(out)) % BLK)
        vb_off = len(out)
        vb = bytearray(0x100)
        vb[0:4] = b"AVB0"
        out += bytes(vb)
        out += b"\0" * (BLK - 64 - len(vb))
        avbf = bytearray(64)
        avbf[0:4] = b"AVBf"
        struct.pack_into(">IIQQQ", avbf, 4, 1, 0, payload, vb_off, len(vb))
        out += bytes(avbf)
    return bytes(out)


def test_harx_style_partition_v0b(tmp_path):
    """harx.bin layout: per-image footer, signer info without EVT prefix, footer 0x0b, AVB."""
    body = b"\x08\x00\x00\x14" + b"\x1f\x20\x03\xd5" * 3 + b"Exynos_H-Arx\0"
    p = tmp_path / "harx.bin"
    p.write_bytes(build_partition(b"harx.bin", body, 0x0B, False, True, True))
    layout = analyze(str(p))
    assert [i.name for i in layout.images] == ["harx"]
    img = layout.images[0]
    assert img.footer is not None and img.footer.version == 0x0B
    assert img.data_end == 2 * BLK - FOOTER_SIZE
    assert layout.signer is not None
    assert layout.signer.evt_model == "" and layout.signer.filename == "harx.bin"
    assert layout.signer.offset == 2 * BLK  # no EVT prefix: block starts at SignerVer
    assert layout.signer.footer.version == 0x0B
    assert layout.avb is not None


def test_uh_style_partition_no_image_footer(tmp_path):
    """uh.bin layout: unaligned body, no per-image footer, signer + footer, no AVB."""
    body = b"GREENTEA" + os.urandom(0x1234)
    p = tmp_path / "uh.bin"
    p.write_bytes(build_partition(b"uh.bin", body, 0x0B, False, False, False))
    layout = analyze(str(p))
    assert len(layout.images) == 1
    img = layout.images[0]
    assert img.name == "uh" and img.footer is None
    assert img.start == 0 and img.data_end == len(body)
    assert layout.signer is not None and layout.signer.offset == len(body)


def test_single_image_named_after_file(tmp_path):
    """An unclassifiable stand-alone partition takes its name from the file."""
    body = os.urandom(0x800)
    p = tmp_path / "tzar.img"
    p.write_bytes(build_partition(b"tzar.img", body, 0x0B, True, True, False))
    layout = analyze(str(p))
    assert [i.name for i in layout.images] == ["tzar"]
    assert layout.signer.evt_model == "EVT00 SM-TEST"


def test_bl1_epbl_slot_is_carved(tmp_path):
    """Exynos 9820 style first slot: BL1 code, then an EPBL header on a 4 KiB boundary."""
    bl1 = pad(b"\x18\x00\x00\x00\x05\x18\x35\xde" + b"\0" * 8 + b"\x02\x00\x00\x14Pass: Loading EPBL\0EPBL RX Done\0", BLK)
    epbl = b"\x98\x00\x00\x00fvj%daeh\0\0\0\0" + b"\x04\x00\x00\x14" + b"\0" * 12 + os.urandom(0x800)
    body = bl1 + pad(epbl, BLK - FOOTER_SIZE)  # two-block slot: BL1 block + EPBL block
    p = tmp_path / "sboot.bin"
    p.write_bytes(build_partition(b"sboot.bin", body, 0x0A, False, True, True))
    layout = analyze(str(p))
    # stand-alone file: display name is the file stem, the classified kind is kept alongside
    assert layout.images[0].name == "sboot"
    assert layout.images[0].extras["kind"] == "bl1_epbl"
    out = tmp_path / "out"
    extract(str(p), str(out))
    files = {q.name for q in out.iterdir()}
    assert {"sboot.bin", "bl1.bin", "epbl.bin"} <= files
    assert (out / "epbl.bin").read_bytes()[:12] == b"\x98\x00\x00\x00fvj%daeh"
    assert (out / "bl1.bin").read_bytes().startswith(b"\x18\x00\x00\x00")


def test_epbl_header_magic(tmp_path):
    body = b"\x98\x00\x00\x009vsTdaeh\0\0\0\0" + b"\x04\x00\x00\x14" + os.urandom(0x400)
    p = tmp_path / "x.bin"
    p.write_bytes(build_partition(b"x.bin", body, 0x0B, False, True, False) + b"")
    # stand-alone file keeps the file name, but the description comes from the EPBL rule
    layout = analyze(str(p))
    assert layout.images[0].name == "x" and "EPBL" in layout.images[0].description


def test_bien_wrapper_is_parsed(tmp_path):
    """tzsw.img style: 16 zero bytes, BiEn header, opaque material, timestamp, ciphertext at +0x1000."""
    total = 0x1800  # header page + 0x800 of ciphertext; fits the helper's two-block slot
    body = bytearray(total)
    body[0x10:0x14] = b"BiEn"
    struct.pack_into("<I", body, 0x14, 0x20190919)
    body[0x18:0x20] = b"teegris\0"
    struct.pack_into("<7I", body, 0x20, 1, 0x2666, 0x1000, total, total - 0x1000, total - 0x1000 - 4, 4)
    body[0x40:0x90] = os.urandom(0x50)
    body[0x90:0x90 + 26] = b"2020-01-29 10:02:36.407744"
    body[0x1000:total] = os.urandom(total - 0x1000)
    p = tmp_path / "tzsw.img"
    p.write_bytes(build_partition(b"tzsw.img", bytes(body), 0x0B, False, True, True))
    layout = analyze(str(p))
    img = layout.images[0]
    assert img.name == "tzsw" and img.extras["kind"] == "teegris"
    b = img.extras["bien"]
    assert b["name"] == "teegris" and b["format_tag"] == "0x20190919"
    assert b["total_size"] == total and b["ciphertext_size"] == total - 0x1000 and b["pad"] == 4
    assert b["build_timestamp"] == "2020-01-29 10:02:36.407744"
    assert img.encrypted_range == [0x1000, total]
    assert img.content_end == total


def test_footer_lookalikes_are_rejected():
    # header with zero key tag and zero digest (seen inside fld.bin data)
    junk = bytearray(0x3000)
    struct.pack_into("<II", junk, 0x6E0, 0x0B, 0x04)
    assert find_footers(bytes(junk)) == []
    # a real-looking footer that does not end on a 4 KiB boundary and has no signer block
    junk2 = bytearray(0x3000)
    junk2[0x100:0x100 + FOOTER_SIZE] = footer(0, b"\x0c\x78\x9d\x9d", 0x0B)
    assert find_footers(bytes(junk2)) == []
    # the same footer ending on a block boundary is accepted
    junk3 = bytearray(0x3000)
    junk3[0x2000 - FOOTER_SIZE:0x2000] = footer(0, b"\x0c\x78\x9d\x9d", 0x0B)
    assert find_footers(bytes(junk3)) == [0x2000 - FOOTER_SIZE]


# --------------------------------------------------------------------------- ELF wrapping

def _synthetic_code(base, n_funcs=24, n_strings=24):
    """AArch64-looking image: prologues, strings, and absolute pointer tables to both."""
    import random
    rnd = random.Random(7)
    blob = bytearray()
    funcs, strs = [], []
    for _ in range(n_funcs):
        funcs.append(len(blob))
        blob += struct.pack("<I", 0xA9BF7BFD)                    # stp x29, x30, [sp, #-16]!
        for _ in range(rnd.randrange(3, 40)):
            blob += struct.pack("<I", 0xD503201F)                # nop
        blob += struct.pack("<I", 0xD65F03C0)                    # ret
    for i in range(n_strings):
        strs.append(len(blob))
        blob += (b"message number %d " % i) + b"x" * rnd.randrange(1, 30) + b"\0"
    blob += b"\0" * (-len(blob) % 8)
    for off in funcs + strs:
        blob += struct.pack("<Q", base + off)
    return bytes(blob)


@pytest.mark.parametrize("base", [0xF4800000, 0x02200000, 0xFFFFFFFFF0000000])
def test_elf_base_found_by_pointer_vote(base):
    from sam_fwx.sboot import elfwrap
    info = elfwrap.locate("bootloader", _synthetic_code(base))
    assert info and info["base"] == base and info["entry"] == base and info["bits"] == 64


def test_elf_header_fields():
    from sam_fwx.sboot import elfwrap
    blob = _synthetic_code(0x8F000000)
    elf, info = elfwrap.wrap("bootloader", blob)
    assert elf[:6] == b"\x7fELF\x02\x01"
    e_type, e_machine = struct.unpack_from("<HH", elf, 16)
    e_entry, e_phoff = struct.unpack_from("<QQ", elf, 24)
    assert (e_type, e_machine, e_entry, e_phoff) == (2, 183, 0x8F000000, 64)
    p_type, p_flags, p_off, p_vaddr, _, p_filesz, p_memsz, _ = struct.unpack_from("<IIQQQQQQ", elf, 64)
    assert (p_type, p_flags, p_vaddr, p_filesz, p_memsz) == (1, 7, 0x8F000000, len(blob), len(blob))
    assert elf[p_off:p_off + p_filesz] == blob


def test_elf_acpm_vector_table_with_leading_padding():
    from sam_fwx.sboot import elfwrap
    fw = struct.pack("<4I", 0x9000, 0x81, 0x13A1, 0xB5) + b"\x00\xbf" * 0x1000
    elf, info = elfwrap.wrap("acpm_fw", b"\0" * 0xC00 + fw)
    assert (info["bits"], info["base"], info["entry"], info["skip"]) == (32, 0, 0x81, 0xC00)
    assert elf[4] == 1 and struct.unpack_from("<H", elf, 18)[0] == 40       # ELF32, EM_ARM
    assert struct.unpack_from("<I", elf, 24)[0] == 0x81                     # Thumb entry
    assert elf[0x1000:0x1010] == fw[:16]


def test_elf_plugin_header_and_el3_descriptor():
    from sam_fwx.sboot import elfwrap
    dtp = b"PLUG-IN-SIP\0" + struct.pack("<I", 0xD503201F) + struct.pack("<Q", 0xC2800000) + b"\0" * 64
    info = elfwrap.locate("dtp", dtp)
    assert (info["base"], info["entry"]) == (0xC2800000, 0xC280000C)
    info = elfwrap.locate("el3_mon", b"\0" * 0x100, {"ida_base": "0xbff80000"})
    assert (info["base"], info["entry"]) == (0xBFF80000, 0xBFF80020)


def test_elf_epbl_fallbacks():
    from sam_fwx.sboot import elfwrap
    # two build strings, each referenced by one absolute pointer
    body = bytearray(b"\x98\0\0\0" + b"\0" * 4 + b"daeh" + b"\0" * 4 + struct.pack("<I", 0xD503201F) * 60)
    s1 = len(body); body += b"v2.6(release):abc\0"
    body += b"\0" * (-len(body) % 8)
    s2 = len(body); body += b"Built : 12:00:00, Jan  1 2026\0"
    body += b"\0" * (-len(body) % 8)
    body += struct.pack("<QQ", 0x02027000 + s1, 0x02027000 + s2)
    info = elfwrap.locate("epbl", bytes(body))
    assert (info["base"], info["entry"]) == (0x02027000, 0x02027010)
    # no strings at all: LDR X1, =entry ; the literal ends in the entry offset 0x10
    code = b"\0" * 16 + struct.pack("<I", 0x58000081) + struct.pack("<I", 0xD65F03C0) * 3
    code += struct.pack("<Q", 0x02026010) + b"\0" * 64
    info = elfwrap.locate("epbl", code)
    assert (info["base"], info["entry"]) == (0x02026000, 0x02026010)


def test_elf_not_guessed_for_data():
    import hashlib as _h
    from sam_fwx.sboot import elfwrap
    noise = b"".join(_h.sha256(bytes([i, j])).digest() for i in range(64) for j in range(16))
    assert elfwrap.locate("ssp", noise) is None
    assert elfwrap.locate("smap", b"\0" * 0x4000) is None
    assert elfwrap.locate("acpm_fw", noise) is None


def test_extract_elf_option(image_path, tmp_path):
    out = tmp_path / "o"
    layout = extract(image_path, str(out), elf=True)
    files = {f["file"]: f for f in layout._manifest["files"]}
    assert "el3_mon.elf" in files and files["el3_mon.elf"]["base_from"] == "EL3 monitor load descriptor"
    elf = (out / "el3_mon.elf").read_bytes()
    assert elf[:4] == b"\x7fELF"
    assert elf[0x1000:] == (out / "el3_mon.bin").read_bytes()
    # without the option nothing changes
    out2 = tmp_path / "p"
    extract(image_path, str(out2))
    assert not list(out2.glob("*.elf"))
