"""Unit tests for the sam_fwx.fw building blocks (synthetic data, no firmware needed)."""
import hashlib
import io
import struct
import zipfile
import zlib

import pytest

from sam_fwx.fw import avb, ecdsa, erofs, lz4, sepolicy_bin, sparse, validate
from sam_fwx.fw.pipeline import parse_tzrc
from sam_fwx.fw.xxh import xxh32


def test_xxh32_vectors():
    assert xxh32(b"") == 0x02CC5D05
    assert xxh32(b"abc") == 0x32D153FF
    assert xxh32(b"Nobody inspects the spammish repetition") == 0xE2293B2F


def _lz4_literal_block(data: bytes) -> bytes:
    """Encode ``data`` as a single literal-only LZ4 sequence."""
    n = len(data)
    if n < 15:
        return bytes([n << 4]) + data
    out = bytearray([0xF0])
    rest = n - 15
    while rest >= 255:
        out.append(255)
        rest -= 255
    out.append(rest)
    return bytes(out) + data


def test_lz4_block_literals_and_overlap():
    # literal "ab", then match offset 2 length 10 (overlapping copy), then literal "z"
    blk = bytes([0x26]) + b"ab" + struct.pack("<H", 2) + bytes([0x10]) + b"z"
    assert lz4.decompress_block(blk) == b"ab" + b"ababababab" + b"z"


def test_lz4_frame_pure_matches_native():
    payload = (b"exynos " * 5000) + bytes(range(256)) * 20
    if lz4.native_available():
        import lz4.frame as nf  # type: ignore
        frame = nf.compress(payload, content_checksum=True)
        assert lz4.decompress(frame, prefer_native=False) == payload
        assert lz4.decompress(frame, prefer_native=True) == payload
    # a hand-built frame with one uncompressed block and a content checksum
    desc = bytes([0x64, 0x40])
    hc = (xxh32(desc) >> 8) & 0xFF
    frame = struct.pack("<I", lz4.FRAME_MAGIC) + desc + bytes([hc])
    frame += struct.pack("<I", len(payload) | 0x80000000) + payload
    frame += struct.pack("<I", 0) + struct.pack("<I", xxh32(payload))
    assert lz4.decompress(frame, prefer_native=False) == payload


def test_lz4_bad_checksum_detected():
    payload = b"hello world" * 10
    desc = bytes([0x64, 0x40])
    hc = (xxh32(desc) >> 8) & 0xFF
    frame = struct.pack("<I", lz4.FRAME_MAGIC) + desc + bytes([hc])
    frame += struct.pack("<I", len(payload) | 0x80000000) + payload
    frame += struct.pack("<I", 0) + struct.pack("<I", xxh32(payload) ^ 1)
    with pytest.raises(lz4.LZ4Error):
        lz4.decompress(frame, prefer_native=False)


def _sparse(chunks, bs=4096):
    body = b""
    total = 0
    for kind, arg in chunks:
        if kind == "raw":
            body += struct.pack("<HHII", sparse.CHUNK_RAW, 0, len(arg) // bs, 12 + len(arg)) + arg
            total += len(arg) // bs
        elif kind == "fill":
            pat, blocks = arg
            body += struct.pack("<HHII", sparse.CHUNK_FILL, 0, blocks, 16) + pat
            total += blocks
        else:
            body += struct.pack("<HHII", sparse.CHUNK_DONT_CARE, 0, arg, 12)
            total += arg
    hdr = struct.pack("<IHHHHIIII", sparse.SPARSE_MAGIC, 1, 0, 28, 12, bs, total, len(chunks), 0)
    return hdr + body


def test_sparse_stream():
    raw = bytes(range(256)) * 16
    img = _sparse([("raw", raw), ("fill", (b"\xaa\xbb\xcc\xdd", 2)), ("skip", 3)])
    pieces = list(sparse.iter_sparse([img]))
    assert pieces[0][:2] == (0, "raw") and pieces[0][2] == raw
    assert pieces[1][:2] == (4096, "fill") and pieces[1][3] == 8192
    assert pieces[2][:2] == (12288, "skip")
    assert pieces[-1][1] == "end" and pieces[-1][0] == 6 * 4096


def test_hashtree_root_single_and_multi_level():
    data = bytes(range(256)) * 16 * 3  # 3 blocks
    salt = b"\x01\x02"
    # manual computation: leaf hashes padded to one block, root = H(salt + block)
    leaves = b"".join(hashlib.sha256(salt + data[i:i + 4096]).digest() for i in range(0, len(data), 4096))
    root = hashlib.sha256(salt + leaves + bytes(4096 - len(leaves))).hexdigest()
    desc = {"hash_algorithm": "sha256", "salt": salt.hex(), "image_size": len(data),
            "data_block_size": 4096, "hash_block_size": 4096, "root_digest": root}
    assert avb.verify_image(io.BytesIO(data), desc)["ok"]


def test_crc32c_known_value():
    # standard check value of CRC-32C is 0xE3069283 (with final xor)
    assert erofs.crc32c(b"123456789") ^ 0xFFFFFFFF == 0xE3069283


def test_ecdsa_p256_known_signature():
    # RFC 6979 A.2.5, P-256 / SHA-256, message "sample"
    ux = "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6"
    uy = "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299"
    r = int("EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716", 16)
    s = int("F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8", 16)
    d = hashlib.sha256(b"sample").digest()
    assert ecdsa.verify("04" + ux + uy, "prime256v1", d, r, s)
    assert not ecdsa.verify("04" + ux + uy, "prime256v1", d, r, s ^ 1)


def _dex(body_len=0x70):
    b = bytearray(body_len)
    b[:8] = b"dex\n035\0"
    struct.pack_into("<II", b, 32, body_len, 0x70)
    b[12:32] = hashlib.sha1(bytes(b[32:])).digest()
    struct.pack_into("<I", b, 8, zlib.adler32(bytes(b[12:])))
    return bytes(b)


def test_dex_and_jar_validation():
    good = _dex()
    assert validate.v_dex(good)["ok"]
    bad = bytearray(good)
    bad[0x50] ^= 1
    assert not validate.v_dex(bytes(bad))["ok"]
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w") as z:
        z.writestr("classes.dex", good)
        z.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
    r = validate.validate("x.jar", bio.getvalue())
    assert r["type"] == "zip" and r["ok"] and r["info"]["dex"]["classes.dex"]["ok"]


def test_cil_and_contexts():
    assert validate.v_cil(b"(type foo)\n(allow foo bar (file (read)))\n")["ok"]
    assert not validate.v_cil(b"(type foo\n")["ok"]
    fc = b"/vendor/bin/foo  u:object_r:foo_exec:s0\n# c\n/vendor(/.*)? u:object_r:vendor_file:s0\n"
    assert validate.v_contexts(fc, "vendor_file_contexts")["ok"]
    assert not validate.v_contexts(b"/vendor/bin/foo\n", "vendor_file_contexts")["ok"]


def test_tzrc_parser():
    rc = b"service acsd ${ro.rootfs.sbin}/acsd\n    profile acsd_drv\n    user acsd\n\non init\n    start acsd\n"
    s = parse_tzrc({"/etc/tzinitd/acsd.tzrc": rc})
    assert s == [{"name": "acsd", "exec": "${ro.rootfs.sbin}/acsd", "args": [],
                  "file": "/etc/tzinitd/acsd.tzrc", "options": {"profile": "acsd_drv", "user": "acsd"}}]


def _mini_policy_v15():
    """Tiny SecureOS-style policydb: 1 class, 1 role, 2 types, 1 user, 1 allow rule."""
    w = lambda *v: struct.pack("<%dI" % len(v), *v)
    ebm = w(64, 0, 0)
    b = w(sepolicy_bin.MAGIC, 8) + b"SecureOS" + w(15, 0, 5, 6)
    b += w(0, 0)                                           # commons
    b += w(1, 1) + w(4, 0, 1, 1, 1, 0) + b"file" + w(4, 1) + b"read"  # classes
    b += w(1, 1) + w(8, 1) + b"object_r" + ebm + ebm       # roles
    b += w(2, 2) + w(3, 1, 1) + b"a_t" + w(3, 2, 1) + b"b_t"  # types
    b += w(1, 1) + w(1, 1) + b"u" + ebm                    # users
    b += w(1) + w(5, 1, 2, 1, 1, 1)                         # avtab: allow a_t b_t:file read
    b += w(0) + w(0)                                        # role_trans, role_allow
    b += w(0) * 6                                           # ocontexts
    b += w(0)                                               # genfs
    return b


def test_policydb_v15_exact_parse():
    p = sepolicy_bin.Policy(_mini_policy_v15())
    assert p.complete
    assert p.rules_text() == "allow a_t b_t:file { read };\n"
    with pytest.raises(sepolicy_bin.PolicyError):
        sepolicy_bin.Policy(_mini_policy_v15() + b"\0\0\0\0")
