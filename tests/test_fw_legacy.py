"""Unit tests for the Exynos 9820-generation additions (synthetic data)."""
import hashlib
import os
import random
import struct

from sam_fwx.fw import bootimg, ecdsa, trustlet, tzar


# ---- RSA helpers (test-only key generation) ----------------------------------------------------

def _is_prime(n, rounds=16):
    if n < 4:
        return n in (2, 3)
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    rng = random.Random(n)
    for _ in range(rounds):
        x = pow(rng.randrange(2, n - 1), d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _prime(bits, rng):
    while True:
        p = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
        if _is_prime(p):
            return p


def _rsa_key(bits=1024, seed=1):
    rng = random.Random(seed)
    e = 65537
    while True:
        p, q = _prime(bits // 2, rng), _prime(bits // 2, rng)
        phi = (p - 1) * (q - 1)
        if p != q and phi % e:
            return p * q, e, pow(e, -1, phi)


def _der_int(v):
    b = v.to_bytes((v.bit_length() + 8) // 8, "big")
    return bytes([2]) + _der_len(len(b)) + b


def _der_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _pub_hex(n, e):
    body = _der_int(n) + _der_int(e)
    return (bytes([0x30]) + _der_len(len(body)) + body).hex()


def test_rsa_pkcs1_and_pss():
    n, e, d = _rsa_key()
    k = (n.bit_length() + 7) // 8
    pub = _pub_hex(n, e)
    digest = hashlib.sha256(b"trustlet").digest()
    t = ecdsa._DIGEST_INFO["sha256"] + digest
    em = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    sig = pow(int.from_bytes(em, "big"), d, n).to_bytes(k, "big")
    assert ecdsa.rsa_verify(pub, digest, sig, "sha256")
    assert not ecdsa.rsa_verify(pub, hashlib.sha256(b"x").digest(), sig, "sha256")
    # PSS, salt length 32, built by hand per RFC 8017 EMSA-PSS-ENCODE
    embits = n.bit_length() - 1
    emlen = (embits + 7) // 8
    salt = bytes(range(32))
    h = hashlib.sha256(bytes(8) + digest + salt).digest()
    db = bytes(emlen - len(salt) - 32 - 2) + b"\x01" + salt
    masked = bytes(a ^ b for a, b in zip(db, ecdsa._mgf1(h, len(db), "sha256")))
    masked = bytes([masked[0] & (0xFF >> (8 * emlen - embits))]) + masked[1:]
    em = masked + h + b"\xbc"
    sig = pow(int.from_bytes(em, "big"), d, n).to_bytes(k, "big")
    assert ecdsa.rsa_pss_verify(pub, digest, sig, "sha256")
    assert ecdsa.verify_with({"key_alg": "rsaEncryption", "public_key": pub}, digest, sig)
    assert not ecdsa.rsa_pss_verify(pub, hashlib.sha256(b"y").digest(), sig, "sha256")


def test_sec_trailer_layout():
    cert = bytes([0x30, 0x03, 2, 1, 5])
    ident = b"samsung_ta:samsung_ta"
    body = b"SEC2" + bytes(4)
    for sig in (b"S" * 71, b"R" * 256):   # ECDSA-sized and RSA-2048-sized signatures
        tr = bytes([len(ident)]) + ident + struct.pack(">H", len(sig)) + sig + struct.pack(">H", len(cert)) + cert
        idn, s, c, end = trustlet._sec_trailer(body + tr, 8)
        assert (idn, s, c, end) == (ident.decode(), sig, cert, len(body + tr))


def _archive(files):
    recs = b"".join(struct.pack("<II", len(n) + 1, len(d)) + n.encode() + b"\0" + d for n, d in files)
    total = 16 + len(recs)
    return tzar.TZAR_MAGIC + struct.pack("<III", 0x01000000, total, len(files)) + recs


def test_find_archive_in_blob():
    arc = _archive([("bin/root_task", b"\x7fELF" + bytes(60)), ("bin/libx.so", b"abc")])
    blob = os.urandom(333) + tzar.TZAR_MAGIC + b"\0" * 12 + arc + os.urandom(100)  # decoy magic first
    off, ver, ents = tzar.find_archive(blob)
    assert blob[off:off + len(arc)] == arc and [e.path for e in ents] == ["bin/root_task", "bin/libx.so"]


def test_find_chest():
    data = b"\x7fELF" + bytes(100)
    name = b"bin/startup_loader\0"
    chest = struct.pack("<III", 12 + 8 + len(name) + len(data), 1, 0) + struct.pack("<II", len(data), len(name)) \
        + name + data
    blob = b"\x11" * 64 + chest + b"\0" * 32
    off, ents = tzar.find_chest(blob)
    assert off == 64 and ents[0].path == "bin/startup_loader" and ents[0].data == data


def test_bootimg_v1_kernel():
    page = 2048
    kernel = os.urandom(5000)
    hdr = bytearray(page)
    hdr[:8] = b"ANDROID!"
    struct.pack_into("<IIIIIIII", hdr, 8, len(kernel), 0, 0, 0, 0, 0, 0, page)
    struct.pack_into("<I", hdr, 40, 1)
    img = bytes(hdr) + kernel + bytes(-len(kernel) % page)
    bi = bootimg.parse(img)
    assert bi["kernel"] == kernel and bi["page_size"] == page and bi["ramdisk_size"] == 0
