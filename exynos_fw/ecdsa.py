"""Minimal DER reader and ECDSA verification (NIST P-256 / P-384), pure Python.

Only what is needed to check trustlet signatures against the certificate that ships
with them: parse an X.509 certificate far enough to get the subject, issuer,
validity and EC public key, and verify an ECDSA signature over a digest.
"""
from __future__ import annotations

import hashlib
from typing import List, Optional, Tuple

# ---- DER ---------------------------------------------------------------------------------


class DerError(ValueError):
    pass


def der_read(b: bytes, p: int = 0) -> Tuple[int, int, int, int]:
    """Return (tag, content_start, content_end, next_offset) of the TLV at ``p``."""
    if p + 2 > len(b):
        raise DerError("truncated TLV")
    tag = b[p]
    ln = b[p + 1]
    q = p + 2
    if ln & 0x80:
        n = ln & 0x7F
        if n == 0 or n > 4 or q + n > len(b):
            raise DerError("bad DER length")
        ln = int.from_bytes(b[q:q + n], "big")
        q += n
    if q + ln > len(b):
        raise DerError("DER value past end")
    return tag, q, q + ln, q + ln


def der_children(b: bytes, start: int, end: int) -> List[Tuple[int, int, int]]:
    out = []
    p = start
    while p < end:
        t, s, e, p = der_read(b, p)
        out.append((t, s, e))
    return out


def der_total_len(b: bytes, p: int = 0) -> int:
    return der_read(b, p)[3] - p


OID_NAMES = {
    "2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.10": "O",
    "2.5.4.11": "OU", "0.9.2342.19200300.100.1.25": "DC", "1.2.840.10045.2.1": "ecPublicKey",
    "1.2.840.10045.3.1.7": "prime256v1", "1.3.132.0.34": "secp384r1",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256", "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.113549.1.1.1": "rsaEncryption", "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption", "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
}


def oid_str(b: bytes) -> str:
    parts = [b[0] // 40, b[0] % 40]
    v = 0
    for c in b[1:]:
        v = (v << 7) | (c & 0x7F)
        if not c & 0x80:
            parts.append(v)
            v = 0
    return ".".join(map(str, parts))


def _name(b: bytes, s: int, e: int) -> str:
    out = []
    for _t, rs, re_ in der_children(b, s, e):          # SET
        for _t2, as_, ae in der_children(b, rs, re_):   # SEQUENCE
            kids = der_children(b, as_, ae)
            if len(kids) >= 2:
                oid = oid_str(b[kids[0][1]:kids[0][2]])
                val = b[kids[1][1]:kids[1][2]].decode("utf-8", "replace")
                out.append("%s=%s" % (OID_NAMES.get(oid, oid), val))
    return ", ".join(out)


def parse_cert(der: bytes) -> dict:
    t, s, e, _ = der_read(der, 0)
    if t != 0x30:
        raise DerError("certificate is not a SEQUENCE")
    tbs, sigalg, sigval = der_children(der, s, e)[:3]
    f = der_children(der, tbs[1], tbs[2])
    i = 1 if f[0][0] == 0xA0 else 0  # optional [0] version
    serial = der[f[i][1]:f[i][2]].hex()
    issuer = _name(der, f[i + 2][1], f[i + 2][2])
    validity = [der[a:b].decode("ascii", "replace") for _t, a, b in der_children(der, f[i + 3][1], f[i + 3][2])]
    subject = _name(der, f[i + 4][1], f[i + 4][2])
    spki = der_children(der, f[i + 5][1], f[i + 5][2])
    algs = der_children(der, spki[0][1], spki[0][2])
    alg = oid_str(der[algs[0][1]:algs[0][2]])
    curve = oid_str(der[algs[1][1]:algs[1][2]]) if len(algs) > 1 and algs[1][0] == 6 else None
    bitstr = der[spki[1][1]:spki[1][2]]
    return {"serial": serial, "issuer": issuer, "subject": subject, "not_before": validity[0],
            "not_after": validity[1], "key_alg": OID_NAMES.get(alg, alg),
            "curve": OID_NAMES.get(curve, curve), "public_key": bitstr[1:].hex(),
            "sig_alg": OID_NAMES.get(oid_str(der[der_children(der, sigalg[1], sigalg[2])[0][1]:
                                              der_children(der, sigalg[1], sigalg[2])[0][2]]), "?"),
            # the TBS TLV is the first child of the outer SEQUENCE, so it starts at ``s``
            "tbs": der[s:tbs[2]].hex(),
            "signature": der[sigval[1] + 1:sigval[2]].hex()}


def parse_sig(der: bytes) -> Tuple[int, int]:
    t, s, e, _ = der_read(der, 0)
    if t != 0x30:
        raise DerError("signature is not a SEQUENCE")
    (t1, rs, re_), (t2, ss, se) = der_children(der, s, e)[:2]
    return int.from_bytes(der[rs:re_], "big"), int.from_bytes(der[ss:se], "big")


# ---- EC arithmetic (Jacobian coordinates) --------------------------------------------------

CURVES = {
    "prime256v1": dict(
        p=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
        a=-3,
        n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
        gx=0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        gy=0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5, size=32),
    "secp384r1": dict(
        p=int("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF", 16),
        a=-3,
        n=int("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973", 16),
        gx=int("AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7", 16),
        gy=int("3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F", 16),
        size=48),
}


def _jadd(P, Q, c):
    p = c["p"]
    if P[2] == 0:
        return Q
    if Q[2] == 0:
        return P
    X1, Y1, Z1 = P
    X2, Y2, Z2 = Q
    Z1Z1 = Z1 * Z1 % p
    Z2Z2 = Z2 * Z2 % p
    U1 = X1 * Z2Z2 % p
    U2 = X2 * Z1Z1 % p
    S1 = Y1 * Z2 * Z2Z2 % p
    S2 = Y2 * Z1 * Z1Z1 % p
    if U1 == U2:
        if S1 != S2:
            return (1, 1, 0)
        return _jdbl(P, c)
    H = (U2 - U1) % p
    R = (S2 - S1) % p
    H2 = H * H % p
    H3 = H * H2 % p
    U1H2 = U1 * H2 % p
    X3 = (R * R - H3 - 2 * U1H2) % p
    Y3 = (R * (U1H2 - X3) - S1 * H3) % p
    Z3 = H * Z1 * Z2 % p
    return (X3, Y3, Z3)


def _jdbl(P, c):
    p = c["p"]
    X, Y, Z = P
    if Z == 0 or Y == 0:
        return (1, 1, 0)
    YY = Y * Y % p
    S = 4 * X * YY % p
    ZZ = Z * Z % p
    M = (3 * X * X + c["a"] * ZZ * ZZ) % p
    X3 = (M * M - 2 * S) % p
    Y3 = (M * (S - X3) - 8 * YY * YY) % p
    Z3 = 2 * Y * Z % p
    return (X3, Y3, Z3)


def _jmul(k, P, c):
    R = (1, 1, 0)
    for bit in bin(k)[2:]:
        R = _jdbl(R, c)
        if bit == "1":
            R = _jadd(R, P, c)
    return R


def _affine_x(P, c):
    p = c["p"]
    if P[2] == 0:
        return None
    zi = pow(P[2], p - 2, p)
    return P[0] * zi * zi % p


def verify(pub_hex: str, curve: str, digest: bytes, r: int, s: int) -> bool:
    c = CURVES.get(curve)
    if c is None:
        raise ValueError("unsupported curve %s" % curve)
    pub = bytes.fromhex(pub_hex)
    if pub[0] != 4:
        raise ValueError("compressed EC points are not supported")
    sz = c["size"]
    qx = int.from_bytes(pub[1:1 + sz], "big")
    qy = int.from_bytes(pub[1 + sz:1 + 2 * sz], "big")
    n = c["n"]
    if not (1 <= r < n and 1 <= s < n):
        return False
    e = int.from_bytes(digest, "big")
    if len(digest) * 8 > n.bit_length():
        e >>= len(digest) * 8 - n.bit_length()
    w = pow(s, n - 2, n)
    u1 = e * w % n
    u2 = r * w % n
    X = _jadd(_jmul(u1, (c["gx"], c["gy"], 1), c), _jmul(u2, (qx, qy, 1), c), c)
    x = _affine_x(X, c)
    return x is not None and x % n == r


def hash_for(sig_alg: str) -> str:
    a = sig_alg or ""
    if "SHA1" in a.upper():
        return "sha1"
    for n in ("384", "512"):
        if n in a:
            return "sha" + n
    return "sha256"


# ---- RSA (PKCS#1 v1.5), used by older TEEGRIS roots and trustlet certificates ----------------

_DIGEST_INFO = {
    "sha1": bytes.fromhex("3021300906052b0e03021a05000414"),
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha384": bytes.fromhex("3041300d060960864801650304020205000430"),
    "sha512": bytes.fromhex("3051300d060960864801650304020305000440"),
}


def rsa_public(pub_hex: str) -> Tuple[int, int]:
    """(n, e) from a DER RSAPublicKey (the contents of an rsaEncryption SPKI bit string)."""
    der = bytes.fromhex(pub_hex)
    t, s, e, _ = der_read(der, 0)
    if t != 0x30:
        raise DerError("RSAPublicKey is not a SEQUENCE")
    (_t1, ns, ne), (_t2, es, ee) = der_children(der, s, e)[:2]
    return int.from_bytes(der[ns:ne], "big"), int.from_bytes(der[es:ee], "big")


def rsa_verify(pub_hex: str, digest: bytes, sig: bytes, hname: str) -> bool:
    n, e = rsa_public(pub_hex)
    k = (n.bit_length() + 7) // 8
    if len(sig) != k:
        return False
    em = pow(int.from_bytes(sig, "big"), e, n).to_bytes(k, "big")
    t = _DIGEST_INFO[hname] + digest
    return em == b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t


def _mgf1(seed: bytes, length: int, hname: str) -> bytes:
    out = b""
    c = 0
    while len(out) < length:
        out += hashlib.new(hname, seed + c.to_bytes(4, "big")).digest()
        c += 1
    return out[:length]


def rsa_pss_verify(pub_hex: str, digest: bytes, sig: bytes, hname: str) -> bool:
    """EMSA-PSS verification (MGF1 with the same hash; salt length taken from the encoding)."""
    n, e = rsa_public(pub_hex)
    k = (n.bit_length() + 7) // 8
    if len(sig) != k:
        return False
    embits = n.bit_length() - 1
    emlen = (embits + 7) // 8
    em = pow(int.from_bytes(sig, "big"), e, n).to_bytes(k, "big")[-emlen:]
    hlen = len(digest)
    if em[-1] != 0xBC or emlen < hlen + 2:
        return False
    masked, h = em[:emlen - hlen - 1], em[emlen - hlen - 1:-1]
    db = bytes(a ^ b for a, b in zip(masked, _mgf1(h, len(masked), hname)))
    db = bytes([db[0] & (0xFF >> (8 * emlen - embits))]) + db[1:]
    i = 0
    while i < len(db) and db[i] == 0:
        i += 1
    if i >= len(db) or db[i] != 1:
        return False
    salt = db[i + 1:]
    return hashlib.new(hname, bytes(8) + digest + salt).digest() == h


def verify_with(key_cert: dict, digest: bytes, sig: bytes, hname: str = "sha256") -> bool:
    """Verify ``sig`` over ``digest`` with the public key of ``key_cert`` (RSA or EC).

    RSA signatures are accepted in PKCS#1 v1.5 or PSS encoding (both are used by TEEGRIS).
    """
    if key_cert["key_alg"] == "rsaEncryption":
        return (rsa_verify(key_cert["public_key"], digest, sig, hname)
                or rsa_pss_verify(key_cert["public_key"], digest, sig, hname))
    r, s = parse_sig(sig)
    return verify(key_cert["public_key"], key_cert["curve"], digest, r, s)


def verify_cert_sig(child: dict, issuer: dict) -> bool:
    """True when ``child`` is signed by the key of certificate ``issuer``."""
    hname = hash_for(child["sig_alg"])
    d = hashlib.new(hname, bytes.fromhex(child["tbs"])).digest()
    return verify_with(issuer, d, bytes.fromhex(child["signature"]), hname)
