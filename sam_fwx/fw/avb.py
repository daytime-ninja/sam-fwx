"""Android Verified Boot 2.0: vbmeta parsing, signature check and image verification.

Used as the ground truth for every reconstructed partition image: a hashtree root
digest or hash descriptor digest that matches proves the image bytes are exact.
"""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from typing import BinaryIO, List, Optional

VBMETA_MAGIC = b"AVB0"
FOOTER_MAGIC = b"AVBf"
FOOTER_SIZE = 64

ALGORITHMS = {
    0: ("NONE", None, 0),
    1: ("SHA256_RSA2048", "sha256", 256), 2: ("SHA256_RSA4096", "sha256", 512),
    3: ("SHA256_RSA8192", "sha256", 1024), 4: ("SHA512_RSA2048", "sha512", 256),
    5: ("SHA512_RSA4096", "sha512", 512), 6: ("SHA512_RSA8192", "sha512", 1024),
}
# DER DigestInfo prefixes for PKCS#1 v1.5
_DIGEST_INFO = {
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha512": bytes.fromhex("3051300d060960864801650304020305000440"),
}


class AvbError(ValueError):
    pass


def _cstr(b: bytes) -> str:
    return b.split(b"\0", 1)[0].decode("ascii", "replace")


@dataclass
class Descriptor:
    tag: int
    kind: str
    fields: dict


@dataclass
class VBMeta:
    header: dict
    descriptors: List[Descriptor] = field(default_factory=list)
    public_key: bytes = b""
    signature_ok: Optional[bool] = None
    hash_ok: Optional[bool] = None

    def hashtrees(self):
        return [d.fields for d in self.descriptors if d.kind == "hashtree"]

    def hashes(self):
        return [d.fields for d in self.descriptors if d.kind == "hash"]

    def chains(self):
        return [d.fields for d in self.descriptors if d.kind == "chain_partition"]

    def to_dict(self) -> dict:
        return {"header": self.header, "public_key_sha1": hashlib.sha1(self.public_key).hexdigest()
                if self.public_key else None, "hash_ok": self.hash_ok,
                "signature_ok": self.signature_ok,
                "descriptors": [dict(kind=d.kind, **d.fields) for d in self.descriptors]}


def _rsa_verify(pubkey: bytes, sig: bytes, digest: bytes, hname: str) -> bool:
    """Verify PKCS#1 v1.5 using the AVB public key blob (num_bits, n0inv, n, rr)."""
    bits = struct.unpack_from(">I", pubkey, 0)[0]
    nbytes = bits // 8
    n = int.from_bytes(pubkey[8:8 + nbytes], "big")
    s = int.from_bytes(sig, "big")
    em = pow(s, 65537, n).to_bytes(nbytes, "big")
    t = _DIGEST_INFO[hname] + digest
    expected = b"\x00\x01" + b"\xff" * (nbytes - len(t) - 3) + b"\x00" + t
    return em == expected


def parse_vbmeta(blob: bytes) -> VBMeta:
    if blob[:4] != VBMETA_MAGIC:
        raise AvbError("no AVB0 magic")
    (maj, mnr, auth_sz, aux_sz, alg, hoff, hsz, soff, ssz, pkoff, pksz, pkmoff, pkmsz,
     doff, dsz, rb_index, flags, rb_loc) = struct.unpack_from(">IIQQIQQQQQQQQQQQII", blob, 4)
    release = _cstr(blob[128:176])
    alg_name, hname, sig_len = ALGORITHMS.get(alg, ("UNKNOWN", None, 0))
    header = {"libavb_version": "%d.%d" % (maj, mnr), "algorithm": alg_name,
              "rollback_index": rb_index, "rollback_index_location": rb_loc,
              "flags": flags, "release": release, "auth_size": auth_sz, "aux_size": aux_sz}
    auth = blob[256:256 + auth_sz]
    aux = blob[256 + auth_sz:256 + auth_sz + aux_sz]
    vb = VBMeta(header)
    vb.public_key = aux[pkoff:pkoff + pksz]
    if hname:
        h = hashlib.new(hname, blob[:256] + aux).digest()
        vb.hash_ok = h == auth[hoff:hoff + hsz]
        if vb.public_key and ssz:
            try:
                vb.signature_ok = _rsa_verify(vb.public_key, auth[soff:soff + ssz], h, hname)
            except Exception:
                vb.signature_ok = False
    p = doff
    end = doff + dsz
    while p + 16 <= end:
        tag, nbf = struct.unpack_from(">QQ", aux, p)
        body = aux[p + 16:p + 16 + nbf]
        vb.descriptors.append(_descriptor(tag, body))
        p += 16 + nbf
    return vb


def _descriptor(tag: int, b: bytes) -> Descriptor:
    if tag == 0:
        kl, vl = struct.unpack_from(">QQ", b, 0)
        return Descriptor(tag, "property", {"key": b[16:16 + kl].decode("utf-8", "replace"),
                                            "value": b[17 + kl:17 + kl + vl].decode("utf-8", "replace")})
    if tag == 1:
        (ver, isz, toff, tsz, dbs, hbs, fec_roots, fec_off, fec_sz) = struct.unpack_from(">IQQQIIIQQ", b, 0)
        alg = _cstr(b[56:88])
        nl, sl, rl, fl = struct.unpack_from(">IIII", b, 88)
        p = 164
        name = b[p:p + nl].decode()
        salt = b[p + nl:p + nl + sl]
        root = b[p + nl + sl:p + nl + sl + rl]
        return Descriptor(tag, "hashtree", {
            "partition": name, "dm_verity_version": ver, "image_size": isz, "tree_offset": toff,
            "tree_size": tsz, "data_block_size": dbs, "hash_block_size": hbs,
            "fec_num_roots": fec_roots, "fec_offset": fec_off, "fec_size": fec_sz,
            "hash_algorithm": alg, "salt": salt.hex(), "root_digest": root.hex(), "flags": fl})
    if tag == 2:
        isz = struct.unpack_from(">Q", b, 0)[0]
        alg = _cstr(b[8:40])
        nl, sl, dl, fl = struct.unpack_from(">IIII", b, 40)
        p = 116
        return Descriptor(tag, "hash", {
            "partition": b[p:p + nl].decode(), "image_size": isz, "hash_algorithm": alg,
            "salt": b[p + nl:p + nl + sl].hex(), "digest": b[p + nl + sl:p + nl + sl + dl].hex(),
            "flags": fl})
    if tag == 3:
        fl, ln = struct.unpack_from(">II", b, 0)
        return Descriptor(tag, "kernel_cmdline", {"flags": fl, "cmdline": b[8:8 + ln].decode("utf-8", "replace")})
    if tag == 4:
        loc, nl, kl, fl = struct.unpack_from(">IIII", b, 0)
        p = 76
        key = b[p + nl:p + nl + kl]
        return Descriptor(tag, "chain_partition", {
            "partition": b[p:p + nl].decode(), "rollback_index_location": loc,
            "public_key_sha1": hashlib.sha1(key).hexdigest(), "flags": fl})
    return Descriptor(tag, "unknown", {"size": len(b)})


def read_footer(f: BinaryIO, size: int) -> Optional[dict]:
    if size < FOOTER_SIZE:
        return None
    f.seek(size - FOOTER_SIZE)
    b = f.read(FOOTER_SIZE)
    if b[:4] != FOOTER_MAGIC:
        return None
    maj, mnr, orig, voff, vsz = struct.unpack_from(">IIQQQ", b, 4)
    return {"version": "%d.%d" % (maj, mnr), "original_image_size": orig,
            "vbmeta_offset": voff, "vbmeta_size": vsz}


def vbmeta_from_image(src) -> Optional[VBMeta]:
    """vbmeta embedded in a partition image (AVB footer) or a bare vbmeta image.

    ``src`` is a path or a seekable binary file object.
    """
    f, close = _open(src)
    try:
        f.seek(0, 2)
        size = f.tell()
        f.seek(0)
        if f.read(4) == VBMETA_MAGIC:
            f.seek(0)
            return parse_vbmeta(f.read())
        ft = read_footer(f, size)
        if not ft:
            return None
        f.seek(ft["vbmeta_offset"])
        return parse_vbmeta(f.read(ft["vbmeta_size"]))
    finally:
        if close:
            f.close()


def _open(src):
    if isinstance(src, (str, bytes)) and not hasattr(src, "read"):
        return open(src, "rb"), True
    return src, False


def _leaf_level(f: BinaryIO, image_size: int, alg: str, salt: bytes, dbs: int,
                read_chunk: int = 8 << 20) -> bytes:
    base = hashlib.new(alg, salt)
    level = bytearray()
    f.seek(0)
    left = image_size
    while left:
        buf = f.read(min(read_chunk, left))
        if not buf:
            raise AvbError("image shorter than the hashtree image_size")
        left -= len(buf)
        mv = memoryview(buf)
        for i in range(0, len(buf), dbs):
            blk = mv[i:i + dbs]
            h = base.copy()
            h.update(blk)
            if len(blk) < dbs:
                h.update(bytes(dbs - len(blk)))
            level += h.digest()
    return bytes(level)


def _root_from_level(level: bytes, alg: str, salt: bytes, hbs: int) -> bytes:
    """Hash upwards from one tree level (padded to hash blocks) to the root digest."""
    base = hashlib.new(alg, salt)
    level = bytearray(level)
    while True:
        if len(level) % hbs:
            level += bytes(hbs - len(level) % hbs)
        if len(level) <= hbs:
            break
        nxt = bytearray()
        mv = memoryview(bytes(level))
        for i in range(0, len(mv), hbs):
            h = base.copy()
            h.update(mv[i:i + hbs])
            nxt += h.digest()
        level = nxt
    h = base.copy()
    h.update(bytes(level))
    return h.digest()


def _hashtree_root(f: BinaryIO, image_size: int, alg: str, salt: bytes,
                   dbs: int, hbs: int, read_chunk: int = 8 << 20) -> bytes:
    return _root_from_level(_leaf_level(f, image_size, alg, salt, dbs, read_chunk), alg, salt, hbs)


def level_sizes(image_size: int, dbs: int, hbs: int, dsz: int) -> list:
    """Sizes of the stored hash-tree levels, leaves first (avbtool calc_hash_level_offsets)."""
    sizes = []
    size = image_size
    while size > hbs:
        nblocks = (size + dbs - 1) // dbs if not sizes else (size + hbs - 1) // hbs
        lsz = (nblocks * dsz + hbs - 1) // hbs * hbs
        sizes.append(lsz)
        size = lsz
    return sizes


MAX_FEC_BLOCKS = 64


def verify_image(src, desc: dict) -> dict:
    """Verify an image (path or file object) against a hashtree or hash descriptor.

    Hashtree images whose data differs from the tree in a few blocks are checked further:
    the stored tree must hash to the signed root, and every differing block must be
    restored by the image's own FEC data to a block whose hash matches the stored leaf.
    That is reported as ``ok`` with the corrected block list (Samsung stamps a small header
    into block 0 of some ext4 images after the tree is built; the device's dm-verity FEC
    corrects it on read).
    """
    alg = desc["hash_algorithm"]
    salt = bytes.fromhex(desc["salt"])
    f, close = _open(src)
    try:
        f.seek(0)
        if "root_digest" in desc:
            if desc["image_size"] == 0:
                return {"ok": True, "method": "hashtree", "note": "empty"}
            leaves = _leaf_level(f, desc["image_size"], alg, salt, desc["data_block_size"])
            got = _root_from_level(leaves, alg, salt, desc["hash_block_size"])
            res = {"ok": got.hex() == desc["root_digest"], "method": "hashtree",
                   "computed": got.hex(), "expected": desc["root_digest"]}
            if not res["ok"]:
                res.update(_fec_repair(f, desc, leaves, alg, salt))
            return res
        h = hashlib.new(alg, salt)
        left = desc["image_size"]
        while left:
            b = f.read(min(8 << 20, left))
            if not b:
                break
            h.update(b)
            left -= len(b)
        return {"ok": h.hexdigest() == desc["digest"] and left == 0, "method": "hash",
                "computed": h.hexdigest(), "expected": desc["digest"]}
    finally:
        if close:
            f.close()


def _fec_repair(f: BinaryIO, desc: dict, leaves: bytes, alg: str, salt: bytes) -> dict:
    from . import fec
    dsz = hashlib.new(alg).digest_size
    sizes = level_sizes(desc["image_size"], desc["data_block_size"], desc["hash_block_size"], dsz)
    if not sizes or desc["tree_size"] != sum(sizes):
        return {"fec": "tree layout not understood"}
    f.seek(desc["tree_offset"] + sum(sizes[1:]))  # leaves are stored last
    stored = f.read(len(leaves))
    if _root_from_level(stored, alg, salt, desc["hash_block_size"]).hex() != desc["root_digest"]:
        return {"fec": "stored hash tree does not match the signed root"}
    bad = [i for i in range(len(leaves) // dsz) if leaves[i * dsz:(i + 1) * dsz] != stored[i * dsz:(i + 1) * dsz]]
    if len(bad) > MAX_FEC_BLOCKS:
        return {"fec": "%d blocks differ from the tree; not attempting correction" % len(bad)}
    if not desc.get("fec_size") or not desc.get("fec_num_roots"):
        return {"fec": "no FEC data", "differing_blocks": bad}
    fixed = []
    for b in bad:
        try:
            blk = fec.correct_block(f, b, desc["fec_offset"], desc["fec_offset"], desc["fec_size"],
                                    desc["fec_num_roots"])
        except fec.FecError as ex:
            return {"fec": str(ex), "differing_blocks": bad}
        h = hashlib.new(alg, salt)
        h.update(blk or b"")
        if blk is None or h.digest() != stored[b * dsz:(b + 1) * dsz]:
            return {"fec": "block %d not correctable" % b, "differing_blocks": bad}
        f.seek(b * desc["data_block_size"])
        shipped = f.read(desc["data_block_size"])
        d = fec.describe_diff(blk, shipped)
        fixed.append({"block": b, "differing_bytes": d["differing_bytes"],
                      "byte_range": [d["first"], d["last"]]})
    return {"ok": True, "method": "hashtree+fec", "fec_corrected_blocks": fixed,
            "note": "image matches the signed tree except for FEC-correctable blocks"}
