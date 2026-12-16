"""Samsung secure-world application containers ("trustlets").

TEEGRIS SEC2 / SEC3 (``/vendor/tee``, ``/vendor/tee/driver``), verified on the A35::

    +0x00  "SEC2" | "SEC3"
    +0x04  u32 BE  ELF size
    +0x08  ELF image (an AArch64/ARM shared object with TA_property sections)
    SEC3 only:  u32 BE, u32 BE    signed extension words (seen: 4, 11)
    u8 n, char[n]                 "<profile>:<authority>" identity, e.g. samsung_drv:samsung_drv
    u16 BE m, signature           SEC2: over SHA-256(ELF); SEC3: over SHA-256(ELF || ext words)
                                  Exynos 1380: DER ECDSA-P256; Exynos 9820: RSA-2048 (SEC2
                                  PKCS#1 v1.5, SEC3 PSS)
    u16 BE k, DER X.509 cert      leaf certificate (1380: issuer s5e8835root / s5e8835dlroot;
                                  9820: RSA issuer "root")

The leaf certificate chains to self-signed roots shipped in ``librootcert.so`` inside
the BL package's tzar.img, so every TA can be verified end to end.

Also recognised: Trustonic Kinibi MCLF trustlets (``/vendor/app/mcRegistry``) and an
encrypted container (magic 0x1e5be310, seen for the PRVTEE TA).
"""
from __future__ import annotations

import hashlib
import struct
from typing import Dict, List, Optional

from . import ecdsa, elf

SEC_MAGICS = (b"SEC2", b"SEC3")
MCLF_MAGIC = b"MCLF"
ENC_MAGIC = struct.pack("<I", 0x1E5BE310)

# roots registered by the pipeline (from librootcert.so); keyed by serial, several roots
# may share a subject name (the Exynos 9820 generation ships two RSA roots named "root")
_ROOTS: Dict[str, dict] = {}


def register_roots(certs: List[dict]) -> None:
    for c in certs:
        _ROOTS[c["serial"] + "/" + c["subject"]] = c


def roots() -> Dict[str, dict]:
    return dict(_ROOTS)


def detect(data: bytes) -> Optional[str]:
    h = data[:4]
    if h in SEC_MAGICS and len(data) > 12 and data[8:12] == b"\x7fELF":
        return h.decode()
    if h == MCLF_MAGIC:
        return "MCLF"
    if h == ENC_MAGIC and len(data) > 16:
        return "ENC"
    return None


def _uuid_str(b: bytes) -> str:
    h = b.hex()
    return "%s-%s-%s-%s-%s" % (h[:8], h[8:12], h[12:16], h[16:20], h[20:])


def _cstr(b: bytes) -> str:
    return b.split(b"\0", 1)[0].decode("utf-8", "replace").rstrip()


def ta_properties(e: elf.ElfFile) -> Optional[dict]:
    b = e.section("TA_property")
    if not b or len(b) < 116:
        return None
    single, multi, keep, _pad = b[16:20]
    data_size, stack_size = struct.unpack_from("<Ii", b, 20)
    u44, u48, u4c, u50 = struct.unpack_from("<IIII", b, 0x44)
    return {"uuid": _uuid_str(b[:16]), "single_instance": bool(single), "multi_session": bool(multi),
            "instance_keep_alive": bool(keep),
            "data_size": None if data_size == 0xFFFFFFFF else data_size,
            "stack_size": stack_size, "version": _cstr(b[0x1C:0x30]),
            "description": _cstr(b[0x30:0x44]), "group": _cstr(b[0x54:0x74]),
            "unknown_0x44": u44, "unknown_0x48": u48, "unknown_0x4c": u4c, "unknown_0x50": u50}


def custom_properties(e: elf.ElfFile) -> List[dict]:
    b = e.section("Custom_TA_property")
    out = []
    if not b:
        return out
    p = 0
    while p + 72 <= len(b):
        name = _cstr(b[p:p + 64])
        if not name:
            break
        typ, ln = struct.unpack_from("<II", b, p + 64)
        val = b[p + 72:p + 72 + ln]
        ent = {"name": name, "type": typ, "raw": val.hex()}
        if ln == 4:
            ent["value"] = struct.unpack("<I", val)[0]
        out.append(ent)
        p += (72 + ln + 3) & ~3
    return out


def _verify_chain(cert: dict) -> dict:
    issuer_cn = [p.split("=", 1)[1] for p in cert["issuer"].split(", ") if p.startswith("CN=")]
    issuer_cn = issuer_cn[0] if issuer_cn else None
    cands = [r for r in _ROOTS.values() if r["subject"] == cert["issuer"]]
    if not cands:
        return {"issuer": issuer_cn, "ok": None, "note": "issuer root not available (extract tzar too)"}
    for r in cands:
        try:
            if ecdsa.verify_cert_sig(cert, r):
                return {"issuer": issuer_cn, "ok": True, "root_serial": r["serial"]}
        except (ecdsa.DerError, ValueError):
            continue
    return {"issuer": issuer_cn, "ok": False}


def _sec_trailer(d: bytes, q: int):
    """Parse the identity / signature / certificate trailer starting at ``q``::

        u8 n, id[n], u16be m, sig[m], u16be k, cert[k]      (must end exactly at EOF)

    Same on both generations; only the signature scheme differs (ECDSA-P256 DER on the
    Exynos 1380, RSA-2048 PKCS#1 v1.5 or PSS on the Exynos 9820).
    """
    nl = d[q]
    ident = d[q + 1:q + 1 + nl].decode("utf-8", "replace")
    p = q + 1 + nl
    sl = struct.unpack_from(">H", d, p)[0]
    sig = d[p + 2:p + 2 + sl]
    cl = struct.unpack_from(">H", d, p + 2 + sl)[0]
    end = p + 4 + sl + cl
    if end != len(d):
        raise ValueError("trailer ends at %d, file is %d bytes" % (end, len(d)))
    return ident, sig, d[p + 4 + sl:end], end


def parse(data: bytes, path: str = "") -> dict:
    fmt = detect(data)
    if fmt in ("SEC2", "SEC3"):
        return _parse_sec(data, fmt)
    if fmt == "MCLF":
        return _parse_mclf(data, path)
    if fmt == "ENC":
        return _parse_enc(data)
    return {"ok": False, "errors": ["not a recognised trustlet container"], "format": None}


def _parse_sec(d: bytes, fmt: str) -> dict:
    errs: List[str] = []
    out: dict = {"format": fmt}
    n = struct.unpack_from(">I", d, 4)[0]
    e_end = 8 + n
    if e_end > len(d):
        return {"ok": False, "errors": ["ELF size past end of file"], "format": fmt}
    elf_bytes = d[8:e_end]
    q = e_end
    ext = b""
    try:
        if fmt == "SEC3":
            ext = d[q:q + 8]
            out["sec3_ext"] = list(struct.unpack(">II", ext))
            q += 8
        ident, sig, cert_der, q = _sec_trailer(d, q)
    except (IndexError, struct.error, ValueError) as ex:
        return {"ok": False, "errors": ["unparsable trailer: %s" % ex], "format": fmt}
    prof, _, auth = ident.partition(":")
    out.update({"identity": ident, "profile": prof, "authority": auth, "elf_size": n,
                "elf_sha256": hashlib.sha256(elf_bytes).hexdigest()})
    ec = elf.check(elf_bytes)
    out["elf"] = ec["info"]
    if not ec["ok"]:
        errs += ["ELF: " + x for x in ec["errors"]]
    try:
        ef = elf.ElfFile(elf_bytes)
        tp = ta_properties(ef)
        if tp:
            out["ta_properties"] = tp
        cp = custom_properties(ef)
        if cp:
            out["custom_properties"] = cp
    except elf.ElfError:
        pass
    try:
        cert = ecdsa.parse_cert(cert_der)
        out["certificate"] = {k: cert[k] for k in ("subject", "issuer", "serial", "not_before",
                                                    "not_after", "key_alg", "curve", "sig_alg")}
        digest = hashlib.sha256(elf_bytes + ext).digest()
        sig_ok = ecdsa.verify_with(cert, digest, sig, "sha256")
        out["signature"] = {"ok": sig_ok, "algorithm": "RSA" if cert["key_alg"] == "rsaEncryption" else "ECDSA",
                            "signed": "sha256(elf%s)" % (" || ext" if ext else "")}
        if not sig_ok:
            errs.append("signature does not verify with the embedded certificate")
        out["chain"] = _verify_chain(cert)
        if out["chain"]["ok"] is False:
            errs.append("leaf certificate is not signed by root %s" % out["chain"]["issuer"])
    except (ecdsa.DerError, ValueError, IndexError, struct.error) as ex:
        errs.append("certificate/signature unreadable: %s" % ex)
    out["elf_bytes"] = elf_bytes
    out["ok"] = not errs
    out["errors"] = errs
    return out


def _parse_mclf(d: bytes, path: str) -> dict:
    errs: List[str] = []
    if len(d) < 76:
        return {"ok": False, "errors": ["MCLF header truncated"], "format": "MCLF"}
    ver = struct.unpack_from("<I", d, 4)[0]
    (flags, mem, svc, inst) = struct.unpack_from("<IIII", d, 8)
    uuid = d[24:40]
    drv, thr, ts, tl, ds, dl, bss, entry, sver = struct.unpack_from("<9I", d, 40)
    out = {"format": "MCLF", "version": "%d.%d" % (ver >> 16, ver & 0xFFFF), "flags": flags,
           "mem_type": mem, "service_type": svc, "instances": inst, "uuid": uuid.hex(),
           "driver_id": drv, "threads": thr, "text": [hex(ts), tl], "data": [hex(ds), dl],
           "bss": bss, "entry": hex(entry), "service_version": sver}
    sig = len(d) - tl - dl
    out["signature_block"] = sig
    if sig < 0:
        errs.append("text+data longer than file")
    elif sig not in (523, 0x100, 0x20B):
        errs.append("unexpected trailer size %d (expected 523-byte signature block)" % sig)
    if not ts <= entry < ts + tl:
        errs.append("entry point outside text segment")
    name = path.rsplit("/", 1)[-1].split(".")[0].lower()
    if name and len(name) == 32 and name != uuid.hex():
        errs.append("file name does not match header UUID")
    out["ok"] = not errs
    out["errors"] = errs
    return out


def _parse_enc(d: bytes) -> dict:
    _m, tag, size, _z = struct.unpack_from("<IIII", d, 0)
    hdr = len(d) - size
    out = {"format": "ENC", "tag": "0x%08x" % tag, "payload_size": size, "header_size": hdr,
           "note": "encrypted container; contents opaque"}
    errs = []
    if not 0 < hdr < 0x1000:
        errs.append("payload size field inconsistent with file size")
    out["ok"] = None if not errs else False
    out["errors"] = errs
    return out
