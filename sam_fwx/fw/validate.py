"""Content type detection and validation for every extracted file.

Each validator returns ``{"ok": bool|None, "errors": [...], "info": {...}}``.
``ok`` is None when a format has no meaningful integrity check (opaque blobs).
The checks are chosen to catch extraction errors: CRCs in zips, dex adler32/SHA-1,
exact structural parses for ELF / trustlets / binary policies, syntax for text
policy files.
"""
from __future__ import annotations

import hashlib
import io
import re
import struct
import xml.etree.ElementTree as ET
import zipfile
import zlib
from typing import Callable, Dict, Optional

from . import elf, sepolicy_bin, trustlet

DEX_MAGIC = b"dex\x0a"
CONTEXT_RE = re.compile(r"^u:[A-Za-z0-9_]+:[A-Za-z0-9_.\-]+(:s0(-s0)?(:c[0-9,.c\-]+)*)?$")


def result(ok, errors=None, info=None) -> dict:
    return {"ok": ok, "errors": list(errors or []), "info": dict(info or {})}


# ---- detection -------------------------------------------------------------------------------

def detect(path: str, data: bytes) -> str:
    name = path.rsplit("/", 1)[-1]
    head = data[:16]
    if trustlet.detect(data):
        return "trustlet"
    if head[:4] == b"\x7fELF":
        return "elf"
    if head[:4] == b"PK\x03\x04" or (head[:4] == b"PK\x05\x06"):
        return "zip"
    if head[:4] == b"dex\n":
        return "dex"
    if len(data) >= 4 and struct.unpack_from("<I", data, 0)[0] == sepolicy_bin.MAGIC:
        return "selinux-policy"
    if name.endswith(".cil"):
        return "cil"
    if name.endswith(".xml"):
        return "xml"
    if name.endswith(".sha256"):
        return "sha256"
    if name.endswith(".prop"):
        return "prop"
    if name.endswith(".tzrc"):
        return "tzrc"
    if name.endswith(("_contexts", "file_contexts")) or name in ("vndservice_contexts",):
        return "contexts"
    if _is_text(data):
        return "text"
    return "binary"


def _is_text(data: bytes) -> bool:
    if not data:
        return True
    sample = data[:65536]
    if b"\0" in sample:
        return False
    try:
        sample.decode("utf-8")
        return True
    except UnicodeDecodeError:
        # tolerate a multi-byte sequence cut at the sample boundary
        try:
            sample[:-4].decode("utf-8")
            return True
        except UnicodeDecodeError:
            return False


# ---- validators ------------------------------------------------------------------------------

def v_elf(data: bytes, path: str = "") -> dict:
    r = elf.check(data)
    return result(r["ok"], r["errors"], r["info"])


def v_dex(data: bytes, path: str = "") -> dict:
    """Check adler32 + SHA-1 of every dex (v041 files are containers of several dexes)."""
    if len(data) < 0x70 or data[:4] != DEX_MAGIC:
        return result(False, ["not a dex file"])
    errs = []
    sections = []
    off = 0
    while off < len(data):
        if data[off:off + 4] != DEX_MAGIC:
            errs.append("no dex header at 0x%x" % off)
            break
        ver = data[off + 4:off + 7].decode("ascii", "replace")
        checksum, = struct.unpack_from("<I", data, off + 8)
        file_size, header_size = struct.unpack_from("<II", data, off + 32)
        if file_size < 0x70 or off + file_size > len(data):
            errs.append("dex at 0x%x: file_size %d out of range" % (off, file_size))
            break
        body = data[off:off + file_size]
        if zlib.adler32(body[12:]) & 0xFFFFFFFF != checksum:
            errs.append("dex at 0x%x: adler32 checksum mismatch" % off)
        sec = {"offset": off, "version": ver, "size": file_size,
               "class_defs": struct.unpack_from("<I", data, off + 0x60)[0]}
        if hashlib.sha1(body[32:]).digest() != body[12:32]:
            # The adler32 (which covers the SHA-1 field) still matching means the bytes are
            # exactly what the last tool wrote; AOSP's hiddenapi rewrites boot-classpath dex
            # and updates only the checksum. Record it, do not fail.
            sec["sha1_stale"] = True
        sections.append(sec)
        if not ver.isdigit() or int(ver) < 41:
            if file_size != len(data):
                errs.append("dex file_size %d != actual %d" % (file_size, len(data)))
            break
        off += file_size
    info = {"version": sections[0]["version"] if sections else None,
            "sections": len(sections), "class_defs": sum(x["class_defs"] for x in sections)}
    if any(x.get("sha1_stale") for x in sections):
        info["sha1_stale"] = True
        info["note"] = "SHA-1 signature not updated after post-processing (adler32 verified)"
    return result(not errs, errs, info)


def v_zip(data: bytes, path: str = "") -> dict:
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as e:
        return result(False, [str(e)])
    errs = []
    infos = z.infolist()
    dexes = {}
    try:
        for zi in infos:
            with z.open(zi) as f:
                b = f.read()   # zipfile verifies each entry's CRC32 at EOF
            if len(b) != zi.file_size:
                errs.append("%s: size mismatch" % zi.filename)
            if re.fullmatch(r"classes\d*\.dex", zi.filename):
                dr = v_dex(b)
                dexes[zi.filename] = {"ok": dr["ok"], "class_defs": dr["info"].get("class_defs"),
                                      "version": dr["info"].get("version")}
                if dr["info"].get("sha1_stale"):
                    dexes[zi.filename]["sha1_stale"] = True
                errs += ["%s: %s" % (zi.filename, e) for e in dr["errors"]]
    except (zipfile.BadZipFile, zlib.error, EOFError, NotImplementedError) as e:
        errs.append(str(e))
    info = {"entries": len(infos), "dex": dexes}
    if "AndroidManifest.xml" in z.namelist():
        info["android_manifest"] = True
    if "apex_manifest.pb" in z.namelist() or "apex_payload.img" in z.namelist():
        info["apex"] = True
    return result(not errs, errs, info)


def _cil_tokens(text: str):
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c in " \t\r\n":
            i += 1
        elif c == ";":
            j = text.find("\n", i)
            i = n if j == -1 else j + 1
        elif c in "()":
            yield c
            i += 1
        elif c == '"':
            j = text.find('"', i + 1)
            if j == -1:
                raise ValueError("unterminated string")
            yield text[i:j + 1]
            i = j + 1
        else:
            j = i
            while j < n and text[j] not in " \t\r\n()\";":
                j += 1
            yield text[i:j]
            i = j


def v_cil(data: bytes, path: str = "") -> dict:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as e:
        return result(False, ["not UTF-8: %s" % e])
    depth = 0
    stmts: Dict[str, int] = {}
    expect_kw = False
    errs = []
    try:
        for t in _cil_tokens(text):
            if t == "(":
                depth += 1
                expect_kw = depth == 1
            elif t == ")":
                depth -= 1
                if depth < 0:
                    errs.append("unbalanced ')'")
                    break
            else:
                if depth == 0:
                    errs.append("atom outside a statement: %r" % t[:40])
                    break
                if expect_kw:
                    stmts[t] = stmts.get(t, 0) + 1
                    expect_kw = False
    except ValueError as e:
        errs.append(str(e))
    if depth > 0:
        errs.append("%d unclosed '('" % depth)
    total = sum(stmts.values())
    top = dict(sorted(stmts.items(), key=lambda kv: -kv[1])[:12])
    return result(not errs, errs, {"statements": total, "by_keyword": top})


def v_contexts(data: bytes, path: str = "") -> dict:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as e:
        return result(False, ["not UTF-8: %s" % e])
    name = path.rsplit("/", 1)[-1]
    errs = []
    n = 0
    seapp = "seapp_contexts" in name
    file_ctx = name.endswith("file_contexts")
    for lineno, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        n += 1
        toks = s.split()
        if seapp:
            if not all("=" in t for t in toks):
                errs.append("line %d: expected key=value tokens" % lineno)
            continue
        if len(toks) < 2:
            errs.append("line %d: fewer than 2 fields" % lineno)
            continue
        ctx = [t for t in toks[1:] if CONTEXT_RE.match(t) or t == "<<none>>"]
        if not ctx:
            errs.append("line %d: no SELinux context field" % lineno)
        if file_ctx:
            try:
                re.compile(toks[0])
            except re.error as e:
                errs.append("line %d: bad regex (%s)" % (lineno, e))
        if len(errs) > 20:
            errs.append("... (truncated)")
            break
    return result(not errs, errs, {"entries": n})


def v_xml(data: bytes, path: str = "") -> dict:
    try:
        root = ET.fromstring(data)
    except ET.ParseError as e:
        return result(False, [str(e)])
    return result(True, [], {"root": root.tag, "children": len(list(root))})


def v_sha256(data: bytes, path: str = "") -> dict:
    s = data.decode("ascii", "replace").strip()
    ok = bool(re.fullmatch(r"[0-9a-f]{64}", s))
    return result(ok, [] if ok else ["not a sha256 hex digest"], {"digest": s if ok else None})


def v_prop(data: bytes, path: str = "") -> dict:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as e:
        return result(False, [str(e)])
    props = {}
    errs = []
    for i, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#") or s.startswith("import "):
            continue
        if "=" not in s:
            errs.append("line %d: no '='" % i)
            continue
        k, v = s.split("=", 1)
        props[k.strip()] = v.strip()
    return result(not errs, errs, {"properties": len(props)})


def v_text(data: bytes, path: str = "") -> dict:
    try:
        data.decode("utf-8")
        return result(True, [], {"lines": data.count(b"\n")})
    except UnicodeDecodeError as e:
        return result(False, [str(e)])


def v_selinux_policy(data: bytes, path: str = "") -> dict:
    try:
        p = sepolicy_bin.Policy(data)
    except sepolicy_bin.PolicyError as e:
        return result(False, [str(e)])
    info = {"target": p.target, "version": p.version, "mls": p.mls, "complete_parse": p.complete,
            "counts": {k: len(v) for k, v in p.symtabs.items()}}
    if p.complete:
        info["rules"] = len(p.avrules)
    return result(True, [], info)


def v_trustlet(data: bytes, path: str = "") -> dict:
    t = trustlet.parse(data, path)
    return result(t["ok"], t["errors"], {k: v for k, v in t.items() if k not in ("ok", "errors", "elf_bytes")})


VALIDATORS: Dict[str, Callable[[bytes, str], dict]] = {
    "elf": v_elf, "dex": v_dex, "zip": v_zip, "cil": v_cil, "contexts": v_contexts,
    "xml": v_xml, "sha256": v_sha256, "prop": v_prop, "text": v_text, "tzrc": v_text,
    "selinux-policy": v_selinux_policy, "trustlet": v_trustlet,
}


def validate(path: str, data: bytes, kind: Optional[str] = None) -> dict:
    kind = kind or detect(path, data)
    fn = VALIDATORS.get(kind)
    r = fn(data, path) if fn else result(None, [], {})
    r["type"] = kind
    return r
