"""Minimal ELF reader with structural validation.

Validation is deliberately strict about bounds: every program header segment,
every non-NOBITS section and the dynamic/string tables must lie inside the file,
so a truncated or mis-decompressed file cannot pass.
"""
from __future__ import annotations

import struct
from typing import Dict, List, Optional

MACHINES = {3: "x86", 8: "mips", 40: "arm", 62: "x86_64", 183: "aarch64", 243: "riscv"}
TYPES = {0: "NONE", 1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}
PT_LOAD, PT_DYNAMIC, PT_NOTE = 1, 2, 4
SHT_NOBITS = 8
DT_NEEDED, DT_STRTAB, DT_STRSZ, DT_SONAME = 1, 5, 10, 14


class ElfError(ValueError):
    pass


class ElfFile:
    def __init__(self, data: bytes):
        if len(data) < 0x34 or data[:4] != b"\x7fELF":
            raise ElfError("no ELF magic")
        self.data = data
        cls, enc = data[4], data[5]
        if cls not in (1, 2) or enc not in (1, 2):
            raise ElfError("bad ELF class/encoding")
        self.bits = 32 if cls == 1 else 64
        e = "<" if enc == 1 else ">"
        self.e = e
        if self.bits == 32:
            f = struct.unpack_from(e + "HHIIIIIHHHHHH", data, 16)
        else:
            if len(data) < 0x40:
                raise ElfError("truncated ELF64 header")
            f = struct.unpack_from(e + "HHIQQQIHHHHHH", data, 16)
        (self.type, self.machine, _ver, self.entry, self.phoff, self.shoff, self.flags,
         self.ehsize, self.phentsize, self.phnum, self.shentsize, self.shnum, self.shstrndx) = f
        self.phdrs: List[dict] = []
        self.shdrs: List[dict] = []
        self._parse_phdrs()
        self._parse_shdrs()

    # ---- headers -------------------------------------------------------------------------
    def _parse_phdrs(self) -> None:
        if not self.phnum:
            return
        need = 32 if self.bits == 32 else 56
        if self.phentsize < need:
            raise ElfError("phentsize too small")
        if self.phoff + self.phnum * self.phentsize > len(self.data):
            raise ElfError("program headers past end of file")
        for i in range(self.phnum):
            o = self.phoff + i * self.phentsize
            if self.bits == 32:
                t, off, va, pa, fs, ms, fl, al = struct.unpack_from(self.e + "8I", self.data, o)
            else:
                t, fl, off, va, pa, fs, ms, al = struct.unpack_from(self.e + "IIQQQQQQ", self.data, o)
            self.phdrs.append(dict(type=t, offset=off, vaddr=va, filesz=fs, memsz=ms, flags=fl, align=al))

    def _parse_shdrs(self) -> None:
        if not self.shnum or not self.shoff:
            return
        need = 40 if self.bits == 32 else 64
        if self.shentsize < need:
            raise ElfError("shentsize too small")
        if self.shoff + self.shnum * self.shentsize > len(self.data):
            raise ElfError("section headers past end of file")
        for i in range(self.shnum):
            o = self.shoff + i * self.shentsize
            if self.bits == 32:
                nm, t, fl, addr, off, sz, link, info, al, es = struct.unpack_from(self.e + "10I", self.data, o)
            else:
                nm, t, fl, addr, off, sz, link, info, al, es = struct.unpack_from(self.e + "IIQQQQIIQQ", self.data, o)
            self.shdrs.append(dict(name_off=nm, type=t, flags=fl, addr=addr, offset=off, size=sz,
                                   link=link, info=info, entsize=es))
        if self.shstrndx < len(self.shdrs):
            st = self.shdrs[self.shstrndx]
            tab = self.data[st["offset"]:st["offset"] + st["size"]]
            for s in self.shdrs:
                s["name"] = _cstr_at(tab, s["name_off"])

    # ---- queries -------------------------------------------------------------------------
    def section(self, name: str) -> Optional[bytes]:
        for s in self.shdrs:
            if s.get("name") == name and s["type"] != SHT_NOBITS:
                return self.data[s["offset"]:s["offset"] + s["size"]]
        return None

    def _vaddr_to_off(self, va: int) -> Optional[int]:
        for p in self.phdrs:
            if p["type"] == PT_LOAD and p["vaddr"] <= va < p["vaddr"] + p["filesz"]:
                return p["offset"] + (va - p["vaddr"])
        return None

    def dynamic(self) -> List[tuple]:
        dyn = None
        for p in self.phdrs:
            if p["type"] == PT_DYNAMIC:
                dyn = self.data[p["offset"]:p["offset"] + p["filesz"]]
        if dyn is None:
            dyn = self.section(".dynamic")
        if not dyn:
            return []
        fmt, sz = (self.e + "iI", 8) if self.bits == 32 else (self.e + "qQ", 16)
        out = []
        for o in range(0, len(dyn) - sz + 1, sz):
            tag, val = struct.unpack_from(fmt, dyn, o)
            if tag == 0:
                break
            out.append((tag, val))
        return out

    def _dynstr(self, dyn: List[tuple]) -> bytes:
        d = dict((t, v) for t, v in dyn if t in (DT_STRTAB, DT_STRSZ))
        if DT_STRTAB in d:
            off = self._vaddr_to_off(d[DT_STRTAB])
            if off is not None:
                return self.data[off:off + d.get(DT_STRSZ, 0x10000)]
        return self.section(".dynstr") or b""

    def needed(self) -> List[str]:
        dyn = self.dynamic()
        s = self._dynstr(dyn)
        return [_cstr_at(s, v) for t, v in dyn if t == DT_NEEDED]

    def soname(self) -> Optional[str]:
        dyn = self.dynamic()
        s = self._dynstr(dyn)
        for t, v in dyn:
            if t == DT_SONAME:
                return _cstr_at(s, v)
        return None

    def build_id(self) -> Optional[str]:
        for p in self.phdrs:
            if p["type"] != PT_NOTE:
                continue
            n = self.data[p["offset"]:p["offset"] + p["filesz"]]
            o = 0
            while o + 12 <= len(n):
                nsz, dsz, typ = struct.unpack_from(self.e + "III", n, o)
                name = n[o + 12:o + 12 + nsz]
                d0 = o + 12 + ((nsz + 3) & ~3)
                if typ == 3 and name.startswith(b"GNU"):
                    return n[d0:d0 + dsz].hex()
                o = d0 + ((dsz + 3) & ~3)
        return None

    # ---- validation ----------------------------------------------------------------------
    def validate(self) -> List[str]:
        """Return a list of problems (empty = structurally valid)."""
        errs = []
        size = len(self.data)
        if self.type not in TYPES:
            errs.append("unknown e_type %d" % self.type)
        for i, p in enumerate(self.phdrs):
            if p["filesz"] and p["offset"] + p["filesz"] > size:
                errs.append("segment %d (type %d) extends past end of file" % (i, p["type"]))
            if p["type"] == PT_LOAD and p["filesz"] > p["memsz"]:
                errs.append("segment %d filesz > memsz" % i)
        for i, s in enumerate(self.shdrs):
            if s["type"] != SHT_NOBITS and s["type"] != 0 and s["offset"] + s["size"] > size:
                errs.append("section %d (%s) extends past end of file" % (i, s.get("name", "?")))
        if self.shdrs and self.shstrndx >= len(self.shdrs) and self.shstrndx != 0:
            errs.append("e_shstrndx out of range")
        if not self.phdrs and self.type in (2, 3):
            errs.append("executable/shared object without program headers")
        if self.type in (2, 3) and self.phdrs and not any(p["type"] == PT_LOAD for p in self.phdrs):
            errs.append("no PT_LOAD segment")
        # the file must at least cover every loadable byte
        end = max([p["offset"] + p["filesz"] for p in self.phdrs] +
                  [s["offset"] + s["size"] for s in self.shdrs if s["type"] not in (0, SHT_NOBITS)] + [0])
        if end > size:
            errs.append("content extends to 0x%x beyond file size 0x%x" % (end, size))
        try:
            self.needed()
        except (struct.error, IndexError) as ex:
            errs.append("dynamic section unreadable: %s" % ex)
        return errs

    def summary(self) -> dict:
        d = {"class": "ELF%d" % self.bits, "endian": "LE" if self.e == "<" else "BE",
             "type": TYPES.get(self.type, str(self.type)),
             "machine": MACHINES.get(self.machine, str(self.machine)), "entry": hex(self.entry)}
        try:
            so = self.soname()
            if so:
                d["soname"] = so
            nd = self.needed()
            if nd:
                d["needed"] = nd
            b = self.build_id()
            if b:
                d["build_id"] = b
        except (struct.error, IndexError):
            pass
        return d


def _cstr_at(tab: bytes, off: int) -> str:
    if off >= len(tab):
        return ""
    e = tab.find(b"\0", off)
    return tab[off:e if e != -1 else len(tab)].decode("utf-8", "replace")


def check(data: bytes) -> Dict:
    """Validate ``data`` as ELF; returns {"ok", "errors", "info"}."""
    try:
        e = ElfFile(data)
    except (ElfError, struct.error) as ex:
        return {"ok": False, "errors": [str(ex)], "info": {}}
    errs = e.validate()
    return {"ok": not errs, "errors": errs, "info": e.summary()}
