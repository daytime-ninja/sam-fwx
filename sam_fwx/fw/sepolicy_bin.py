"""SELinux binary policydb reader (kernel policy format).

Two users:
  * TEEGRIS ``/etc/policydb.bin`` from tzar.img: policy version 15 with the target
    string "SecureOS" instead of "SE Linux" (verified to parse to the exact end).
  * Android ``precompiled_sepolicy`` (modern versions): header and symbol tables
    are parsed; later sections are only length-checked when the version is newer
    than what the full walker supports.
"""
from __future__ import annotations

import struct
from typing import Dict, List, Optional, Tuple

MAGIC = 0xF97CFF8C
CONFIG_MLS = 1
AVTAB_ALLOWED, AVTAB_AUDITALLOW, AVTAB_AUDITDENY = 1, 2, 4
AVTAB_TRANSITION, AVTAB_MEMBER, AVTAB_CHANGE = 0x10, 0x20, 0x40
AVTAB_ENABLED = 0x8000
AVTAB_XPERMS = 0x0700
XPERM_NAMES = {0x100: "allowxperm", 0x200: "auditallowxperm", 0x400: "dontauditxperm"}
OCON_KINDS = ["isid", "fs", "port", "netif", "node", "fsuse", "node6", "ibpkey", "ibendport"]
AVTAB_NAMES = {1: "allow", 2: "auditallow", 4: "dontaudit", 0x10: "type_transition",
               0x20: "type_member", 0x40: "type_change"}
SYM_NAMES = ["commons", "classes", "roles", "types", "users", "bools", "levels", "cats"]


class PolicyError(ValueError):
    pass


class _R:
    def __init__(self, b: bytes):
        self.b = b
        self.p = 0

    def u32(self) -> int:
        if self.p + 4 > len(self.b):
            raise PolicyError("truncated at 0x%x" % self.p)
        v = struct.unpack_from("<I", self.b, self.p)[0]
        self.p += 4
        return v

    def u32s(self, n: int) -> List[int]:
        if self.p + 4 * n > len(self.b):
            raise PolicyError("truncated at 0x%x" % self.p)
        v = list(struct.unpack_from("<%dI" % n, self.b, self.p))
        self.p += 4 * n
        return v

    def u64(self) -> int:
        v = struct.unpack_from("<Q", self.b, self.p)[0]
        self.p += 8
        return v

    def raw(self, n: int) -> bytes:
        if n < 0 or self.p + n > len(self.b):
            raise PolicyError("string/bytes past end at 0x%x (len %d)" % (self.p, n))
        v = self.b[self.p:self.p + n]
        self.p += n
        return v

    def s(self, n: int) -> str:
        return self.raw(n).decode("utf-8", "replace")


def _ebitmap(r: _R) -> List[int]:
    mapsize, highbit, count = r.u32s(3)
    if mapsize != 64:
        raise PolicyError("ebitmap map size %d != 64 at 0x%x" % (mapsize, r.p))
    bits = []
    for _ in range(count):
        start = r.u32()
        m = r.u64()
        b = 0
        while m:
            if m & 1:
                bits.append(start + b)
            m >>= 1
            b += 1
    if bits and bits[-1] >= highbit:
        raise PolicyError("ebitmap bit beyond highbit")
    return bits


def _mls_range(r: _R) -> dict:
    items = r.u32()
    if items not in (1, 2):
        raise PolicyError("bad MLS range item count")
    sens = r.u32s(items)
    cats = [_ebitmap(r)]
    if items == 2:
        cats.append(_ebitmap(r))
    return {"sens": sens, "cats": cats}


class Policy:
    def __init__(self, data: bytes, full: bool = True):
        self.data = data
        r = _R(data)
        magic, ln = r.u32s(2)
        if magic != MAGIC:
            raise PolicyError("not a SELinux policydb (magic 0x%08x)" % magic)
        self.target = r.s(ln)
        self.version, self.config, self.sym_num, self.ocon_num = r.u32s(4)
        self.mls = bool(self.config & CONFIG_MLS)
        self.r = r
        self.symtabs: Dict[str, List[dict]] = {}
        self.avrules: List[dict] = []
        self.role_trans: List[Tuple[int, int, int]] = []
        self.role_allow: List[Tuple[int, int]] = []
        self.ocontexts: List[List[dict]] = []
        self.genfs: List[dict] = []
        self.complete = False
        if self.version > 33 and full:
            full = False  # newer on-disk sections (cond xperms, ...) not implemented
        if self.version >= 22:
            self.policycaps = _ebitmap(r)
        if self.version >= 23:
            self.permissive = _ebitmap(r)
        self._symtabs()
        if full:
            self._avtab_old() if self.version < 20 else self._avtab_new()
            if self.version >= 16:
                self._cond_list()
            self._roles()
            if self.version >= 25:
                self._filename_trans()
            self._ocontexts()
            self._genfs()
            if self.mls and self.version >= 19:
                self._range_trans()
            if self.version >= 20:
                self.type_attr_map = [_ebitmap(r) for _ in range(self.type_nprim)]
            if r.p != len(data):
                raise PolicyError("parsed to 0x%x of 0x%x bytes" % (r.p, len(data)))
            self.complete = True

    # ---- symbol tables -------------------------------------------------------------------
    def _symtabs(self) -> None:
        r = self.r
        readers = [self._common, self._class, self._role, self._type, self._user,
                   self._bool, self._level, self._cat]
        self.nprim: Dict[str, int] = {}
        for i in range(self.sym_num):
            nprim, nel = r.u32s(2)
            ents = [readers[i]() for _ in range(nel)]
            self.symtabs[SYM_NAMES[i]] = ents
            self.nprim[SYM_NAMES[i]] = nprim
        self.type_nprim = self.nprim.get("types", 0)

    def _perms(self, nel: int) -> Dict[int, str]:
        r = self.r
        out = {}
        for _ in range(nel):
            ln, val = r.u32s(2)
            out[val] = r.s(ln)
        return out

    def _common(self) -> dict:
        r = self.r
        ln, val, nprim, nel = r.u32s(4)
        return {"name": r.s(ln), "value": val, "perms": self._perms(nel)}

    def _expr(self) -> List[dict]:
        r = self.r
        n = r.u32()
        out = []
        for _ in range(n):
            et, attr, op = r.u32s(3)
            e = {"type": et, "attr": attr, "op": op}
            if et == 5:  # CEXPR_NAMES
                e["names"] = _ebitmap(r)
                if self.version >= 29:  # type_set: types, negset, flags
                    e["type_names"] = {"types": _ebitmap(r), "negset": _ebitmap(r), "flags": r.u32()}
            out.append(e)
        return out

    def _class(self) -> dict:
        r = self.r
        ln, ln2, val, nprim, nel, ncons = r.u32s(6)
        name = r.s(ln)
        common = r.s(ln2) if ln2 else None
        perms = self._perms(nel)
        cons = []
        for _ in range(ncons):
            permset = r.u32()
            cons.append({"perms": permset, "expr": self._expr()})
        vt = []
        if self.version >= 19:
            for _ in range(r.u32()):
                vt.append(self._expr())
        d = {"name": name, "value": val, "common": common, "perms": perms, "constraints": cons}
        if vt:
            d["validatetrans"] = vt
        if self.version >= 27:
            r.u32s(3)
        if self.version >= 28:
            r.u32()
        return d

    def _role(self) -> dict:
        r = self.r
        n = 3 if self.version >= 24 else 2
        f = r.u32s(n)
        name = r.s(f[0])
        return {"name": name, "value": f[1], "dominates": _ebitmap(r), "types": _ebitmap(r)}

    def _type(self) -> dict:
        r = self.r
        n = 4 if self.version >= 24 else 3
        f = r.u32s(n)
        name = r.s(f[0])
        return {"name": name, "value": f[1], "primary": f[2]}

    def _user(self) -> dict:
        r = self.r
        n = 3 if self.version >= 24 else 2
        f = r.u32s(n)
        name = r.s(f[0])
        d = {"name": name, "value": f[1], "roles": _ebitmap(r)}
        if self.mls:
            d["range"] = _mls_range(r)
            d["dfltlevel"] = self._level_datum()
        return d

    def _level_datum(self) -> dict:
        r = self.r
        sens = r.u32()
        return {"sens": sens, "cats": _ebitmap(r)}

    def _bool(self) -> dict:
        r = self.r
        val, state, ln = r.u32s(3)
        return {"name": r.s(ln), "value": val, "state": state}

    def _level(self) -> dict:
        r = self.r
        ln, isalias = r.u32s(2)
        name = r.s(ln)
        return {"name": name, "isalias": isalias, "level": self._level_datum()}

    def _cat(self) -> dict:
        r = self.r
        ln, val, isalias = r.u32s(3)
        return {"name": r.s(ln), "value": val, "isalias": isalias}

    # ---- rules ---------------------------------------------------------------------------
    def _avtab_old(self) -> None:
        r = self.r
        nel = r.u32()
        for _ in range(nel):
            items2 = r.u32()
            buf = r.u32s(items2)
            src, tgt, cls, val = buf[:4]
            rest = buf[4:]
            i = 0
            for bit in (AVTAB_ALLOWED, AVTAB_AUDITDENY, AVTAB_AUDITALLOW,
                        AVTAB_TRANSITION, AVTAB_CHANGE, AVTAB_MEMBER):
                if val & bit:
                    if i >= len(rest):
                        raise PolicyError("avtab entry missing datum")
                    self.avrules.append({"kind": AVTAB_NAMES[bit], "source": src, "target": tgt,
                                         "class": cls, "data": rest[i]})
                    i += 1
            if i != len(rest):
                raise PolicyError("avtab entry has %d unused words" % (len(rest) - i))

    def _avtab_item(self) -> dict:
        r = self.r
        src, tgt, cls, spec = struct.unpack("<HHHH", r.raw(8))
        kind = spec & ~AVTAB_ENABLED
        if kind & AVTAB_XPERMS:
            xspec, driver = r.raw(2)
            perms = r.u32s(8)
            return {"kind": XPERM_NAMES.get(kind, hex(kind)), "source": src, "target": tgt,
                    "class": cls, "xperms": {"specified": xspec, "driver": driver, "perms": perms}}
        if kind not in AVTAB_NAMES:
            raise PolicyError("avtab entry with unknown specifier 0x%x at 0x%x" % (spec, r.p))
        return {"kind": AVTAB_NAMES[kind], "source": src, "target": tgt, "class": cls, "data": r.u32()}

    def _avtab_new(self) -> None:
        r = self.r
        nel = r.u32()
        for _ in range(nel):
            self.avrules.append(self._avtab_item())

    def _cond_list(self) -> None:
        r = self.r
        self.conditionals = []
        for _ in range(r.u32()):
            state = r.u32()
            expr = [tuple(r.u32s(2)) for _e in range(r.u32())]
            lists = []
            for _l in range(2):
                n = r.u32()
                items = []
                for _k in range(n):
                    if self.version < 20:
                        items2 = r.u32()
                        r.u32s(items2)
                    else:
                        items.append(self._avtab_item())
                lists.append(items)
            self.conditionals.append({"state": state, "expr": expr, "true": lists[0], "false": lists[1]})

    def _filename_trans(self) -> None:
        r = self.r
        self.filename_trans = []
        if self.version >= 33:
            raise PolicyError("compressed filename transitions (v33) not handled")
        for _ in range(r.u32()):
            ln = r.u32()
            name = r.s(ln)
            st, tt, tc, ot = r.u32s(4)
            self.filename_trans.append({"name": name, "stype": st, "ttype": tt, "class": tc, "otype": ot})

    def _range_trans(self) -> None:
        r = self.r
        self.range_trans = []
        for _ in range(r.u32()):
            if self.version >= 21:
                st, tt, tc = r.u32s(3)
            else:
                st, tt = r.u32s(2)
                tc = 0
            self.range_trans.append({"stype": st, "ttype": tt, "class": tc, "range": _mls_range(r)})

    def _roles(self) -> None:
        r = self.r
        for _ in range(r.u32()):
            f = r.u32s(4 if self.version >= 26 else 3)
            self.role_trans.append(tuple(f))
        for _ in range(r.u32()):
            self.role_allow.append(tuple(r.u32s(2)))

    def _context(self) -> dict:
        u, ro, t = self.r.u32s(3)
        d = {"user": u, "role": ro, "type": t}
        if self.mls:
            d["range"] = _mls_range(self.r)
        return d

    def _ocontexts(self) -> None:
        r = self.r
        for i in range(self.ocon_num):
            ents = []
            for _ in range(r.u32()):
                if i == 0:      # OCON_ISID
                    ents.append({"sid": r.u32(), "context": self._context()})
                elif self.target == "SecureOS" and i in TEEGRIS_OCON:
                    ents.append(self._teegris_ocon(i))
                elif i in (1, 3):  # OCON_FS, OCON_NETIF: name + two contexts
                    ln = r.u32()
                    ents.append({"name": r.s(ln), "context": self._context(), "context2": self._context()})
                elif i == 2:    # OCON_PORT
                    proto, lo, hi = r.u32s(3)
                    ents.append({"protocol": proto, "low": lo, "high": hi, "context": self._context()})
                elif i == 4:    # OCON_NODE
                    addr, mask = r.u32s(2)
                    ents.append({"addr": addr, "mask": mask, "context": self._context()})
                elif i == 5:    # OCON_FSUSE
                    beh, ln = r.u32s(2)
                    ents.append({"behavior": beh, "name": r.s(ln), "context": self._context()})
                elif i == 6:    # OCON_NODE6
                    a = r.u32s(8)
                    ents.append({"addr": a[:4], "mask": a[4:], "context": self._context()})
                elif i == 7:    # OCON_IBPKEY
                    a = r.u32s(4)
                    ents.append({"subnet_prefix": a[:2], "low": a[2], "high": a[3], "context": self._context()})
                elif i == 8:    # OCON_IBENDPORT
                    ln, port = r.u32s(2)
                    ents.append({"device": r.s(ln), "port": port, "context": self._context()})
                else:
                    raise PolicyError("unknown ocontext index %d" % i)
            self.ocontexts.append(ents)

    def _teegris_ocon(self, i: int) -> dict:
        """TEEGRIS repurposes ocontext slots 1-5 (layouts verified by an exact parse)."""
        r = self.r
        if i == 1:    # TA / driver UUID
            return {"uuid": _uuid(r.raw(16)), "context": self._context()}
        if i == 2:    # interrupt number
            return {"irq": r.u32(), "context": self._context()}
        if i == 3:    # physical page-frame range [low, high)
            lo, hi = r.u64(), r.u64()
            return {"pfn_low": lo, "pfn_high": hi, "phys_low": hex(lo << 12),
                    "phys_high": hex(hi << 12), "context": self._context()}
        if i == 4:    # SMC function id
            return {"smc": hex(r.u32()), "context": self._context()}
        ln = r.u32()  # i == 5: named endpoint (socket / service name)
        return {"name": r.s(ln), "context": self._context()}

    def _genfs(self) -> None:
        r = self.r
        for _ in range(r.u32()):
            ln = r.u32()
            fstype = r.s(ln)
            ents = []
            for _k in range(r.u32()):
                ln = r.u32()
                path = r.s(ln)
                sclass = r.u32()
                ents.append({"path": path, "sclass": sclass, "context": self._context()})
            self.genfs.append({"fstype": fstype, "entries": ents})

    # ---- presentation --------------------------------------------------------------------
    def _names(self, tab: str) -> Dict[int, str]:
        return {e["value"]: e["name"] for e in self.symtabs.get(tab, []) if "value" in e}

    def _ctx_str(self, c: dict, users, roles, types) -> str:
        return "%s:%s:%s" % (users.get(c["user"], c["user"]), roles.get(c["role"], c["role"]),
                             types.get(c["type"], c["type"]))

    def perm_maps(self) -> Dict[int, Dict[int, str]]:
        """class value -> {permission bit value -> name}, including inherited common perms."""
        commons = {c["name"]: c["perms"] for c in self.symtabs.get("commons", [])}
        out = {}
        for c in self.symtabs.get("classes", []):
            m = dict(commons.get(c["common"], {})) if c["common"] else {}
            m.update(c["perms"])
            out[c["value"]] = m
        return out

    def _rule_view(self, a: dict, classes, pmaps, types) -> dict:
        cls = classes.get(a["class"])
        d = {"rule": a["kind"], "source": types.get(a["source"], a["source"]),
             "target": types.get(a["target"], a["target"]),
             "class": cls["name"] if cls else a["class"]}
        if "xperms" in a:
            d["xperms"] = a["xperms"]
        elif a["kind"] in ("allow", "auditallow", "dontaudit"):
            bits = a["data"]
            if a["kind"] == "dontaudit":
                # stored as AVTAB_AUDITDENY: the permissions still audited on denial
                bits = (~bits) & 0xFFFFFFFF
            pm = pmaps.get(a["class"], {})
            d["perms"] = [pm.get(i + 1, "bit%d" % i) for i in range(32) if bits >> i & 1]
        else:
            d["default"] = types.get(a["data"], a["data"])
        return d

    def to_dict(self, rules: bool = True) -> dict:
        classes = {c["value"]: c for c in self.symtabs.get("classes", [])}
        pmaps = self.perm_maps()
        types = self._names("types")
        roles = self._names("roles")
        users = self._names("users")
        out = {"target": self.target, "version": self.version, "config": self.config,
               "mls": self.mls, "complete": self.complete,
               "counts": {k: len(v) for k, v in self.symtabs.items()},
               "classes": {c["name"]: [pmaps[c["value"]][k] for k in sorted(pmaps[c["value"]])]
                           for c in classes.values()},
               "types": sorted(types.values()), "roles": sorted(roles.values()),
               "users": sorted(users.values())}
        for c in classes.values():
            if c["constraints"]:
                out.setdefault("constraints", {})[c["name"]] = len(c["constraints"])
        if not self.complete:
            return out
        out["rule_counts"] = {}
        for a in self.avrules:
            out["rule_counts"][a["kind"]] = out["rule_counts"].get(a["kind"], 0) + 1
        if rules:
            out["rules"] = [self._rule_view(a, classes, pmaps, types) for a in self.avrules]
        out["role_allow"] = [(roles.get(a, a), roles.get(b, b)) for a, b in self.role_allow]
        oc = []
        for i, ents in enumerate(self.ocontexts):
            for e in ents:
                e2 = {k: v for k, v in e.items() if not k.startswith("context")}
                if self.target == "SecureOS" and i in TEEGRIS_OCON:
                    e2["kind"] = TEEGRIS_OCON[i]
                else:
                    e2["kind"] = OCON_KINDS[i]
                e2["context"] = self._ctx_str(e["context"], users, roles, types)
                if "context2" in e:
                    e2["context2"] = self._ctx_str(e["context2"], users, roles, types)
                oc.append(e2)
        out["ocontexts"] = oc
        out["genfs"] = [{"fstype": g["fstype"], "entries": [
            {"path": e["path"], "class": classes[e["sclass"]]["name"] if e["sclass"] in classes else e["sclass"],
             "context": self._ctx_str(e["context"], users, roles, types)} for e in g["entries"]]}
            for g in self.genfs]
        if getattr(self, "filename_trans", None):
            out["filename_trans"] = [
                {"name": f["name"], "source": types.get(f["stype"]), "target": types.get(f["ttype"]),
                 "class": classes[f["class"]]["name"] if f["class"] in classes else f["class"],
                 "default": types.get(f["otype"])} for f in self.filename_trans]
        if getattr(self, "conditionals", None):
            out["conditionals"] = len(self.conditionals)
        return out

    def rules_text(self) -> str:
        """One rule per line, sesearch style (``allow src tgt:class { perms };``)."""
        classes = {c["value"]: c for c in self.symtabs.get("classes", [])}
        pmaps = self.perm_maps()
        types = self._names("types")
        lines = []
        for a in self.avrules:
            v = self._rule_view(a, classes, pmaps, types)
            head = "%s %s %s:%s" % (v["rule"], v["source"], v["target"], v["class"])
            if "perms" in v:
                lines.append("%s { %s };" % (head, " ".join(v["perms"])))
            elif "xperms" in v:
                x = v["xperms"]
                lines.append("%s ioctl driver 0x%02x specified %d perms %s;" % (
                    head, x["driver"], x["specified"], "".join("%08x" % w for w in reversed(x["perms"]))))
            else:
                lines.append("%s %s;" % (head, v["default"]))
        for c in getattr(self, "conditionals", []) or []:
            for branch in ("true", "false"):
                for a in c[branch]:
                    v = self._rule_view(a, classes, pmaps, types)
                    lines.append("[cond %s] %s %s %s:%s %s;" % (
                        branch, v["rule"], v["source"], v["target"], v["class"],
                        "{ %s }" % " ".join(v.get("perms", [])) if "perms" in v else v.get("default", "")))
        return "".join(line + "\n" for line in sorted(lines))


TEEGRIS_OCON = {1: "uuid", 2: "irq", 3: "memory", 4: "smc", 5: "name"}


def _uuid(b: bytes) -> str:
    h = b.hex()
    return "%s-%s-%s-%s-%s" % (h[:8], h[8:12], h[12:16], h[16:20], h[20:])


def header(data: bytes) -> dict:
    """Cheap header check usable on any policydb (e.g. Android precompiled_sepolicy)."""
    if len(data) < 32:
        raise PolicyError("too short for a policydb")
    magic, ln = struct.unpack_from("<II", data, 0)
    if magic != MAGIC or ln > 64:
        raise PolicyError("not a SELinux policydb")
    target = data[8:8 + ln].decode("utf-8", "replace")
    version, config, sym_num, ocon_num = struct.unpack_from("<IIII", data, 8 + ln)
    return {"target": target, "version": version, "mls": bool(config & CONFIG_MLS),
            "sym_num": sym_num, "ocon_num": ocon_num}
