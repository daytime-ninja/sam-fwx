"""End-to-end extraction: Odin package directory -> verified, cached, indexed file tree.

Flow::

    BL tar ── tzar.img(.lz4) ── startup archive ── files, rootcerts, policydb, tzrc services
    AP tar ── vbmeta*.img (signed descriptors)
          └─ super.img(.lz4) ── sparse ── LP ── partition images (AVB hashtree verified)
                                               └─ EROFS ── selected files
                                                        └─ *.apex / *.capex ── payload (AVB verified)
                                                                             └─ ext4 ── selected files

Every file goes into the content-addressed cache, is validated once per content hash,
and is materialised (hard link) under ``<out>/<build>/fs/...`` with a manifest record.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import sys
import time
import zipfile
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterator, List, Optional, Tuple

from . import avb, ecdsa, erofs, ext4, lz4, super_split, tarmd5, trustlet, tzar, validate
from . import sepolicy_bin
from .cache import Cache, file_fingerprint, fingerprint

PIPELINE_VERSION = 1       # bump when selection/output layout changes
VALIDATOR_VERSION = 3      # bump when validators change (re-validates cached objects)

CATEGORIES = ("tzar", "trustlets", "vendor-libs", "framework", "sepolicy")

# ---- selection rules ---------------------------------------------------------------------------
# (category, partition, path regex). Paths are partition-relative, '/'-rooted.
RULES: List[Tuple[str, str, "re.Pattern"]] = [
    ("trustlets", "vendor", re.compile(r"^/tee/")),
    ("trustlets", "vendor", re.compile(r"^/app/mcRegistry/")),
    ("vendor-libs", "vendor", re.compile(r"^/lib(64)?/.+\.so$")),
    ("vendor-libs", "odm", re.compile(r"^/lib(64)?/.+\.so$")),
    ("framework", "system", re.compile(r"^/system/framework/.+\.jar$")),
    ("framework", "system", re.compile(r"^/system/system_ext/framework/.+\.jar$")),
    ("framework", "product", re.compile(r"^/framework/.+\.jar$")),
    ("sepolicy", "vendor", re.compile(r"^/etc/selinux/")),
    ("sepolicy", "odm", re.compile(r"^/etc/selinux/")),
]
# content sniffing: any file in these partitions whose bytes are a trustlet container
TRUSTLET_SNIFF_PARTITIONS = ("vendor", "odm")
# APEX recursion: (partition, apex path regex) -> rules applied inside the payload
APEX_RULES: List[Tuple[str, "re.Pattern", List[Tuple[str, "re.Pattern"]]]] = [
    ("vendor", re.compile(r"^/apex/[^/]+\.c?apex$"),
     [("vendor-libs", re.compile(r"\.so$")), ("trustlets", None)]),
    ("system", re.compile(r"^/system/(system_ext/)?apex/[^/]+\.c?apex$"),
     [("framework", re.compile(r"^/javalib/.+\.jar$"))]),
    ("product", re.compile(r"^/apex/[^/]+\.c?apex$"),
     [("framework", re.compile(r"^/javalib/.+\.jar$"))]),
]
PARTITIONS_FOR = {
    "trustlets": {"vendor", "odm"}, "vendor-libs": {"vendor", "odm"},
    "framework": {"system", "product"}, "sepolicy": {"vendor", "odm", "system"},
}


class PipelineError(RuntimeError):
    pass


@dataclass
class Entry:
    """One extracted file (or symlink) before materialisation."""
    source: str
    rel: str                     # output path relative to <out>/<build>
    partition: str
    categories: List[str]
    sha256: Optional[str] = None
    size: int = 0
    kind: str = "file"           # file | symlink | derived
    meta: dict = field(default_factory=dict)

    def to_json(self) -> dict:
        return {"source": self.source, "rel": self.rel, "partition": self.partition,
                "categories": self.categories, "sha256": self.sha256, "size": self.size,
                "kind": self.kind, "meta": self.meta}

    @classmethod
    def from_json(cls, d: dict) -> "Entry":
        return cls(d["source"], d["rel"], d["partition"], d["categories"], d["sha256"],
                   d["size"], d["kind"], d["meta"])


def _safe(p: str) -> str:
    """Map a firmware path component to a portable file name (Windows-safe)."""
    return re.sub(r'[<>:"\\|?*\x00-\x1f]', "_", p)


def _uuid_label(uuid: str) -> str:
    """Printable tail of a Samsung TA UUID (e.g. ...-4b45594d5354 -> 'KEYMST')."""
    tail = bytes.fromhex(uuid.replace("-", "")[-12:]) if re.fullmatch(r"[0-9a-fA-F-]{36}", uuid) else b""
    s = tail.lstrip(b"\0")
    return s.decode("ascii") if s and all(32 < c < 127 for c in s) else ""


class Run:
    def __init__(self, fw_dir: str, out_root: str, cache: Cache, categories: List[str],
                 log: Callable[[str], None], verify_md5: bool = False, force: bool = False):
        self.fw_dir = fw_dir
        self.out_root = out_root
        self.cache = cache
        self.cats = [c for c in CATEGORIES if c in categories]
        self.log = log
        self.verify_md5 = verify_md5
        self.force = force
        self.entries: Dict[str, Entry] = {}
        self.report: dict = {"pipeline_version": PIPELINE_VERSION, "categories": self.cats,
                             "stages": {}, "warnings": [], "errors": []}
        self.t0 = time.time()
        self.tee_policy: Optional[dict] = None
        self.build = None

    # ---- helpers -------------------------------------------------------------------------
    def _add(self, e: Entry) -> None:
        if e.rel in self.entries:
            old = self.entries[e.rel]
            for c in e.categories:
                if c not in old.categories:
                    old.categories.append(c)
            return
        self.entries[e.rel] = e

    def _store(self, data: bytes) -> str:
        return self.cache.put_bytes(data)

    def _validated(self, sha: str, path: str, data: Optional[bytes] = None) -> dict:
        res = None if self.force else self.cache.get_result(sha, VALIDATOR_VERSION)
        if res is not None and res.get("type") == "trustlet":
            res = None  # chain result depends on which root certificates are loaded
        if res is None:
            if data is None:
                data = self.cache.read(sha)
            res = validate.validate(path, data)
            self.cache.set_result(sha, len(data), res, VALIDATOR_VERSION)
        return res

    # ---- packages ------------------------------------------------------------------------
    def load_packages(self) -> None:
        pkgs = tarmd5.find_packages(self.fw_dir)
        if not pkgs:
            raise PipelineError("no *.tar.md5 packages in %s" % self.fw_dir)
        self.pkgs = {p.slot: p for p in pkgs}
        info = {}
        for p in pkgs:
            d = {"file": os.path.basename(p.path), "members": [
                {"name": m.name, "size": m.size, "offset": m.offset} for m in p.members],
                "md5": p.md5_expected}
            if self.verify_md5 and p.slot in ("AP", "BL"):
                key = "md5:" + file_fingerprint(p.path)
                ok = self.cache.memo_get(key)
                if ok is None:
                    self.log("verifying MD5 of %s" % os.path.basename(p.path))
                    ok = p.verify_md5()
                    self.cache.memo_set(key, ok)
                d["md5_ok"] = ok
                if not ok:
                    self.report["errors"].append("MD5 mismatch: %s" % p.path)
            info[p.slot] = d
        self.report["packages"] = info
        self.build = self._detect_build()
        self.report["build"] = self.build
        self.out = os.path.join(self.out_root, self.build)
        os.makedirs(self.out, exist_ok=True)

    def _detect_build(self) -> str:
        for slot in ("AP", "BL"):
            p = self.pkgs.get(slot)
            if p:
                parts = os.path.basename(p.path).split("_")
                if len(parts) > 1 and re.fullmatch(r"[A-Z0-9]{10,16}", parts[1]):
                    return parts[1]
        return "unknown"

    def member_bytes(self, slot: str, name: str) -> Tuple[bytes, str]:
        """Decompressed member content (small members only) and its cache fingerprint."""
        p = self.pkgs.get(slot)
        if not p:
            raise PipelineError("%s package not found" % slot)
        m = p.member(name)
        if not m:
            raise PipelineError("%s has no member %s" % (slot, name))
        key = file_fingerprint(p.path, m.name, m.offset, m.size)
        memo = self.cache.memo_get("member:" + key)
        if memo and self.cache.has(memo):
            return self.cache.read(memo), key
        with open(p.path, "rb") as f:
            f.seek(m.offset)
            raw = f.read(m.size)
        data = lz4.decompress(raw) if m.compressed else raw
        sha = self._store(data)
        self.cache.memo_set("member:" + key, sha)
        return data, key

    # ---- BL: tzar ------------------------------------------------------------------------
    def do_tzar(self) -> None:
        t = time.time()
        data, _ = self.member_bytes("BL", "tzar.img")
        img = tzar.parse_image(data)
        base = "fs/BL/tzar.img!"
        entries = []
        for e in img.entries:
            sha = self._store(e.data)
            rel = base + _safe(e.path)
            ent = Entry("BL:tzar.img!" + e.path, rel, "tzar", ["tzar"], sha, len(e.data))
            self._add(ent)
            entries.append({"path": e.path, "size": len(e.data), "sha256": sha})
        # rootcert records and the root certificates inside them
        certs, rc = [], []
        for i, rec in enumerate(img.extra_records):
            ef = None
            try:
                from .elf import ElfFile
                ef = ElfFile(rec)
            except Exception:
                pass
            bits = ef.bits if ef else 0
            name = "librootcert%s.so" % ("64" if bits == 64 else "32" if bits == 32 else str(i))
            sha = self._store(rec)
            self._add(Entry("BL:tzar.img#rootcert[%d]" % i, "fs/BL/tzar.img!/_rootcert/" + name,
                            "tzar", ["tzar"], sha, len(rec)))
            rc.append({"index": i, "file": name, "sha256": sha, "size": len(rec)})
            for m in re.finditer(rb"\x30\x82", rec):
                try:
                    ln = ecdsa.der_total_len(rec, m.start())
                    der = rec[m.start():m.start() + ln]
                    c = ecdsa.parse_cert(der)
                except Exception:
                    continue
                if any(x["serial"] == c["serial"] for x in certs):
                    continue
                c["self_signed_ok"] = ecdsa.verify_cert_sig(c, c["public_key"], c["curve"])
                c["der_sha256"] = hashlib.sha256(der).hexdigest()
                cn = [p.split("=", 1)[1] for p in c["subject"].split(", ") if p.startswith("CN=")][0]
                dsha = self._store(der)
                self._add(Entry("BL:tzar.img#rootcert/" + cn, "derived/tzar/rootcerts/%s.der" % cn,
                                "tzar", ["tzar"], dsha, len(der), "derived"))
                certs.append(c)
        trustlet.register_roots(certs)
        # decoded policy and services
        pol_out = None
        pe = [e for e in img.entries if e.path == "/etc/policydb.bin"]
        if pe:
            p = sepolicy_bin.Policy(pe[0].data)
            pol_out = p.to_dict()
            self.tee_policy = pol_out
            self._derived_json("derived/tzar/policydb.json", pol_out, "tzar", "BL:tzar.img!/etc/policydb.bin")
            self._derived_text("derived/tzar/policydb.rules.txt", p.rules_text(), "tzar",
                               "BL:tzar.img!/etc/policydb.bin")
        services = parse_tzrc({e.path: e.data for e in img.entries if e.path.endswith(".tzrc")})
        props = {}
        for e in img.entries:
            if e.path.endswith(".prop"):
                for line in e.data.decode("utf-8", "replace").splitlines():
                    if "=" in line and not line.startswith("#"):
                        k, v = line.split("=", 1)
                        props[k.strip()] = v.strip()
        summary = {
            "build_id": img.build_id, "archive_size": img.archive_size,
            "compressed_size": img.compressed_size, "archive_version": hex(img.version),
            "file_count": len(img.entries), "signer_block_offset": img.signer_offset,
            "files": entries, "rootcert_records": rc,
            "root_certificates": [{k: c[k] for k in ("subject", "serial", "not_before", "not_after",
                                                     "curve", "self_signed_ok", "der_sha256")} for c in certs],
            "services": services, "properties": props,
        }
        self._derived_json("derived/tzar/tzar.json", summary, "tzar", "BL:tzar.img")
        ok = all(c["self_signed_ok"] for c in certs) and pol_out is not None and pol_out["complete"]
        self.report["stages"]["tzar"] = {"ok": ok, "files": len(img.entries), "build_id": img.build_id,
                                         "root_certificates": len(certs),
                                         "policy_complete": bool(pol_out and pol_out["complete"]),
                                         "services": len(services), "seconds": round(time.time() - t, 2)}
        if img.build_id and self.build and img.build_id != self.build:
            self.report["warnings"].append("tzar build id %s != package build %s" % (img.build_id, self.build))
        self.log("tzar: %d files, %d root certs, policy %s" % (
            len(img.entries), len(certs), "decoded" if pol_out and pol_out["complete"] else "NOT decoded"))

    def _derived_json(self, rel: str, obj, part: str, source: str) -> None:
        data = (json.dumps(obj, indent=1, sort_keys=True, default=str) + "\n").encode()
        self._add(Entry(source, rel, part, [self._cat_of(rel)], self._store(data), len(data), "derived"))

    def _derived_text(self, rel: str, text: str, part: str, source: str) -> None:
        data = text.encode()
        self._add(Entry(source, rel, part, [self._cat_of(rel)], self._store(data), len(data), "derived"))

    @staticmethod
    def _cat_of(rel: str) -> str:
        seg = rel.split("/")[1] if rel.startswith("derived/") else ""
        return {"tzar": "tzar", "trustlets": "trustlets", "sepolicy": "sepolicy"}.get(seg, seg)

    # ---- AP: vbmeta + super ----------------------------------------------------------------
    def load_vbmeta(self) -> Dict[str, dict]:
        descs: Dict[str, dict] = {}
        info = {}
        ap = self.pkgs.get("AP")
        for name in ("vbmeta.img", "vbmeta_system.img", "vbmeta_vendor.img"):
            if not ap or not ap.member(name):
                continue
            data, _ = self.member_bytes("AP", name)
            vb = avb.parse_vbmeta(data)
            info[name] = {"hash_ok": vb.hash_ok, "signature_ok": vb.signature_ok,
                          "algorithm": vb.header["algorithm"],
                          "public_key_sha1": hashlib.sha1(vb.public_key).hexdigest()}
            if not (vb.hash_ok and vb.signature_ok):
                self.report["errors"].append("%s: vbmeta hash/signature invalid" % name)
            for d in vb.hashtrees() + vb.hashes():
                descs.setdefault(d["partition"], d)
        self.report["stages"]["vbmeta"] = info
        return descs

    def do_super(self, descs: Dict[str, dict]) -> Dict[str, str]:
        ap = self.pkgs.get("AP")
        m = ap.member("super.img") if ap else None
        if not m:
            raise PipelineError("AP package has no super.img")
        key = file_fingerprint(ap.path, m.name, m.offset, m.size)
        done = self.cache.stage_done("super", key)
        sdir = self.cache.stage_dir("super", key)
        if done and all(os.path.exists(os.path.join(sdir, p["image"])) for p in done["lp"]["partitions"]
                        if p.get("image")):
            self.log("super: cached (%s)" % sdir)
        else:
            self.log("super: streaming %s (%.1f GiB compressed) -> partition images"
                     % (m.name, m.size / 2 ** 30))
            t = time.time()
            sdir = self.cache.stage_reset("super", key)
            with open(ap.path, "rb") as f:
                f.seek(m.offset)
                src = lz4.iter_decompress(f, m.size) if m.compressed else _iter_file(f, m.size)
                lp = super_split.split(src, sdir)
            verify = {}
            for p in lp["partitions"]:
                if not p.get("image"):
                    continue
                d = descs.get(p["name"])
                if not d:
                    verify[p["name"]] = {"ok": None, "note": "no vbmeta descriptor"}
                    continue
                self.log("super: verifying %s against vbmeta %s" % (p["name"], "hashtree" if "root_digest" in d else "hash"))
                r = avb.verify_image(os.path.join(sdir, p["image"]), d)
                verify[p["name"]] = {"ok": r["ok"], "method": r["method"],
                                     "digest": d.get("root_digest") or d.get("digest")}
            done = {"lp": lp, "verify": verify, "seconds": round(time.time() - t, 1)}
            self.cache.stage_finish("super", key, done)
        bad = [n for n, v in done["verify"].items() if v["ok"] is False]
        if bad:
            self.report["errors"].append("partition images fail AVB verification: %s" % ", ".join(bad))
        self.report["stages"]["super"] = {"cache_dir": sdir, "verify": done["verify"],
                                          "partitions": [{k: p[k] for k in ("name", "size", "image")}
                                                         for p in done["lp"]["partitions"]]}
        imgs = {p["name"]: os.path.join(sdir, p["image"]) for p in done["lp"]["partitions"] if p.get("image")}
        self.partition_ids = {n: (done["verify"].get(n) or {}).get("digest") or key + ":" + n for n in imgs}
        return imgs

    # ---- partitions ----------------------------------------------------------------------
    def do_partition(self, name: str, image: str) -> None:
        cats = [c for c in self.cats if name in PARTITIONS_FOR.get(c, ())]
        rules = [(c, rx) for c, p, rx in RULES if p == name and c in cats]
        apex_rules = [(rx, [(c, r) for c, r in inner if c in cats]) for p, rx, inner in APEX_RULES
                      if p == name]
        apex_rules = [(rx, inner) for rx, inner in apex_rules if inner]
        sniff = "trustlets" in cats and name in TRUSTLET_SNIFF_PARTITIONS
        if not rules and not apex_rules and not sniff:
            return
        memo_key = "select:" + fingerprint(PIPELINE_VERSION, self.partition_ids[name], sorted(cats))
        memo = None if self.force else self.cache.memo_get(memo_key)
        if memo and all(self.cache.has(e["sha256"]) for e in memo["entries"] if e["sha256"]):
            for e in memo["entries"]:
                self._add(Entry.from_json(e))
            self.report["stages"].setdefault("partitions", {})[name] = dict(memo["stats"], cached=True)
            self.log("%s: %d entries (cached selection)" % (name, len(memo["entries"])))
            return
        t = time.time()
        fs = erofs.open_image(image)
        found: List[Entry] = []
        apex_stats = []
        for path, ino in fs.walk():
            if ino.is_dir():
                continue
            hit = [c for c, rx in rules if rx.search(path)]
            is_apex = any(rx.search(path) for rx, _ in apex_rules) and ino.is_reg()
            if not hit and sniff and ino.is_reg() and ino.size >= 16 and not is_apex:
                head = next(fs.iter_data(ino, 64), b"")[:16]
                if trustlet.detect(head) in ("SEC2", "SEC3", "MCLF"):
                    hit = ["trustlets"]
            if hit:
                found.append(self._fs_entry(fs, ino, name, path, hit))
            if is_apex:
                inner = [x for rx, x in apex_rules if rx.search(path)][0]
                st = self._do_apex(fs.read_data(ino), name, path, inner, found)
                apex_stats.append(st)
        for e in found:
            self._add(e)
        stats = {"entries": len(found), "apex": apex_stats, "fs": fs.info(),
                 "seconds": round(time.time() - t, 1)}
        self.cache.memo_set(memo_key, {"entries": [e.to_json() for e in found], "stats": stats})
        self.cache.commit()
        self.report["stages"].setdefault("partitions", {})[name] = stats
        self.log("%s: %d entries from EROFS, %d APEX payloads (%.1fs)" % (
            name, len(found), len(apex_stats), time.time() - t))

    def _fs_entry(self, fs, ino, part: str, path: str, cats: List[str], chain: str = "") -> Entry:
        src = "AP:super.img:%s!%s%s" % (part, chain, path)
        rel = "fs/%s%s%s" % (part, _safe(chain), _safe(path))
        xa = fs.xattrs(ino)
        meta = {"mode": oct(ino.mode & 0o7777), "uid": ino.uid, "gid": ino.gid}
        lab = xa.get("security.selinux")
        if lab is not None:
            meta["selinux"] = lab.rstrip(b"\0").decode("utf-8", "replace")
        if "security.capability" in xa:
            meta["capabilities"] = xa["security.capability"].hex()
        if ino.is_lnk():
            meta["target"] = fs.readlink(ino)
            return Entry(src, rel, part, cats, None, 0, "symlink", meta)
        sha, n = self.cache.put_stream(fs.iter_data(ino))
        if n != ino.size:
            raise PipelineError("%s: read %d bytes, inode says %d" % (src, n, ino.size))
        return Entry(src, rel, part, cats, sha, n, "file", meta)

    def _do_apex(self, data: bytes, part: str, path: str, inner, found: List[Entry]) -> dict:
        st = {"apex": path}
        z = zipfile.ZipFile(io.BytesIO(data))
        chain = path + "!"
        if "original_apex" in z.namelist():
            z = zipfile.ZipFile(io.BytesIO(z.read("original_apex")))
            chain += "original_apex!"
            st["compressed"] = True
        if "apex_payload.img" not in z.namelist():
            st["error"] = "no apex_payload.img"
            self.report["warnings"].append("%s:%s has no payload" % (part, path))
            return st
        payload = z.read("apex_payload.img")
        pf = io.BytesIO(payload)
        vb = avb.vbmeta_from_image(pf)
        if vb and vb.hashtrees():
            r = avb.verify_image(pf, vb.hashtrees()[0])
            st["avb"] = {"ok": r["ok"], "signature_ok": vb.signature_ok}
            if not r["ok"]:
                self.report["errors"].append("APEX payload hashtree mismatch: %s:%s" % (part, path))
        else:
            st["avb"] = {"ok": None}
        fs = ext4.Ext4(pf)
        chain += "apex_payload.img!"
        n = 0
        for ipath, ino in fs.walk():
            if ino.is_dir():
                continue
            cats = [c for c, rx in inner if rx is not None and rx.search(ipath)]
            if "trustlets" in [c for c, rx in inner if rx is None] and ino.is_reg() and ino.size >= 16:
                head = next(fs.iter_data(ino, 64), b"")[:16]
                if head[:4] in (b"SEC2", b"SEC3", trustlet.MCLF_MAGIC):
                    cats.append("trustlets")
            if cats:
                found.append(self._fs_entry(fs, ino, part, ipath, cats, chain))
                n += 1
        st["entries"] = n
        return st

    # ---- trustlets (derived) -------------------------------------------------------------
    def do_trustlets_derived(self) -> None:
        index = []
        uuid_ctx = {}
        types = set()
        rules_by_src: Dict[str, list] = {}
        if self.tee_policy:
            for o in self.tee_policy.get("ocontexts", []):
                if o["kind"] == "uuid":
                    uuid_ctx[o["uuid"]] = o["context"]
            types = set(self.tee_policy.get("types", []))
            for r in self.tee_policy.get("rules", []):
                rules_by_src.setdefault(r["source"], []).append(r)
        for rel, e in sorted(self.entries.items()):
            if "trustlets" not in e.categories or e.kind != "file":
                continue
            data = self.cache.read(e.sha256)
            fmt = trustlet.detect(data)
            if not fmt:
                continue
            t = trustlet.parse(data, e.source)
            item = {"source": e.source, "path": rel, "format": fmt, "ok": t["ok"], "errors": t["errors"]}
            for k in ("identity", "profile", "authority", "ta_properties", "custom_properties",
                      "certificate", "signature", "chain", "sec3_ext", "uuid", "version",
                      "service_type", "note"):
                if k in t:
                    item[k] = t[k]
            uuid = (t.get("ta_properties") or {}).get("uuid") or _path_uuid(rel)
            if uuid:
                item["uuid"] = uuid
                item["label"] = _uuid_label(uuid)
                ctx = uuid_ctx.get(uuid)
                if ctx:
                    utype = ctx.split(":")[2]
                    link = {"uuid_context": ctx}
                    dom = utype[:-5] + "_t" if utype.endswith("_uuid") else None
                    if dom in types:
                        link["domain"] = dom
                        link["domain_by"] = "naming convention (<name>_uuid -> <name>_t)"
                        link["allow_rules"] = len(rules_by_src.get(dom, []))
                    item["tee_policy"] = link
            if t.get("elf_bytes"):
                sha = self._store(t["elf_bytes"])
                base = (uuid or os.path.basename(rel))
                erel = "derived/trustlets/%s/%s.elf" % (e.partition, _safe(base))
                prev = self.entries.get(erel)
                if prev is not None and prev.sha256 != sha:  # same UUID shipped twice, different code
                    erel = "derived/trustlets/%s/%s-%s.elf" % (e.partition, _safe(base), sha[:8])
                self._add(Entry(e.source + "#elf", erel, e.partition, ["trustlets"], sha,
                                len(t["elf_bytes"]), "derived"))
                item["elf"] = erel
            index.append(item)
        self._derived_json("derived/trustlets/index.json", index, "trustlets", "trustlets")
        bad = [i["path"] for i in index if i["ok"] is False]
        self.report["stages"]["trustlets"] = {
            "count": len(index),
            "by_format": {f: sum(1 for i in index if i["format"] == f) for f in sorted({i["format"] for i in index})},
            "signature_verified": sum(1 for i in index if (i.get("signature") or {}).get("ok")),
            "chain_verified": sum(1 for i in index if (i.get("chain") or {}).get("ok")),
            "chain_unverifiable": sum(1 for i in index if i.get("chain") and i["chain"]["ok"] is None),
            "linked_to_tee_policy": sum(1 for i in index if "tee_policy" in i),
            "invalid": bad}
        self.log("trustlets: %d containers, %d signatures verified, %d chains verified" % (
            len(index), self.report["stages"]["trustlets"]["signature_verified"],
            self.report["stages"]["trustlets"]["chain_verified"]))

    # ---- sepolicy (derived + cross checks) ---------------------------------------------------
    def do_sepolicy_derived(self, images: Dict[str, str]) -> None:
        checks = []
        files = [e for e in self.entries.values() if "sepolicy" in e.categories and e.kind == "file"
                 and not e.rel.startswith("derived/")]

        def content(part, path):
            for e in files:
                if e.partition == part and e.source.endswith("!" + path):
                    return self.cache.read(e.sha256)
            if part in images:
                fs = erofs.open_image(images[part])
                ino = fs.lookup(path)
                if ino and ino.is_reg():
                    return fs.read_data(ino)
            return None

        vers = content("vendor", "/etc/selinux/plat_sepolicy_vers.txt")
        vver = vers.decode().strip() if vers else None
        # The build writes <x>_sepolicy_and_mapping.sha256 = sha256(<x>_sepolicy.cil +
        # mapping/<platform version>.cil), the platform's own (newest) mapping file.
        # init compares it with the precompiled_sepolicy.*.sha256 copy on odm/vendor and
        # compiles the policy on the device at boot when they differ.
        pver = self._platform_mapping_version(images)
        for label, sel, cil, mapping, sys_hash, odm_hash in (
                ("plat", "/system/etc/selinux/", "plat_sepolicy.cil", "mapping/%s.cil",
                 "plat_sepolicy_and_mapping.sha256", "precompiled_sepolicy.plat_sepolicy_and_mapping.sha256"),
                ("system_ext", "/system/system_ext/etc/selinux/", "system_ext_sepolicy.cil", "mapping/%s.cil",
                 "system_ext_sepolicy_and_mapping.sha256",
                 "precompiled_sepolicy.system_ext_sepolicy_and_mapping.sha256")):
            a = content("system", sel + cil)
            b = content("system", sel + mapping % pver) if pver else None
            shipped = content("system", sel + sys_hash)
            if a is None or b is None or shipped is None:
                checks.append({"check": "%s sha256" % label, "ok": None, "severity": "error",
                               "note": "inputs missing"})
                continue
            got = hashlib.sha256(a + b).hexdigest()
            checks.append({"check": "system %s == sha256(%s + %s)" % (sys_hash, cil, mapping % pver),
                           "ok": got == shipped.decode().strip(), "severity": "error",
                           "computed": got, "expected": shipped.decode().strip()})
            pre_hash = content("odm", "/etc/selinux/" + odm_hash)
            if pre_hash is not None:
                same = pre_hash.decode().strip() == shipped.decode().strip()
                checks.append({
                    "check": "odm %s == system %s" % (odm_hash, sys_hash), "ok": same, "severity": "info",
                    "meaning": "precompiled_sepolicy is used as-is at boot" if same else
                    "precompiled_sepolicy was built against a different %s policy; init will "
                    "compile the SELinux policy from CIL on the device at boot" % label})
        checks += self._label_checks(images, content)
        pre = content("odm", "/etc/selinux/precompiled_sepolicy")
        summary = {"vendor_platform_version": vver, "checks": checks,
                   "files": sorted(e.source for e in files)}
        if pre:
            p = sepolicy_bin.Policy(pre)
            d = p.to_dict(rules=False)
            summary["precompiled_sepolicy"] = {k: d[k] for k in ("target", "version", "mls", "complete",
                                                                 "counts", "rule_counts") if k in d}
            self._derived_text("derived/sepolicy/precompiled_sepolicy.rules.txt", p.rules_text(), "odm",
                               "AP:super.img:odm!/etc/selinux/precompiled_sepolicy")
            self._derived_json("derived/sepolicy/precompiled_sepolicy.json",
                               {k: v for k, v in d.items() if k != "rules"}, "odm",
                               "AP:super.img:odm!/etc/selinux/precompiled_sepolicy")
        self._derived_json("derived/sepolicy/summary.json", summary, "sepolicy", "sepolicy")
        self.report["stages"]["sepolicy"] = {"files": len(files), "checks": checks,
                                             "precompiled_complete": (summary.get("precompiled_sepolicy") or {}).get("complete")}
        for c in checks:
            if c["ok"] is False and c.get("severity", "error") == "error":
                self.report["errors"].append("sepolicy cross-check failed: %s" % c["check"])
            elif c["ok"] is False:
                self.report["warnings"].append("sepolicy: %s" % c.get("meaning", c["check"]))
        self.log("sepolicy: %d files, cross-checks %s" % (len(files), [c["ok"] for c in checks]))

    @staticmethod
    def _platform_mapping_version(images: Dict[str, str]) -> Optional[str]:
        """Newest mapping/<ver>.cil on system (YYYYMM versions sort after NN.0 ones)."""
        if "system" not in images:
            return None
        fs = erofs.open_image(images["system"])
        d = fs.lookup("/system/etc/selinux/mapping")
        if not d:
            return None
        vers = []
        for name, _nid, _ft in fs.listdir(d):
            m = re.fullmatch(r"(\d+)(\.0)?\.cil", name)
            if m:
                vers.append((int(m.group(1)), m.group(1) + (m.group(2) or "")))
        return max(vers)[1] if vers else None

    def _label_checks(self, images: Dict[str, str], content) -> List[dict]:
        """Every vendor/odm inode's security.selinux xattr must equal its file_contexts label."""
        from .labels import FileContexts
        fc = FileContexts()
        loaded = []
        for part, path in (("system", "/system/etc/selinux/plat_file_contexts"),
                           ("system", "/system/system_ext/etc/selinux/system_ext_file_contexts"),
                           ("product", "/etc/selinux/product_file_contexts"),
                           ("vendor", "/etc/selinux/vendor_file_contexts"),
                           ("odm", "/etc/selinux/odm_file_contexts")):
            data = content(part, path)
            if data:
                loaded.append("%s:%s (%d specs)" % (part, path, fc.load(data.decode("utf-8", "replace"))))
        fc.finalize()
        out = []
        for part in ("vendor", "odm"):
            if part not in images:
                continue
            fs = erofs.open_image(images[part])
            total = 0
            mism = []
            for path, ino in fs.walk():
                full = "/" + part + ("" if path == "/" else path)
                ft = "dir" if ino.is_dir() else "symlink" if ino.is_lnk() else "file"
                got = erofs.selinux_label(fs.xattrs(ino))
                exp = fc.lookup(full, ft)
                total += 1
                if got != exp:
                    mism.append({"path": full, "xattr": got, "file_contexts": exp})
            out.append({"check": "%s: security.selinux xattr == file_contexts label" % part,
                        "ok": not mism, "inodes": total, "mismatches": len(mism),
                        "examples": mism[:20], "contexts_loaded": loaded})
        return out

    # ---- output --------------------------------------------------------------------------
    def materialize_and_validate(self) -> None:
        t = time.time()
        n_valid = n_invalid = n_unchecked = 0
        linked = copied = 0
        invalid = []
        self.records = []
        for rel in sorted(self.entries):
            e = self.entries[rel]
            rec = {"path": rel, "source": e.source, "partition": e.partition,
                   "categories": sorted(e.categories), "kind": e.kind, "size": e.size, "sha256": e.sha256}
            rec.update(e.meta)
            if e.kind == "symlink":
                rec["type"] = "symlink"
                rec["valid"] = None
                self.records.append(rec)
                continue
            dest = os.path.join(self.out, *rel.split("/"))
            how = self.cache.materialize(e.sha256, dest)
            linked += how in ("linked", "present")
            copied += how == "copied"
            res = self._validated(e.sha256, rel)
            rec["type"] = res.get("type")
            rec["valid"] = res.get("ok")
            if res.get("errors"):
                rec["errors"] = res["errors"]
            if res.get("info"):
                rec["info"] = _compact_info(res["info"])
            self.cache.add_sighting(e.sha256, self.build, e.source, rel)
            if res.get("ok") is True:
                n_valid += 1
            elif res.get("ok") is False:
                n_invalid += 1
                invalid.append({"path": rel, "type": res.get("type"), "errors": res.get("errors")})
            else:
                n_unchecked += 1
            self.records.append(rec)
        self.cache.commit()
        by_cat = {}
        for r in self.records:
            for c in r["categories"]:
                d = by_cat.setdefault(c, {"files": 0, "symlinks": 0, "derived": 0, "bytes": 0, "invalid": 0})
                if r["kind"] == "symlink":
                    d["symlinks"] += 1
                else:
                    d["derived" if r["kind"] == "derived" else "files"] += 1
                    d["bytes"] += r["size"]
                    d["invalid"] += r.get("valid") is False
        self.report["validation"] = {"valid": n_valid, "invalid": n_invalid, "unchecked": n_unchecked,
                                     "invalid_files": invalid}
        self.report["categories_summary"] = by_cat
        self.report["materialize"] = {"linked": linked, "copied": copied,
                                      "seconds": round(time.time() - t, 1)}

    def write_outputs(self) -> None:
        mpath = os.path.join(self.out, "manifest.jsonl")
        with open(mpath + ".tmp", "w", encoding="utf-8", newline="\n") as f:
            for r in self.records:
                f.write(json.dumps(r, sort_keys=True) + "\n")
        os.replace(mpath + ".tmp", mpath)
        self.report["output"] = self.out
        self.report["manifest"] = mpath
        self.report["cache"] = {"root": self.cache.root, "object_hits": self.cache.hits,
                                "object_writes": self.cache.misses}
        self.report["seconds"] = round(time.time() - self.t0, 1)
        self.report["ok"] = not self.report["errors"] and self.report["validation"]["invalid"] == 0
        with open(os.path.join(self.out, "report.json"), "w", encoding="utf-8", newline="\n") as f:
            json.dump(self.report, f, indent=1, sort_keys=True, default=str)

    # ---- driver --------------------------------------------------------------------------
    def run(self) -> dict:
        self.load_packages()
        if "tzar" in self.cats or "trustlets" in self.cats:
            # trustlet chains are verified against tzar's root certificates
            if "BL" in self.pkgs:
                if "tzar" not in self.cats:
                    self._tzar_roots_only()
                else:
                    self.do_tzar()
            elif "tzar" in self.cats:
                self.report["errors"].append("BL package not found; tzar skipped")
        need = set()
        for c in self.cats:
            need |= PARTITIONS_FOR.get(c, set())
        images: Dict[str, str] = {}
        if need:
            descs = self.load_vbmeta()
            images = self.do_super(descs)
            for name in ("vendor", "odm", "system", "product"):
                if name in need and name in images:
                    self.do_partition(name, images[name])
        if "trustlets" in self.cats:
            self.do_trustlets_derived()
        if "sepolicy" in self.cats:
            self.do_sepolicy_derived(images)
        self.materialize_and_validate()
        self.write_outputs()
        return self.report

    def _tzar_roots_only(self) -> None:
        data, _ = self.member_bytes("BL", "tzar.img")
        img = tzar.parse_image(data)
        certs = []
        for rec in img.extra_records:
            for m in re.finditer(rb"\x30\x82", rec):
                try:
                    ln = ecdsa.der_total_len(rec, m.start())
                    c = ecdsa.parse_cert(rec[m.start():m.start() + ln])
                except Exception:
                    continue
                if ecdsa.verify_cert_sig(c, c["public_key"], c["curve"]):
                    certs.append(c)
        trustlet.register_roots(certs)
        pe = [e for e in img.entries if e.path == "/etc/policydb.bin"]
        if pe:
            self.tee_policy = sepolicy_bin.Policy(pe[0].data).to_dict()


# ---- helpers ---------------------------------------------------------------------------------

def _iter_file(f, n: int, chunk: int = 8 << 20) -> Iterator[bytes]:
    while n:
        b = f.read(min(chunk, n))
        if not b:
            raise PipelineError("unexpected end of package")
        n -= len(b)
        yield b


def _path_uuid(rel: str) -> Optional[str]:
    m = re.search(r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})", rel)
    return m.group(1).lower() if m else None


def _compact_info(info: dict) -> dict:
    """Keep manifest lines small: drop bulky fields that live in derived JSON anyway."""
    out = {}
    for k, v in info.items():
        if k in ("by_keyword",):
            continue
        if isinstance(v, str) and len(v) > 200:
            continue
        out[k] = v
    return out


def parse_tzrc(files: Dict[str, bytes]) -> List[dict]:
    """Parse TEEGRIS tzinitd ``*.tzrc`` service definitions (init.rc-like syntax)."""
    services = []
    for path in sorted(files):
        text = files[path].decode("utf-8", "replace")
        cur = None
        for line in text.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            toks = s.split()
            if toks[0] == "service" and len(toks) >= 3:
                cur = {"name": toks[1], "exec": toks[2], "args": toks[3:], "file": path, "options": {}}
                services.append(cur)
            elif toks[0] in ("on", "import"):
                cur = None
            elif cur is not None:
                cur["options"][toks[0]] = " ".join(toks[1:])
    return services
