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

from . import avb, bootimg, ecdsa, erofs, ext4, lz4, super_split, tarmd5, trustlet, tzar, validate
from . import sepolicy_bin, sources
from .cache import Cache, file_fingerprint, fingerprint

PIPELINE_VERSION = 2       # bump when selection/output layout changes
VALIDATOR_VERSION = 4      # bump when validators change (re-validates cached objects)
VERIFY_VERSION = 2         # bump when partition-image verification changes (re-verifies stages)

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
    # flattened APEXes (directories instead of .apex files; e.g. Android 12 on the S10)
    ("framework", "system", re.compile(r"^/system/(system_ext/)?apex/[^/]+/javalib/.+\.jar$")),
    ("vendor-libs", "vendor", re.compile(r"^/apex/[^/]+/lib(64)?/.+\.so$")),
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
        self.vb_descs: Dict[str, dict] = {}
        self.part_src: Dict[str, str] = {}   # partition -> source-chain prefix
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
        self.fw_dir = sources.resolve(self.fw_dir, self.cache, self.log)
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

    # ---- TEEGRIS: startup archive, root certificates, policy, plaintext kernel ----------------
    def _startup_archive(self) -> Optional[dict]:
        """Find the TEEGRIS startup archive for this firmware generation.

        * Exynos 1380 era: BL ``tzar.img`` (LZ4 legacy frame + rootcert trailer).
        * Exynos 9820 era: no tzar.img; tzdev links ``startup.tzar`` into the kernel in
          AP ``boot.img``.
        """
        bl = self.pkgs.get("BL")
        if bl and bl.member("tzar.img"):
            data, _ = self.member_bytes("BL", "tzar.img")
            img = tzar.parse_image(data)
            return {"source": "BL:tzar.img", "rel": "fs/BL/tzar.img!", "entries": img.entries,
                    "version": img.version, "records": img.extra_records, "build_id": img.build_id,
                    "compressed_size": img.compressed_size,
                    "signer_offset": img.signer_offset, "verified_by": None}
        ap = self.pkgs.get("AP")
        if ap and ap.member("boot.img"):
            data, _ = self.member_bytes("AP", "boot.img")
            bi = bootimg.parse(data)
            hit = tzar.find_archive(bi["kernel"])
            if hit:
                off, version, entries = hit
                return {"source": "AP:boot.img!kernel!startup.tzar", "rel": "fs/AP/boot.img!kernel!startup.tzar!",
                        "entries": entries, "version": version, "records": [], "build_id": None,
                        "kernel_offset": off,
                        "compressed_size": None, "signer_offset": None,
                        "verified_by": self._verify_member("AP", "boot.img", "boot", data)}
        return None

    def _verify_member(self, slot: str, member: str, partition: str, data: bytes) -> Optional[dict]:
        """Check a package member against the signed vbmeta hash descriptor for ``partition``."""
        d = (self.vb_descs or {}).get(partition)
        if not d or "digest" not in d:
            return None
        r = avb.verify_image(io.BytesIO(data), d)
        res = {"partition": partition, "ok": r["ok"], "method": "vbmeta hash"}
        if not r["ok"]:
            self.report["errors"].append("%s:%s fails its vbmeta hash" % (slot, member))
        return res

    def do_teegris(self, register_only: bool = False) -> None:
        t = time.time()
        arc = self._startup_archive()
        if arc is None:
            self.report["errors"].append("no TEEGRIS startup archive found (neither BL tzar.img "
                                         "nor a kernel-embedded startup.tzar)")
            return
        # root certificates: tzar.img trailer records (1380) or librootcert.so entries (9820)
        cert_blobs = [("record[%d]" % i, r) for i, r in enumerate(arc["records"])]
        cert_blobs += [(e.path, e.data) for e in arc["entries"] if "rootcert" in e.path.rsplit("/", 1)[-1]]
        certs = []
        for origin, blob in cert_blobs:
            for m in re.finditer(rb"\x30\x82", blob):
                try:
                    ln = ecdsa.der_total_len(blob, m.start())
                    der = blob[m.start():m.start() + ln]
                    c = ecdsa.parse_cert(der)
                except Exception:
                    continue
                if any(x["serial"] == c["serial"] for x in certs):
                    continue
                c["self_signed_ok"] = ecdsa.verify_cert_sig(c, c)
                c["der"] = der
                c["origin"] = origin
                certs.append(c)
        trustlet.register_roots(certs)
        pe = [e for e in arc["entries"] if e.path.endswith("policydb.bin")]
        pol = sepolicy_bin.Policy(pe[0].data) if pe else None
        self.tee_policy = pol.to_dict() if pol else None
        if register_only:
            return

        entries = []
        for e in arc["entries"]:
            sha = self._store(e.data)
            path = e.path if e.path.startswith("/") else "/" + e.path
            self._add(Entry(arc["source"] + "!" + path, arc["rel"] + _safe(path), "tzar", ["tzar"], sha,
                            len(e.data)))
            entries.append({"path": e.path, "size": len(e.data), "sha256": sha})
        rc = []
        for i, rec in enumerate(arc["records"]):
            bits = rec[4] * 32 if rec[:4] == b"\x7fELF" else 0
            name = "librootcert%s.so" % ("64" if bits == 64 else "32" if bits == 32 else str(i))
            sha = self._store(rec)
            self._add(Entry(arc["source"] + "#rootcert[%d]" % i, arc["rel"] + "/_rootcert/" + name,
                            "tzar", ["tzar"], sha, len(rec)))
            rc.append({"index": i, "file": name, "sha256": sha, "size": len(rec)})
        used = set()
        for c in certs:
            cn = [p.split("=", 1)[1] for p in c["subject"].split(", ") if p.startswith("CN=")]
            cn = _safe(cn[0] if cn else c["serial"])
            if cn in used:  # e.g. two RSA roots both named "root" on the 9820 generation
                cn = "%s-%s" % (cn, c["serial"][-8:])
            used.add(cn)
            c["file"] = "derived/tzar/rootcerts/%s.der" % cn
            self._add(Entry(arc["source"] + "#rootcert/" + cn, c["file"], "tzar", ["tzar"],
                            self._store(c["der"]), len(c["der"]), "derived"))
        if pol:
            src = arc["source"] + "!" + pe[0].path
            self._derived_json("derived/tzar/policydb.json", self.tee_policy, "tzar", src)
            self._derived_text("derived/tzar/policydb.rules.txt", pol.rules_text(), "tzar", src)
        services = parse_tzrc({e.path: e.data for e in arc["entries"] if e.path.endswith(".tzrc")})
        props = {}
        for e in arc["entries"]:
            if e.path.endswith(".prop"):
                for line in e.data.decode("utf-8", "replace").splitlines():
                    if "=" in line and not line.startswith("#"):
                        k, v = line.split("=", 1)
                        props[k.strip()] = v.strip()
        kernel = self._teegris_kernel()
        summary = {
            "source": arc["source"], "build_id": arc["build_id"], "archive_version": hex(arc["version"]),
            "compressed_size": arc["compressed_size"], "file_count": len(arc["entries"]),
            "signer_block_offset": arc["signer_offset"], "kernel_offset": arc.get("kernel_offset"),
            "container_verified_by": arc["verified_by"],
            "files": entries, "rootcert_records": rc,
            "root_certificates": [{k: c[k] for k in ("subject", "serial", "not_before", "not_after", "key_alg",
                                                     "curve", "self_signed_ok", "origin", "file")}
                                  for c in certs],
            "policy": "decoded" if pol else "no policydb.bin in this generation's startup archive",
            "services": services, "properties": props, "teegris_kernel": kernel,
        }
        self._derived_json("derived/tzar/tzar.json", summary, "tzar", arc["source"])
        ok = bool(certs) and all(c["self_signed_ok"] for c in certs) and (pol is None or pol.complete) \
            and (arc["verified_by"] is None or arc["verified_by"]["ok"]) \
            and (kernel is None or kernel.get("verified_by") is None or kernel["verified_by"]["ok"])
        self.report["stages"]["tzar"] = {
            "ok": ok, "source": arc["source"], "files": len(arc["entries"]), "build_id": arc["build_id"],
            "root_certificates": len(certs), "policy_complete": bool(pol and pol.complete),
            "policy_present": pol is not None, "services": len(services),
            "container_verified_by": arc["verified_by"],
            "teegris_kernel": {k: kernel[k] for k in ("path", "size", "verified_by", "embedded_files")}
            if kernel else None, "seconds": round(time.time() - t, 2)}
        if not ok:
            self.report["errors"].append("TEEGRIS stage verification failed")
        if arc["build_id"] and self.build and arc["build_id"] != self.build:
            self.report["warnings"].append("tzar build id %s != package build %s" % (arc["build_id"], self.build))
        self.log("teegris: %d archive files from %s, %d root certs, policy %s%s" % (
            len(arc["entries"]), arc["source"], len(certs),
            "decoded" if pol and pol.complete else "absent" if pol is None else "NOT decoded",
            ", plaintext kernel %d bytes" % kernel["size"] if kernel else ""))

    def _teegris_kernel(self) -> Optional[dict]:
        """Exynos 9820 era: TEEGRIS ships in the clear inside sboot.bin. Extract it and the
        small file container it embeds (bin/startup_loader)."""
        bl = self.pkgs.get("BL")
        if not bl or not bl.member("sboot.bin"):
            return None
        data, _ = self.member_bytes("BL", "sboot.bin")
        from exynos_sboot.extract import analyze
        sha = self._store(data)
        layout = analyze(self.cache.object_path(sha))
        imgs = [i for i in layout.images if i.extras.get("kind") == "teegris" or i.name == "teegris"]
        if not imgs:
            return None
        img = imgs[0]
        body = img.payload(data, trim=False)  # keep trailing zeros: the embedded ELF ends in them
        verified = self._verify_member("BL", "sboot.bin", "bootloader", data)
        ksha = self._store(body)
        rel = "fs/BL/sboot.bin!teegris.bin"
        self._add(Entry("BL:sboot.bin!teegris", rel, "tzar", ["tzar"], ksha, len(body)))
        out = {"path": rel, "size": len(body), "slot": [hex(img.start), hex(img.end)],
               "verified_by": verified, "embedded_files": []}
        chest = tzar.find_chest(body)
        if chest:
            off, ents = chest
            out["container_offset"] = hex(off)
            for e in ents:
                path = "/" + e.path.lstrip("/")
                s = self._store(e.data)
                self._add(Entry("BL:sboot.bin!teegris!" + path, rel + "!" + _safe(path), "tzar", ["tzar"],
                                s, len(e.data)))
                out["embedded_files"].append({"path": path, "size": len(e.data), "sha256": s})
        return out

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
            done = {"lp": lp, "seconds": round(time.time() - t, 1)}
        if done.get("verify_version") != VERIFY_VERSION:
            done["verify"] = {p["name"]: self._verify_partition(p["name"], os.path.join(sdir, p["image"]), descs)
                              for p in done["lp"]["partitions"] if p.get("image")}
            done["verify_version"] = VERIFY_VERSION
            self.cache.stage_finish("super", key, done)
        self._report_verify(done["verify"])
        self.report["stages"]["super"] = {"cache_dir": sdir, "verify": done["verify"],
                                          "partitions": [{k: p[k] for k in ("name", "size", "image")}
                                                         for p in done["lp"]["partitions"]]}
        imgs = {p["name"]: os.path.join(sdir, p["image"]) for p in done["lp"]["partitions"] if p.get("image")}
        self.part_src.update({n: "AP:super.img:" + n for n in imgs})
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
        fs = open_fs(image)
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
        self.log("%s: %d entries from %s, %d APEX payloads (%.1fs)" % (
            name, len(found), type(fs).__name__, len(apex_stats), time.time() - t))

    def _fs_entry(self, fs, ino, part: str, path: str, cats: List[str], chain: str = "") -> Entry:
        src = "%s!%s%s" % (self.part_src.get(part, "AP:super.img:" + part), chain, path)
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
                fs = open_fs(images[part])
                ino = fs.lookup(path)
                if ino and ino.is_reg():
                    return fs.read_data(ino)
            return None

        # precompiled_sepolicy lives on odm (Android 13+ Samsung) or on vendor (older devices)
        pre_part = "odm" if content("odm", "/etc/selinux/precompiled_sepolicy") is not None else "vendor"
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
            if a is None and shipped is None:
                checks.append({"check": "%s sha256" % label, "ok": None, "severity": "info",
                               "note": "no %s policy in this firmware" % label})
                continue
            if a is None or b is None or shipped is None:
                checks.append({"check": "%s sha256" % label, "ok": None, "severity": "error",
                               "note": "inputs missing"})
                continue
            got = hashlib.sha256(a + b).hexdigest()
            checks.append({"check": "system %s == sha256(%s + %s)" % (sys_hash, cil, mapping % pver),
                           "ok": got == shipped.decode().strip(), "severity": "error",
                           "computed": got, "expected": shipped.decode().strip()})
            pre_hash = content(pre_part, "/etc/selinux/" + odm_hash)
            if pre_hash is not None:
                same = pre_hash.decode().strip() == shipped.decode().strip()
                checks.append({
                    "check": "%s %s == system %s" % (pre_part, odm_hash, sys_hash), "ok": same, "severity": "info",
                    "meaning": "precompiled_sepolicy is used as-is at boot" if same else
                    "precompiled_sepolicy was built against a different %s policy; init will "
                    "compile the SELinux policy from CIL on the device at boot" % label})
        checks += self._label_checks(images, content)
        pre = content(pre_part, "/etc/selinux/precompiled_sepolicy")
        pre_src = self.part_src.get(pre_part, "AP:" + pre_part) + "!/etc/selinux/precompiled_sepolicy"
        summary = {"vendor_platform_version": vver, "checks": checks,
                   "files": sorted(e.source for e in files)}
        if pre:
            p = sepolicy_bin.Policy(pre)
            d = p.to_dict(rules=False)
            summary["precompiled_sepolicy"] = {k: d[k] for k in ("target", "version", "mls", "complete",
                                                                 "counts", "rule_counts") if k in d}
            self._derived_text("derived/sepolicy/precompiled_sepolicy.rules.txt", p.rules_text(), pre_part,
                               pre_src)
            self._derived_json("derived/sepolicy/precompiled_sepolicy.json",
                               {k: v for k, v in d.items() if k != "rules"}, pre_part, pre_src)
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
        fs = open_fs(images["system"])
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
            fs = open_fs(images[part])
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
        need = set()
        for c in self.cats:
            need |= PARTITIONS_FOR.get(c, set())
        # vbmeta first: it also covers BL/AP members used by the TEEGRIS stage (boot, bootloader)
        self.vb_descs = self.load_vbmeta() if "AP" in self.pkgs else {}
        if "tzar" in self.cats:
            self.do_teegris()
        elif "trustlets" in self.cats:
            self.do_teegris(register_only=True)  # root certificates for trustlet chains
        images: Dict[str, str] = {}
        if need:
            ap = self.pkgs.get("AP")
            if ap and ap.member("super.img"):
                images = self.do_super(self.vb_descs)
            else:
                images = self.do_images(self.vb_descs, need)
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

    def _verify_partition(self, name: str, path: str, descs: Dict[str, dict]) -> dict:
        d = descs.get(name)
        if not d:
            # fall back to the vbmeta embedded in the image itself (AVB footer)
            vb = avb.vbmeta_from_image(path)
            cand = [x for x in (vb.hashtrees() + vb.hashes() if vb else []) if x["partition"] == name]
            if not cand:
                return {"ok": None, "note": "no vbmeta descriptor"}
            d = cand[0]
        self.log("%s: verifying against vbmeta %s" % (name, "hashtree" if "root_digest" in d else "hash"))
        r = avb.verify_image(path, d)
        v = {"ok": r["ok"], "method": r["method"], "digest": d.get("root_digest") or d.get("digest")}
        for k in ("fec_corrected_blocks", "note", "fec"):
            if k in r:
                v[k] = r[k]
        return v

    def _report_verify(self, verify: Dict[str, dict]) -> None:
        bad = [n for n, v in verify.items() if v["ok"] is False]
        if bad:
            self.report["errors"].append("partition images fail AVB verification: %s" % ", ".join(bad))
        for n, v in verify.items():
            if v.get("fec_corrected_blocks"):
                self.report["warnings"].append(
                    "%s: image matches the signed hash tree except %d block(s) that the image's own "
                    "FEC restores (Samsung header stamped after verity generation): %s"
                    % (n, len(v["fec_corrected_blocks"]), v["fec_corrected_blocks"]))

    def do_images(self, descs: Dict[str, dict], need) -> Dict[str, str]:
        """Pre-dynamic-partition firmware: system.img, vendor.img, ... ship as separate members."""
        ap = self.pkgs.get("AP")
        if not ap:
            raise PipelineError("AP package not found")
        images = {}
        verify = {}
        self.partition_ids = {}
        for name in ("system", "vendor", "product", "odm"):
            m = ap.member(name + ".img")
            if not m or (name not in need and name != "system"):
                continue
            key = file_fingerprint(ap.path, m.name, m.offset, m.size)
            path = os.path.join(self.cache.stage_dir("img", key), name + ".img")
            done = self.cache.stage_done("img", key)
            if not (done and os.path.exists(path)):
                t = time.time()
                self.log("%s: expanding %s (%.1f GiB compressed)" % (name, m.name, m.size / 2 ** 30))
                self.cache.stage_reset("img", key)
                with open(ap.path, "rb") as f:
                    f.seek(m.offset)
                    src = lz4.iter_decompress(f, m.size) if m.compressed else _iter_file(f, m.size)
                    info = super_split.expand(src, path)
                done = {"image": info, "seconds": round(time.time() - t, 1)}
            else:
                self.log("%s: cached (%s)" % (name, path))
            if done.get("verify_version") != VERIFY_VERSION:
                done["verify"] = self._verify_partition(name, path, descs)
                done["verify_version"] = VERIFY_VERSION
                self.cache.stage_finish("img", key, done)
            images[name] = path
            self.part_src[name] = "AP:%s.img" % name
            verify[name] = done["verify"]
            self.partition_ids[name] = done["verify"].get("digest") or key
        self._report_verify(verify)
        self.report["stages"]["images"] = {"verify": verify, "images": images}
        return images


# ---- helpers ---------------------------------------------------------------------------------

def open_fs(path: str):
    """Open a partition image as EROFS or ext4, whichever magic it carries."""
    with open(path, "rb") as f:
        sb = f.read(2048)
    if len(sb) >= 1028 and int.from_bytes(sb[1024:1028], "little") == erofs.MAGIC:
        return erofs.open_image(path)
    if len(sb) >= 1024 + 0x3A and int.from_bytes(sb[1024 + 0x38:1024 + 0x3A], "little") == ext4.MAGIC:
        return ext4.Ext4(open(path, "rb"))
    raise PipelineError("%s: neither EROFS nor ext4" % path)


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
