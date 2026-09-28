"""Persistent cache: content-addressed objects, validation memo, and stage artefacts.

Layout under the cache root::

    objects/<sha[:2]>/<sha256>        every extracted file, stored once
    stages/<kind>/<key>/              heavy intermediate artefacts (e.g. LP partition images)
    stages/<kind>/<key>/stage.json    written last: marks the stage complete
    index.sqlite                      objects, validation results, sightings, selection memo

Everything keyed by content (sha256, AVB root digests) or by a fingerprint of the
input file (path, size, mtime, member offset), so re-running on the same firmware
is nearly free and identical files shared between firmwares are stored once.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import tempfile
import time
from typing import Iterable, Optional

SCHEMA = """
CREATE TABLE IF NOT EXISTS objects (
    sha256 TEXT PRIMARY KEY, size INTEGER, type TEXT, valid INTEGER,
    result TEXT, validator_version INTEGER, first_seen REAL);
CREATE TABLE IF NOT EXISTS sightings (
    sha256 TEXT, build TEXT, source TEXT, path TEXT,
    PRIMARY KEY (sha256, build, source));
CREATE TABLE IF NOT EXISTS memo (
    key TEXT PRIMARY KEY, value TEXT, created REAL);
CREATE INDEX IF NOT EXISTS sightings_path ON sightings(path);
"""


def fingerprint(*parts) -> str:
    h = hashlib.sha256()
    for p in parts:
        h.update(repr(p).encode())
        h.update(b"\0")
    return h.hexdigest()[:32]


def file_fingerprint(path: str, *extra) -> str:
    st = os.stat(path)
    return fingerprint(os.path.abspath(path).lower(), st.st_size, st.st_mtime_ns, *extra)


class Cache:
    def __init__(self, root: str):
        self.root = os.path.abspath(root)
        os.makedirs(os.path.join(self.root, "objects"), exist_ok=True)
        os.makedirs(os.path.join(self.root, "stages"), exist_ok=True)
        self.db = sqlite3.connect(os.path.join(self.root, "index.sqlite"))
        self.db.executescript(SCHEMA)
        self.db.commit()
        self.hits = 0
        self.misses = 0

    # ---- objects -------------------------------------------------------------------------
    def object_path(self, sha: str) -> str:
        return os.path.join(self.root, "objects", sha[:2], sha)

    def has(self, sha: str) -> bool:
        return os.path.exists(self.object_path(sha))

    def put_bytes(self, data: bytes) -> str:
        sha = hashlib.sha256(data).hexdigest()
        p = self.object_path(sha)
        if os.path.exists(p) and os.path.getsize(p) == len(data):
            self.hits += 1
            return sha
        self.misses += 1
        os.makedirs(os.path.dirname(p), exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(p), prefix=".tmp-")
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, p)
        return sha

    def put_stream(self, chunks: Iterable[bytes]) -> tuple:
        """Store a stream; returns (sha256, size)."""
        d = os.path.join(self.root, "objects")
        fd, tmp = tempfile.mkstemp(dir=d, prefix=".tmp-")
        h = hashlib.sha256()
        n = 0
        with os.fdopen(fd, "wb") as f:
            for c in chunks:
                h.update(c)
                f.write(c)
                n += len(c)
        sha = h.hexdigest()
        p = self.object_path(sha)
        if os.path.exists(p):
            os.remove(tmp)
            self.hits += 1
        else:
            os.makedirs(os.path.dirname(p), exist_ok=True)
            os.replace(tmp, p)
            self.misses += 1
        return sha, n

    def read(self, sha: str) -> bytes:
        with open(self.object_path(sha), "rb") as f:
            return f.read()

    def materialize(self, sha: str, dest: str) -> str:
        """Place object ``sha`` at ``dest`` (hard link when possible, else copy)."""
        src = self.object_path(sha)
        if os.path.exists(dest):
            try:
                if os.path.samefile(src, dest):
                    return "linked"
            except OSError:
                pass
            if os.path.getsize(dest) == os.path.getsize(src) and _sha_file(dest) == sha:
                return "present"
            os.remove(dest)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        try:
            os.link(src, dest)
            return "linked"
        except OSError:
            shutil.copyfile(src, dest)
            return "copied"

    # ---- validation memo -----------------------------------------------------------------
    def get_result(self, sha: str, version: int) -> Optional[dict]:
        row = self.db.execute("SELECT result, validator_version FROM objects WHERE sha256=?",
                              (sha,)).fetchone()
        if row and row[1] == version and row[0]:
            return json.loads(row[0])
        return None

    def set_result(self, sha: str, size: int, res: dict, version: int) -> None:
        valid = None if res.get("ok") is None else int(bool(res["ok"]))
        self.db.execute(
            "INSERT INTO objects(sha256,size,type,valid,result,validator_version,first_seen) "
            "VALUES(?,?,?,?,?,?,?) ON CONFLICT(sha256) DO UPDATE SET type=excluded.type, "
            "valid=excluded.valid, result=excluded.result, validator_version=excluded.validator_version",
            (sha, size, res.get("type"), valid, json.dumps(res, sort_keys=True), version, time.time()))

    def add_sighting(self, sha: str, build: str, source: str, path: str) -> None:
        self.db.execute("INSERT OR REPLACE INTO sightings VALUES(?,?,?,?)", (sha, build, source, path))

    # ---- memo (selection results etc.) ---------------------------------------------------
    def memo_get(self, key: str) -> Optional[object]:
        row = self.db.execute("SELECT value FROM memo WHERE key=?", (key,)).fetchone()
        return json.loads(row[0]) if row else None

    def memo_set(self, key: str, value: object) -> None:
        self.db.execute("INSERT OR REPLACE INTO memo VALUES(?,?,?)",
                        (key, json.dumps(value, sort_keys=True), time.time()))

    def commit(self) -> None:
        self.db.commit()

    # ---- stages --------------------------------------------------------------------------
    def stage_dir(self, kind: str, key: str) -> str:
        return os.path.join(self.root, "stages", kind, key)

    def stage_done(self, kind: str, key: str) -> Optional[dict]:
        p = os.path.join(self.stage_dir(kind, key), "stage.json")
        if not os.path.exists(p):
            return None
        with open(p, encoding="utf-8") as f:
            return json.load(f)

    def stage_finish(self, kind: str, key: str, info: dict) -> None:
        d = self.stage_dir(kind, key)
        os.makedirs(d, exist_ok=True)
        tmp = os.path.join(d, "stage.json.tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(info, f, indent=1, sort_keys=True)
        os.replace(tmp, os.path.join(d, "stage.json"))

    def stage_reset(self, kind: str, key: str) -> str:
        d = self.stage_dir(kind, key)
        if os.path.exists(d):
            shutil.rmtree(d)
        os.makedirs(d)
        return d

    # ---- maintenance ---------------------------------------------------------------------
    def stats(self) -> dict:
        def du(path):
            total = files = 0
            for dp, _dn, fn in os.walk(path):
                for n in fn:
                    try:
                        total += os.path.getsize(os.path.join(dp, n))
                        files += 1
                    except OSError:
                        pass
            return total, files
        ob, of = du(os.path.join(self.root, "objects"))
        sb, sf = du(os.path.join(self.root, "stages"))
        builds = [r[0] for r in self.db.execute("SELECT DISTINCT build FROM sightings")]
        return {"root": self.root, "objects": {"files": of, "bytes": ob},
                "stages": {"files": sf, "bytes": sb,
                           "kinds": sorted(os.listdir(os.path.join(self.root, "stages")))},
                "indexed_objects": self.db.execute("SELECT COUNT(*) FROM objects").fetchone()[0],
                "builds": builds}

    def find(self, pattern: str, limit: int = 50) -> list:
        rows = self.db.execute(
            "SELECT s.sha256, s.build, s.source, s.path, o.type, o.valid, o.size FROM sightings s "
            "LEFT JOIN objects o ON o.sha256=s.sha256 WHERE s.path LIKE ? OR s.source LIKE ? "
            "ORDER BY s.path LIMIT ?", ("%" + pattern + "%", "%" + pattern + "%", limit)).fetchall()
        return [dict(zip(("sha256", "build", "source", "path", "type", "valid", "size"), r)) for r in rows]

    def gc(self, drop_stages: bool = False) -> dict:
        """Remove temp files; with drop_stages also delete stage artefacts (partition images)."""
        removed = 0
        for dp, _dn, fn in os.walk(os.path.join(self.root, "objects")):
            for n in fn:
                if n.startswith(".tmp-"):
                    os.remove(os.path.join(dp, n))
                    removed += 1
        freed = 0
        if drop_stages:
            sd = os.path.join(self.root, "stages")
            for k in os.listdir(sd):
                p = os.path.join(sd, k)
                for dp, _dn, fn in os.walk(p):
                    for n in fn:
                        freed += os.path.getsize(os.path.join(dp, n))
                shutil.rmtree(p)
        return {"temp_files_removed": removed, "stage_bytes_freed": freed}


def _sha_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()
