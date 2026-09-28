"""EROFS reader (pure Python), enough to walk and extract Android system images.

Supported data layouts: FLAT_PLAIN, FLAT_INLINE (tail packing) and CHUNK_BASED
(block map and chunk indexes). Compressed layouts raise ErofsError: Samsung's
system images (verified on the A35) are uncompressed, and an unverified decoder is
worse than a clear refusal.

Also exposes per-inode xattrs (``security.selinux`` labels, file capabilities),
and verifies the superblock CRC32C when the image carries one.
"""
from __future__ import annotations

import os
import stat
import struct
from dataclasses import dataclass
from typing import BinaryIO, Dict, Iterator, List, Optional, Tuple


MAGIC = 0xE0F5E1E2
SB_OFFSET = 1024
COMPAT_SB_CHKSUM = 0x1
INCOMPAT_ZERO_PADDING = 0x1
INCOMPAT_COMPR_CFGS = 0x2
INCOMPAT_CHUNKED_FILE = 0x4
INCOMPAT_DEVICE_TABLE = 0x8
INCOMPAT_ZTAILPACKING = 0x10
INCOMPAT_FRAGMENTS = 0x20
INCOMPAT_XATTR_PREFIXES = 0x40
SUPPORTED_INCOMPAT = (INCOMPAT_ZERO_PADDING | INCOMPAT_COMPR_CFGS | INCOMPAT_CHUNKED_FILE)
# (ZERO_PADDING / COMPR_CFGS only matter for compressed inodes, which are refused per file)

FLAT_PLAIN, COMPRESSED_FULL, FLAT_INLINE, COMPRESSED_COMPACT, CHUNK_BASED = 0, 1, 2, 3, 4
LAYOUTS = {0: "flat_plain", 1: "compressed_full", 2: "flat_inline", 3: "compressed_compact",
           4: "chunk_based"}
NULL_ADDR = 0xFFFFFFFF
XATTR_PREFIX = {1: "user.", 2: "system.posix_acl_access", 3: "system.posix_acl_default",
                4: "trusted.", 6: "security."}
FT_NAMES = {0: "unknown", 1: "file", 2: "dir", 3: "chr", 4: "blk", 5: "fifo", 6: "sock", 7: "symlink"}

# ---- crc32c (Castagnoli), reflected, table driven -------------------------------------------
_CRC32C = []
for _i in range(256):
    _c = _i
    for _ in range(8):
        _c = (_c >> 1) ^ (0x82F63B78 if _c & 1 else 0)
    _CRC32C.append(_c)


def crc32c(data: bytes, crc: int = 0xFFFFFFFF) -> int:
    """Raw (non-inverted) CRC32C update, as EROFS uses it (seed ~0, no final xor)."""
    t = _CRC32C
    for b in data:
        crc = t[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return crc


class ErofsError(ValueError):
    pass


@dataclass
class Inode:
    nid: int
    mode: int
    size: int
    layout: int
    extended: bool
    xattr_icount: int
    i_u: int
    ino: int
    uid: int
    gid: int
    nlink: int
    mtime: int
    base: int      # byte offset of the inode
    isize: int     # 32 or 64

    @property
    def xattr_size(self) -> int:
        return 0 if not self.xattr_icount else 12 + (self.xattr_icount - 1) * 4

    @property
    def inline_off(self) -> int:
        return self.base + self.isize + self.xattr_size

    def is_dir(self) -> bool:
        return stat.S_ISDIR(self.mode)

    def is_reg(self) -> bool:
        return stat.S_ISREG(self.mode)

    def is_lnk(self) -> bool:
        return stat.S_ISLNK(self.mode)


class Erofs:
    def __init__(self, f: BinaryIO, offset: int = 0):
        self.f = f
        self.off = offset
        sb = self._pread(SB_OFFSET, 256)
        (magic, cksum, fcompat, blkbits, _ext, root, inos, btime, _btn, blocks, meta,
         xattr) = struct.unpack_from("<IIIBBHQQIIII", sb, 0)
        if magic != MAGIC:
            raise ErofsError("EROFS magic not found")
        (self.incompat, self.u1, self.extra_devices, _devt, self.dirblkbits, self.xattr_prefix_count,
         self.xattr_prefix_start, self.packed_nid) = struct.unpack_from("<IHHHBBIQ", sb, 80)
        self.blkbits = blkbits
        self.bs = 1 << blkbits
        self.root_nid = root
        self.inos = inos
        self.blocks = blocks
        self.meta_blkaddr = meta
        self.xattr_blkaddr = xattr
        self.feature_compat = fcompat
        self.build_time = btime
        self.uuid = sb[48:64].hex()
        self.volume = sb[64:80].split(b"\0", 1)[0].decode("ascii", "replace")
        unsupported = self.incompat & ~SUPPORTED_INCOMPAT
        if unsupported:
            raise ErofsError("unsupported EROFS incompat features 0x%x" % unsupported)
        self.checksum_ok = None
        if fcompat & COMPAT_SB_CHKSUM:
            blk = bytearray(self._pread(SB_OFFSET, self.bs - SB_OFFSET))
            blk[4:8] = b"\0\0\0\0"
            self.checksum_ok = crc32c(bytes(blk)) == cksum

    # ---- low level -----------------------------------------------------------------------
    def _pread(self, off: int, n: int) -> bytes:
        self.f.seek(self.off + off)
        b = self.f.read(n)
        if len(b) != n:
            raise ErofsError("read past end of image at 0x%x" % off)
        return b

    def blk(self, addr: int) -> int:
        return addr << self.blkbits

    def inode(self, nid: int) -> Inode:
        base = self.blk(self.meta_blkaddr) + nid * 32
        h = self._pread(base, 64)
        fmt = struct.unpack_from("<H", h, 0)[0]
        ext = bool(fmt & 1)
        layout = (fmt >> 1) & 7
        if ext:
            (_f, xic, mode, _r, size, iu, ino, uid, gid, mtime, _mns, nlink) = \
                struct.unpack_from("<HHHHQIIIIQII", h, 0)
            isize = 64
        else:
            (_f, xic, mode, nlink, size, _r, iu, ino, uid, gid) = struct.unpack_from("<HHHHIIIIHH", h, 0)
            mtime = self.build_time
            isize = 32
        if layout not in LAYOUTS:
            raise ErofsError("nid %d: unknown data layout %d" % (nid, layout))
        return Inode(nid, mode, size, layout, ext, xic, iu, ino, uid, gid, nlink, mtime, base, isize)

    # ---- xattrs --------------------------------------------------------------------------
    def xattrs(self, ino: Inode) -> Dict[str, bytes]:
        if not ino.xattr_icount:
            return {}
        raw = self._pread(ino.base + ino.isize, ino.xattr_size)
        shared_count = raw[4]
        out: Dict[str, bytes] = {}
        p = 12
        for i in range(shared_count):
            sid = struct.unpack_from("<I", raw, p)[0]
            p += 4
            k, v = self._xattr_entry_at(self.blk(self.xattr_blkaddr) + sid * 4)
            out[k] = v
        while p + 4 <= len(raw):
            nl, idx, vs = struct.unpack_from("<BBH", raw, p)
            if nl == 0 and idx == 0 and vs == 0:
                break
            name = raw[p + 4:p + 4 + nl].decode("utf-8", "replace")
            val = raw[p + 4 + nl:p + 4 + nl + vs]
            out[self._xattr_name(idx, name)] = val
            p += (4 + nl + vs + 3) & ~3
        return out

    def _xattr_entry_at(self, off: int) -> Tuple[str, bytes]:
        h = self._pread(off, 4)
        nl, idx, vs = struct.unpack_from("<BBH", h, 0)
        b = self._pread(off + 4, nl + vs)
        return self._xattr_name(idx, b[:nl].decode("utf-8", "replace")), b[nl:]

    def _xattr_name(self, idx: int, name: str) -> str:
        if idx & 0x80:
            return "prefix%d.%s" % (idx & 0x7F, name)
        return XATTR_PREFIX.get(idx, "idx%d." % idx) + name

    # ---- data ----------------------------------------------------------------------------
    def read_data(self, ino: Inode) -> bytes:
        return b"".join(self.iter_data(ino))

    def iter_data(self, ino: Inode, chunk: int = 8 << 20) -> Iterator[bytes]:
        size = ino.size
        if ino.layout == FLAT_PLAIN:
            yield from self._iter_range(self.blk(ino.i_u), size, chunk)
        elif ino.layout == FLAT_INLINE:
            full = (size >> self.blkbits) << self.blkbits
            tail = size - full
            if full:
                yield from self._iter_range(self.blk(ino.i_u), full, chunk)
            if tail:
                io = ino.inline_off
                if (io % self.bs) + tail > self.bs:
                    raise ErofsError("nid %d: inline tail crosses a block boundary" % ino.nid)
                yield self._pread(io, tail)
        elif ino.layout == CHUNK_BASED:
            yield from self._iter_chunked(ino, chunk)
        else:
            # Compressed layouts never occur on the images this was verified against
            # (Samsung ships uncompressed EROFS); refuse rather than guess.
            raise ErofsError("nid %d: %s data layout is not supported yet"
                             % (ino.nid, LAYOUTS[ino.layout]))

    def _iter_range(self, off: int, n: int, chunk: int) -> Iterator[bytes]:
        while n:
            k = min(n, chunk)
            yield self._pread(off, k)
            off += k
            n -= k

    def _iter_chunked(self, ino: Inode, chunk: int) -> Iterator[bytes]:
        fmt = ino.i_u
        chunkbits = self.blkbits + (fmt & 0x1F)
        csize = 1 << chunkbits
        nchunks = (ino.size + csize - 1) >> chunkbits if ino.size else 0
        indexes = bool(fmt & 0x20)
        p = ino.base + ino.isize + ino.xattr_size
        if indexes:
            p = (p + 7) & ~7
            tab = self._pread(p, nchunks * 8)
            addrs = [struct.unpack_from("<HHI", tab, i * 8) for i in range(nchunks)]
            if any(a[1] for a in addrs):
                raise ErofsError("nid %d: multi-device chunks are not supported" % ino.nid)
            addrs = [a[2] for a in addrs]
        else:
            tab = self._pread(p, nchunks * 4)
            addrs = list(struct.unpack_from("<%dI" % nchunks, tab, 0))
        left = ino.size
        for a in addrs:
            k = min(left, csize)
            if a == NULL_ADDR:
                yield bytes(k)
            else:
                yield from self._iter_range(self.blk(a), k, chunk)
            left -= k

    # ---- directories ---------------------------------------------------------------------
    def listdir(self, ino: Inode) -> List[Tuple[str, int, int]]:
        """[(name, nid, file_type)] excluding '.' and '..'."""
        data = self.read_data(ino)
        out = []
        bs = self.bs
        for b0 in range(0, len(data), bs):
            blk = data[b0:b0 + bs]
            if len(blk) < 12:
                break
            first_nameoff = struct.unpack_from("<H", blk, 8)[0]
            if first_nameoff % 12 or first_nameoff == 0 or first_nameoff > len(blk):
                raise ErofsError("nid %d: corrupt directory block" % ino.nid)
            n = first_nameoff // 12
            ents = [struct.unpack_from("<QHBB", blk, i * 12) for i in range(n)]
            for i, (nid, nameoff, ft, _r) in enumerate(ents):
                end = ents[i + 1][1] if i + 1 < n else len(blk)
                name = blk[nameoff:end]
                if i + 1 == n:
                    z = name.find(b"\0")
                    if z != -1:
                        name = name[:z]
                name = name.decode("utf-8", "surrogateescape")
                if name in (".", ".."):
                    continue
                out.append((name, nid, ft))
        return out

    def walk(self, nid: Optional[int] = None, prefix: str = "") -> Iterator[Tuple[str, Inode]]:
        """Depth-first walk yielding (path, inode); path is '/'-rooted."""
        nid = self.root_nid if nid is None else nid
        root = self.inode(nid)
        yield (prefix or "/"), root
        stack = [(prefix, root)]
        seen = {nid}
        while stack:
            base, d = stack.pop()
            for name, cnid, _ft in sorted(self.listdir(d)):
                path = base + "/" + name
                ci = self.inode(cnid)
                yield path, ci
                if ci.is_dir():
                    if cnid in seen:
                        raise ErofsError("directory loop at %s" % path)
                    seen.add(cnid)
                    stack.append((path, ci))

    def lookup(self, path: str) -> Optional[Inode]:
        ino = self.inode(self.root_nid)
        for part in [p for p in path.split("/") if p]:
            if not ino.is_dir():
                return None
            hit = [c for n, c, _ in self.listdir(ino) if n == part]
            if not hit:
                return None
            ino = self.inode(hit[0])
        return ino

    def readlink(self, ino: Inode) -> str:
        return self.read_data(ino).decode("utf-8", "surrogateescape")

    def info(self) -> dict:
        return {"block_size": self.bs, "blocks": self.blocks, "inodes": self.inos,
                "root_nid": self.root_nid, "feature_compat": self.feature_compat,
                "feature_incompat": self.incompat, "uuid": self.uuid, "volume": self.volume,
                "build_time": self.build_time, "sb_checksum_ok": self.checksum_ok}


def open_image(path: str) -> Erofs:
    return Erofs(open(path, "rb"))


def selinux_label(xa: Dict[str, bytes]) -> Optional[str]:
    v = xa.get("security.selinux")
    return v.rstrip(b"\0").decode("utf-8", "replace") if v is not None else None
