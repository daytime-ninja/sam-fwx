"""ext2/3/4 reader (pure Python), sized for Android images such as APEX payloads.

Supports extent trees and legacy (in)direct block maps, inline data, linear and
htree directories (read linearly), 32- and 64-bit group descriptors, and in-inode
plus external-block xattrs. Read-only; journals are ignored (images are clean).
"""
from __future__ import annotations

import stat
import struct
from dataclasses import dataclass
from typing import BinaryIO, Dict, Iterator, List, Optional, Tuple

SB_OFFSET = 1024
MAGIC = 0xEF53
INCOMPAT_FILETYPE = 0x2
INCOMPAT_EXTENTS = 0x40
INCOMPAT_64BIT = 0x80
INCOMPAT_FLEX_BG = 0x200
INCOMPAT_INLINE_DATA = 0x8000
INCOMPAT_ENCRYPT = 0x10000
INCOMPAT_META_BG = 0x10
INCOMPAT_RECOVER = 0x4
INCOMPAT_JOURNAL_DEV = 0x8
INCOMPAT_CASEFOLD = 0x20000
SUPPORTED_INCOMPAT = (INCOMPAT_FILETYPE | INCOMPAT_EXTENTS | INCOMPAT_64BIT | INCOMPAT_FLEX_BG
                      | INCOMPAT_INLINE_DATA | INCOMPAT_META_BG | INCOMPAT_RECOVER)
EXT4_EXTENTS_FL = 0x80000
EXT4_INLINE_DATA_FL = 0x10000000
EXTENT_MAGIC = 0xF30A
ROOT_INO = 2
XATTR_MAGIC = 0xEA020000
XATTR_PREFIX = {1: "user.", 2: "system.posix_acl_access", 3: "system.posix_acl_default",
                4: "trusted.", 6: "security.", 7: "system.", 8: "system.richacl"}


class Ext4Error(ValueError):
    pass


@dataclass
class Inode:
    ino: int
    mode: int
    size: int
    flags: int
    block: bytes         # the 60-byte i_block area
    file_acl: int
    extra: bytes         # bytes after the 128-byte base inode (i_extra_isize region + in-inode xattrs)
    extra_isize: int
    links: int
    uid: int
    gid: int
    mtime: int

    def is_dir(self) -> bool:
        return stat.S_ISDIR(self.mode)

    def is_reg(self) -> bool:
        return stat.S_ISREG(self.mode)

    def is_lnk(self) -> bool:
        return stat.S_ISLNK(self.mode)


class Ext4:
    def __init__(self, f: BinaryIO, offset: int = 0, size: Optional[int] = None):
        self.f = f
        self.off = offset
        sb = self._pread(SB_OFFSET, 1024)
        if struct.unpack_from("<H", sb, 0x38)[0] != MAGIC:
            raise Ext4Error("ext4 magic not found")
        self.inodes_count, blocks_lo = struct.unpack_from("<II", sb, 0)
        self.first_data_block = struct.unpack_from("<I", sb, 0x14)[0]
        log_bs = struct.unpack_from("<I", sb, 0x18)[0]
        self.bs = 1024 << log_bs
        self.blocks_per_group = struct.unpack_from("<I", sb, 0x20)[0]
        self.inodes_per_group = struct.unpack_from("<I", sb, 0x28)[0]
        self.rev = struct.unpack_from("<I", sb, 0x4C)[0]
        self.inode_size = struct.unpack_from("<H", sb, 0x58)[0] if self.rev >= 1 else 128
        self.feature_compat, self.feature_incompat, self.feature_ro_compat = struct.unpack_from("<III", sb, 0x5C)
        self.uuid = sb[0x68:0x78].hex()
        self.volume = sb[0x78:0x88].split(b"\0", 1)[0].decode("utf-8", "replace")
        blocks_hi = struct.unpack_from("<I", sb, 0x150)[0] if self.feature_incompat & INCOMPAT_64BIT else 0
        self.blocks_count = blocks_lo | (blocks_hi << 32)
        self.desc_size = struct.unpack_from("<H", sb, 0xFE)[0] if self.feature_incompat & INCOMPAT_64BIT else 32
        if self.desc_size < 32:
            self.desc_size = 32
        bad = self.feature_incompat & ~SUPPORTED_INCOMPAT
        if bad:
            raise Ext4Error("unsupported ext4 incompat features 0x%x" % bad)
        if self.feature_incompat & INCOMPAT_META_BG:
            raise Ext4Error("meta_bg group descriptor layout not supported")
        self.groups = (self.blocks_count - self.first_data_block + self.blocks_per_group - 1) // self.blocks_per_group
        gdt_block = self.first_data_block + 1
        raw = self._pread(gdt_block * self.bs, self.groups * self.desc_size)
        self.inode_tables = []
        for g in range(self.groups):
            d = raw[g * self.desc_size:(g + 1) * self.desc_size]
            lo = struct.unpack_from("<I", d, 8)[0]
            hi = struct.unpack_from("<I", d, 0x28)[0] if self.desc_size >= 64 else 0
            self.inode_tables.append(lo | (hi << 32))

    def _pread(self, off: int, n: int) -> bytes:
        self.f.seek(self.off + off)
        b = self.f.read(n)
        if len(b) != n:
            raise Ext4Error("read past end of image at 0x%x" % off)
        return b

    # ---- inodes --------------------------------------------------------------------------
    def inode(self, ino: int) -> Inode:
        if not 1 <= ino <= self.inodes_count:
            raise Ext4Error("inode %d out of range" % ino)
        g, idx = divmod(ino - 1, self.inodes_per_group)
        raw = self._pread(self.inode_tables[g] * self.bs + idx * self.inode_size, self.inode_size)
        mode, uid, size_lo = struct.unpack_from("<HHI", raw, 0)
        mtime = struct.unpack_from("<I", raw, 0x10)[0]
        gid, links = struct.unpack_from("<HH", raw, 0x18)
        flags = struct.unpack_from("<I", raw, 0x20)[0]
        block = raw[0x28:0x28 + 60]
        file_acl_lo = struct.unpack_from("<I", raw, 0x68)[0]
        size_hi = struct.unpack_from("<I", raw, 0x6C)[0]
        file_acl_hi = struct.unpack_from("<H", raw, 0x76)[0]
        extra_isize = struct.unpack_from("<H", raw, 0x80)[0] if self.inode_size > 128 else 0
        return Inode(ino, mode, size_lo | (size_hi << 32), flags, block,
                     file_acl_lo | (file_acl_hi << 32), raw[128:], extra_isize, links, uid, gid, mtime)

    # ---- block mapping -------------------------------------------------------------------
    def _extent_leaves(self, node: bytes) -> Iterator[Tuple[int, int, int, bool]]:
        magic, entries, _max, depth = struct.unpack_from("<HHHH", node, 0)
        if magic != EXTENT_MAGIC:
            raise Ext4Error("bad extent header magic")
        for i in range(entries):
            e = node[12 + i * 12:24 + i * 12]
            if depth == 0:
                lblk, ln, hi, lo = struct.unpack_from("<IHHI", e, 0)
                uninit = ln > 32768
                if uninit:
                    ln -= 32768
                yield lblk, ln, lo | (hi << 32), uninit
            else:
                _lblk, lo, hi = struct.unpack_from("<IIH", e, 0)
                child = self._pread((lo | (hi << 32)) * self.bs, self.bs)
                yield from self._extent_leaves(child)

    def _block_map(self, ino: Inode) -> List[Tuple[int, int, int, bool]]:
        """[(logical block, count, physical block, uninitialized)] sorted by logical block."""
        if ino.flags & EXT4_EXTENTS_FL:
            return sorted(self._extent_leaves(ino.block))
        # legacy direct / indirect maps
        ptrs = struct.unpack_from("<15I", ino.block, 0)
        nblocks = (ino.size + self.bs - 1) // self.bs
        per = self.bs // 4
        out: List[Tuple[int, int, int, bool]] = []
        lblk = 0

        def emit(pb: int):
            nonlocal lblk
            if pb:
                if out and out[-1][2] + out[-1][1] == pb and out[-1][0] + out[-1][1] == lblk:
                    l0, c, p0, u = out[-1]
                    out[-1] = (l0, c + 1, p0, u)
                else:
                    out.append((lblk, 1, pb, False))
            lblk += 1

        def walk(pb: int, level: int):
            if lblk >= nblocks:
                return
            if pb == 0:
                skip = per ** level
                for _ in range(min(skip, nblocks - lblk)):
                    emit(0)
                return
            if level == 0:
                emit(pb)
                return
            tab = struct.unpack_from("<%dI" % per, self._pread(pb * self.bs, self.bs), 0)
            for p in tab:
                if lblk >= nblocks:
                    return
                walk(p, level - 1)

        for i in range(12):
            if lblk >= nblocks:
                break
            emit(ptrs[i])
        for lvl, p in ((1, ptrs[12]), (2, ptrs[13]), (3, ptrs[14])):
            walk(p, lvl)
        return out

    # ---- data ----------------------------------------------------------------------------
    def iter_data(self, ino: Inode, chunk: int = 8 << 20) -> Iterator[bytes]:
        size = ino.size
        if ino.flags & EXT4_INLINE_DATA_FL:
            data = ino.block
            if size > 60:
                data += self.xattrs(ino).get("system.data", b"")
            if len(data) < size:
                raise Ext4Error("inode %d: inline data shorter than i_size" % ino.ino)
            yield bytes(data[:size])
            return
        if ino.is_lnk() and size < 60 and not (ino.flags & EXT4_EXTENTS_FL):
            yield ino.block[:size]  # fast symlink: target lives in i_block
            return
        pos = 0
        for lblk, cnt, pblk, uninit in self._block_map(ino):
            start = lblk * self.bs
            if start >= size:
                break
            if start > pos:  # hole
                yield bytes(start - pos)
                pos = start
            n = min(cnt * self.bs, size - start)
            if uninit:
                yield bytes(n)
            else:
                off = pblk * self.bs
                left = n
                while left:
                    k = min(left, chunk)
                    yield self._pread(off, k)
                    off += k
                    left -= k
            pos = start + n
        if pos < size:
            yield bytes(size - pos)

    def read_data(self, ino: Inode) -> bytes:
        return b"".join(self.iter_data(ino))

    def readlink(self, ino: Inode) -> str:
        if ino.size < 60 and not (ino.flags & (EXT4_EXTENTS_FL | EXT4_INLINE_DATA_FL)):
            # fast symlink: target stored directly in i_block
            return ino.block[:ino.size].decode("utf-8", "surrogateescape")
        return self.read_data(ino).decode("utf-8", "surrogateescape")

    # ---- xattrs --------------------------------------------------------------------------
    def xattrs(self, ino: Inode) -> Dict[str, bytes]:
        out: Dict[str, bytes] = {}
        if ino.extra_isize and len(ino.extra) > ino.extra_isize + 4:
            region = ino.extra[ino.extra_isize:]
            if struct.unpack_from("<I", region, 0)[0] == XATTR_MAGIC:
                self._xattr_entries(region, 4, region, 4, out)
        if ino.file_acl:
            blk = self._pread(ino.file_acl * self.bs, self.bs)
            if struct.unpack_from("<I", blk, 0)[0] == XATTR_MAGIC:
                self._xattr_entries(blk, 32, blk, 0, out)
        return out

    def _xattr_entries(self, buf: bytes, p: int, vbase: bytes, voff0: int, out: Dict[str, bytes]) -> None:
        while p + 16 <= len(buf):
            nl, idx, voff, vino, vsize, _h = struct.unpack_from("<BBHIII", buf, p)
            if nl == 0 and idx == 0 and voff == 0 and vsize == 0:
                break
            name = buf[p + 16:p + 16 + nl].decode("utf-8", "replace")
            if vino:
                val = self.read_data(self.inode(vino))[:vsize]
            else:
                val = vbase[voff0 + voff:voff0 + voff + vsize]
            out[XATTR_PREFIX.get(idx, "idx%d." % idx) + name] = val
            p += (16 + nl + 3) & ~3

    # ---- directories ---------------------------------------------------------------------
    def listdir(self, ino: Inode) -> List[Tuple[str, int, int]]:
        data = self.read_data(ino)
        out = []
        if ino.flags & EXT4_INLINE_DATA_FL:
            # inline dirs: 4-byte parent inode, then dirents
            p = 4
        else:
            p = 0
        n = len(data)
        while p + 8 <= n:
            dino, rec_len, name_len, ftype = struct.unpack_from("<IHBB", data, p)
            if rec_len < 8 or p + rec_len > n:
                if ino.flags & EXT4_INLINE_DATA_FL and rec_len == 0:
                    break
                raise Ext4Error("inode %d: corrupt directory entry at 0x%x" % (ino.ino, p))
            if dino and name_len:
                name = data[p + 8:p + 8 + name_len].decode("utf-8", "surrogateescape")
                if name not in (".", ".."):
                    out.append((name, dino, ftype))
            p += rec_len
        return out

    def walk(self, ino_no: int = ROOT_INO, prefix: str = "") -> Iterator[Tuple[str, Inode]]:
        root = self.inode(ino_no)
        yield (prefix or "/"), root
        stack = [(prefix, root)]
        seen = {ino_no}
        while stack:
            base, d = stack.pop()
            for name, cino, _ft in sorted(self.listdir(d)):
                path = base + "/" + name
                if name == "lost+found" and base == prefix:
                    ci = self.inode(cino)
                    yield path, ci
                    continue
                ci = self.inode(cino)
                yield path, ci
                if ci.is_dir():
                    if cino in seen:
                        raise Ext4Error("directory loop at %s" % path)
                    seen.add(cino)
                    stack.append((path, ci))

    def lookup(self, path: str) -> Optional[Inode]:
        ino = self.inode(ROOT_INO)
        for part in [p for p in path.split("/") if p]:
            if not ino.is_dir():
                return None
            hit = [c for n, c, _ in self.listdir(ino) if n == part]
            if not hit:
                return None
            ino = self.inode(hit[0])
        return ino

    def info(self) -> dict:
        return {"block_size": self.bs, "blocks": self.blocks_count, "inodes": self.inodes_count,
                "groups": self.groups, "feature_compat": self.feature_compat,
                "feature_incompat": self.feature_incompat, "feature_ro_compat": self.feature_ro_compat,
                "uuid": self.uuid, "volume": self.volume}

