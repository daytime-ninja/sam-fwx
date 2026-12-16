"""file_contexts evaluation (libselinux label_file semantics, simplified).

Used as a cross-check: the label a file_contexts set assigns to a path must equal the
``security.selinux`` xattr stored in the image. Semantics follow libselinux:

* each spec is ``<regex> [<type>] <context>``, the regex is anchored (full match);
* specs whose regex has no meta characters are moved after the regex specs;
* the *last* matching spec wins;
* ``--`` / ``-d`` / ``-l`` ... restrict the spec to a file type.
"""
from __future__ import annotations

import re
from typing import List, Optional, Tuple

TYPE_FLAGS = {"--": "file", "-d": "dir", "-l": "symlink", "-c": "chr", "-b": "blk",
              "-s": "sock", "-p": "fifo"}
_META = set(".^$?*+|[({\\")


def _has_meta(rx: str) -> bool:
    i = 0
    while i < len(rx):
        c = rx[i]
        if c == "\\":
            return True
        if c in _META:
            return True
        i += 1
    return False


class FileContexts:
    def __init__(self):
        self.specs: List[Tuple[re.Pattern, Optional[str], str, bool, str]] = []

    def load(self, text: str) -> int:
        n = 0
        for line in text.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            toks = s.split()
            if len(toks) == 2:
                rx, ftype, ctx = toks[0], None, toks[1]
            elif len(toks) >= 3 and toks[1] in TYPE_FLAGS:
                rx, ftype, ctx = toks[0], TYPE_FLAGS[toks[1]], toks[2]
            else:
                continue
            try:
                pat = re.compile(rx)
            except re.error:
                continue
            self.specs.append((pat, ftype, ctx, _has_meta(rx), rx))
            n += 1
        return n

    def finalize(self) -> None:
        # stable: regex specs first (original order), then literal specs (original order)
        self.specs = [s for s in self.specs if s[3]] + [s for s in self.specs if not s[3]]

    def lookup(self, path: str, ftype: str) -> Optional[str]:
        for pat, ft, ctx, _m, _rx in reversed(self.specs):
            if ft is not None and ft != ftype:
                continue
            if pat.fullmatch(path):
                return None if ctx == "<<none>>" else ctx
        return None
