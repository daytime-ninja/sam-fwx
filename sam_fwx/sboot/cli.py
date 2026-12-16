"""``sam-fwx split``: split a secure-boot image, an ``.lz4`` of one, or a BL package."""
from __future__ import annotations

import json
import os
import struct
import sys
import tarfile

from .extract import analyze, extract

LZ4_FRAME_MAGIC = 0x184D2204
# BL images are a few MiB. Anything far larger (super.img, userdata) is not a
# secure-boot image and belongs to "sam-fwx extract".
MAX_MEMBER = 256 << 20


def add_arguments(ap) -> None:
    ap.add_argument("image", help="sboot.bin, another signed BL image, an .lz4 of either, "
                                  "or a BL_*.tar.md5 package")
    ap.add_argument("-o", "--outdir", help="output directory (default: <name>_extracted)")
    ap.add_argument("-l", "--list", action="store_true",
                    help="only print the layout, write nothing")
    ap.add_argument("--json", action="store_true",
                    help="print the layout as JSON (writes nothing unless -o is given)")
    ap.add_argument("--elf", action="store_true",
                    help="also write NAME.elf for each code image, mapped at the load "
                         "address found in the image (open directly in IDA/Ghidra)")
    ap.add_argument("--keep-footer", action="store_true",
                    help="keep the 0x210 secure-boot footer inside each image "
                         "(it is always also saved as NAME.sig)")
    ap.add_argument("--no-sub", action="store_true",
                    help="do not carve ECT/ACPM out of BL2")
    ap.add_argument("--demangle-sig", action="store_true",
                    help="also write de-mangled raw signature bytes (NAME.sig.raw)")
    ap.add_argument("--no-trim", action="store_true",
                    help="keep the zero padding after the content (the exact signed payload)")


def _print_layout(layout) -> None:
    print("%s: 0x%x bytes" % (layout.path, layout.size))
    if layout.avb:
        a = layout.avb
        print("AVB footer: payload 0x%x, vbmeta @ 0x%x (0x%x) %s"
              % (a.original_image_size, a.vbmeta_offset, a.vbmeta_size, a.vbmeta_release))
    if layout.signer:
        s = layout.signer
        print("Signer: %s %s build %s %s %s %s key %s"
              % (s.evt_model, s.signer_ver, s.build_id, s.sw_version, s.date, s.project, s.signer_key))
    print("\n%-19s %-11s %-9s %-9s %-10s %s" % ("range", "name", "signed", "content", "key", "notes"))
    for img in layout.images:
        enc = "enc 0x%x-0x%x" % tuple(img.encrypted_range) if img.encrypted_range else ""
        load = img.extras.get("load")
        if load:
            enc += " @%s" % load.get("ida_base", load["base"])
        key = img.footer.key_tag if img.footer else "-"
        print("0x%07x-0x%07x %-11s 0x%-7x 0x%-7x %-10s %s"
              % (img.start, img.end, img.name, img.data_end - img.start,
                 img.content_end - img.start, key, enc))
    for n in layout.notes:
        print("note:", n)


def _print_elfs(layout) -> None:
    for f in getattr(layout, "_manifest", {}).get("files", []):
        if "load_base" in f:
            print("elf: %-18s base %-18s entry %-18s %s"
                  % (f["file"], f["load_base"], f["entry"], f["base_from"]))


def _is_lz4(head: bytes) -> bool:
    return len(head) >= 4 and struct.unpack("<I", head[:4])[0] == LZ4_FRAME_MAGIC


def _unpack(name: str, data: bytes):
    """Return (name, data) with a transport ``.lz4`` layer removed."""
    if _is_lz4(data):
        from ..fw import lz4
        try:
            data = lz4.decompress(data)
        except Exception as e:  # the native decoder raises its own error types
            raise ValueError("cannot decompress %s: %s" % (name, e))
        if name.lower().endswith(".lz4"):
            name = name[:-4]
    return name, data


def _is_package(path: str) -> bool:
    low = path.lower()
    return low.endswith((".tar", ".tar.md5")) or tarfile.is_tarfile(path)


def _stem(name: str) -> str:
    return os.path.splitext(os.path.basename(name))[0]


def _write_only(args) -> bool:
    """True when nothing is written to disk: --list, or --json without -o."""
    return args.list or (args.json and not args.outdir)


def _do(args, path: str, data: bytes, outdir: str):
    if _write_only(args):
        return analyze(path, data)
    return extract(path, outdir, keep_footer=args.keep_footer, sub_images=not args.no_sub,
                   demangle_sig=args.demangle_sig, trim=not args.no_trim, elf=args.elf, data=data)


def _run_image(args) -> int:
    with open(args.image, "rb") as f:
        raw = f.read()
    name, data = _unpack(os.path.basename(args.image), raw)
    # keep the path exactly as given; only a transport .lz4 suffix is dropped
    path = args.image[:len(args.image) - len(os.path.basename(args.image))] + name
    outdir = args.outdir or (_stem(name) + "_extracted")
    layout = _do(args, path, data, outdir)
    if args.json:
        print(json.dumps(layout.to_dict(), indent=2))
        return 0
    _print_layout(layout)
    if not _write_only(args):
        _print_elfs(layout)
        print("\nwritten to %s/ (see layout.json)" % outdir)
    return 0


def _run_package(args) -> int:
    from ..fw import tarmd5
    pkg = tarmd5.open_package(args.image)
    base = os.path.basename(args.image)
    outdir = args.outdir or (base.split(".")[0] + "_extracted")
    done, skipped = {}, {}
    with open(args.image, "rb") as f:
        for m in pkg.members:
            if m.size > MAX_MEMBER:
                skipped[m.stem] = "too large for a secure-boot image (use: sam-fwx extract)"
                continue
            f.seek(m.offset)
            try:
                name, data = _unpack(m.name, f.read(m.size))
                done[name] = _do(args, name, data, os.path.join(outdir, _stem(name)))
            except ValueError as e:
                skipped[m.stem] = str(e)

    if args.json:
        print(json.dumps({"package": args.image,
                          "members": {n: l.to_dict() for n, l in done.items()},
                          "skipped": skipped}, indent=2))
        return 0
    if args.list:
        for layout in done.values():
            _print_layout(layout)
            print()
    else:
        for name, layout in done.items():
            print("%-16s %2d image(s) -> %s/%s/" % (name, len(layout.images),
                                                    outdir.rstrip("/\\"), _stem(name)))
    for name, why in skipped.items():
        print("%-16s skipped: %s" % (name, why))
    if not done:
        print("error: no secure-boot image found in %s" % args.image, file=sys.stderr)
        return 2
    if not _write_only(args):
        print("\nwritten to %s/ (one folder per image, each with a layout.json)" % outdir)
    return 0


def run(args) -> int:
    if not os.path.exists(args.image):
        print("error: no such file: %s" % args.image, file=sys.stderr)
        return 2
    if os.path.isdir(args.image):
        print("error: %s is a folder; pass one image or package "
              "(for a whole firmware folder use: sam-fwx extract)" % args.image, file=sys.stderr)
        return 2
    try:
        if _is_package(args.image):
            return _run_package(args)
        return _run_image(args)
    except (ValueError, OSError) as e:
        print("error: %s" % e, file=sys.stderr)
        return 2
