"""Command-line interface for the Exynos sboot extractor."""
from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .extract import analyze, extract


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


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="exynos-sboot",
        description="Extract and map Samsung Exynos sboot.bin secure-boot images.",
    )
    ap.add_argument("sboot", help="path to the sboot.bin (or other Exynos secure-boot image)")
    ap.add_argument("-o", "--outdir", help="output directory (default: <name>_extracted)")
    ap.add_argument("-l", "--list", action="store_true",
                    help="only print the layout, write nothing")
    ap.add_argument("--json", action="store_true",
                    help="print the layout as JSON (implies --list unless -o is given)")
    ap.add_argument("--keep-footer", action="store_true",
                    help="keep the 0x210 secure-boot footer inside each image (always also saved as NAME.sig)")
    ap.add_argument("--no-sub", action="store_true",
                    help="do not carve ECT/ACPM out of BL2")
    ap.add_argument("--demangle-sig", action="store_true",
                    help="also write de-mangled raw signature bytes (NAME.sig.raw)")
    ap.add_argument("--no-trim", action="store_true",
                    help="keep the zero padding after the content (write the exact signed payload)")
    ap.add_argument("--elf", action="store_true",
                    help="also write NAME.elf for each code image, mapped at the load "
                         "address found in the image (open directly in IDA/Ghidra)")
    ap.add_argument("-V", "--version", action="version", version="%(prog)s " + __version__)
    args = ap.parse_args(argv)

    try:
        if args.list or (args.json and not args.outdir):
            layout = analyze(args.sboot)
        else:
            import os
            outdir = args.outdir or (os.path.splitext(os.path.basename(args.sboot))[0] + "_extracted")
            layout = extract(args.sboot, outdir, keep_footer=args.keep_footer,
                             sub_images=not args.no_sub, demangle_sig=args.demangle_sig,
                             trim=not args.no_trim, elf=args.elf)
    except (ValueError, OSError) as e:
        print("error:", e, file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(layout.to_dict(), indent=2))
    else:
        _print_layout(layout)
        if not args.list and not (args.json and not args.outdir):
            import os
            outdir = args.outdir or (os.path.splitext(os.path.basename(args.sboot))[0] + "_extracted")
            for f in getattr(layout, "_manifest", {}).get("files", []):
                if "load_base" in f:
                    print("elf: %-18s base %-18s entry %-18s %s"
                          % (f["file"], f["load_base"], f["entry"], f["base_from"]))
            print("\nwritten to %s/ (see layout.json)" % outdir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
