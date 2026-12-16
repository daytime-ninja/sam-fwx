"""The ``sam-fwx`` command: one entry point for every tool in the package."""
from __future__ import annotations

import argparse
import sys

from . import __version__
from .fw import cli as fw_cli
from .sboot import cli as sboot_cli

DESCRIPTION = "Split and extract Samsung Exynos firmware."

EXAMPLES = """\
Examples:
  sam-fwx split sboot.bin                   split a bootloader image into its stages
  sam-fwx split sboot.bin.lz4 --list        show the layout only, write nothing
  sam-fwx split BL_A356E.tar.md5 -o bl      split every image in a BL package
  sam-fwx split sboot.bin --elf             also write ELF files for a disassembler
  sam-fwx scan firmware/                    see what a firmware folder contains
  sam-fwx extract firmware/ -o out          extract and verify the whole firmware
  sam-fwx verify out                        check an extraction again

Run "sam-fwx <command> --help" for the options of one command.
"""


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="sam-fwx", description=DESCRIPTION, epilog=EXAMPLES,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-V", "--version", action="version", version="%(prog)s " + __version__)
    sub = ap.add_subparsers(title="commands", dest="command", metavar="<command>", required=True)

    p = sub.add_parser("split", help="split sboot.bin, another signed BL image, or a whole BL package",
                       description="Split a Samsung Exynos secure-boot image into its parts. "
                                   "The input may be sboot.bin, any other signed BL partition "
                                   "(harx.bin, tzsw.img, uh.bin, ...), the same file still "
                                   "compressed as .lz4, or a whole BL_*.tar.md5 package.")
    sboot_cli.add_arguments(p)
    p.set_defaults(fn=sboot_cli.run)

    fw_cli.add_commands(sub)
    return ap


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else list(argv)
    ap = build_parser()
    if not argv:
        ap.print_help()
        return 0
    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
