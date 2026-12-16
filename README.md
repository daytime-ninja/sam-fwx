# sam-fwx

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Split and extract Samsung Exynos firmware from the command line.

> **Unofficial project.** sam-fwx is not affiliated with, endorsed by or
> supported by Samsung. It ships no firmware and no keys. See
> [Disclaimer](#disclaimer).

It does two jobs:

* **`sam-fwx split`** takes `sboot.bin` (or any other signed bootloader
  partition) and splits it into its boot stages, with every offset, hash and
  signature block written to a `layout.json`.
* **`sam-fwx extract`** takes a whole firmware folder and pulls out the
  trusted applications, vendor libraries, framework jars and SELinux policy,
  verifying each layer on the way.

Nothing is hard-coded per chip. Older splitters carry fixed offset tables and
break on new chips. sam-fwx finds the boundaries from the secure-boot footer
that ends every signed image and names each stage from its content, so it
keeps working when the layout moves.

Pure Python, standard library only. No firmware is needed to run the tests.

## Install

```bash
pip install git+https://github.com/daytime-ninja/sam-fwx
```

Or from a checkout:

```bash
git clone https://github.com/daytime-ninja/sam-fwx
cd sam-fwx
pip install .
```

Python 3.10 or newer. The optional `lz4` wheel (`pip install ".[fast]"` from a
checkout) speeds up large firmware; the built-in decoder produces identical
bytes.

## Quick start

```bash
sam-fwx split sboot.bin                 # split into ./sboot_extracted/
sam-fwx split sboot.bin.lz4 --list      # just show the layout, write nothing
sam-fwx split BL_A356E.tar.md5 -o bl    # every image in a BL package, one folder each
sam-fwx extract firmware/ -o out        # trustlets, libraries, jars, policy
```

Run `sam-fwx` with no arguments for the command list, and
`sam-fwx <command> --help` for the options of one command.

## Splitting bootloader images

`split` accepts four kinds of input, and works out which one it got:

| Input | Example |
|---|---|
| The bootloader partition | `sboot.bin` |
| Any other signed BL partition | `harx.bin`, `tzsw.img`, `ldfw.img`, `uh.bin`, `fld.bin`, `dtp.bin`, `keystorage.bin`, `up_param.bin`, `vbmeta.img` |
| Either of those, still compressed | `sboot.bin.lz4` |
| The whole BL package | `BL_<build>.tar.md5` |

```
sam-fwx split sboot.bin                 extract to ./sboot_extracted/
sam-fwx split sboot.bin -o out          choose the output directory
sam-fwx split sboot.bin --list          print the layout only, write nothing
sam-fwx split sboot.bin --json          machine-readable layout on stdout
sam-fwx split sboot.bin --elf           also write NAME.elf at the real load address
sam-fwx split sboot.bin --keep-footer   leave the 0x210 footer inside each image
sam-fwx split sboot.bin --no-sub        do not carve ECT / ACPM out of BL2
sam-fwx split sboot.bin --demangle-sig  also write de-mangled raw signature bytes
sam-fwx split dtp.bin --no-trim         keep the zero padding (exact signed payload)
```

Typical output on an Exynos 1380 image:

```
range               name        signed    content   key        notes
0x0000000-0x0013000 epbl        0x12df0   0xfc26    9d9d780c   enc 0x6110-0xc510
0x0013000-0x0097000 bl2         0x83df0   0x811d2   9ef826e8
0x00ed000-0x00ef000 dpm         0xd40     0xd3c     9d9d780c
0x00f1000-0x04f1000 bootloader  0x3ffdf0  0x22b314  9ef826e8
0x04f1000-0x0551000 el3_mon     0x5fdf0   0x1a51c   9d9d780c   enc 0x4f1580-0x509000 @0xbff80000
0x0551000-0x05d1000 smap        0x80000   0x49fb0   -
```

Images are written trimmed to their last non-zero byte by default. Partition
slots are far larger than their contents, and the padding is not part of
anything the code references. The listing shows both sizes (`signed` and
`content`), and `layout.json` records `content_end` next to `data_end`.

### What you get

| File | Contents |
|---|---|
| `epbl.bin` | Exynos Primary Bootloader. Only its head is plaintext. |
| `bl1_epbl.bin`, `bl1.bin` | Older layouts only (Exynos 9820, 990): the first slot holds BL1 followed by EPBL; both are written, plus the whole slot. |
| `bl2.bin` | DRAM initialisation and training. Plaintext. |
| `bl2_ect.bin` | ECT (Exynos Characteristic Table: DVFS, ASV, thermal) carved out of BL2. |
| `bl2_acpm_fw.bin` | ACPM power-management firmware (Cortex-M Thumb) carved out of BL2. |
| `dpm.bin` | Debug-policy device-tree overlay, trimmed to its FDT size. |
| `bootloader.bin` | The S-Boot bootloader. Plaintext. |
| `el3_mon.bin` | EL3 monitor built on Trusted Firmware-A. The first 0x580 bytes are plaintext; the body is encrypted. |
| `smap.bin` | DFD Scan2DRAM SMAP table. |
| `NAME.sig` | The 0x210-byte secure-boot footer of each signed image. |
| `<input>_signature.bin` | The signer block (model, signer version, build id, date, project) and the partition-level footer. |
| `vbmeta_<input>.bin` | The AVB vbmeta embedded at the end of the partition. |
| `layout.json` | Every offset, size, SHA-256 and footer field. |

For a stand-alone partition such as `harx.bin` the output is `harx.bin` (the
bare image), `harx.sig`, `harx_signature.bin`, `vbmeta_harx.bin` and
`layout.json`.

### Where the pieces live

Since the Exynos 2100 generation the hypervisor, the loadable firmware, the
secure OS and the key store are separate partitions, shipped side by side in
the BL package:

```
BL_<build>.tar.md5
├── sboot.bin.lz4        bootloader partition  -> EPBL, BL2, S-Boot, EL3 monitor, ...
├── harx.bin.lz4         H-Arx EL2 hypervisor
├── dtp.bin.lz4          H-Arx plug-in
├── uh.bin.lz4           uH / RKP (legacy hypervisor)
├── ldfw.img.lz4         loadable secure firmware
├── tzsw.img.lz4         TEEGRIS secure OS
├── tzar.img.lz4         TEEGRIS startup archive
├── keystorage.bin.lz4   key storage
├── fld.bin.lz4          first loader
├── ssp.img.lz4          secure-processor firmware (opaque container, not handled)
├── up_param.bin.lz4     boot and charging images
└── vbmeta.img.lz4
```

Pass the package itself to `split` and each of these lands in its own folder.

### ELF files for a disassembler

`--elf` writes `NAME.elf` next to every code image: a minimal ELF with one
segment mapped at the address the image runs from, so IDA, Ghidra and Binary
Ninja resolve its absolute pointers without a manual rebase. The ACPM firmware
becomes a 32-bit ARM ELF with a Thumb entry point; everything else is AArch64.

The address is never looked up per chip. It is taken from the image:

| Image | Where the address comes from |
|---|---|
| `el3_mon` | its own load descriptor |
| `dtp` | the segment table in its header |
| `bl2_acpm_fw` | the Cortex-M vector table (stack pointer and reset vector), mapped at 0 |
| `bootloader`, `bl2`, `harx`, `teegris`, `uh`, `fld` | pointer vote: stored absolute pointers must land on the image's own strings and function entries, and only the true base makes them agree |
| `bl1` | pointer vote on jump-table targets |
| `epbl` | pointer vote, else the pointers to its build strings, else the literal holding its own entry address |

A base is written only when the evidence is decisive. Tables, device trees and
encrypted containers get no ELF. Each ELF is listed in `layout.json` with
`load_base`, `entry` and `base_from`.

Bases found on the reference images:

| Image | Exynos 1380 (A35) | Exynos 2200 (S22) | Exynos 990 (S20) | Exynos 9820 (S10) |
|---|---|---|---|---|
| `bl1` | in `fld.bin`, `0x02022000` | in `fld.bin` | `0x02022000` | `0x02022000` |
| `epbl` | `0x02027000` | `0x02025000` | `0x02026000` | `0x02026000` |
| `bl2` | `0x02200000` | `0x02500000` | `0x15600000` | `0x02100000` |
| `bootloader` | `0xf4800000` | `0xf4800000` | `0xf8800000` | `0x8f000000` |
| `el3_mon` | `0xbff80000` | `0xbff80000` | `0xbfe80000` | `0xbff80000` |
| `teegris` | encrypted | encrypted | encrypted | `0xfffffffff0000000` |

## Extracting a whole firmware

Point `extract` at the folder that holds the `BL_*.tar.md5`, `AP_*.tar.md5`
and other packages (or at the download `.zip`):

```bash
sam-fwx scan    firmware/                        # what is in there, no extraction
sam-fwx extract firmware/ -o out --cache cache   # extract, verify and index
sam-fwx verify  out                              # re-hash and re-check every file
sam-fwx ls      out --category trustlets         # query the manifest
sam-fwx ls      out --invalid                    # anything that failed a check
sam-fwx show    out libfoo.so                    # full record of one file
sam-fwx cache   stats --cache cache              # cache size and contents
```

| Category | What you get |
|---|---|
| `tzar` | the TEEGRIS startup archive: libraries, daemons, service files, policy, root certificates |
| `trustlets` | trusted applications and drivers, with their signature and certificate chain checked |
| `vendor-libs` | every shared library from vendor, odm and vendor APEX payloads |
| `framework` | framework jars, including those inside APEX and compressed APEX |
| `sepolicy` | vendor-side SELinux policy |

Every layer is verified on the way down: vbmeta signatures and dm-verity hash
trees, checksums, and exact binary parses. Results are cached, so a second run
on the same firmware takes seconds. These commands print one JSON document on
stdout and use fixed exit codes (`0` verified, `1` something failed a check,
`2` bad input), so they drop straight into scripts.

See [docs/firmware.md](docs/firmware.md) for the output layout, what is
verified and how the cache works.

## Verified on

| Chip | Device | Notes |
|---|---|---|
| Exynos 1380 (S5E8835) | Galaxy A35 5G `SM-A356E`, two 2026 builds | all twelve BL partitions; full firmware extraction |
| Exynos 2200 (S5E9925) | Galaxy S22 `SM-S901B`, a 2022 build | same `sboot.bin` layout as the 1380 |
| Exynos 990 | Galaxy S20 `SM-G981B`, a 2020 build | BL1 and EPBL share the first slot |
| Exynos 9820 | Galaxy S10 `SM-G973F` / S10e `SM-G970F` | older packing, TEEGRIS inside `sboot.bin`; full firmware extraction |

The detection rules are generic and should hold for other Exynos chips of this
era. If a file is not split correctly, please open an issue with the output of
`sam-fwx split <file> --json`. Do not attach firmware.

## What it cannot do

* **Decrypt anything.** The EL3 monitor body, the middle of EPBL, `ldfw.img`,
  `tzsw.img` and `ssp.img` are encrypted. The tool reports the exact
  ciphertext ranges and leaves them as they are.
* **Modify, repack or sign images.** It only reads.
* **Talk to a device.** It works on files you already have.

## Library use

```python
from sam_fwx import analyze, extract

layout = analyze("sboot.bin")
for img in layout.images:
    print(img.name, hex(img.start), hex(img.data_end), img.footer and img.footer.key_tag)

extract("sboot.bin", "out", elf=True)   # writes files + layout.json
```

## How it works

Every signed image ends with a fixed-size secure-boot footer. Its version and
constant fields, followed by a run of zeros, give an anchor that does not
depend on the content. A candidate is accepted only if it ends on a 4 KiB
boundary, ends at the signed payload, or directly follows a signer block,
which rejects look-alike data. An image starts at the first non-zero 4 KiB
block after the previous footer and ends at its own footer.

Names come from content, not position: the FDT magic for the policy overlay,
the Trusted Firmware-A build string for the EL3 monitor, the bootloader's own
banner strings, and so on.

The byte-level layouts (footer, signer block, EL3 monitor header, the TEEGRIS
container, `tzar.img`, `ldfw.img` and the rest) are written up in
[docs/formats.md](docs/formats.md).

## Tests

The tests build synthetic images with the real structure, so no proprietary
firmware is needed:

```bash
pip install pytest
pytest -q
```

## Disclaimer

sam-fwx is an independent, unofficial project. It is not affiliated with,
endorsed by, sponsored by or supported by Samsung Electronics or any of its
subsidiaries. Samsung, Galaxy, Exynos and Knox are trademarks of Samsung
Electronics Co., Ltd. Other names are the property of their owners and are
used here only to describe what the tool works with.

This repository contains no Samsung firmware, binaries, keys or other
proprietary material. You supply the firmware yourself, and you are
responsible for making sure you are allowed to use it that way under the
licence terms and laws that apply to you.

The tool reads files. It does not decrypt protected content, bypass any
protection, or change a device. It is published for security research,
interoperability and education, and comes with no warranty of any kind; see
the [licence](LICENSE).

## License

MIT.
