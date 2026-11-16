# exynos-sboot

Extract and map Samsung Exynos secure-boot images.

* `sboot.bin` is split into its boot stages: EPBL, BL2 (with the embedded ECT
  and ACPM firmware), the debug-policy device tree, the S-Boot bootloader, the
  EL3 monitor and the DFD SMAP table, plus the Samsung signer block, the
  per-image secure-boot footers and the embedded AVB vbmeta.
* Every other signed partition from the `BL_*.tar.md5` package is handled too:
  `harx.bin`, `ldfw.img`, `tzsw.img`, `tzar.img`, `keystorage.bin`, `uh.bin`,
  `fld.bin`, `dtp.bin`, `up_param.bin`, `vbmeta.img`. You get the bare image
  with the signature stripped, the footer, the signer info and the AVB vbmeta.

Nothing is hard-coded per SoC. Older splitters break on new chips because they
carry fixed offset tables. This tool finds the boundaries from the secure-boot
footers that terminate every signed image and names each stage from the
strings and magics inside it, so it keeps working when Samsung moves things.

Verified on:

* **Exynos 1380 (S5E8835)**, Galaxy A35 5G `SM-A356E`, two 2026 builds
  (footer format 0x0a and 0x0b), all twelve BL partitions.
* **Exynos 2200 (S5E9925)**, Galaxy S22 `SM-S901B`, a 2022 build. Same
  sboot.bin layout as the 1380; the SMAP slot has no magic word, the signer
  prefix is written model-first, and `fld.bin` holds two images (the debug-core
  Cortex-M firmware and the USB host loader).
* **Exynos 990**, Galaxy S20 `SM-G981B`, a February 2020 build. BL1 and EPBL
  still share the first slot, but TEEGRIS has already moved to `tzsw.img` and
  is already encrypted; `harx.bin` is already present. EL3 monitor base is
  `0xbfe80000` on this part.
* **Exynos 9820**, Galaxy S10 `SM-G973F`, a 2019 build. Same footer format,
  older packing: BL1 and EPBL share the first slot (carved into `bl1.bin` and
  `epbl.bin`), TEEGRIS still lives inside `sboot.bin`, and the LDFW container
  ships as `cm.bin`. No code changes were needed for the boundaries, only
  naming rules.

On every generation checked, the EPBL body and the EL3 monitor are encrypted
and everything else in `sboot.bin` is plaintext. `ldfw.img`, `tzsw.img` and
`ssp.img` are encrypted containers on the newer parts.

The detection rules are generic and should hold for other Exynos parts of
this era; please open an issue with `--json` output if a file is not split
correctly.

## Where the pieces live

Since the Exynos 2100 generation the hypervisor, the loadable firmware, the
secure OS and the key store are **not** inside `sboot.bin`. They are separate
partitions shipped side by side in the BL tar:

```
BL_<build>.tar.md5
├── sboot.bin.lz4        bootloader partition  -> EPBL, BL2, S-Boot, EL3 monitor, ...
├── harx.bin.lz4         H-Arx EL2 hypervisor
├── dtp.bin.lz4          H-Arx plug-in (PLUG-IN-SIP)
├── uh.bin.lz4           uH / RKP (legacy hypervisor, GREENTEA)
├── ldfw.img.lz4         loadable secure firmware
├── tzsw.img.lz4         TEEGRIS secure OS
├── tzar.img.lz4         TEEGRIS trusted-application archive
├── keystorage.bin.lz4   device keys / certificates
├── fld.bin.lz4          first loader (BL1-class USB loader that receives EPBL)
├── ssp.img.lz4          Samsung Secure Platform (StrongBox secure-processor firmware; opaque container, not handled)
├── up_param.bin.lz4     boot/charging images
└── vbmeta.img.lz4
```

The S-Boot bootloader confirms this: its H-Arx loader looks up a PIT partition
named `HARX`, reads it into DRAM and hands it to the EL3 monitor, and its AVB
routine verifies `bootloader, ldfw, tzsw, keystorage, fld, harx` as separate
partitions. To get any of them, unpack the tar and decompress with `lz4 -d`
(or `python -c "import lz4.frame,sys; ..."`), then run this tool on the result.

## Install

```bash
pip install .
```

Or run it straight from the checkout without installing:

```bash
python -m exynos_sboot.cli sboot.bin
```

## Usage

```
exynos-sboot sboot.bin                 # extract to ./sboot_extracted/
exynos-sboot sboot.bin -o out          # choose the output directory
exynos-sboot sboot.bin --list          # print the layout only, write nothing
exynos-sboot sboot.bin --json          # machine-readable layout on stdout
exynos-sboot sboot.bin --keep-footer   # leave the 0x210 footer inside each image
exynos-sboot sboot.bin --no-sub        # do not carve ECT / ACPM out of BL2
exynos-sboot sboot.bin --demangle-sig  # also write de-mangled raw signature bytes
exynos-sboot harx.bin -o harx_out      # any other signed BL partition works the same
exynos-sboot dtp.bin --no-trim         # keep the zero padding (exact signed payload)
exynos-sboot sboot.bin --elf           # also write NAME.elf at the real load address
```

Images are written trimmed to their last non-zero byte by default. Partition
slots are far larger than their contents (the 2 MiB DRM plug-in slot holds
13 KiB of code), and the padding is not part of anything the code references.
The listing shows both numbers, `signed` and `content`, and `layout.json`
records `content_end` alongside `data_end`.

Typical output on an Exynos 1380 image:

```
range               name        size      key        notes
0x0000000-0x0013000 epbl        0x12df0   9d9d780c   enc 0x6110-0xc510
0x0013000-0x0097000 bl2         0x83df0   9ef826e8
0x00ed000-0x00ef000 dpm         0xd40     9d9d780c
0x00f1000-0x04f1000 bootloader  0x3ffdf0  9ef826e8
0x04f1000-0x0551000 el3_mon     0x5fdf0   9d9d780c   enc 0x4f1580-0x509000 @0xbff80000
0x0551000-0x05d1000 smap        0x80000   -
```

## What you get

| File | Contents |
|---|---|
| `epbl.bin` | Exynos Primary Bootloader. Loaded by the boot ROM, self-decrypting, stays resident as the EL3 SMC handler. Only its head is plaintext. |
| `bl1_epbl.bin`, `bl1.bin` | Older layouts only (Exynos 9820): the first slot holds BL1 followed by EPBL at a 4 KiB boundary; both are written, plus the whole slot. |
| `bl2.bin` | DRAM initialisation and DMC training. Fully plaintext. |
| `bl2_ect.bin` | ECT (Exynos Characteristic Table: DVFS, ASV, thermal) carved out of BL2. |
| `bl2_acpm_fw.bin` | ACPM power-management firmware (Cortex-M Thumb) carved out of BL2. |
| `dpm.bin` | Debug/dump policy device-tree overlay, trimmed to its FDT size. |
| `bootloader.bin` | The S-Boot bootloader proper: download/Odin mode, PIT handling, AVB, kernel loading. Fully plaintext. |
| `el3_mon.bin` | EL3 monitor built on Trusted Firmware-A. The first 0x580 bytes (header, load descriptor, `bl31_entrypoint`, build string) are plaintext; the body up to the image size is encrypted. See below. |
| `smap.bin` | DFD Scan2DRAM SMAP table. |
| `NAME.sig` | The 0x210-byte Samsung secure-boot footer of each signed image. |
| `<input>_signature.bin` | Samsung signer block (model, signer version, build id, date, project) and the partition-level footer. |
| `vbmeta_<input>.bin` | The AVB vbmeta embedded at the end of the partition. |
| `layout.json` | Every offset, size, SHA-256 and footer field. |

For a stand-alone partition such as `harx.bin` the output is `harx.bin` (bare
image, plaintext AArch64 starting with `Exynos_H-Arx`), `harx.sig`,
`harx_signature.bin`, `vbmeta_harx.bin` and `layout.json`.

`el3_mon` and the middle of `epbl` are encrypted with a hardware key inside
the SoC and cannot be decrypted offline. The bootloader, BL2 and everything
else are plaintext.

## How it works

Every signed sub-image ends with a fixed-size Samsung secure-boot footer:

```
+0x00  u32   version (0x0a or 0x0b, differs per build)
+0x04  u32   constant (0x04)
+0x08  u32   key flag (two signing keys alternate between images)
+0x0c  u32   key id tag
+0x10  16 B  zero
+0x24  48 B  image digest (SHA-384 sized; keyed or derived, not a bare file hash)
+0x68  424 B signature, stored UTF-8 "mangled": bytes >= 0x80 were widened to
             c2/c3 xx pairs at pack time. De-mangling yields ~300 bytes, which
             suggests an RSA-3072 signature that was truncated by the widening.
```

The version/constant prefix and the zero run give a content-independent anchor;
a candidate is accepted only if it ends on a 4 KiB boundary, ends at the signed
payload, or directly follows a `SignerVer` block, which rejects look-alike data.
Boundaries follow directly from the footer positions: an image starts at the
first non-zero 4 KiB block after the previous footer and ends at its own
footer. A trailing slot with no footer of its own (the SMAP on Exynos 1380, or
the whole image in `uh.bin`) is covered by the partition-level signature.

The partition-level footer is preceded by a 0x100-byte signer-info block
(`SignerVer03`, build id, software version, date, project, key id, file name);
`sboot.bin` and `fld.bin` put a 0x20-byte `EVT00\nSM-xxxx` model prefix in
front of it. Where an AVB footer is present, it gives the exact signed payload
size and the location of the embedded vbmeta.

Names come from content, not position: FDT magic for the policy overlay,
`DB9C5A1D` for SMAP, the TF-A `v2.x(release)` build string for the EL3
monitor, `S-BOOT #` / Odin strings for the bootloader, and so on. On the
reference device the assignment was cross-checked against the loader code:
BL2 hard-codes block `0xF1` for the bootloader and `0xF1 - 4` for the policy
overlay, and the bootloader reads `0x80000` bytes from block `0x551` and checks
the SMAP magic. All three match the footer-derived boundaries.

## ELF files for a disassembler

`--elf` writes `NAME.elf` next to every code image: a minimal ELF with one
read/write/execute segment mapped at the address the image runs from, so IDA,
Ghidra and Binary Ninja resolve its absolute pointers without a manual rebase.
The ACPM firmware becomes a 32-bit ARM ELF with a Thumb entry point; everything
else is AArch64.

The address is never looked up per SoC. It is taken from the image:

| Image | Where the address comes from |
|---|---|
| `el3_mon` | its own load descriptor; entry is `base + 0x20`, after the header |
| `dtp` (`PLUG-IN-SIP`) | the segment table in its header |
| `bl2_acpm_fw` | the Cortex-M vector table (stack pointer and reset vector), mapped at 0 |
| `bootloader`, `bl2`, `harx`, `teegris`, `uh`, `fld` | pointer vote: stored absolute pointers must land on the image's own strings and function entries, and only the true base makes them agree |
| `bl1` | pointer vote on jump-table targets, since early-boot code has no prologues |
| `epbl` | pointer vote, else the pointers to its firmware build strings, else the literal holding its own entry address |

A base is written only when the evidence is decisive. Tables, device trees and
encrypted containers (`smap`, `dpm`, `ect`, `ssp`, `tzsw`, `ldfw`) get no ELF.
Each ELF is listed in `layout.json` with `load_base`, `entry` and `base_from`.

Bases found on the reference images:

| Image | Exynos 1380 (A35) | Exynos 2200 (S22) | Exynos 990 (S20) | Exynos 9820 (S10) |
|---|---|---|---|---|
| `bl1` | in `fld.bin`, `0x02022000` | in `fld.bin` | `0x02022000` | `0x02022000` |
| `epbl` | `0x02027000` | `0x02025000` | `0x02026000` | `0x02026000` |
| `bl2` | `0x02200000` | `0x02500000` | `0x15600000` | `0x02100000` |
| `bootloader` | `0xf4800000` | `0xf4800000` | `0xf8800000` | `0x8f000000` |
| `el3_mon` | `0xbff80000` | `0xbff80000` | `0xbfe80000` | `0xbff80000` |
| `teegris` | encrypted | encrypted | encrypted | `0xfffffffff0000000` |

H-Arx links at `0xc0000000` and its DRM plug-in at `0xc2800000` on the A35.

## Library use

```python
from exynos_sboot import analyze, extract

layout = analyze("sboot.bin")
for img in layout.images:
    print(img.name, hex(img.start), hex(img.data_end), img.footer and img.footer.key_tag)

extract("sboot.bin", "out")   # writes files + layout.json
```

## Analysing the bootloader

The S-Boot bootloader is position-dependent AArch64. On Exynos 1380 it links
at `0xf4800000` (verified by resolving thousands of string pointers). Open
`bootloader.elf` from `--elf`, or load `bootloader.bin` as ARM64 little-endian at that base.
Other SoCs may use a different base; check `layout.json` and the pointer
targets if strings do not resolve.

## Analysing the EL3 monitor

`el3_mon.bin` is a Trusted Firmware-A BL31 with its own small header. The
image tells you where it lives, so nothing has to be guessed:

```
+0x00  u32   size of the loaded image (0x18000 on Exynos 1380)
+0x04  u32   offset of the load descriptor (0x37c)
+0x08  u32   unknown tag (0x7600000)
+0x20        bl31_entrypoint, exception setup, a few helpers
+0x210       "Built : ..." and the "v2.6(release):..." build string
descriptor:
+0x00  u32   version (0x10000)
+0x04  u32   link/load base           0xbff80000
+0x08  u32   entry                    0xbff80000
+0x0c  u32   start of encrypted body  0xbff80580
+0x10  u32   end of image             0xbff98000
+0x14  32 B  expected digest of the decrypted body
+0x34  u32   address of the build string
```

The extractor reads this and reports it under `load` in `layout.json`; the
`enc` column in the listing is the exact ciphertext range and the `@` value is
the load base. Load `el3_mon.bin` as ARM64 at that base to disassemble the
plaintext head. Everything from the encrypted-body start to the image end is
AES ciphertext that EPBL decrypts in place with the SoC key before jumping to
the entry point, so it cannot be recovered offline; only the entry code, the
build string and the exception-vector setup are readable. A short plaintext
pointer/string table follows the image inside the same flash slot (reported as
`trailer`); it is not part of the loaded image, since the entry code zeroes
that address range as `.bss`.

## TEEGRIS and the BiEn wrapper

From the Exynos 990 (early 2020) onward TEEGRIS ships in `tzsw.img` inside a
small encryption container the tool calls `BiEn` after its magic:

```
+0x10  "BiEn"          magic
+0x14  u32 0x20190919  format tag (reads as the date 2019-09-19)
+0x18  char[8]         image name, "teegris"
+0x20  u32 1           version
+0x24  u32             SoC id (8835 = Exynos 1380, 9830 = Exynos 990, 9925 = Exynos 2200)
+0x28  u32 0x1000      header size = ciphertext offset
+0x2c  u32             total image size
+0x30  u32             ciphertext size
+0x34  u32             plaintext size (ciphertext minus 4 or 8 bytes of padding)
+0x40  80 B            key / IV / digest material (opaque)
+0x90  char[26]        build timestamp
```

Only the header page is readable; the kernel itself is ciphertext. The
extractor reports the fields under `bien` in `layout.json` and shows the exact
ciphertext range in the listing. On the Exynos 9820 family (S10, Note10)
TEEGRIS lived inside `sboot.bin` in the clear, and it stayed that way through
the last updates in 2023, so the encryption is tied to the chip generation,
not to a date.

## Full-firmware extraction (`exynos-fw`)

The `exynos_fw` package extracts from the whole Odin package, not just `sboot.bin`:
TEEGRIS `tzar.img`, trustlets (with signature and certificate-chain checks), vendor
libraries, framework jars (including those inside APEX and compressed APEX), and
vendor SELinux policy. Every layer is verified (vbmeta hash trees, CRCs, exact binary
parses) and results are cached. It prints JSON for scripts:

```bash
python -m exynos_fw extract <firmware dir> -o <out> --cache <cache dir>
python -m exynos_fw verify <out>
```

See [docs/exynos_fw.md](docs/exynos_fw.md) for commands, output layout, what is
verified, and the formats reversed along the way.

## Tests

The tests build a synthetic image with the real structure, so no proprietary
firmware is needed:

```bash
pip install pytest
pytest -q
```

## License

MIT.
