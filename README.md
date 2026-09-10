# exynos-sboot

Extract and map Samsung Exynos `sboot.bin` images into their individual boot
stages: EPBL, BL2 (with the embedded ECT and ACPM firmware), the debug-policy
device tree, the S-Boot bootloader, the EL3 monitor and the DFD SMAP table,
plus the Samsung signer block, the per-image secure-boot footers and the
embedded AVB vbmeta.

Nothing is hard-coded per SoC. Older splitters break on new chips because they
carry fixed offset tables. This tool finds the boundaries from the secure-boot
footers that terminate every signed image and names each stage from the
strings and magics inside it, so it keeps working when Samsung moves things.

Built and verified on **Exynos 1380 (S5E8835)**, Galaxy A35 5G `SM-A356E`.
The detection rules are generic and should hold for other recent Exynos parts;
please open an issue with `--json` output if a file is not split correctly.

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
```

Typical output on an Exynos 1380 image:

```
range               name        size      key        notes
0x0000000-0x0013000 epbl        0x12df0   9d9d780c   enc 0x7000-0xc000
0x0013000-0x0097000 bl2         0x83df0   9ef826e8
0x00ed000-0x00ef000 dpm         0x1df0    9d9d780c
0x00f1000-0x04f1000 bootloader  0x3ffdf0  9ef826e8
0x04f1000-0x0551000 el3_mon     0x5fdf0   9d9d780c   enc 0x4f2000-0x509000
0x0551000-0x05d1000 smap        0x80000   -
```

## What you get

| File | Contents |
|---|---|
| `epbl.bin` | Exynos Primary Bootloader. Loaded by the boot ROM, self-decrypting, stays resident as the EL3 SMC handler. Only its head is plaintext. |
| `bl2.bin` | DRAM initialisation and DMC training. Fully plaintext. |
| `bl2_ect.bin` | ECT (Exynos Characteristic Table: DVFS, ASV, thermal) carved out of BL2. |
| `bl2_acpm_fw.bin` | ACPM power-management firmware (Cortex-M Thumb) carved out of BL2. |
| `dpm.bin` | Debug/dump policy device-tree overlay, trimmed to its FDT size. |
| `bootloader.bin` | The S-Boot bootloader proper: download/Odin mode, PIT handling, AVB, kernel loading. Fully plaintext. |
| `el3_mon.bin` | EL3 monitor built on Trusted Firmware-A. Body is encrypted; only the header and build string are readable. |
| `smap.bin` | DFD Scan2DRAM SMAP table. |
| `NAME.sig` | The 0x210-byte Samsung secure-boot footer of each signed image. |
| `sboot_signature.bin` | Samsung signer block (model, signer version, build id, date, project) and the partition-level footer. |
| `vbmeta_sboot.bin` | The AVB vbmeta embedded at the end of the partition. |
| `layout.json` | Every offset, size, SHA-256 and footer field. |

`el3_mon` and the middle of `epbl` are encrypted with a hardware key inside
the SoC and cannot be decrypted offline. The bootloader, BL2 and everything
else are plaintext.

## How it works

Every signed sub-image ends with a fixed-size Samsung secure-boot footer:

```
+0x00  u32   version (0x0a)
+0x04  u32   constant (0x04)
+0x08  u32   key flag (two signing keys alternate between images)
+0x0c  u32   key id tag
+0x10  16 B  zero
+0x24  48 B  image digest (SHA-384 sized; keyed or derived, not a bare file hash)
+0x68  424 B signature, stored UTF-8 "mangled": bytes >= 0x80 were widened to
             c2/c3 xx pairs at pack time. De-mangling yields ~300 bytes, which
             suggests an RSA-3072 signature that was truncated by the widening.
```

The version/constant prefix and the zero run give a content-independent anchor.
Boundaries follow directly from the footer positions: an image starts at the
first non-zero 4 KiB block after the previous footer and ends at its own
footer. A trailing slot with no footer of its own (the SMAP on Exynos 1380) is
covered by the partition-level signature.

Names come from content, not position: FDT magic for the policy overlay,
`DB9C5A1D` for SMAP, the TF-A `v2.x(release)` build string for the EL3
monitor, `S-BOOT #` / Odin strings for the bootloader, and so on. On the
reference device the assignment was cross-checked against the loader code:
BL2 hard-codes block `0xF1` for the bootloader and `0xF1 - 4` for the policy
overlay, and the bootloader reads `0x80000` bytes from block `0x551` and checks
the SMAP magic. All three match the footer-derived boundaries.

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
at `0xf4800000` (verified by resolving thousands of string pointers). Load
`bootloader.bin` in your disassembler as ARM64 little-endian at that base.
Other SoCs may use a different base; check `layout.json` and the pointer
targets if strings do not resolve.

## Tests

The tests build a synthetic image with the real structure, so no proprietary
firmware is needed:

```bash
pip install pytest
pytest -q
```

## License

MIT.
