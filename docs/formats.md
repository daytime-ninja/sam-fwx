# File formats

On-disk layouts of the files in a Samsung Exynos `BL_*.tar.md5` package, as
the extractor reads them. Every offset here was checked byte-for-byte against
sample packages (Exynos 1380, 2200, 990 and 9820). Fields marked "unknown"
are not interpreted.

## Secure-boot footer

Every signed image ends with a 0x210-byte footer:

```
+0x00  u32   version (0x0a or 0x0b, differs per build)
+0x04  u32   constant (0x04)
+0x08  u32   key flag (two signing keys alternate between images)
+0x0c  u32   key id tag
+0x10  16 B  zero
+0x24  48 B  image digest (SHA-384 sized; keyed or derived, not a bare file hash)
+0x68  424 B signature, stored UTF-8 "mangled": bytes >= 0x80 were widened to
             c2/c3 xx pairs at pack time
```

A trailing slot with no footer of its own (the SMAP table on the Exynos 1380,
or the whole image in `uh.bin`) is covered by the partition-level footer.
Where an AVB footer is present, it gives the exact signed payload size and the
location of the embedded vbmeta.

## EL3 monitor header

`el3_mon.bin` is a Trusted Firmware-A BL31 with a small header of its own:

```
+0x00  u32   size of the loaded image (0x18000 on the Exynos 1380)
+0x04  u32   offset of the load descriptor (0x37c)
+0x08  u32   unknown tag
+0x20        entry code
+0x210       "Built : ..." and the "v2.x(release):..." build string
descriptor:
+0x00  u32   version (0x10000)
+0x04  u32   link/load base           0xbff80000
+0x08  u32   entry                    0xbff80000
+0x0c  u32   start of encrypted body  0xbff80580
+0x10  u32   end of image             0xbff98000
+0x14  32 B  digest field
+0x34  u32   address of the build string
```

The extractor reports these under `load` in `layout.json`. In the listing, the
`enc` column is the exact ciphertext range and the `@` value is the load base.
A short plaintext table follows the image inside the same flash slot and is
reported as `trailer`.

## TEEGRIS container (`BiEn`)

From the Exynos 990 onward TEEGRIS ships in `tzsw.img` inside a small
container the tool calls `BiEn` after its magic:

```
+0x10  "BiEn"          magic
+0x14  u32 0x20190919  format tag
+0x18  char[8]         image name, "teegris"
+0x20  u32 1           version
+0x24  u32             SoC id (8835 = Exynos 1380, 9830 = Exynos 990, 9925 = Exynos 2200)
+0x28  u32 0x1000      header size = ciphertext offset
+0x2c  u32             total image size
+0x30  u32             ciphertext size
+0x34  u32             plaintext size (ciphertext minus 4 or 8 bytes of padding)
+0x40  80 B            opaque
+0x90  char[26]        build timestamp
```

Only the header page is readable. The fields are reported under `bien` in
`layout.json`. On the Exynos 9820 family TEEGRIS sits inside `sboot.bin`
without this container.

## Signer block

A 0x100-byte block placed exactly at the end of the signed payload. The
0x210-byte footer follows it.

```
+0x00  char[16] "SignerVer03"   (SignerVer01 and SignerVer02 on older builds)
+0x10  char[16] signer build/serial, e.g. "113435942R"
+0x20  char[32] build id, e.g. "A356EXXSBDZH1"
...    software version, date, project, key id, file name
```

`sboot.bin` and `fld.bin` put a 0x20-byte `EVT00\nSM-xxxx` model prefix in
front of it.

## ldfw.img / cm.bin: firmware chain

A chain of sub-images, each with a 4 KiB header:

```
+0x00  u32      magic 0x10ADAB1E
+0x04  u32      total size of this sub-image, header included; the next header starts here
+0x1c  u32      version
+0x30  char[16] name
```

The chain ends at the first header whose magic does not match. The signer
block sits at the sum of all sizes.

Other header words (meaning inferred from the file, not confirmed):
`+0x08..+0x14` four values close to `0x100200` that look like offsets inside
the body, `+0x18` an address, `+0x2c` the encrypted body size. Ciphertext runs
from `+0x1000` to `+0x1000 + field 0x2c`, rounded up to the next 4 KiB. The
rest of the slot is zero padding plus a short trailer.

Chain on the Galaxy A35 (4 KiB entropy scan):

| Offset | Slot size | Version | Name | Ciphertext range in slot |
|---|---|---|---|---|
| `0x0` | `0x5c000` | `0x60260811` | CryptoManagerV60 | `0x1000-0x27000` |
| `0x5c000` | `0x16000` | `0x50221130` | fmp_fw | `0x1000-0x4000` |
| `0x72000` | `0xa7000` | `0x20230613` | drm_fw | `0x1000-0x10000` |
| `0x119000` | `0x1e000` | `0x24221128` | srpmb_fw | `0x1000-0x4000` |
| `0x137000` | `0x1000` | `0x20150828` | tail_fw | none, header only |

Every sub-image body is ciphertext; only the headers are readable. The
Galaxy S10 `cm.bin` uses the same magic with `CryptoManagerV50`.

## keystorage.bin

Starts with `SLSI` followed by an `@` byte. A u32 `0x240` sits at `+8` and
`0xa` at `+0xc`; 16-byte-aligned name slots (`dpi`, `null`, ...) start at
`+0x30`. The signed payload is 0x4000 bytes. The slot table and key formats
are not decoded.

## tzsw.img and ssp.img

`tzsw.img` holds the TEEGRIS kernel inside the `BiEn` container described
above. Its signed payload is 0x180000 bytes on the A35.

`ssp.img` is the firmware of the in-SoC secure processor. It has no signer
block and no footer, and is ciphertext from the first page (u32 `0x2f0` at
`+0`, then high-entropy data). The tool treats it as opaque.

## tzar.img

Verified on the A35, S22 and S20. An outer wrapper, one LZ4 legacy frame, a
small uncompressed section, padding to the signed size, then the signer block
and footer:

```
+0x00  u32  uncompressed archive size
+0x04  u32  compressed frame size            (A35 2026 build only; absent on S20/S22)
       u32  0x184C2102                        LZ4 legacy frame magic
       u32  block size
       ...  one LZ4 block (decompresses to the whole archive)
--- directly after the frame ---
       u32  total = sum of (4 + len) of the records below   (S20: zeros, no section)
       u32  record count                     (S22: 1, A35: 2)
       u8   0x0d                             unknown, constant on both
       { u32 len, bytes }                    librootcert.so, 64-bit then 32-bit
       char[32] build id, e.g. "A356EXXSBDZH1"
       zero padding to the signed size (0x580000 or 0x700000)
```

Detect the variant by looking for the LZ4 magic at `+4` or `+8`.

The decompressed archive:

```
+0x00  u8[4]  7f a5 'T' 'A'
+0x04  u32    0x01000000  version
+0x08  u32    total size (equals the decompressed size)
+0x0c  u32    file count
then, repeated file-count times:
       u32    name length including the NUL
       u32    data length
       char[] path, e.g. "/lib64/libtzsl.so"
       u8[]   data
```

Walking the 79 records on the A35 lands exactly on the total size. The
archive holds `/lib32` and `/lib64` shared libraries, `/sbin` daemons,
`/tzinitd` and its `/etc/tzinitd/*.tzrc` service files, `/etc/policydb.bin`
and `/etc/propd/build_sl.prop`. All ELF files are plaintext. The S22 has 36
files and the S20 has 37. Trusted applications are not in this archive.

## uh.bin

```
+0x00  char[8] "GREENTEA"
+0x08  u32     code size
+0x48  u32     header size = code offset
```

File size = header size + code size + 0x310 (0x100 signer block + 0x210 footer).

## up_param.bin

A plain ustar archive followed by the signer block and footer. Strip the
footer before untarring.

## Encrypted regions in the A35 BL package

From a 4 KiB entropy scan (above 7.9 bits per byte):

| Image | Ciphertext | Plaintext |
|---|---|---|
| sboot.bin: epbl | `0x7000-0xc000` (exact range `0x6110-0xc510`) | head and tail |
| sboot.bin: bl2, dpm, smap | none | all |
| sboot.bin: bootloader | none; a few small high-entropy spots are lookup tables and one JPEG | all code |
| sboot.bin: el3_mon | `+0x1000-0x18000` (the body, as its header says) | first 0x580 bytes |
| ldfw.img | every sub-image body | headers only |
| tzsw.img | `0x1000-0xb6000` (TEEGRIS kernel) | header page |
| ssp.img | everything | nothing |
| tzar.img | none (dense spots are LZ4 data) | all, after decompression |
| harx.bin, dtp.bin, uh.bin, fld.bin, keystorage.bin, vbmeta.img | none | all |
| up_param.bin | none (dense spots are JPEGs) | all |
