# Full-firmware extraction

`sam-fwx extract` takes a Samsung Odin firmware directory (`BL_*.tar.md5`, `AP_*.tar.md5`, ...)
and produces a verified, cached, indexed tree of:

| Category | What | Where it comes from |
|---|---|---|
| `tzar` | TEEGRIS startup archive: libs, daemons, drivers, `tzinitd` + `*.tzrc`, `policydb.bin`, `build_sl.prop`, rootcert libraries | BL `tzar.img` |
| `trustlets` | TEEGRIS TAs and drivers (SEC2/SEC3), Kinibi MCLF trustlets, encrypted TA containers, TUI resources | vendor `/tee`, `/app/mcRegistry`, content-sniffed files in vendor/odm, vendor APEX payloads |
| `vendor-libs` | every `.so` under `/lib` and `/lib64` | vendor, odm, vendor APEX payloads |
| `framework` | framework jars | system `/system/framework`, `/system/system_ext/framework`, product `/framework`, APEX `/javalib` (incl. compressed APEX) |
| `sepolicy` | vendor-side SELinux policy | vendor and odm `/etc/selinux` |

Pure Python 3.10+, standard library only. The `lz4` wheel is used as an optional
accelerator for the 7 GB `super.img.lz4` stream; the built-in LZ4 decoder produces
identical bytes (tested).

## Commands

Every command prints one JSON document on stdout; progress goes to stderr.
Exit codes: `0` verified, `1` finished but something failed verification, `2` usage/input error.

```bash
sam-fwx scan    firmware/                                   # packages and members, no extraction
sam-fwx extract firmware/ -o out --cache cache [--only tzar,trustlets] [--verify-md5]
sam-fwx verify  out                                         # re-hash + re-validate every output file
sam-fwx ls      out --category trustlets --type trustlet
sam-fwx ls      out --invalid                               # anything that failed validation
sam-fwx show    out 4b45594d5354                            # full record (+ trustlet details) by suffix
sam-fwx cache   stats|find <pattern>|gc [--drop-stages] --cache cache
```

The JSON is indented when stdout is a terminal or `--pretty` is given.

`SAM_FWX_CACHE` replaces `--cache`. The default cache is `<out>/../.sam_fwx_cache`.

## Output layout (`<out>/<build>/`)

```
report.json        stages, verification results, counts, errors, warnings
manifest.jsonl     one record per file: path, source chain, sha256, size, type, valid,
                   errors, info (ELF soname/needed/build-id, dex stats, ...), SELinux label,
                   mode/uid/gid, symlink target
fs/BL/tzar.img!/...                                      tzar archive entries
fs/vendor/lib64/libfoo.so                                partition files, on-device paths
fs/vendor/apex/X.apex!apex_payload.img!/lib64/libbar.so  '!' marks a container boundary
fs/system/system/apex/Y.apex!original_apex!apex_payload.img!/javalib/core-oj.jar
derived/tzar/tzar.json               archive header, file list, services (tzrc), properties, root certs
derived/tzar/policydb.json           decoded TEEGRIS policy (types, classes, rules, UUID/IRQ/SMC/memory/name contexts)
derived/tzar/policydb.rules.txt      one rule per line
derived/tzar/rootcerts/*.der         s5e8835root, s5e8835dlroot, commonroot
derived/trustlets/index.json         per trustlet: format, identity, TA properties, cert, signature, chain, policy link
derived/trustlets/<part>/<uuid>.elf  unwrapped TA ELF
derived/sepolicy/summary.json        file list, cross-checks
derived/sepolicy/precompiled_sepolicy.{json,rules.txt}
```

Source chains in the manifest use the same notation, e.g.
`AP:super.img:vendor!/apex/X.apex!apex_payload.img!/lib64/libbar.so`.

## What is verified

| Layer | Check |
|---|---|
| Odin tar | optional MD5 of the whole tar against the appended line (`--verify-md5`) |
| LZ4 | frame descriptor checksum, content checksum (native path, or pure path up to 64 MiB) |
| sparse | chunk accounting, total size, CRC32 chunk / header CRC when present |
| LP metadata | geometry, header and table SHA-256 |
| partition images | dm-verity hashtree root against the RSA-verified `vbmeta.img` descriptors (all six on the A35) |
| EROFS | superblock CRC32C; every inode reachable; per-file read length equals i_size |
| APEX | payload hashtree against the payload's own signed vbmeta |
| ELF | header, every segment and section inside the file, dynamic table readable (963 files also cross-checked with pyelftools: 0 disagreements) |
| jars/zips | CRC32 of every entry, dex adler32 + SHA-1 per dex (v041 containers walked section by section) |
| trustlets | SEC2: ECDSA-P256 over SHA-256(ELF); SEC3: over SHA-256(ELF + 8-byte extension); leaf cert chained to the tzar root certs; MCLF segment accounting |
| tzar | archive walk ends exactly at the declared size; root certs verify as self-signed |
| binary SELinux policies | TEEGRIS `policydb.bin` (v15) and Android `precompiled_sepolicy` (v30) parse to the exact last byte |
| text policy | CIL parenthesis/statement structure, contexts files field and context syntax, XML well-formed, sha256 files |
| SELinux cross-checks | system `*_sepolicy_and_mapping.sha256` = SHA-256(cil + platform mapping); every vendor/odm inode label = file_contexts evaluation (2045/2045 on the A35); odm precompiled hashes vs system (reported as info) |

## Caching

* `objects/`: content-addressed store; outputs are hard links into it.
* `stages/super/<fingerprint>/`: LP partition images and their verification results,
  keyed by (package path, size, mtime, member offset). About 10.5 GiB for the A35.
* `index.sqlite`: validation results per sha256 (validator-versioned), which build and path
  each object was seen in, and per-partition selection results keyed by the partition's
  AVB root digest. The same partition in another build hits the cache even under a new name.

A35 timings: first run 170 s (90 s of it streaming `super.img.lz4`), cached re-run 2 s.
`cache gc --drop-stages` frees the partition images; the next run rebuilds them.

## Formats established here (A35, A356EXXSBDZH1)

* **SEC2/SEC3 trustlets**: `magic | u32be elf_size | ELF | [SEC3: u32be 4, u32be 11] |
  u8 n, "<profile>:<authority>", NUL | u8 m, DER ECDSA sig | u16be k, DER X.509 leaf`.
  `TA_property` (116 bytes): UUID, single/multi/keep-alive flags, data and stack size,
  version[20] at 0x1c, description[20] at 0x30, group[32] at 0x54 (words at 0x44 to 0x50 not decoded).
  `Custom_TA_property`: entries of name[64], u32 type, u32 len, value.
* **TEEGRIS policydb**: SELinux policydb v15 with target `SecureOS`. The ocontext slots are
  repurposed: 1 = TA UUID (16 bytes), 2 = IRQ, 3 = physical page range (u64, u64),
  4 = SMC function id, 5 = named endpoint (socket/service). 469 rules, 55 UUID contexts.
  Trustlets link to it by UUID; the domain is derived by name (`x_uuid` to `x_t`), and the
  index marks that as a naming convention.
* **tzar.img**: see `docs/formats.md`.
* **Encrypted TA container** (`PRVTEE`): magic `0x1e5be310`, u32 tag `0x20130724`, u32 payload size,
  high-entropy body. Reported as opaque (`valid: null`).

## Exynos 9820 generation (Galaxy S10 family, verified on G970FXXSGHWC1)

The same command handles it; the input may also be the download `.zip` (the tars are
inflated once into the cache). What differs from the Exynos 1380 layout, and how it is
handled:

| Piece | Exynos 1380 (A35) | Exynos 9820 (S10e) |
|---|---|---|
| Partitions | `super.img`, EROFS | stand-alone `system.img` / `vendor.img`, ext4 |
| TEEGRIS kernel | `tzsw.img`, BiEn-encrypted | inside `sboot.bin`, **plaintext**, embeds `bin/startup_loader`; extracted to `fs/BL/sboot.bin!teegris.bin`, covered by the vbmeta `bootloader` hash |
| startup archive | BL `tzar.img` (LZ4, rootcert trailer) | linked into the kernel in AP `boot.img` (uncompressed); found by scanning the kernel, covered by the vbmeta `boot` hash |
| TEE policy | `/etc/policydb.bin` (decoded) | none in the startup archive |
| Root certificates | 3 × ECDSA P-256 in `librootcert.so` | 2 × RSA-2048 (both `CN=root`) in `librootcert.so` |
| Trustlet signatures | ECDSA P-256 | RSA-2048: SEC2 PKCS#1 v1.5, SEC3 PSS (same signed data: ELF, plus the 8-byte extension for SEC3) |
| APEX | `.apex` / `.capex` files | flattened directories under `/system/apex/<name>/` |
| `precompiled_sepolicy` | odm | vendor |

The SEC trailer is the same on both generations: `u8 n, id[n], u16be sig_len, sig,
u16be cert_len, cert`. What looked like a NUL after the identity on the A35 is the high
byte of `sig_len`: ECDSA signatures are shorter than 256 bytes.

**Samsung ext4 header and FEC.** On the S10e, system and vendor each differ from their
signed dm-verity tree in exactly one block: block 0, where 102 bytes in the first 152
(the ext4 boot area) carry a Samsung header written after the tree was built. The
verifier checks that the stored tree hashes to the signed root, then rebuilds the
differing block from the image's own Reed-Solomon FEC data. The rebuilt block hashes
to the stored leaf, which is what the device's dm-verity does on read. This is
reported as `method: hashtree+fec` with the corrected block list, and as a warning.

**Stale dex SHA-1.** Boot-classpath jars (framework, ext, telephony-common, knoxsdk,
...) have correct dex adler32 checksums but stale SHA-1 signatures: AOSP's `hiddenapi`
tool rewrites them after dexing and updates only the checksum. Since the adler32 covers
the SHA-1 field, the bytes are exactly what the build wrote; the manifest records
`sha1_stale` instead of failing the file.

S10e numbers: 1,110 files, 1,105 valid, 0 invalid. All 28 SEC trustlets pass their
RSA signature and chain checks. 935 ELFs agree with pyelftools. The ext4 block audit is
clean on both images. All 1,736 vendor inode labels match `file_contexts`. Unlike the A35,
the S10e's `precompiled_sepolicy` hashes match the shipped system policy, so it is loaded
as-is at boot.

## Modules

| Module | What it reads or does |
|---|---|
| `tarmd5.py`, `sources.py` | Odin `tar.md5` packages; firmware folders and download zips |
| `xxh.py`, `lz4.py` | xxHash32; LZ4 frame and legacy decoder |
| `sparse.py`, `lp.py`, `super_split.py` | Android sparse images; LP metadata; splitting `super.img` |
| `bootimg.py` | Android boot image header |
| `avb.py`, `fec.py` | vbmeta, RSA, dm-verity hash trees; Reed-Solomon FEC |
| `erofs.py`, `ext4.py` | read-only filesystem readers |
| `elf.py` | ELF headers, segments, sections, dynamic table |
| `ecdsa.py` | X.509, ECDSA P-256/384, RSA PKCS#1 v1.5 and PSS verification |
| `trustlet.py`, `tzar.py` | trusted-application containers; the TEEGRIS startup archive |
| `sepolicy_bin.py`, `labels.py` | binary SELinux policies; `file_contexts` evaluation |
| `validate.py` | per-file validators (ELF, zip, dex, CIL, XML, ...) |
| `cache.py` | content-addressed cache with an SQLite index |
| `pipeline.py`, `cli.py` | the extraction run and its commands |

## Not covered yet

* Compressed EROFS layouts (Samsung ships uncompressed EROFS; the reader refuses rather than guesses).
* Other BL images beyond tzar (handled by `sam-fwx split` for sboot and the signed partitions).
* CP (modem), CSC, boot/vendor_boot ramdisks, kernel modules.
