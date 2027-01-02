# goExtract

Native Go universal archive extractor for legacy archive formats — replacing DOSBox and Wine emulation from [uniextract](https://github.com/sourcekris/uniextract) with self-contained Go format modules and content-first archive identification.

## Building

```bash
go build -o goextract ./cmd/goextract
```

## Usage

```bash
# Identify archive(s) without relying on filename extensions
goextract identify mystery.bin

# List archive contents
goextract list archive.mar

# Test decompression and verify checksums in memory
goextract test archive.asd

# Extract an archive to a destination directory
goextract extract -d ./out archive.zar

# Force a format for headerless raw streams (e.g., MWSqueeze)
goextract extract -f mw -d ./out mystery.bin

# Batch-extract a directory recursively into per-archive subfolders
goextract extract -a -r -c -d ./out ./archives

# Show all registered native formats
goextract formats
```

## Registered Native Formats (222 Formats)

| ID | Format | Extensions | Detection |
|---|---|---|---|
| `abe` | Brad Templeton ABE (ABE1 3-set & ABE2 4-set ASCII-Binary-Encoding, multi-file, CRC-32) | `.abe` | Content (line checksum + `##S...,ABE1`/`ABE2`) |
| `acb` | ACB — Associative Coder of Buyanovsky (v2.00c FAST/NORMAL/MAX) | `.acb` | Content (header + verified catalog decode) |
| `ace` | ACE Archive (WinACE v1.0 & v2.0 Store, LZ77, Blocked LZ77/DELTA/EXE/SOUND/PIC, solid & SFX) | `.ace` | Content (`**ACE**` @ offset 7 + header CRC-16, + MZ SFX) |
| `adf` | Amiga Disk Image (OFS/FFS 880 KiB DD & 1,760 KiB HD floppy filesystems) | `.adf` | Content (`DOS\x00`–`DOS\x05` + exact size & verified root block) |
| `afx` | Atari ST AFX (`-afx-` LHA level-0 wrapper over Okumura 4 KiB LZSS) | `.afx` | Content (LHA level-0 header checksum + `-afx-`) |
| `ain` | AIN Archiver (v2.x `/m1`–`/m4` Store & LZ77+Huffman, `/u1`–`/u3` solid blocks) | `.ain` | Content (`0x21` + header XOR checksum & member-index checksum) |
| `akt` | AKT Archive (TRT/Agyhalal v0.70b5 / v9 `raw`, `data` SIXPACK LZSS+adaptive Huffman + MM delta/216×100 transpose, `text` English dict, CRC-32) | `.akt` | Content (`AKT\x09` + member header chain & bounds) |
| `aldus` | Aldus LZW / Aldus Zip (`PK0101` LZW & `PK0202` Deflate installers, PC & Mac forks) | `.dl_`, `.ex_`, `.ld_` | Content (`PK0101`/`PK0202` + header bounds) |
| `allegro` | Allegro Packfile (`slh!` LZSS & `slh.` uncompressed streams + `ALL.` nested datafiles) | `.dat` | Content (`slh!`/`slh.` + `ALL.` or verified LZSS stream) |
| `alz` | ESTsoft ALZip (Store, Deflate) | `.alz` | Content (`ALZ\x01`) |
| `amg` | AMGC / AMG Archive (v2.2 Store, SuperFast `-ms`, Huffman `-mf`/`-ml`/`-mn`/`-mm`, CR→CRLF) | `.amg`, `.oop` | Content (`0x36AD` archive + `0x1C94` entry chain) |
| `amipack` | Amiga AmiPack (`AMPK` multi-file archive: Stored, Medium LZARI, Fast LZSS, Slow LZHUF) | `.ampk` | Content (`AMPK` + directory/entry table validation) |
| `aombar` | Age of Mythology / AoE3 BAR Archive (v2/v3 & v6 Store, `l33t`/zlib, UTF-16LE paths) | `.bar` | Content (`ESPN` + `0x44332211` + file table validation) |
| `appledouble` | AppleDouble (RFC 1740 v1/v2 resource fork, comments & Finder metadata) | `.adf` (`._*`) | Content (`0x00051607`) |
| `applesingle` | AppleSingle (RFC 1740 v1/v2) | `.as` | Content (`0x00051600`) |
| `ar` | Unix AR Archive (SysV/GNU `/`, GNU `//` long names, BSD `#1/`, `.deb`, Old V7 `0x65FF` & Atari/Sozobon `0xFF65`) | `.ar`, `.a`, `.deb` | Content (`!<arch>\n` + 60B chain, or `0xFF65`/`0x65FF` old binary chain) |
| `ar001` | Haruhiko Okumura `ar001` Archive (Store & `-lh4-`, CRC-16/IBM-SDLC header & data verification) | `.ar`, `.lzh` | Content (header bounds, ASCII filename & verified CRC-16/X-25) |
| `ar7` | AR7 E-mailable Archive (v1.0–v1.2 3-bank 7-bit ASCII over LHA `-lh0-`/`-lh5-`) | `.ar7` | Content (`,` header line + decoded LHA checksum & method) |
| `arcfs` | Acorn ArcFS Archive (RISC OS Store, RLE90, Crunched, Squashed, Compressed LZW, subdirs) | `.arc` | Content (`"Archive\0"` + directory table validation) |
| `arg` | ARG Archiver (v1.00.001 Store, RLE, Static Huffman) | `.arg` | Content (structural entry chain + Huffman tree + `0x01` EOF) |
| `arh` | Squash ARH (Dominik Murk v1.21 Store, 4 KiB LZSS, directory trees) | `.arh` | Content (`0A 01 09 "OctSqu" 09 01` header + directory chain) |
| `arhangel` | ARHANGEL (George Lyapko v1.40 CPY, ASC, HSC order 0–6 PPM + Delta predictors) | `.lg` | Content (`LG` + member header & CRC-32 validation) |
| `arq` | ARQ Crusher! (DC Micro Development v3.2 Store, Crusher LZHUF) | `.arq` | Content (`67 57 04 01` header + EOF sentinel) |
| `artipack` | Artisoft `ARTIPACK` Installer Archive (`INSTALL.PAK`, LH1 adaptive Huffman) | `.pak` | Content (`ARTIPACK\x00\x01` + directory table bounds) |
| `arx` | ARX Archive (Store, `-lh1-`) | `.arx` | Content (`-lh1-` ARX header geometry) |
| `asd` | ASD Archiver (v0.1.x LZSS & v0.2.0 Adaptive Huffman) | `.asd` | Content (`ASD01`/`ASD02`, + MZ/PE SFX) |
| `atomik` | Atari ST Atomik Cruncher (v3.5 `ATM5` LZ77 + picture-mode bitplane unshuffling) | `.atm`, `.atm5` | Content (`ATM5` + raw/packed size validation) |
| `atr` | Atari 8-bit Disk Image (Atari DOS 2.0/2.5 128B/256B sector filesystem) | `.atr` | Content (`0x96 0x02` NICKATARI header + size & reserved checks) |
| `bar` | SunOS 4 BAR Archive (512B tape blocks, nested dirs, per-file `.Z` LZW decompression) | `.bar` | Content (volume header `'V'` @ 65 + TAR-style checksum) |
| `bga` | BGA Archive (`QBga32` GZIP & BZIP2 streams, header checksum) | `.bza`, `.gza` | Content (`GZIP`/`BZ2\0` + header byte checksum) |
| `big` | Electronic Arts BIG / VIV Archive (`BIGF`, `BIG4`, `BIG2`) | `.big`, `.viv` | Content (`BIGF`/`BIG4`/`BIG2` + header/entry bounds) |
| `binary2` | Apple II Binary II (Gary B. Little FTN `$E0/$8000` 128B headers, chained files, directories & phantoms) | `.bny`, `.bqy`, `.bxy` | Content (`0A 47 4C` + `02` @ offset 18 & chain bounds) |
| `binhex` | Macintosh BinHex 4.0 (6-bit ASCII + RLE90 + CRC-16/XMODEM, data & resource forks) | `.hqx` | Content (BinHex banner/colon + verified Header CRC-16) |
| `binscii` | Apple II BinSCII (multi-segment custom-alphabet ASCII encoding, CRC-16/XMODEM) | `.bsc`, `.bsq` | Content (`FiLeStArTfIlEsTaRt` + verified Header2 CRC-16) |
| `blakhole` | ZipTV BlakHole Archive (Store & raw DEFLATE + IEEE CRC-32) | `.bh` | Content (`BH\x05\x07` + local-header chain validation) |
| `blink` | BLINK Archive (D.T.S. v2.55 CPY, RLE, FIN order-2, LZE LZRW1) | `.bli` | Content (`"Blink by D.T.S.\0"` + version & chunk framing) |
| `blorb` | Interactive Fiction Blorb (IFF `FORM....IFRS` + `RIdx` resource index, ZCOD/GLUL/PNG/JPEG/AIFF/MOD/IFmd) | `.blb`, `.blorb`, `.gblorb`, `.zblorb` | Content (`FORM` + `IFRS` + `RIdx` chunk validation) |
| `bsa` | PhysTechSoft BSA / BSN (Store, LZSS M2/3/5/6, LZ77 M7, PPM M9) | `.bsa`, `.bsn` | Content (`\xffBSG`/`\xffBSA` or BSA `0xAE` header) |
| `btoa` | Unix btoa (Ascii85 classic `xbtoa Begin` & `xbtoa5`, size & E/S/R checksum checks) | `.btoa`, `.ab`, `.a85` | Content (`xbtoa Begin`/`xbtoa5` + `xbtoa End N` trailer) |
| `bzip` | Original BZip 0.1 (`BZ01`–`BZ09` Julian Seward BWT + Arithmetic coding, CRC-32) | `.bz` | Content (`BZ0[1-9]` + strict stream decode) |
| `bzip2` | BZip2 Compressed File (Go stdlib `compress/bzip2`, single-step `.tar.bz2`/`.tbz2`) | `.bz2`, `.tbz2`, `.tbz` | Content (`BZh[1-9]` + `1AY&SY` block magic) |
| `c64arc` | Commodore 64 ARC/SDA (Chris Smeets Store, Pack RLE, Squeeze Huffman, Crunch LZW+RLE, Squash & SDA) | `.arc`, `.sda` | Content (v1/v2 or SDA stub + verified first member checksum) |
| `c64lbr` | Commodore 64 LBR Archive (`DWB` CR-delimited PRG/SEQ/USR/REL container) | `.lbr` | Content (`DWB` + CR-delimited directory & payload bounds) |
| `car` | MylesHi! CAR (`-lh0-`, `-lh5-`) | `.car` | Content (CAR header checksum + geometry) |
| `caz` | Computer Associates CAZIPXP / CAZIP Classic (chunked `.Z` LZW, Store & PKWARE DCL Implode) | `.caz` | Content (`"CAZIP\x04"` / `0D 0A 1A "CAZIP"`) |
| `cfl3` | Compressed File Library 3 (Fathammer CFL3 Store & Zlib container) | `.cfl`, `.cfz` | Content (`CFL3` ... `3CFL` + verified directory table) |
| `cmz` | Lotus CMZ (PKWARE DCL Implode) | `.cmz` | Content (`Clay`) |
| `compact` | 4BSD Unix Compact (Adaptive Huffman single-file compressor) | `.C` | Content (`0xFF 0x1F` + strict full-stream Huffman decode) |
| `compress` | Unix compress (9–16-bit LZW `1F 9D`, SCO LZH `1F A0`, Quasijarus Deflate `1F A1`, single-step `.tar.Z`/`.taz`) | `.z`, `.taz` | Content (`1F 9D` / `1F A0` / `1F A1` + stream validation) |
| `cork` | Omega Logic CORK (ARC method #8 LZW + RLE90 + CRC-16/ARC) | `.crk`, `.cork` | Content (`CORK\x01\x00` + header bounds & LZW maxBits) |
| `cpio` | CPIO Archive (SVR4 `070701`/`070702`, POSIX `070707` odc, Binary LE/BE) | `.cpio` | Content (`070701`/`070702`/`070707`/`0x71C7` + `TRAILER!!!`) |
| `cpmhuf` | HI-TECH Software CP/M HUF Archive (shared static LSB-first Huffman tree) | `.huf` | Content (`0x01BD` + verified Huffman tree & directory filenames) |
| `cpt` | Compact Pro (Classic Mac RLE8182 & 8 KiB LZH+RLE8182, nested folders, data & resource forks) | `.cpt` | Content (`0x01` + verified directory uninverted CRC-32) |
| `cpz` | CP Shrink (PKWARE DCL Implode, Store) | `.cpz` | Content (verified header table CRC-32) |
| `crlzh` | CP/M CrLZH (v1 & v2 Adaptive LZHUF) | `.yyy` | Content (`76 FD` + header check) |
| `crm` | Amiga Crunch-Mania (`CrM!`/`Crm!` standard & `CrM2`/`Crm2` LZH + delta sampled modes & clones) | `.crm`, `.crm2` | Content (`CrM!`/`CrM2`/`Crm!`/`Crm2` + header bounds) |
| `cru` | PocketWare CRUSH | `.cru` | Content (`CRUSH v*`) |
| `crunch` | CP/M Crunch (v1 & v2 LZW + RLE90) | `.zzz`, `.crn` | Content (`76 FE` + header check) |
| `cwf` | The Compression Workshop (Fred Sexton Jr. `FSJr` Store & 9–13-bit 256-code block-shuffled LZW, comments & `SELFEXT.EXE` SFX) | `.cwf`, `.pck` | Content (`FSJr` + linked member chain validation, + MZ SFX) |
| `d64` | Commodore 64 Disk Image (1541 35/40-track DOS filesystem, PRG/SEQ/USR) | `.d64` | Content (exact 1541 disk size + Track 18 Sector 0 BAM signature) |
| `diet` | DIET Compressed File (Teddy Matsumoto v1.00–v1.45 data, COM & EXE, CRC-16/ARC) | `.diet`, `.dlz` | Content (`B4 4C CD 21 9D 89` / `9D 89 dlz` / COM & MZ EXE stubs) |
| `diskdoubler` | Salient DiskDoubler (Classic Mac `DDAR`/`DDA2`/`0xABCD0054` Methods 0–2, 5–10 + delta, data & resource forks) | `.dd`, `.sea` | Content (`DDAR`/`DDA2`/`0xABCD0054` + verified CRC-16/XMODEM header) |
| `djarc` | DJarc / DJcomp Archive (Merit Software multi-file `DJarc` & standalone `DJcomp`, Store & 9–12-bit LSB GIF-style LZW) | `.dja`, `.djc` | Content (`DJarc \0\0`/`DJcomp\0\0` + directory/header validation) |
| `dms` | Amiga Disk Masher System (NONE, SIMPLE, QUICK, MEDIUM, DEEP, HEAVY1, HEAVY2 + obfuscated key recovery) | `.dms` | Content (`DMS!` + header/track CRC-16 & checksum verification) |
| `dosbackup` | MS-DOS 2.0–3.2 BACKUP (`0xFF`/`0x00` 128-byte header container) | `.bak` | Content (128B DOS BACKUP header flags, path & length checks) |
| `dskexp` | Almy Disk Express (`.dxp` & SFX disk image archiver, Store/LH1/LH5 + JAMCRC -> `.ima`) | `.dxp`, `.exe` | Content (`AS` + disk geometry & CRC-32, + MZ/DIET SFX) |
| `dwc` | DWC Archive (DWC LZW, Store) | `.dwc` | Content (EOF `DWC` trailer + directory) |
| `dzip` | Dzip Archive (v2/v3 Store, Zlib, directories, Quake PAK, CRC-32) | `.dz` | Content (`DZ` + version & directory validation) |
| `eaarch` | Electronic Arts EA/PEA Archive (Store & TIFF-old LSB 9–12-bit LZW) | `.ea`, `.pea` | Content (`\x1aEA` + 48-byte member header chain) |
| `edipack` | EDI Install Pack (EDILZSS1, EDILZSS2 & EDI LZSSLib) | `.edi`, `.lz1`, `.lz2` | Content (`EDILZSS1`/`EDILZSS2`) |
| `egg` | ESTsoft EGG (Store, Deflate, BZip2, LZMA; normal & solid) | `.egg` | Content (`EGGA`) |
| `eri` | ERI Archive (RAO Inc. v5.1 Store, BWT+WFC+Wavelet-Range, Delta & x86 E8/E9) | `.eri` | Content (structural member chain + ERI checksum / wavelet header) |
| `esp` | Extension Sort Packer (GyikSoft & MikroLab v1.5–v1.92 M0–M3 LZSS+Huffman, M4 Store, REP, `/MM`, `/MM2`) | `.esp` | Content (`ESP>` + version, method & directory offset) |
| `exepack` | Microsoft EXEPACK Unpacker (DOS MZ executable unpacker + relocation reconstruction) | `.exe` | Content (MZ header + `RB` EXEPACK signature & stub fingerprint) |
| `far` | Maxis / The Sims FAR (v1A, v1B, v3) | `.far` | Content (`FAR!byAZ`) |
| `fiz` | Maximus BBS FIZ Archive (new `FIZ\x1a` Store/LH5 & old `ACOPY011a\x1a` Store/13-bit LZW, CRC-16/ARC) | `.fiz` | Content (`FIZ\x1a` / `ACOPY011a\x1a` + directory/member bounds) |
| `foxsqz` | FoxSQZ Archive (Store & PKWARE DCL Implode, multi-member) | `.sqz` | Content (`SQUEEZED` + member header chain) |
| `freeze` | Freeze Compressed File (v1 `1F 9E` & v2 `1F 9F` LZSS + Adaptive Huffman) | `.f` | Content (`1F 9E` / `1F 9F` + v2 position table check) |
| `grp` | Build Engine GRP Archive (Duke Nukem 3D / Blood / Shadow Warrior) | `.grp` | Content (`KenSilverman` + directory table bounds) |
| `gsarc` | NoGate PAK / SEA ARC (Store, RLE90, Squeezed, Crunched 5–8, Squashed 9, Crushed 10, Distilled 11) | `.pak`, `.arc` | Content (`0x1A` + header chain & `0xFE` PAK trailer) |
| `gxlib` | Genus GX Library (`.gxl` & NeoBook SFX overlay container) | `.gxl`, `.exe` | Content (`0x01 0xCA` + Genus header & entry table, + MZ SFX) |
| `gzip` | GZIP Compressed File (Go stdlib `compress/gzip`, single-step `.tar.gz`/`.tgz`) | `.gz`, `.tgz` | Content (`1F 8B 08` + header validation) |
| `ha` | HA Archive (CPY, ASC, HSC order-4 PPM) | `.ha` | Content (`HA` + member table validation) |
| `hap` | Hamarsoft HAP (Harald Feldmann v3.00 Store & Learned order-4 PPM) | `.hap` | Content (`\x913HF` header + `\x8EhJW` member chain) |
| `hit` | HIT Archive (Bogdan Ureche v2.x Stored, `hit-1` fixed-bit LZ77, `hit-2`/`hit-3` block LZ77 + 13-bit reverse-canonical Huffman, CRC-16/CRC-32) | `.hit` | Content (`UB` + verified 8-bit header checksum & member chain) |
| `hmm` | HMMSYS PackFile (prefix-compressed directory + raw payloads) | `.pak` | Content (`HMMSYS PackFile\n` + `0x1A` tag & dir validation) |
| `hpack` | HPACK Archive (Peter Gutmann v0.78/v0.79 Store & LZA LZSS+order-1 arithmetic, block mode, subdirectories, signed trailers) | `.hpk` | Content (`HPAK` header + trailing `HPAK` + verified directory CRC-16/ARC) |
| `hrx` | Human Readable Archive (HRX text container) | `.hrx` | Content (`<===>` boundary header + archive grammar) |
| `hyp` | Hyper Archive (Sawatzki & Nischke v2.5/2.6 ST, HP, NM, QC, MC) | `.hyp` | Content (`0x1A` + method tag & entry chain validation) |
| `imp` | Technelysium IMP Archive (v1.x Store, LZ77, LZ77+Delta, BWT+Range, multi-member) | `.imp` | Content (`IMP\n` + directory & CRC-32 validation) |
| `imploder` | Amiga File Imploder (`IMP!` & clones `ATN!`/`BDPI`/`CHFI`/`Dupa`/`EDAM`/`FLT!`/`M.H.`/`PARA`/`RDC9`, checksum verified) | `.imp`, `.impl` | Content (magic + parameter table & checksum verification) |
| `instarch` | InstallShield Installer Archive (`_inst32i.ex_` PKWARE DCL Implode container) | `.ex_`, `.ins` | Content (`2A AB 79 D8 00 01` + member table bounds) |
| `isz` | InstallShield Z Archive (v3 `icomp`/`i3comp` Store & PKWARE DCL Implode) | `.z`, `.lib` | Content (`13 5D 65 8C` + directory/file tables) |
| `jampacker` | Atari ST JAMPacker (`LSD!` LZSS, `LZH!` adaptive Huffman & `LZW!` LZW) | `.jam`, `.lzh`, `.lzw` | Content (`LSD!`/`LZH!`/`LZW!` + header size validation) |
| `jar` | JARCS Archive (Junichi Uekawa v0.94 Store, Auto, SIXPACK, LZHUF, JUNRLE, JUNRLE-2, JSW003, JSW004A; solid & distributed) | `.jar` | Content (`JARCS\0` + version 3 & header/member validation) |
| `jfx1` | GMM Entertainment JFX1 Compressed File (Blood & Lace LH1 adaptive Huffman) | `.jfx`, `.mat`, `.gsc` | Content (`JFX1` + size bounds, excluding `.JPK1` aggregates) |
| `jrc` | JRchive (JAYAR Systems v1.10 Regular & Concatenated/solid, Store & 9–12-bit LZW) | `.jrc` | Content (`JRchive1*` + size, mode & member chain) |
| `kgb` | KGB Archiver (PAQ6v2, levels 0–9) | `.kgb`, `.kge` | Content (`KGB_arch -<level>`) |
| `lbr` | CP/M Library Archive (LUDEF5, CRC-16/XMODEM) | `.lbr` | Content (structural slot 0 + CRC-16) |
| `lgcompress` | Logitech Compress v2 (`0xDA 0xFA` PKWARE DCL Implode single-file compressor) | `.lgc`, `.$$_` | Content (`0xDA 0xFA` + DCL header & size validation) |
| `lhark` | LHARK / LHA / LHice (`-lh0-`–`-lh7-`, `-lhx-`, `-lhd-` & LHARK `-lh7-`, levels 0–3) | `.lzh`, `.lha`, `.ice` | Content (LHA checksum + `-lh*-` header validation) |
| `lhwarp` | Amiga LhWarp Disk Image (Okumura LZHUF per-track disk archiver, uninverted CRC-32) | `.lhw`, `.lhwarp` | Content (track-chain header + uninverted CRC-32 validation) |
| `lif` | Knowledge Dynamics LIF Archive (ASCII-hex header, Store & 13-bit LZD, CRC-16/IBM-3740) | `.lif` | Content (34B ASCII-hex header + verified compressed CRC-16) |
| `lim` | LIMIT Archive (J.Y. Lim v1.0–v1.2 Store & 32 KiB LZ77+Huffman) | `.lim` | Content (`LM\x1a` + record chain & `0xF813` EOF) |
| `lob` | Amiga LOB File Compressor (1–3 passes across BMC, HUF, LZW, LZB, MSP, MSS) | `.lob` | Content (`\x01LOB`/`\x02LOB`/`\x03LOB` + size/method validation) |
| `lynx` | Commodore 64 Lynx (Will Corley 254-byte sector directory & data blocks, PRG/SEQ/USR/REL/DEL) | `.lnx` | Content (BASIC stub + `LYNX` header & block table) |
| `lza` | ChiefLZA Archive (Dr. Abimbola Olowofoyeku v1 LZSS & v2 ChiefLZ adaptive Huffman+LZ77, Store) | `.lza` | Content (`0C 04 0D "ChfLZ_2"` / `0A 04 0D "ChfLZ"`) |
| `lzexe` | Fabrice Bellard LZEXE Unpacker (v0.90/v0.91/v0.91e DOS EXE + CEBE COM-in-EXE) | `.exe`, `.com` | Content (MZ header + `LZ09`/`LZ91` / stub CRC-32 fingerprint) |
| `lzip` | Lzip Compressed File (pure-Go LZMA1, multi-member CRC-32/size trailers, single-step `.tar.lz`/`.tlz`) | `.lz`, `.tlz` | Content (`LZIP\x01` + dict byte & LZMA prefix decode) |
| `lzs` | LArc (`-lzs-`, `-lz4-`, `-lz5-`) | `.lzs` | Content (LHA checksum + `-lzs-`/`-lz4-`/`-lz5-`) |
| `lzs221` | Stac LZS221 (multi-block LZStac single-file compressor) | `.lzs`, `.221` | Content (`sTaC` + verified LZStac block decode) |
| `lzw` | LZWCOM (12-bit mid-square hashed LZW) | `.lzw` | Extension / `-f lzw` (headerless) |
| `lzx` | Amiga LZX (Store & LZX method 2, solid blocks) | `.lzx` | Content (`LZX` + header CRC-32) |
| `lzz` | ChiefLZ Single Archive (Dr. Abimbola Olowofoyeku Store & ChiefLZ adaptive Huffman+LZ77) | `.lzz` | Content (`08 "aChiefM#"` + header validation) |
| `macbinary` | MacBinary (I / II / III) | `.bin`, `.macbin` | Content (128B header + `mBIN` / CRC-16) |
| `mar` | Melting Pot Archiver (Store, LZH, BWT, PPM + Delta) | `.mar` | Content (`MAr0`) |
| `mdcd` | MDCD Archive (DOS LE & Mac/Links BE `.crs`; Store, LZW/LZD, CRC-16/XMODEM) | `.md`, `.mdcd`, `.crs` | Content (`MDmd` + LE/BE header validation) |
| `mediapaq` | MasterClips / IMSI MediaPaq DCF Catalog (`EKIF` + `0x009B` TOC, GIF/BMP/TIFF/JPEG/PNG previews & WMF/ZIP native assets) | `.dcf`, `.paq` | Content (`EKIF` + verified TOC & extent bounds) |
| `micrognosis` | Micrognosis Compression Archiver (v1.0 `-ah0-`, `-hf0-`, `-ari-`, `-lh0-`/`-lh4-`/`-lh5-`) | `.mar` | Content (LHA checksum + `-ah0-`/`-hf0-`/`-ari-` or Stratus header) |
| `mmcmp` | Music Module Compressor (`ziRCONia` multi-block 8/16-bit delta + packed sub-blocks, checksum verified) | `.mmcmp`, `.mod` | Content (`ziRCONia` + block table & per-block checksum validation) |
| `mmfw` | Microsoft Multimedia Framework Archive (`.mmp`/`.mme` `MM` resource container) | `.mmp`, `.mme` | Content (`MM` @ offset 16 + directory bounds & offset checks) |
| `mozmar` | Mozilla Archive (MAR1 update container) | `.mar` | Content (`MAR1` + big-endian index bounds) |
| `mpc` | Marco Czudej's Power Compressor III (v3.00 Store & 9–13-bit leaf-pruning LZW) | `.mp3`, `.mpc` | Content (`MP3\x1a` member chain + `1B 02 02 1A` EOF) |
| `msa` | Atari ST Magic Shadow Archiver (`0x0E0F` raw & `0xE5`-RLE floppy disk image `.st`) | `.msa` | Content (`0x0E0F` + strict full track-chain geometry validation) |
| `mscompress` | Microsoft Compress (SZDD, SZ, KWAJ, PC-DOS MRNZ: Store, XOR, LZSS16/18, LZ+Huffman, MSZIP) | `.ex_`, `.dl_`, `.tx_`, `.kwj` | Content (`SZDD`/`SZ`/`KWAJ`/`MRNZ` 8-byte signature) |
| `mszp` | Microsoft MSZP (chunked 32 KiB MSZIP `"CK"` + raw DEFLATE single-file stream) | `.mszp` | Content (`mszp` + chunk table & `"CK"` block headers) |
| `mw` | MWSqueeze (Daniel Bernstein Miller-Wegman) | `.mw` | Extension / `-f mw` (headerless) |
| `nar` | Nix Archive (8-byte aligned recursive directory/regular tree, safe symlink skip) | `.nar` | Content (`nix-archive-1` + S-expression grammar) |
| `nowcompress` | Now Compress (Classic Mac solid archive: Huffman, LZSS & NewLZSS, data & resource forks) | `.nc`, `.sea` | Content (`NowC`/container header + solid stream validation) |
| `npack` | Symantec / Stac NPack (single-block LZStac installer compressor) | `.npk`, `.lzs` | Content (`MSTSM` + verified LZStac block decode) |
| `nsa` | NScripter NSA Archive (Store, SPB & LZSS multi-file visual-novel container) | `.nsa` | Content (file count + exact sequential offset/size directory) |
| `nsk` | NaShrinK (PKWARE DCL Implode) | `.nsk` | Content (`NSK`) |
| `nufx` | Apple II NuFX / ShrinkIt (Store, Squeeze, ShrinkIt LZW/1 & LZW/2, 12/16-bit Compress, data/rsrc/disk threads) | `.shk`, `.sdk` | Content (`4E F5 46 E9 6C E5` + master & record CRC-16) |
| `oberon` | ETH Oberon AsciiCoder (`AsciiCoder.DecodeFiles` / `DecodeText` + `%` hash-predictor compression) | `.cod`, `.obn` | Content (`AsciiCoder.DecodeFiles`/`DecodeText` + base-64 body check) |
| `os2pack` | IBM OS/2 PACK & PACK2 Archive (`A5 96 FE FF`/`FF FF`/`00 14`/`14 0A` LZW & `FD FF` `FTCOMP` `fT19`/`fT21`) | `.pak`, `.pk2`, `.os2` | Content (`A5 96` + variant signature & member chain) |
| `pack` | Classic Unix `pack` (canonical Huffman & old V7 PDP-11 Huffman) | `.z` | Content (`1F 1E`/`1F 1F` + verified Huffman tree) |
| `packdev` | Amiga PackDev Disk Image (`PKD\x13` raw, RunLength, XPK-packed tracks -> `.adf`) | `.dsq`, `.pkd` | Content (`PKD\x13` + track geometry & chunk bounds) |
| `packdir` | Acorn RISC OS PackDir (recursive directory tree, Store & 12–16-bit LZD) | `.pkd`, `.pak` | Content (`PACK\x00` + maxBits offset & root object header) |
| `packfire` | Atari ST Pack-Fire (v2.0 `FIRE` backward LZ77 cruncher) | `.fire`, `.pf` | Content (`FIRE` + packed/raw size bounds) |
| `packice` | Atari ST Pack-Ice (v1.x `Ice!` footer & v2.31+ `ICE!` header, incl. picture C2P unshuffling) | `.ice` | Content (`ICE!`/`Ice!` + header/footer size validation) |
| `packit` | Macintosh PackIt (Store `"PMag"` & Static Binary Huffman `"PMa4"`, data & resource forks) | `.pit` | Content (`PMag`/`PMa4` + verified Header CRC-16/XMODEM) |
| `pak` | Quake / idTech PAK | `.pak` | Content (`PACK` + table validation) |
| `pakleo` | PAKLEO / LEOLZW Archive (v1.05/v1.06 `-ll0-` Store & `-ll1-` 9–14-bit MSB LZW, subdirs, CRC-32/PL & `PLL2EXE` SFX) | `.pll` | Content (`LEOLZW` 37B preamble + member chain, + MZ SFX) |
| `palmdb` | Palm OS Database / Resource Archive (PRC, PQA & PDB record extraction) | `.prc`, `.pqa`, `.pdb` | Content (78B PalmDB header + monotonic record offset table) |
| `paq` | oPAQue Archive (Dmitry Dvoinikov v1.0 Store & 12-bit leaf-pruning LZW) | `.paq` | Content (`A0 38 2D 27 26 8C B7 BE` + member chain) |
| `pc64` | Commodore 64 PC64 Wrapper (26-byte `C64File\0` header + PETSCII filename + PRG/SEQ/USR/REL payload) | `.p00`, `.s00`, `.u00`, `.r00` | Content (`C64File\0` + NUL terminator & payload bounds) |
| `pcshrink` | PC-Install PC-Shrink (v1 & v2 PKWARE DCL Implode) | `.shr` | Content (`0x74` header markers + DCL stream validation) |
| `pcxlib` | Genus PCX Library (`.pcl` 122-byte header container) | `.pcl`, `.pcx` | Content (`pcxLib\0` + entry chain bounds) |
| `pft` | ImagiSOFT PACKER Archive (v2.0/v3.0 Store & PKWARE DCL Implode, subdirectories) | `.pak`, `.pft` | Content (`00 50 00 14`/`1E` + volume & record chain validation) |
| `pma` | PMarc (`-pm0-`, `-pm1-`, `-pm2-`) | `.pma` | Content (LHA checksum + `-pm*-`) |
| `pmc` | PowerPlayer Music Compressor (`SFHD` LH1 & `SFCD` LH1 + delta audio cruncher) | `.pmc` | Content (`SFHD`/`SFCD` + raw/packed size validation) |
| `powerpacker` | Amiga PowerPacker (`PP20` & obfuscated `PX20` backward LZ77 cruncher) | `.pp`, `.pp20`, `.px20` | Content (`PP20`/`PX20` + efficiency table & trailer validation) |
| `put` | MicroFox PUT (`-lZ0-`, `-lZ1-`, `-lZ5-`) | `.put` | Content (LHA checksum + `-lZ*-`) |
| `q` | Quantum Archive (LZ77 + 7-model Arithmetic) | `.q` | Content (`DS` + header validation) |
| `qfc` | QuickFileCollection (George Lyapko v2 `\x1aQF` & Jason Hood v3 `QF\x1a` with CRC-32) | `.qfc` | Content (`\x1aQF`/`QF\x1a` + entry chain validation) |
| `qip` | Quarterdeck QIP Archive (v1 `QD` & v2 `QP` PKWARE DCL Implode + CRC-32) | `.qip` | Content (`QP`+index+`QD` or `QD` + DCL validation) |
| `qrst` | Compaq QRST Disk Image (v1–v4 raw/blank/RLE tracks & v5 PKWARE DCL Implode + IEEE CRC-32 -> `.img`) | `.qrst` | Content (`QRST` + capacity/header & track or v5 bounds) |
| `qwk` | BBS QWK Messages (`MESSAGES.DAT` 128-byte Sparkware Qmail message blocks -> `.txt`) | `.dat`, `.qwk` | Content (`Produced by Qmail` + 128B message block chain) |
| `rarc` | Nintendo GameCube/Wii RARC Archive (big-endian directory tree) | `.rarc`, `.arc` | Content (`RARC` + header/node/entry bounds) |
| `rax` | RAX — Romanian Archiver eXpert (GeCAD v1.02 Store, fixed & dynamic LZ77+Huffman) | `.rax` | Content (`ULEB\n` + version & member record validation) |
| `red` | Knowledge Dynamics RED Archive (Store & 4 KiB-segmented LH5, CRC-16/IBM-3740) | `.red` | Content (`RR\x01` + verified header CRC-16/IBM-3740) |
| `reduq` | ReDuq Archive (Jacco Mintjes v1.x & v2.x single-file static 256-symbol LSB-first Huffman) | `.rdq` | Content (`rdqx` + float32 version, float64 size & frequency table) |
| `rkv` | RKIVE (Malcolm Taylor v1.92b1 Fast `-mf1`–`-mf3`, Binary `-mb1`–`-mb3`, Text `-mt1`–`-mt3` LZ77+PPM/Arithmetic) | `.rkv` | Content (36B EOF `RK` footer + SHA-1 verification & directory) |
| `rnc` | Rob Northen ProPack (`RNC\x01` old/new Huffman+LZ77 & `RNC\x02` old/new VLC+LZ77, CRC-16/ARC) | `.rnc` | Content (`RNC\x01`/`RNC\x02` + header bounds & CRC-16/ARC) |
| `rnca` | Rob Northen RNC Archive (`RNCA` multi-file container with `RNC\x00`/`RNC\x01`/`RNC\x02` members & subdirectories) | `.rnc`, `.rnca` | Content (`RNCA` + directory table & member offset bounds) |
| `sar` | SAR Archive (` LH0 `, ` LH5 `) | `.sar` | Content (LHA checksum + ` LH*-`) |
| `selectware` | SelectWare Archive (uncompressed DOS `FindFirst` directory tree container) | `.swt` | Content (`SelectWare Technologies demo file\n\x1a` 40B signature) |
| `semone` | SEMONE Archive (Vladimir Semenyuk v0.6 Store, Static Huffman + presets, LZBAH + MM1–MM4 delta, 16-bit WNC Arithmetic, CRC-32) | `.one` | Content (`SEM` + version & 8-bit XOR-fold header checksum) |
| `shrink` | Amiga Shrink (IFF `FORM....CDAF` Store & adaptive arithmetic+LZ77 DeShrink, CRC-16/ARC) | `.shr` | Content (`FORM` + `CDAF` + `NAME` `"shrink"` + FILE/BODY chain) |
| `sis` | EPOC / Symbian SIS Installation Package (r3–r6 Store & Zlib, UID4 CRC-16/XMODEM) | `.sis` | Content (EPOC UIDs + verified UID4 split CRC-16/XMODEM) |
| `siva` | Siva Archive (v1 multi-block big-endian `IBA` index, override/delete semantics, CRC-32) | `.siva` | Content (EOF footer + `IBA\x01` index & CRC-32) |
| `sky` | SKY Archive (v1.15 Store, SuperFast, Huffman) | `.sky` | Content (`0x40BC` archive + `0x1C94` entry chain) |
| `spacemaker` | Realia Spacemaker Unpacker (v1.03/v1.06 DOS `.com` & `.exe` RLE unpacker) | `.com`, `.exe` | Content (v1.03/v1.06 decoder stub fingerprint & parameter bounds) |
| `spark` | Acorn Spark Archive (RISC OS ARC methods `0x81`–`0x89`, LZW `0xFF`, nested `0xDDC` subdirs) | `.spk`, `.arc` | Content (`0x1A` + high-bit Spark method + RISC OS metadata) |
| `squash` | Acorn RISC OS Squash (`SQSH` 20B header + 12-bit LZW stream) | `.sqsh`, `.squash` | Content (`SQSH` + embedded `1F 9D` LZW header) |
| `squeeze` | CP/M Squeeze & Squeeze v2 (Huffman + RLE90) | `.sq`, `.sq2`, `.qqq`, `.zsq` | Content (`76 FF` / `FA FF` + tree check) |
| `sqx` | SQX / Squeez Archive (Sven Ritter v1.1 & v2.0 Store, LZ77+Huffman, PPMd, normal & solid) | `.sqx` | Content (`"-sqx-"` @ offset 7 + header CRC-16) |
| `sqz` | Squeeze It Archive (Jonas I. Hammarberg v1.08.4 Store & Method 4 32 KiB LZSS+Huffman) | `.sqz` | Content (`HLSQZ1` + header checksum & member chain) |
| `stc` | Amiga StoneCracker (all 8 generations: v2.71, v2.92, S300, S310, S400, S401, S403, S404 & clones) | `.stc`, `.s404` | Content (`S300`–`S404` header or Gen 1/2 verified full decode) |
| `stuffit` | StuffIt (Classic v1–v4 & StuffIt 5; Store, RLE90, Compress-14, Huffman, LZAH, Method 13 & Method 15 Arsenic) | `.sit` | Content (`SIT!`/`STxx` + `rLau` or StuffIt 5 banner) |
| `stx` | Atari ST Pasti Disk Image (v3r2 sector reconstruction -> `.st`) | `.stx` | Content (`RSY\x00` v3r2 + track/boot sector geometry validation) |
| `sunpkg` | Solaris Package Datastream (`# PaCkAgE DaTaStReAm` header + 512B-aligned CPIO streams) | `.pkg` | Content (`# PaCkAgE DaTaStReAm` + `# end of header` + CPIO) |
| `swag` | SWAG Pascal Packet (LHA-style `-sw0-`/`-sw1-` multi-snippet container) | `.swg` | Content (SWAG header checksum + `-sw0-`/`-sw1-` method) |
| `t64` | Commodore 64 T64 Tape Image (C64S tape directory -> `.prg`) | `.t64` | Content (`C64 tape`/`C64S tape` banner + directory bounds) |
| `tar` | TAR Archive (Go stdlib `archive/tar`: USTAR, GNU, PAX & pre-POSIX V7) | `.tar` | Content (`ustar` @ 257 or V7 512B header checksum) |
| `tc` | TRS-80 The Compressor (John Lauro Store & TC-RLE archive) | `.arc`, `.tc` | Content (sequential member chain + `0x00`/`0xFF` EOF & RLE check) |
| `tlzrw1` | TLzrw1 LZH Compressed File (`!HZL` v1/v2 single-file & K-Chess Elite `.ARK` v3 multi-member, LH1) | `.hzl`, `.ark` | Content (`!HZL` + variant header validation) |
| `tnef` | Microsoft TNEF (`winmail.dat` attachments, MAPI filenames & compressed RTF) | `.tnef`, `.dat` | Content (`0x223E9F78` + verified attribute CRC-16 chain) |
| `tpac` | TPAC Archive (Tim Gordon Turbo Pascal v1.x) | `.pac` | Content (`\x04TPAC\x03X.Y` + entry chain validation) |
| `tpk` | TPK Archive (`-TK0-` Store & `-TK1-` LH1 LHA-style container) | `.tpk` | Content (header checksum + `-TK0-`/`-TK1-` method tag) |
| `tsc` | TSComp (PKWARE DCL Implode) | `.tsc` | Content (`65 5D 13 8C 08 01`) |
| `ttcomp` | PKWARE DCL Implode Raw Stream (TTComp) | `.$xe`, `.$ll`, `.ttcomp`, `.dcl` | Content (DCL header + EOF sentinel + strict full-stream decode) |
| `turbopacker` | Amiga Turbo Packer (`TPWM` LZSS cruncher) | `.tpwm` | Content (`TPWM` + raw size & bitstream bounds) |
| `uc` | UltraCompressor II (Ultra LZ77/Huffman, Delta, SuperMaster & Masters) | `.uc`, `.uc2` | Content (`UC2\x1a` + length checksum & CDir) |
| `uha` | UHARC Archive (Uwe Herklotz v0.2 & v0.6b Store, RLE, LZW, LZ78, LZP, ALZ `-m1`–`-m3` + EXE/MM/Fax filters, solid) | `.uha` | Content (`UHA\x02`/`UHA\x06` + header & metadata validation) |
| `uue` | Unix UUencode | `.uue`, `.uu` | Content (`begin <mode>` + line-length check) |
| `vic2` | Vic2 / Vice Huffman + RLE Compressed Stream | `.vic`, `.vic2` | Content (`Vic2` + Huffman tree & stream validation) |
| `wad` | Doom / Quake / Half-Life WAD (`IWAD`, `PWAD`, `WAD2`, `WAD3`, duplicate lump disambiguation) | `.wad` | Content (`IWAD`/`PWAD`/`WAD2`/`WAD3` + directory table validation) |
| `warc` | Web Archive (ISO 28500 `WARC/1.0` & `WARC/1.1` record extraction) | `.warc` | Content (`WARC/1.0`/`WARC/1.1` + `Content-Length` framing) |
| `wraptor` | Commodore 64/128 WRAptor (Bill Lucier dynamic-width LZSS, SEQ/PRG/USR & GEOS `.cvt`) | `.wra`, `.wr3` | Content (`\xFFBL\xFF` + NUL-terminated name & file type) |
| `wrp` | Amiga Warp Disk Image (`Warp v1.1\0` None, RLE, LZW, LZW+RLE tracks -> `.adf`, CRC-16/ARC) | `.wrp` | Content (`Warp v1.1\0` + track block chain & CRC-16/ARC) |
| `x` | X1 Archive (Stig Valentini v0.95a Store & XLZ 64 KiB LZ77+Huffman, normal & solid) | `.x` | Content (entry header checksum & structural chain) |
| `xar` | XAR Archive (`.xar` / macOS `.pkg` XML TOC; Store, zlib/gzip, bzip2, LZMA/XZ, SHA/MD5) | `.xar`, `.pkg` | Content (`xar!` + zlib XML TOC validation) |
| `xie` | Mercury Soft MSXiE Archive (v1.40 Store & Okumura `-lh5-`) | `.xie` | Content (`MS` + version/method & member chain validation) |
| `xp3` | KiriKiri / TVP XP3 Archive (v1/v2, raw & zlib index, Store & Zlib segments, Adler-32) | `.xp3` | Content (11-byte XP3 magic + index validation) |
| `xpk` | Amiga XPK (`XPKF` chunked container supporting 50 sub-codecs incl. SQSH, NUKE, MASH, SHRI, LHLB, PPMQ, SASC/SHSC, ELZX, CRM2, IMPL, PWPK) | `.xpk`, `.xpkf` | Content (`XPKF` + 36B XOR header checksum & stream bounds) |
| `xx34` | XX3402 Multi-Block XXencode (`*XX3402-...-1-OF-...` multi-part archive) | `.xx34`, `.xx`, `.xxe` | Content (`*XX3402-` structured block header) |
| `xxe` | XXencode | `.xxe`, `.xxenc`, `.xx` | Content (`begin <mode>` + XX alphabet check) |
| `xz` | XZ Compressed File (pure-Go LZMA2/Delta/x86 BCJ, single-step `.tar.xz`/`.txz`) | `.xz`, `.txz` | Content (`FD 37 7A 58 5A 00` + stream validation) |
| `yac` | YAC Archive (Aleksandras Surna v1.02 BST-Huffman + LZ77 + match-history ring, auto-solid) | `.yac`, `.yc` | Content (`YC` + `A.Shurna` watermark & block CRC-16) |
| `ybs` | YBS Archive (Vadim Yoockin v0.03f solid block-sorting: x86 E8/E9 filter, fwd/rev suffix-array BWT, 48-ctx adaptive Distance Coding, 24-bit range coder, CRC-32) | `.ybs` | Content (`YBS` + header bitstream & file table validation) |
| `yenc` | yEnc Usenet Encoding (`=ybegin ... =yend` with size & IEEE CRC-32 verification) | `.yenc`, `.ync` | Content (`=ybegin ` header + `=yend ` trailer) |
| `yz1` | DeepFreezer / Yamazaki Zipper (v1.00–v1.06 static Huffman + order-1 context-indexed LZ77, solid chunks & SFX) | `.yz1` | Content (`yz01` header + verified directory decompression & payload size sum) |
| `zar` | Zip-Archiv (PKWARE DCL Implode) | `.zar` | Content (EOF `PT&` trailer + dir validation) |
| `zet` | ZET Archive (v0.10 Store & 64 KiB LZ77+Huffman, normal & solid) | `.zet` | Content (`OZ` + chunk CRC-16 chain & `0xDE` EOF) |
| `zip` | ZIP Archive (Go stdlib `archive/zip` + pure-Go Shrink, Implode, BZip2, LZMA; ZIP64, zipapps & ZIP SFX) | `.zip`, `.jar`, `.apk`, `.epub`, `.cbz`, `.xpi`, `.whl` | Content (EOCD + central directory validation) |
| `zoo` | ZOO Archive (Store, LZD, LH5, Type 1 & 2) | `.zoo` | Content (`0xFDC4A7DC` @ offset 20) |
| `zoom` | Amiga Zoom Disk Archive (`ZOOM` & `ZOM5` LH1 tracks, CRC-16/CRC-32 -> `.adf`) | `.zom`, `.zoom` | Content (`ZOOM`/`ZOM5` + header/track CRC validation) |
| `zooz` | Zoo Z Single-Member Archive (Store, LZD & LH5 + CRC-16/ARC) | `.z`, `.zoo` | Content (`\xFE\x07\x01` + method, ASCII name & exact payload size) |
| `zpk` | SpeedSOFT ZPack Lite Archive (v1.0 Okumura `-lh5-`, CRC-16/ARC) | `.zpk` | Content (`\x01ZPK` + member chain & EOF file-count trailer) |
| `zpk2` | ZSoft `zpk2` Archive (PKWARE DCL Implode) | `.zpk`, `.zpk2` | Content (`zpk2` + directory/offset validation) |
| `zsq` | ZSQ Compressed File (`WACK` 12-bit mid-square hashed LZW) | `.zsq`, `.tzt` | Content (`WACK` + header bounds & filename check) |

## Common System Formats & Zero Third-Party Dependencies

`goExtract`'s primary focus is native extraction of legacy archive formats with **zero third-party dependencies** (only the Go standard library plus our own [idarc](https://github.com/sourcekris/idarc) fallback identifier). Common formats backed directly by the **Go standard library** (`archive/zip`, `archive/tar`, `compress/gzip`, `compress/bzip2`) — along with pure-Go in-repo codecs and Unix containers (`compress`/`.Z`, `xz` and `lzip` via our native `pkg/codec/lzma` LZMA1/LZMA2/XZ decoder, `ar`, `cpio`, `xar`, `nar`, `siva`, `warc`) — **are** supported natively, including single-step compound extraction for **`.tar.gz`/`.tgz`**, **`.tar.bz2`/`.tbz2`**, **`.tar.xz`/`.txz`**, **`.tar.lz`/`.tlz`**, and **`.tar.Z`/`.taz`**.

Common system-package, installer, and disk-image formats outside this set (`7z`, `rar`, `zstd`, `lz4`, `cab`, `arj`, `lzop`, `rpm`, `iso`, `udf`, `dmg`, `vhd`/`vhdx`, `vmdk`, `qcow2`, `vdi`, `squashfs`, `cramfs`, `romfs`, `ext2/3/4`, `fat`, `ntfs`, `hfs+`, `apfs`, `wim`, `msi`, `nsis`, `inno`, `installshield`, etc.) remain out of scope for native extraction; `goextract` identifies them by content via upstream [idarc](https://github.com/sourcekris/idarc) (including deep-offset, EOF, and SFX signatures) and reports `unsupported common system package format`.

## Self-Extracting Archive (SFX) & Multi-Layer Detection

`goextract` automatically detects and extracts embedded archive payloads from executable SFX stubs and identifies multi-layer wrapper chains without relying on file extensions:

- **Exact executable overlays**: Win32/Win64 `PE`, Win16 `NE`, and MS-DOS `MZ` executables.
- **Bounded stub scanning**: Win32 PE stubs with post-section config headers (e.g., `DECLHA3`, Squeez SQX), MS-DOS `.COM` (`0xEB`/`0xE9`, PMarc `-pms-`), Amiga Hunk (`.run`), Atari ST GEMDOS (`.tos`), Sharp X68000 Human68k (`.x`), and `ELF` executables across LHA/LArc/PMarc (`lhark`, `lzs`, `pma`), `ace`, `alz`, `arcfs`, `asd`, `bsa`, `caz`, `cwf`, `egg`, `esp`, `imp`, `lim`, `lza`, `pakleo`, `sqx`, `sqz`, `uc`, `uha`, `yz1`, and `zip`, plus system-package SFX identification (`7z`, `rar`, `cab`).
- **Multi-layer wrapper detection**: `goextract identify` peeks inside single-file compressors and wrappers (`gzip`, `bzip2`, `bzip`, `compress`, `xz`, `lzip`, `macbinary`, `applesingle`, `binhex`, `binscii`, `btoa`, `yenc`, `xx34`, `uue`, `xxe`, `freeze`, `pack`, `squeeze`, `crunch`, `crlzh`, `mscompress`, `mszp`, `diet`, `lzz`, `squash`, `ttcomp`, `lzs221`, `npack`, `cork`, `compact`, `powerpacker`, `rnc`, `packice`, `imploder`, `crm`, `atomik`, `stc`, `lob`, `packfire`, `xpk`, `lgcompress`, `zsq`, `turbopacker`, `mmcmp`, `pmc`, `vic2`, `jampacker`, `jfx1`, `tlzrw1`, `zooz`, `diskdoubler`, `spacemaker`, `exepack`, `lzexe`) up to 3 layers deep (bounded to 256 KiB, zero-copy for MacBinary/AppleSingle) to report chains such as `GZIP Compressed File -> TAR Archive` or `MacBinary -> StuffIt Archive` (and `inner` in `--json`).

## Security

- **Destination Confinement (`os.Root`)**: Disk extraction runs through Go's `*os.Root` (`os.OpenRoot`) inside `SafeSink`, rejecting `..` traversal, absolute/drive-prefixed paths, Windows reserved/trailing-dot/space names, Unicode BiDi override/isolate spoof runes, POSIX symlinks, and Windows NTFS junctions without TOCTOU races, while sanitizing C1 control characters before disk writes.
- **Bounded Resource Usage**: Per-entry and aggregate extraction size/file limits, 16 MiB pre-allocation caps (`archiveutil.CheckOutputSize`), and bounded decompression readers guard against decompression and pre-allocation bombs.
- **Terminal Safety**: Untrusted archive member names are stripped of ASCII C0, Unicode C1 control characters (including 8-bit CSI), and Unicode BiDi override runes before printing.

## Testing & Corpus Gauntlet

Run the unit test suite across all packages:

```bash
go test ./...
```

For end-to-end black-box testing (filename-blind identification, SHA-256 extraction verification across all 222 native formats, 81 subdirectory-verified formats, 17 real-tool SFX formats, Sembiance wild-corpus mirroring & evaluation, plus Zip-Slip, noise, corruption, and bomb controls), see [tools/gauntlet/README.md](tools/gauntlet/README.md).

## Adding a New Format

1. Create `formats/<id>/<id>.go` implementing `format.Format` and registering via `func init() { format.Register(&Format{}) }`.
2. Add a single blank import line `_ "github.com/sourcekris/goExtract/formats/<id>"` in `formats/all/all.go`.
3. Add a test fixture and wire it into `internal/testutil` conformance tests.
