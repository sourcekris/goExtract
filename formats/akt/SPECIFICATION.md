# AKT v9 (`.akt`) Format Specification

> **Status:** Complete specification reverse-engineered statically from TRT/Agyhalal's `AKT.EXE` v0.70 beta 5 (header version `9`), covering `raw` (method 0), `data` (method 1: SIXPACK LZSS + adaptive Huffman + multimedia delta-N / 216x100 transpose), and `text` (method 2: SIXPACK + static English gram dictionary).  
> **Reference implementation:** [akt.go](akt.go)

---

## 1. Archive Header (9 bytes)

All multi-byte integers are **little-endian**.

| Offset | Size | Type | Description |
|-------:|-----:|------|-------------|
| `0` | 3 | `char[3]` | Magic `"AKT"` |
| `3` | 1 | `uint8` | Format version (`9` for AKT v0.70 beta 5) |
| `4` | 5 | `uint8[5]` | Archive flags / reserved bytes |

Immediately following byte 9 is a sequential stream of member records until EOF.

---

## 2. Member Record Layout

```text
+------------------------------------------+
| pathLen   (uint8)                        |
| dirPath   (pathLen bytes, optional)      |
| Fixed Member Header (33 bytes)           |
| [Optional MM Delta Step Table (mmLen B)] |
| Compressed / Stored Payload (compSize B) |
+------------------------------------------+
```

### Fixed Member Header (33 bytes)
| Offset | Size | Type | Description |
|-------:|-----:|------|-------------|
| `0` | 12 | `char[12]` | DOS 8.3 filename (NUL/space-padded) |
| `12` | 4 | `uint32 LE` | `compSize`: compressed payload length (excludes `mmLen`) |
| `16` | 4 | `uint32 LE` | `origSize`: uncompressed file length |
| `20` | 4 | `uint32 LE` | `crc32`: standard IEEE 802.3 CRC-32 of the uncompressed file |
| `24` | 2 | `uint16 LE` | `dosTime`: MS-DOS packed modification time |
| `26` | 2 | `uint16 LE` | `dosDate`: MS-DOS packed modification date |
| `28` | 1 | `uint8` | `dosAttr`: MS-DOS file attributes |
| `29` | 1 | `uint8` | `method`: `0` = raw (Store), `1` = data (SIXPACK + MM), `2` = text (SIXPACK + English dict) |
| `30` | 1 | `uint8` | `extraByte`: trailing byte appended if SIXPACK output is 1 byte short of `origSize` (encoder off-by-one quirk!) |
| `31` | 2 | `uint16 LE` | `mmLen`: length in bytes of the multimedia delta step table (only present when `method == 1`, `origSize != 0`, `origSize != 513216`, and `mmLen > 0`) |

---

## 3. Compression Methods

### Method 0 (`raw`): Store
Raw uncompressed bytes (`compSize == origSize`).

### Method 1 (`data`): SIXPACK LZSS + Adaptive Huffman + Optional Pre-Filters
1. **SIXPACK Stream (Philip Gage's `SIXPACK.C` variant, `AKT.EXE` seg `0x47c`):**
   - **Bitstream:** 16-bit little-endian words read **MSB-first** (`bit = word > 0x7FFF`, `word <<= 1`). Match extra offset bits are assembled **LSB-first** (`val |= bit << i`).
   - **Alphabet:** `MAXCHAR = 7229` (`0..255` literals, `256` = EOF, `257..7228` = `6` distance slots × `1162` length codes).
   - **Adaptive Huffman tree:** `TWICEMAX = 14457` nodes (`1..14457`), root at node `1`, leaves at `MAXCHAR + sym`. Initial leaf weights `1`; rescaled (`(freq + 1) >> 1` bottom-up) whenever root frequency reaches `MAXFREQ = 3500`. Tree walk takes `right[node]` on bit `1`, `left[node]` on bit `0`.
   - **Sliding window:** Ring buffer of `23003` bytes (`0x59db`), zero-initialized.
   - **Match decoding (`sym >= 257`):**
     - `t = sym - 257`
     - `slot = t / 1162` (`0..5`)
     - `length = (t % 1162) + 3`
     - `bitLen = [4, 6, 8, 10, 12, 14][slot]`
     - `baseDist = [0, 16, 80, 336, 1360, 5456][slot]`
     - `extra = readBitsLSB(bitLen)`
     - `dist = extra + length + baseDist`
     - Copy `length` bytes from `(rpos - dist) mod 23003`.
2. **Trailing `extraByte` Quirk:**
   If the SIXPACK output (or post-text-expansion output for method 2) is `origSize - 1` bytes long, append `hdr.extraByte`!
3. **Post-Filters (Method 1 only):**
   - **216×100 Column Transpose (`origSize == 513216`):** AKT hard-codes a special-case image/table transpose for 513,216-byte files, splitting into `216 * 100 = 21600`-byte blocks stored column-major (`col = 0..215, row = 0..99`) and restored row-major (`dst[row*216 + col] = src[k++]`).
   - **Per-4 KiB Delta-N Filter (`mmLen > 0`):** Each byte `steps[blk]` in the `mmLen`-byte header table gives the channel stride `step` (`0` = none, `1..N` = `N`-channel running byte sum) for block `out[blk*4096 : (blk+1)*4096]`: for `i = step..len-1`, `blk[i] += blk[i - step]` (mod 256).

### Method 2 (`text`): SIXPACK + Static English Gram Dictionary
Decode the SIXPACK stream first, then expand single-byte escape tokens into ASCII substrings verbatim from `AKT.EXE` DSEG:
- `0x0E..0x19` (`12` codes) and `0x1B..0x1E` (`4` codes): 16 common 4-character grams (`"that"`, `"said"`, `"with"`, `"have"`, `"this"`, `"from"`, `"whic"`, `"were"`, `"been"`, `"what"`, `"more"`, `"ight"`, `"your"`, `"ever"`, `"ould"`, `"tion"`). Note `0x1A` (DOS EOF) is skipped!
- `0x80..0xDA` (`91` codes): 91 common 2-character digrams (`"th"`, `"he"`, ..., `"\r\n"`, `"--"`, `"__"`, `"Th"`, `"19"`, `", "`, `". "`, `": "`, `"; "`, `"qu"`).
- `0xDB..0xFB` (`33` codes): 33 common 3-character trigrams (`"all"`, `"and"`, ..., `"any"`, `"are"`).
- All other bytes pass through literally. If the expanded length is `origSize - 1`, append `hdr.extraByte`.

Finally, verify standard IEEE CRC-32 against `hdr.crc32`.
