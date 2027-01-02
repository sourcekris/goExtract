# SQX / Squeez v1.1 & v2.0 (`.sqx`) Format Specification

> **Status:** Complete specification for Sven Ritter's SQX v1.x and v2.0 archive container, header/member CRCs, LZ77+Canonical Huffman coder (methods `1..4`), IA32 E8 filter, and SQX-tuned PPMd8 coder (method `6`), including solid archives and 64-bit member sizes. Encrypted headers/files, multi-volume archives, direct/multimedia LZ blocks (`blockType == 1`), and delta/extended filters other than IA32 are documented as unsupported by the reference implementation.  
> **Reference implementation:** [sqx.go](sqx.go), [lz.go](lz.go), [ppmd8.go](ppmd8.go)

---

## 1. Archive Layout

All multi-byte integer fields in SQX headers are **little-endian**. An SQX archive consists of a 25-byte main archive header followed by a sequence of self-describing typed records terminated by an end-of-archive marker (`'A'`, `'S'`, or `'X'`).

```text
+--------------------------------------------------+  offset 0
| Main Archive Header (25 bytes, type 'R')         |
|   CRC16(2), 'R'(1), arcFlags(2), hdrSize=25(2),  |
|   "-sqx-"(5), version(1), reserved/meta(12)      |
+--------------------------------------------------+  offset 25
| Record 1:                                        |
|   7-byte Common Stub (CRC16, type, flags, size)  |
|   Header Body (hdrSize - 7 bytes)                |
|   [Optional Chained Extension Headers]           |  while flags & 0x8000
|   [File Payload (packed bytes, if type == 'D')]  |
| ...                                              |
| Record N                                         |
+--------------------------------------------------+
| End-of-Archive Record (type 'A', 'S', or 'X')    |
+--------------------------------------------------+
```

---

## 2. Headers, Flags & Checksums

### 2.1 Checksum Algorithm
Both header CRC-16s and member CRC-32s use **uninverted IEEE CRC-32** (reflected polynomial `0xEDB88320`, initial value `0xFFFFFFFF`, **no** final XOR, i.e., `^CRC32_IEEE(data)`):
- **Header CRC-16:** Low 16 bits of uninverted IEEE CRC-32 computed over all header bytes starting at offset `2` (excluding the 2-byte CRC field itself).
- **Member CRC-32:** Full 32-bit uninverted IEEE CRC-32 computed over the uncompressed file payload. *(Standard inverted IEEE CRC-32 is obtained as `^fileCRC`.)*

### 2.2 Main Archive Header (25 bytes)

| Offset | Size | Type | Field | Description |
|---:|---:|---|---|---|
| `0` | 2 | `u16 LE` | `headerCRC` | Header CRC-16 over bytes `[2..25)` |
| `2` | 1 | ASCII | `type` | Must be `'R'` (`0x52`) |
| `3` | 2 | `u16 LE` | `arcFlags` | `0x0002` encrypted headers, `0x0004` solid archive, `0x0008` multi-volume |
| `5` | 2 | `u16 LE` | `hdrSize` | Must be `25` (`0x0019`) |
| `7` | 5 | ASCII | `magic` | `"-sqx-"` (`2D 73 71 78 2D`) |
| `12` | 1 | `u8` | `version` | Archive format version (`10`/`11` = SQX 1.0/1.1, `20` = SQX 2.0) |
| `13` | 12 | `u8[12]` | *(meta)* | Covered by `headerCRC`; unused by reference extractor |

### 2.3 Common Record Stub (7 bytes) & Extension Chaining

| Offset | Size | Type | Field | Description |
|---:|---:|---|---|---|
| `0` | 2 | `u16 LE` | `recCRC` | Header CRC-16 over `stub[2:7] \|\| body` |
| `2` | 1 | ASCII | `type` | `'D'` file/dir record; `'A'`/`'S'`/`'X'` end marker; other types skipped |
| `3` | 2 | `u16 LE` | `flags` | Record flags (see §2.4) |
| `5` | 2 | `u16 LE` | `hdrSize` | Total header size in bytes including the 7-byte stub (`>= 7`) |

Whenever `flags & 0x8000` (`sqxFileFlagExtension`) is set, an extension header follows immediately at `off + hdrSize`. Each extension header begins with the same 7-byte stub; advance by its `hdrSize` (`stub[5:7]`) and continue looping while its own `flags & 0x8000` remains set.

### 2.4 File Record Body (`type == 'D'`, starts at record offset `+7`)

Minimum body size is `26` bytes (`hdrSize >= 33`).

| Body Offset | Size | Type | Field | Description |
|---:|---:|---|---|---|
| `0` | 1 | `u8` | `filter` | Preprocessor flag (`0` = none; non-zero = 16-bit extended flags in LZ stream) |
| `1` | 3 | `u8[3]` | *(reserved)* | Covered by `recCRC`; unused by reference extractor |
| `4` | 1 | `u8` | `exVer` | Required extractor version (`< 20` = SQX 1.x, `>= 20` = SQX 2.0) |
| `5` | 1 | `u8` | `method` | `0` Store, `1..4` SQX LZ77+Huffman, `6` SQX PPMd8 |
| `6` | 4 | `u32 LE` | `fileCRC` | Uninverted IEEE CRC-32 of uncompressed payload |
| `10` | 4 | `u32 LE` | `attr` | File attributes (`attr & 0x10 != 0` indicates directory) |
| `14` | 4 | `u32 LE` | `ts` | DOS timestamp (`ts >> 16` = date, `ts & 0xFFFF` = time) |
| `18` | 4 | `u32 LE` | `packedLo` | Low 32 bits of compressed payload size |
| `22` | 4 | `u32 LE` | `unpackedLo` | Low 32 bits of uncompressed file size |
| `26` *(opt)* | 4 | `u32 LE` | `packedHi` | Present only if `flags & 0x0080` (`sqxFileFlagLarge`) |
| `30` *(opt)* | 4 | `u32 LE` | `unpackedHi` | Present only if `flags & 0x0080` (`sqxFileFlagLarge`) |
| `cur` | 2 | `u16 LE` | `nameLen` | Filename byte length (`cur = 34` if Large, else `26`) |
| `cur + 2` | `nameLen` | ASCII | `name` | Filename (truncated at NUL if present; printable `0x20..0x7E`; `\` → `/`) |

**File Record `flags` Bitmask:**

| Bit Mask | Constant | Meaning |
|---:|---|---|
| `0x0002` | `sqxFileFlagEncrypted` | Member is encrypted *(unsupported)* |
| `0x0004` | `sqxFileFlagSolid` | Solid continuation: retain LZ window/rep-distances or PPMd model from previous member |
| `0x0008` | `sqxFileFlagPrevVol` | Split from previous volume *(unsupported)* |
| `0x0010` | `sqxFileFlagNextVol` | Continues into next volume *(unsupported)* |
| `0x0080` | `sqxFileFlagLarge` | 64-bit `packedHi`/`unpackedHi` fields present |
| `0x0F00` | *(dict bits)* | LZ dictionary size: `dictSize = 1 << (((flags >> 8) & 0x0F) + 15)` (`32 KiB..8 MiB`) |
| `0x8000` | `sqxFileFlagExtension` | Extension header chain follows this header |

---

## 3. Method 0: Store

Raw uncompressed bytes (`packed == unpacked`) verified directly against `fileCRC`. Zero-length members with `packed == 0 && unpacked == 0` emit empty data regardless of method.

---

## 4. Methods 1..4: SQX LZ77 + Canonical Huffman

### 4.1 32-Bit Word-Packed MSB-First Bitstream (`sqxBits`)
Compressed bytes are grouped into **little-endian 32-bit words**, and bits are extracted **MSB-first** from each 32-bit word (`word = bitOff >> 5`, `shift = bitOff & 31`):

```text
acc = (LE32(words[word]) << shift) | (shift ? LE32(words[word+1]) >> (32 - shift) : 0)
val = acc >> ((32 - count) & 31)
```

### 4.2 Extended Compressor Flags & IA32 Filter
When the file header `filter != 0`, the stream begins with 16 bits read as `lo = get(8)`, `hi = get(8)`, forming `extComp = lo | (hi << 8)`:
- `0x0002` (`sqxExtFlagIA32`): Enables the x86 `0xE8` CALL post-filter (`reImage`).
- `0x0004` (`sqxExtFlagDelta`) and any other bits: Rejected as unsupported.

**IA32 `reImage` Post-Filter:** Executed on each dictionary flush (every time `pos` wraps at `dictSize`, plus once at end of file) using cumulative `imageLastCount` (init `0`) and `imageSize = int32(origSize)`. If the flushed chunk length `buflen >= 0x100`, scan `i = 0 .. buflen - 8`: on `buf[i] == 0xE8`, read signed `absA = int32(LE32(buf[i+1:i+5]))`; skip `0x80000000` and `0x7FFFFFFF`; compute `pos = i + imageLastCount`:
- If `0 < absA < imageSize`: write `uint32(absA - pos)`.
- Else if `0 < -absA < pos`: write `uint32(imageSize + absA)`.
- Advance `i += 4` (for a total step of `5`). After scanning, `imageLastCount += buflen`.

### 4.3 Solid State & Distance Tables
- When `flags & 0x0004 == 0` (non-solid), reset `pos = 0`, `lastLen = 0`, `lastDist = 0`, `repIdx = 0`, `rep[0..3] = 0`.
- `isV2 = (exVer >= 20)` selects the Huffman table sizes:
  - Main tables `tableA`, `tableB`: `0x136` (`310`) symbols for v1.x, `0x137` (`311`) for v2.0 (`maxLen = 15`).
  - Repeat-length table `tableLen`: `0x19` (`25`) symbols (`maxLen = 15`).
  - Distance table `tableDist`: `0x38` (`56`) symbols for v1.x, `0x36` (`54`) for v2.0 (`maxLen = 15`).
  - Pre-code table `pre`: `0x13` (`19`) symbols (`maxLen = 7`); v2.0 alignment table `align`: `16` symbols (`maxLen = 7`).
- Distance base/extra arrays (`distBase`, `distExtra`) depend on `dictSize`:
  - `<= 1 MiB`: `sqxD48` (48 slots, up to `1,048,576`, max 16 extra bits)
  - `2 MiB`: `sqxD50` (50 slots, up to `2,097,152`, max 17 extra bits)
  - `4 MiB`: `sqxD52` (52 slots, up to `4,194,304`, max 18 extra bits)
  - `8 MiB`: `sqxD54` (54 slots, up to `8,388,608`, max 19 extra bits)

### 4.4 Block Header & Canonical Huffman Trees
Each block begins with:
1. `blockType` (`1` bit): `0` = LZ+Huffman; `1` = direct/multimedia coder *(unsupported)*.
2. `count` (`15` bits): Number of main symbols in this block.
3. **SQX 2.0 alignment table (`isV2` only):** `1` bit `useAlign`. If `1`, read 4-bit width `bw` (`1..7`), then `16` lengths of `bw` bits each for `align`.
4. `mode` (`1` bit):
   - **`mode == 1` (dual-table):** Read 9-bit `threshold`; read `19 × 4`-bit `pre` lengths; decode `tableA` and `tableB` with pre-code RLE; decode `tableLen` and `tableDist` with delta coding. Initialize `prev = threshold`; decode each symbol from `tableA` if `prev <= threshold`, else `tableB`, updating `prev = sym`.
   - **`mode == 0` (single-table `tableA`):** Read 1-bit `useDelta`:
     - `0`: Read `19 × 4`-bit `pre` lengths, then `tableA`, `tableLen`, `tableDist` via pre-code RLE.
     - `1`: Read `tableA`, `tableLen`, `tableDist` via delta coding.

**Code-Length Codings:**
- **Pre-code RLE (`sqxReadLengthsPre`):** `0..15` = literal length; `16` + 2 bits = repeat previous length `3..6` times; `17` + 3 bits = `3..10` zeros; `18` + 7 bits = `11..138` zeros.
- **Delta coding (`sqxReadLengthsDelta`):** Initial 4-bit length `cur`; for each subsequent symbol: `0` → `cur`, `10` → `cur + 1`, `111` + 4 bits → new `cur`, `1100` → `cur - 1`, `1101` → `cur + 2`.
- **Canonical construction:** Standard MSB-aligned canonical Huffman table (`maxLen = 7` or `15`), requiring exact Kraft sum `1 << maxLen`.

### 4.5 Main Symbol Semantics (v1.x vs v2.0)

Every `copyMatch(length, dist)` records `rep[repIdx++ & 3] = dist` before copying bytes from `(pos - dist) & (dictSize - 1)`.

| SQX 1.x (`exVer < 20`) | SQX 2.0 (`exVer >= 20`) | Operation |
|---|---|---|
| `0x00..0xFF` | `0x00..0xFF` | Emit literal byte `sym` |
| `0x100` | `0x100` | Repeat last `(lastLen, lastDist)` match |
| *(n/a)* | `0x101` | **Shortrep:** Emit 1 byte from `rep[(repIdx - 1) & 3]` *(does not update `rep`)* |
| `0x101..0x104` | `0x102..0x105` | **Rep match `r = 1..4`:** `lastDist = rep[(repIdx - r) & 3]`. Decode `lenSym` from `tableLen`: `0x18` → `get(14) + 257`, else `sqxLenBase[lenSym] + extra + 2` (`+1` if `lastDist > 0x3FFF` [v1] / `0x7FFF` [v2], `+1` if `lastDist > 0x3FFFF`). |
| `0x105..0x10C` | `0x106..0x10D` | **Length-2 match** (`i = 0..7`): `dist = sqxL2Base[i] + get(sqxL2Extra[i]) + 1` (`1..256`) |
| `0x10D..0x11B` | `0x10E..0x11D` | **Length-3 match** (`i = 0..14` v1 / `0..15` v2): `dist = sqxL3Base[i] + get(sqxL3Extra[i]) + 1` (`1..16384` v1 / `1..32768` v2) |
| `0x11C..0x133`, `0x135` | `0x11E..0x135` | **General match:** `l = sqxLenBase[sym - lenStart] + extra + 4`. Decode `distSym` from `tableDist`; if `useAlign && eb >= 4`, extra bits are `(get(eb - 4) << 4) \| align.decode()`, else `get(eb)`. `dist = distBase[distSym] + extra + 1`. If `dist > 0x3FFFF`, `l++`. |
| `0x134` | `0x136` | **Long match:** `l = get(14) + 257`, distance decoded via `tableDist` as above *(no `+1` distance bonus)*. |

---

## 5. Method 6: SQX PPMd8

Method `6` uses a **PPMd variant H/I** coder (`ppmd8UnitSize = 12`, `ppmd8MaxFreq = 124`, `ppmdIntBits = 7`, `ppmdPeriodBits = 7`, `ppmdBinScale = 16384`, `RESTORE_METHOD_RESTART` exclusively) with SQX-specific framing and startup tables. Preprocessor filters (`filter != 0`) are not supported for method `6`.

### 5.1 32-Bit Byte-Swapped Stream Input (`sqxPPMReader`)
Bytes are fetched from `src` in **reversed 4-byte little-endian word order**:

```text
readByte(pos) = src[(pos &^ 3) + (3 - (pos & 3))]   // 0 if out of bounds; error if pos - len(src) >= 8
```

### 5.2 Subbotin Carryless Range Coder
- **Init:** `low = 0`, `rng = 0xFFFFFFFF`, `code` = 4 initial bytes shifted big-endian from `sqxPPMReader`.
- **Renormalization:** While `(low ^ (low + rng)) < (1 << 24)` or (`rng < 0x10000`, clamping `rng = (-low) & 0xFFFF`), shift `code = (code << 8) | readByte()`, `rng <<= 8`, `low <<= 8`. *(Note `ppmdSQXBot = 0x10000`, matching SQX rather than standard `0x8000`.)*

### 5.3 Range-Coded Stream Header
Decoded immediately through the range coder using uniform binary steps (`getThreshold(2)`):
1. `continueModel` (`1` bit): If `1`, reuse the active solid PPMd8 model from the previous member (must already be initialized via `sqxFileFlagSolid`) and skip fields 2–3.
2. `maxOrder` (`8` bits, MSB-first, when `continueModel == 0`): Valid range `2..16`.
3. `memMB` (`10` bits, MSB-first, when `continueModel == 0`): Valid range `1..64` (allocates `memMB << 20` bytes of sub-allocator memory).

### 5.4 SQX Startup Tables & Model Details
- **Binary context table `binSumm[25][64]`:** Initialized with `16384 - ppmdInitBinEsc[k] / ppmdSQXBinDiv[m]` (`ppmdSQXBinDiv = {2, 3, 4, 5, 6, 7, 9, 12, 16, 21, 27, 34, 42, 51, 61, 72, 84, 97, 111, 126, 142, 159, 177, 196, 216}`).
- **SEE table `see[24][32]`:** Initialized with `shift = 3`, `summ = (2 * ppmdSQXSeeBase[m] + 5) << 3`, `count = 7` (`ppmdSQXSeeBase = {1, 2, 3, 5, 8, 12, 17, 23, 30, 38, 47, 57, 68, 80, 93, 107, 122, 138, 155, 173, 192, 212, 233, 255}`).
- Decodes exactly `origSize` bytes sequentially via `decodeSymbol`.

---

## 6. Unsupported Variants & Limits

- **Unsupported:** Encrypted archive headers (`arcFlags & 0x0002`), encrypted files (`flags & 0x0002`), multi-volume archives (`arcFlags & 0x0008` or `flags & 0x0018`), direct/multimedia LZ blocks (`blockType == 1`), delta or non-IA32 LZ filters (`extComp &^ 0x0002 != 0`), PPMd filters (`filter != 0`), and compression methods outside `{0, 1, 2, 3, 4, 6}`.
- **Reference implementation limits:** `sqxMaxMembers = 200,000`, `sqxMaxDecoded = 256 MiB`, `sqxMaxDict = 8 MiB`.
