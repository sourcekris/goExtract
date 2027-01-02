# UltraCompressor II (`.uc` / `.uc2`) Format Specification

> **Status:** Complete specification for AIP-NL's UltraCompressor II (UC2) archive container, compressed central directory, CP850/Win95 filenames, SuperMaster and per-archive Master dictionaries, and the Ultra LZ77 + dynamic canonical Huffman + cyclic delta codec.  
> **Reference implementation:** [uc.go](uc.go), [ultra.go](ultra.go), [super.bin](super.bin)

---

## 1. Archive Layout

All multi-byte integers in headers and central directory records are **little-endian**. Compressed Ultra bitstreams read **16-bit little-endian words** and shift bits out **MSB-first** (bit 15 down to bit 0).

```text
+--------------------------------------------------+  offset 0x00
| FHEAD (13 bytes): "UC2\x1A", compLen, compLen2   |
| XHEAD (16 bytes): vol, cdirOffset, cdirFletch,   |
|                   verMadeBy, verNeeded           |
+--------------------------------------------------+  offset 0x1D
| Compressed File Payloads & Master Dictionaries   |  (referenced by offset in central directory)
| ...                                              |
+--------------------------------------------------+  offset cdirOffset
| Central Directory COMPRESS Header (10 bytes)     |  cdirMethod, cdirMaster (must be 1)
| Compressed Central Directory Stream              |  Ultra-compressed record stream (types 1..4)
+--------------------------------------------------+
```

---

## 2. Archive Header (`29` bytes = `FHEAD` + `XHEAD`)

| Offset | Size | Type | Field | Description |
|-------:|-----:|------|-------|-------------|
| `0x00` | 4 | `uint32 LE` | `magic` | `0x1A324355` (`"UC2\x1A"`) |
| `0x04` | 4 | `uint32 LE` | `compLen` | Component length excluding the 13-byte `FHEAD` (`totalLen = compLen + 13`) |
| `0x08` | 4 | `uint32 LE` | `compLen2` | Integrity mirror: must satisfy `compLen == compLen2 - 0x01B2C3D4` |
| `0x0C` | 1 | `uint8` | *(FHEAD byte)* | Trailing byte of 13-byte `FHEAD` |
| `0x0D` | 4 | `uint32 LE` | `vol` | Volume number (must be `1`; multi-volume unsupported) |
| `0x11` | 4 | `uint32 LE` | `cdirOffset` | Byte offset to the central directory's 10-byte `COMPRESS` header (`< compLen + 13`) |
| `0x15` | 2 | `uint16 LE` | `cdirFletch` | UC2 16-bit XOR checksum (§7) of the decompressed central directory |
| `0x17` | 1 | `uint8` | *(XHEAD byte)* | Reserved/unparsed byte |
| `0x18` | 2 | `uint16 LE` | `verMadeBy` | Creator version (`ver/100`.`ver%100`, e.g. `200` → `v2.00`) |
| `0x1A` | 2 | `uint16 LE` | `verNeeded` | Minimum version needed (`<= 203`; `203` = unsupported PCP mode) |
| `0x1C` | 1 | `uint8` | *(XHEAD byte)* | Final byte of 16-byte `XHEAD` |

### Central Directory `COMPRESS` Header (`10` bytes at `cdirOffset`)
- `0..3`: 4-byte field (skipped; decompressed until Ultra EOB up to 100,000,000 bytes).
- `4..5` (`uint16 LE`): `cdirMethod` — Ultra compression method for the central directory.
- `6..9` (`uint32 LE`): `cdirMaster` — master dictionary ID (must be `1` = `noMasterID`).

Decompressing from `cdirOffset + 10` yields the central directory byte stream, whose UC2 16-bit XOR checksum must equal `cdirFletch`.

---

## 3. Central Directory Records

The decompressed central directory is a sequence of records each prefixed by a 1-byte `recType`:

### 3.1 Type `1` (`recDirEntry`) and Type `2` (`recFileEntry`)
Common 22-byte prefix immediately after `recType`:

| Offset | Size | Type | Field | Description |
|-------:|-----:|------|-------|-------------|
| `0` | 4 | `uint32 LE` | `parentID` | Parent directory ID (`0` = archive root) |
| `4` | 1 | `uint8` | *(flags)* | Unparsed byte |
| `5` | 4 | `uint32 LE` | `dosTime` | Packed 32-bit MS-DOS date/time (date in upper 16 bits, time in lower 16 bits) |
| `9` | 11 | CP850 | `dosName` | 8-byte stem + 3-byte extension; NUL truncates either field to trailing spaces; right-trimmed and lowercased via CP850 unless overridden by Win95 long-name tag |
| `20` | 1 | `uint8` | *(attr)* | Unparsed byte |
| `21` | 1 | `uint8` | `hasTag` | Non-zero if an extended metadata tag chain follows |

- **Type `1` (Directory, +4 bytes = 26 bytes after `recType`):**
  - `22..25` (`uint32 LE`): `dirID` — unique directory identifier.
- **Type `2` (File, +24 bytes = 46 bytes after `recType`):**
  - `22..25` (`uint32 LE`): `size` — uncompressed file size in bytes.
  - `26..27` (`uint16 LE`): `fletch` — UC2 16-bit XOR checksum (§7).
  - `28..31` (`uint32 LE`): `csize` — compressed size in bytes.
  - `32..33` (`uint16 LE`): `method` — compression method ID (§4).
  - `34..37` (`uint32 LE`): `masterID` — `0` = SuperMaster, `1` = no master, `>= 2` = Master entry ID.
  - `38..41` (`uint32 LE`): `vol` — volume number (must be `1`).
  - `42..45` (`uint32 LE`): `offset` — archive byte offset where the member's compressed bitstream begins.

#### Extended Metadata Tag Chain (while `hasTag != 0`)
| Offset | Size | Type | Field | Description |
|-------:|-----:|------|-------|-------------|
| `0` | 16 | ASCII | `tagName` | NUL-padded tag identifier (`"AIP:Win95 LongN"` carries NUL-terminated CP850 long filename preserving original case) |
| `16` | 4 | `uint32 LE` | `tagSize` | Payload byte length |
| `20` | 1 | `uint8` | `hasTag` | Non-zero if another tag follows |
| `21` | `tagSize` | bytes | `payload` | Tag data |

### 3.2 Type `3` (`recMasterEntry`, 38 bytes after `recType`)
| Offset | Size | Type | Field | Description |
|-------:|-----:|------|-------|-------------|
| `0` | 4 | `uint32 LE` | `id` | Master dictionary ID (`>= 2`) |
| `4` | 12 | bytes | *(metadata)* | Unparsed master fields |
| `16` | 2 | `uint16 LE` | `size` | Uncompressed dictionary size in bytes (`<= 65535`) |
| `18` | 6 | bytes | *(metadata)* | Unparsed master fields |
| `24` | 2 | `uint16 LE` | `method` | Ultra compression method of this master |
| `26` | 4 | `uint32 LE` | `masterPref` | Parent master ID (`0xDEDEDEDE` maps to `0` = `superMasterID`) |
| `30` | 4 | `uint32 LE` | `vol` | Volume number (must be `1`) |
| `34` | 4 | `uint32 LE` | `offset` | Archive byte offset of compressed master bitstream |

### 3.3 Type `4` (`recEndOfCdir`)
Marks the end of the central directory.

### 3.4 Path Resolution & Version Disambiguation
Directory chains resolve recursively via `parentID` (capped at depth 64). UC2 stores older versions of duplicate filenames earlier in the central directory: walking entries in reverse, the newest version retains its plain path and older versions receive suffixes `;1`, `;2`, etc.

---

## 4. Compression Methods, Master Dictionaries & Delta Filter

| `method` | Delta Stride | Notes |
|---------:|-------------:|-------|
| `1..9` | `0` (none) | Standard Ultra LZ77 + dynamic canonical Huffman |
| `21..29` | `1` | Ultra + 1-byte delta filter |
| `30..37` | `method - 29` (`1..8`) | Ultra + cyclic delta filter (`38..39` rejected as `delta > 8`) |
| `40..47` | `method - 39` (`1..8`) | Ultra + cyclic delta filter (`48..49` rejected as `delta > 8`) |
| `80` | — | Turbo compression (unsupported) |

### 64 KiB Ring Buffer & Master Dictionary Preloading
Each stream operates in a 64 KiB (`65,536`-byte) zero-initialized ring buffer `data[0..65535]` with 16-bit wraparound pointers `head = tail = uint16(initLen)`:
- **`masterID == 0` (`superMasterID`):** Preloads the built-in `49,152`-byte (48 KiB) **SuperMaster** dictionary, decompressed from `super.bin` via Ultra method `4` (`noMasterID`, verified against length `49,152` and UC2 checksum `0x1E55`).
- **`masterID == 1` (`noMasterID`):** `initLen = 512` (512 zero bytes).
- **`masterID >= 2`:** Recursively decompresses the referenced Master entry (rejecting circular dependencies) and copies up to `65,535` bytes into `data[0..initLen-1]`.

### Cyclic Delta Filter (`deltaState`, `1 <= delta <= 8`)
Maintains `val[0..delta-1]` (initialized to `0`) and `index = 0`:
- **Master pre-delta quirk:** When `delta > 0 && masterID != superMasterID`, the preloaded prefix `data[0..initLen-1]` is **forward-delta encoded** in place (`p[i] = v - val[index]; val[index] = v`) so LZ77 backreferences into the master match the delta-encoded stream! When `masterID == superMasterID`, the SuperMaster is **not** pre-delta encoded.
- **Output revert:** A fresh zeroed `deltaState` reverts decoded bytes on flush (`v = s + val[index]; val[index] = v; dst[i] = v`). Crucially, the UC2 16-bit checksum is updated on the **pre-revert (delta-encoded)** bytes!

---

## 5. Ultra Bitstream & Dynamic Canonical Huffman (`ultra.go`)

### 5.1 16-Bit Word MSB-First Bitstream
Reads 16-bit little-endian words (`buf[i] | (buf[i+1] << 8)`) into a 32-bit shift register and extracts bits MSB-first. If a single odd byte remains at EOF, the high byte of the final 16-bit word is zero-padded (`0x00`).

### 5.2 Alphabet & Canonical Huffman Tables
Total alphabet: `344` symbols (`256` literals `0..255`, `60` distance codes `256..315`, `28` length codes `316..343`), max code length `13` bits (direct 8,192-entry lookup tables `bdTable` and `lTable`). Codes are standard MSB-first canonical codes assigned ascending by `(length, symbol)`; any unused trailing table slots receive length `1`, value `0`.

### 5.3 Block Header & Delta-Coded Huffman Lengths (`decodeHT`, `htDecode`)
`symPrev[0..343]` is initialized to the built-in default length table at stream start and persists across blocks:
1. Read `1` bit `hasBlock`: `0` (or EOF) terminates the stream.
2. Read `1` bit `t`:
   - **`t == 0`:** Reset both `symPrev` and `lengths` to the 344-entry `defaultLengthRLE` table (`10×9, 1×7, 1×9, 1×7, 19×9, 1×7, 13×8, 1×7, 11×8, 1×7, 33×8, 1×7, 35×8, 128×10, 16×6, 12×7, 6×8, 10×9, 16×10, 9×4, 9×5, 10×6`).
   - **`t == 1`:**
     - Read 2-bit `mode` (`0..3`) selecting which symbol ranges are active (`htRLE[mode]`):
       - Bit `0` (`mode & 1`): enables the `28` non-whitespace ASCII control symbols (`0..8, 11, 14..31`; `9, 10, 12, 13` are always active).
       - Bit `1` (`mode & 2`): enables the `128` high-byte literals (`128..255`).
       - Active symbol counts (`symEnd`): `188` (`mode 0`), `216` (`mode 1`), `316` (`mode 2`), `344` (`mode 3`).
     - Read `15` (`numLenCodes`) 3-bit code lengths (`0..7`) and build the auxiliary Huffman table over symbols `0..13` (delta codes) and `14` (`repeatCode`).
     - Decode `symEnd` delta codes: symbol `14` decodes another symbol `c2` from the same auxiliary tree and repeats the previous delta code `c2 + 5` (`minRepeat - 1`) times.
     - For each active symbol `i` per `htRLE[mode]`, map `lengths[i] = vval[symPrev[i]][dc]` (14×14 proximity-ordered code-length transition matrix); inactive symbols get length `0`. Copy `lengths` into `symPrev`.
3. Build `bdTable` from `lengths[0..315]` (`256` literals + `60` `dCodes`) and `lTable` from `lengths[316..343]` (`28` `lCodes`).

---

## 6. LZ77 Token Decoding & EOB Marker (`decompressBlock`)

While free ring-buffer space `cbufSpace() >= 35,482` (the maximum single match length `2715 + 32767`):
1. Decode `c` from `bdTable`:
   - If bit `16` is `0`: write literal byte `byte(c)` to `data[tail++]`.
   - If bit `16` is `1`: decode match distance `dist = base + get(eb)` using `dCodes` (`60` entries):
     - `0..14`: bases `1..15`, `0` extra bits
     - `15..29`: bases `16, 32, ..., 240` (step `16`), `4` extra bits (`16..255`)
     - `30..44`: bases `256, 512, ..., 3840` (step `256`), `8` extra bits (`256..4095`)
     - `45..59`: bases `4096, 8192, ..., 61440` (step `4096`), `12` extra bits (`4096..65535`)
2. **Always decode `lc` from `lTable` before checking EOB!**
3. **EOB Check:** If `dist == 64,001` (`125*512 + 1`), end the current block immediately (discarding `lc` without reading its extra bits) and return to `decodeHT`.
4. Compute `length = base + get(leb)` using `lCodes` (`28` entries):
   - `0..7`: bases `3..10`, `0` extra bits
   - `8..15`: bases `11, 13, ..., 25` (step `2`), `1` extra bit (`11..26`)
   - `16..23`: bases `27, 35, ..., 83` (step `8`), `3` extra bits (`27..90`)
   - `24..27`: `(91, 6)`, `(155, 9)`, `(667, 11)`, `(2715, 15)` (up to `35,482` bytes).
5. Copy `length` bytes forward from `data[uint16(tail - uint16(dist))]` into `data[tail++]`.
6. Flush buffered bytes to output (updating `ucCsum`, reverting delta if enabled, clamping at `limit`).

---

## 7. Checksum & Unsupported Variants

### 7.1 UC2 16-Bit XOR Word Checksum (`ucCsum`)
Despite the historical `fletch` field name, UC2 computes a 16-bit XOR checksum seeded with `0xA55A`:
- XOR consecutive 16-bit little-endian words `p[i] | (p[i+1] << 8)` into the 16-bit state.
- For odd chunk lengths, the trailing byte XORs into the low 8 bits and sets a carry-phase bit (`0x10000`) so the next chunk's first byte XORs into the high 8 bits.
- Verified on the central directory (`cdirFletch`), SuperMaster (`0x1E55`), and every member's pre-delta decoded stream (`fletch`).

### 7.2 Unsupported Variants
- Multi-volume archives (`vol != 1`).
- PCP-compressed UC2 archives (`verNeeded == 203` or `> 203`).
- Turbo compression (`method == 80`) and methods outside `1..9`, `21..29`, `30..37`, `40..47`.
