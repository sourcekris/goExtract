# Technelysium IMP v1.x (`.imp`) Format Specification

> **Status:** Complete specification for Technelysium's IMP v1.x solid archive container, compressed directory chunks, Store (`0`), LZ77 + multi-table canonical Huffman + delta post-filter (`1`, `3`), BWT + MTF + bijective RLE + multi-table Huffman (`2`), and 16/32-bit x86 `CALL` (`0xE8`) branch un-filtering.  
> **Reference implementation:** [imp.go](imp.go), [codec.go](codec.go)

---

## 1. Archive Layout

All multi-byte integers in headers and directory records are **little-endian**. All compressed block bitstreams (both solid streams and compressed directory chunks) are **LSB-first**.

```text
+--------------------------------------------------+  offset 0x00
| Archive Header (42 bytes / 0x2A)                 |  magic "IMP\n", dirOff, recCount, flags, hdrCRC
+--------------------------------------------------+
| Solid Stream 1:                                  |  at streamBase (>= 0x2A)
|   6-byte signature ("IMP" + 3 bytes)             |
|   Block 0 .. Block K (until last == 1)           |
| ...                                              |
| Solid Stream M                                   |
+--------------------------------------------------+  offset dirOff
| Compressed Directory Chunks:                     |
|   Repeat:                                        |
|     6-byte signature "IMPDE\0"                   |
|     45-bit LSB-first chunk header                |
|     Stored or LZ77-compressed directory chunk    |  (<= 8,192 unpacked bytes each)
+--------------------------------------------------+
```

Valid archive sizes satisfy `0x2A <= size <= 0x7FFFFFFF`.

---

## 2. Archive Header (`0x2A` = 42 bytes)

| Offset | Size | Type | Field | Description |
|-------:|-----:|------|-------|-------------|
| `0x00` | 4 | ASCII | `magic` | Literal `"IMP\n"` (`49 4D 50 0A`) |
| `0x04` | 4 | `uint32 LE` | `dirOff` | Byte offset to the first `"IMPDE\0"` directory chunk (`>= 0x2A` when `recCount > 0`) |
| `0x08` | 4 | `uint32 LE` | `recCount` | Total number of directory records (`0` = empty archive; safety limit `100,000`) |
| `0x0C` | 26 | bytes | *(header fields)* | Additional/reserved header fields (covered by `hdrCRC`) |
| `0x26` | 2 | `uint16 LE` | `flags` | Archive flags: `0x0001` = multi-volume, `0x0004` = encrypted/unsupported |
| `0x28` | 2 | `uint16 LE` | `hdrCRC` | Low 16 bits of IEEE CRC-32 over `hdr[0x00:0x2A]` with bytes `0x28..0x29` zeroed |

---

## 3. Compressed Directory & Member Records

### 3.1 Directory Chunk Stream (`dirOff`)
Starting at `dirOff`, directory chunks repeat while at least 6 bytes remain and the next 6 bytes match `"IMPDE\0"` (`49 4D 50 44 45 00`). Immediately after the 6-byte signature, an LSB-first bitstream encodes a 45-bit chunk header:

| Bits | Field | Description |
|-----:|-------|-------------|
| `5` | `method` | Low 4 bits (`method & 0x0F`): `0` = Stored, `1` = LZ77 (`>= 2` unsupported); bit 4 is the block-end flag |
| `20` | `unpacked` | Unpacked chunk size in bytes (`<= 0x2000` = 8,192 bytes) |
| `20` | `packed` | Compressed chunk byte length; next chunk begins at `off + packed + 6` (stop if `packed == 0`) |

- **Stored (`method & 0x0F == 0`):** Raw bytes start at `bytePos()` (6 bytes after the 6-byte `"IMPDE\0"` tag, i.e., the 45-bit header rounded up to 6 bytes).
- **LZ77 (`method & 0x0F == 1`):** Discard `5` bits (unused window selector), then decode `unpacked` bytes using `impLZDecode` (§6) with `applyFilter = false` (no delta post-filter).

> **Chunk-Boundary Alignment:** Directory records never span across unpacked chunks. Before parsing each record, if fewer than `0x26` (38) bytes remain in the current chunk, discard the trailing slack and advance to byte `0` of the next chunk.

### 3.2 Directory Record (`0x26` = 38 fixed bytes + variable fields)

| Offset | Size | Type | Field | Description |
|-------:|-----:|------|-------|-------------|
| `0x00` | 2 | `uint16 LE` | `verFlags` | Low 12 bits (`& 0x0FFF`): record version (must be `< 0x010B`) |
| `0x02` | 2 | bytes | *(reserved)* | Covered by `recCRC` |
| `0x04` | 4 | `uint32 LE` | `streamBase` | File offset of the solid stream (`"IMP..."`) containing this member (`0` allowed for dirs and empty streamless files) |
| `0x08` | 2 | `uint16 LE` | `dosAttr` | MS-DOS attributes (`& 0x10` indicates directory) |
| `0x0A` | 1 | `uint8` | `extraLen` | Length in bytes of trailing extra data after filename |
| `0x0B` | 1 | `uint8` | `attr` | IMP member flags: `0x01` = directory, `0x02` = 16-bit x86 `E8` filter, `0x04` = 32-bit x86 `E8` filter |
| `0x0C` | 4 | `uint32 LE` | `streamOffset` | Uncompressed byte offset within the solid stream where this member's 11-byte in-stream header begins |
| `0x10` | 4 | `uint32 LE` | `origSize` | Uncompressed file size in bytes (safety cap `256 MiB`) |
| `0x14` | 4 | `uint32 LE` | `fileCRC` | Full IEEE CRC-32 of the final unfiltered file bytes |
| `0x18` | 2 | `uint16 LE` | `auxLen` | Length in bytes of auxiliary trailing data after `extra` |
| `0x1A` | 2 | `uint16 LE` | `nameLen` | Length of filename field in bytes (`<= 4096`) |
| `0x1C` | 4 | bytes | *(reserved)* | Covered by `recCRC` |
| `0x20` | 2 | `uint16 LE` | `dosTime` | MS-DOS packed modification time |
| `0x22` | 2 | `uint16 LE` | `dosDate` | MS-DOS packed modification date |
| `0x24` | 2 | `uint16 LE` | `recCRC` | Low 16 bits of IEEE CRC-32 over `rec[0 : recTotal]` with bytes `0x24..0x25` zeroed |
| `0x26` | `nameLen` | ASCII | `name` | Relative path (`\` normalized to `/`; truncated at first NUL; control chars `< 0x20` or `0x7F` rejected) |
| `0x26+nameLen` | `extraLen+auxLen` | bytes | `extra`, `aux` | Trailing metadata bytes (`recTotal = 0x26 + nameLen + extraLen + auxLen`) |

A member is treated as a directory if `(attr & 0x01) != 0 || (dosAttr & 0x10) != 0`.

---

## 4. Solid Streams & In-Stream Member Framing

Members sharing the same `streamBase` are sorted ascending by `(streamOffset, recordIndex)` so each solid stream is decoded in a single forward pass (streams do not rewind).

Each solid stream begins at `streamBase` with a 6-byte signature whose first three bytes must be `"IMP"` (`49 4D 50`). Block 0 starts at `streamBase + 6`.

### In-Stream Member Header (11 bytes + `skip`)
For every regular member with `origSize > 0`, the decompressed solid stream at `streamOffset` contains an 11-byte local header `head[0..10]`:
- `skip = uint16 LE(head[4:6])`
- The member's raw (pre-branch-unfilter) payload occupies `[streamOffset + 11 + skip, streamOffset + 11 + skip + origSize)`.

### Solid Stream Block Header (45 bits, LSB-first)
Each block starts at byte offset `pos` (initially `streamBase + 6`):

| Bits | Field | Description |
|-----:|-------|-------------|
| `4` | `method` | `0` = Stored, `1` = LZ77+Huffman+Delta, `2` = BWT+MTF+Huffman, `3` = LZ77+Huffman+Delta (`> 3` unsupported) |
| `1` | `last` | `1` if final block in this solid stream |
| `20` | `unpacked` | Uncompressed block length in bytes |
| `20` | `packed` | Byte stride to the next block (`pos += packed`; must be `> 0` when `last == 0`) |

### Sliding Dictionary Retention Across Blocks
- **Methods `1` and `3` (LZ77):**
  - On the **first** block of a stream: discard `5` bits.
  - On subsequent blocks: read `row` (`2` bits, `0..2`) and `col` (`3` bits, `0..7`) to select the retained history window `win = impWindows[row][col]`:

    | `row` | `col = 0` | `1` | `2` | `3` | `4` | `5` | `6` | `7` |
    |------:|----------:|----:|----:|----:|----:|----:|----:|----:|
    | `0`, `1` | `32 KiB` (`0x8000`) | `64 KiB` (`0x10000`) | `72 KiB` (`0x12000`) | `96 KiB` (`0x18000`) | `120 KiB` (`0x1E000`) | `144 KiB` (`0x24000`) | `168 KiB` (`0x2A000`) | `192 KiB` (`0x30000`) |
    | `2` | `32 KiB` (`0x8000`) | `128 KiB` (`0x20000`) | `192 KiB` (`0x30000`) | `256 KiB` (`0x40000`) | `320 KiB` (`0x50000`) | `384 KiB` (`0x60000`) | `448 KiB` (`0x70000`) | `512 KiB` (`0x80000`) |

  - **Pre-slide delta reversal (`impDeltaUnapply`):** Because the previous block's delta post-filter was applied in place to the dictionary buffer, the decoder **reverses** the previous block's delta spans (`buf[p] -= buf[p - dist]` backwards over `[dictLen - win, dictLen)`) before shifting the retained `win` bytes to the front of `dict`.
  - If `impLZDecode` produces fewer than `unpacked` bytes (due to early EOB table exhaustion), `blockLen` is clamped to `produced` and `last` is forced to `1`.
- **Methods `0` (Stored) and `2` (BWT):**
  - If `last == 0`: keep `keep = min(0x80000 - unpacked, (len(dict) - 0x200) - unpacked)` bytes (clamped `>= 0`), undo the previous block's delta spans on the retained tail, slide the tail to offset `0`, and clear delta records.
  - If `last == 1`: reset `dictLen = 0` and clear delta records.
- **Method `0` (Stored):** Copies `unpacked` raw bytes starting at `r.bytePos()` (`pos + 6`), zero-filling if the input slice ends early.

---

## 5. Bitstream & Canonical Huffman Coding

### 5.1 LSB-First Bitstream (`impBits`)
Bytes are pulled into a 32-bit buffer (`buf |= byte << count; count += 8`) while `count < 25`. Bits are read from the LSB (`val = buf & ((1 << n) - 1); buf >>= n`). Bytes past EOF read as `0x00`.

### 5.2 Bit-Reversed Canonical Huffman (`impHuff`)
Code lengths are in `0..16` (`0` = unused). Canonical codes are assigned in standard ascending order by `(length, symbol)`, then **bit-reversed** across `length` bits so codewords match LSB-first directly from `peek`. Lookup tables use `6` bits (code-length tree, 21 symbols), `9` bits (literal/length 288 symbols and BWT 258 symbols), or `7` bits (distance trees), falling back to a binary overflow tree for longer codes.

### 5.3 Code-Length Decoding (`impReadLengths`)
Decodes `tables` consecutive tables of `stride` symbols each:
- **`tables == 0` (LZ77 default table, `0x158` symbols):**
  - `0x00..0xF3`: length `8`; `0xF4..0x104`: length `9` (**except `0x100` = `0`**); `0x105..0x109`: length `10`; `0x10A..0x11F`: length `11`.
  - Dist tree 0 (`0x120..0x149`): if `window < 0x2001`, `0x120..0x123` = `4`, `0x124..0x13B` = `5`, `0x13C..0x149` = `0`; else `0x120..0x135` = `5`, `0x136..0x149` = `6`.
  - Dist tree 1 (`0x14A..0x157`): `0x14A..0x14B` = `3`, `0x14C..0x157` = `4`.
- **`tables > 0`:**
  1. Read `21` (`0x15`) code-length-tree lengths using 5-bit values (`mult = 1`):
     - `val < 2` (`0` or `1`): skip `mult << val` zero entries; double `mult` (capped at `0x1000000`).
     - `2 <= val <= 17`: assign length `val - 1` (`1..16`); reset `mult = 1`.
  2. Build the 21-symbol Huffman tree (`6`-bit table) and decode `stride * tables` lengths (`prev = 0`, `repMult = zeroMult = 1`):
     - `0..16` (`< 0x11`): if `p >= stride && out[p - stride] != 0`, seed `prev = out[p - stride]`; set `prev = (prev + sym) mod 17`; emit `prev`; reset `repMult = zeroMult = 1`.
     - `17, 18` (`0x11, 0x12`): emit `zeroMult << (sym - 0x11)` zeros; double `zeroMult` (cap `0x1000000`); reset `repMult = 1`.
     - `19, 20` (`0x13, 0x14`): repeat `repMult << (sym - 0x13)` times — before each output position `p`, if `p >= stride && out[p - stride] != 0`, refresh `prev = out[p - stride]` and emit `prev`; double `repMult` (cap `0x1000000`); reset `zeroMult = 1`.

---

## 6. Compression Methods 1 & 3: LZ77 + Multi-Table Huffman + Delta (`impLZDecode`)

### Block Sub-Header
1. `mode` (`2` bits, valid `1..3`): number of distance Huffman trees per table set.
   - `mode <= 2`: `stride = 0x158` (`344` = `288` lit/len + `42` dist0 + `14` dist1).
   - `mode == 3`: `stride = 0x174` (`372` = `288` lit/len + `42` dist0 + `14` dist1 + `28` dist2).
2. `tableCount` (`6` bits, `0..63`): number of table sets (`0` loads 1 default table).
3. Decode all `tableCount` table sets via `impReadLengths`.

### Token Decoding
Maintain two recent-distance registers `recent0 = 0, recent1 = 0`. Start by loading table set `0`. For each symbol `sym` (`0x000..0x11F`) decoded from the active literal/length tree:

| Symbol Range | Meaning |
|--------------|---------|
| `0x000..0x0FF` | Literal byte `byte(sym)` |
| `0x100` | Switch to the next Huffman table set (if none left, end block) |
| `0x101..0x109` | Match length `sym - 0xFF` (`2..10`) |
| `0x10A..0x11D` | Match length `impLenBase[k] + readBits(impLenExtra[k])` (`k = sym - 0x10A`, lengths `11..258`) |
| `0x11E` | Long match length `readBits(15) + 259` (`259..33026`) |
| `0x11F` | **Delta filter change:** read 3-bit `d3` (`0..7`), record `{pos: out, dist: d3}` (`0` disables delta) |

- **Length extra-bit table (`k = 0..19`):**
  - `impLenBase  = [11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227]`
  - `impLenExtra = [1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5]`
- **Distance tree selection:**
  - `length == 2` → tree `1` (`14` symbols, offset `0x14A`)
  - `length == 3 && mode == 3` → tree `2` (`28` symbols, offset `0x158`)
  - Otherwise → tree `0` (`42` symbols, offset `0x120`)
- **Distance symbol decoding (`distSym`):**
  - `0`: `dist = recent0`
  - `1`: `dist = recent1`; swap `recent0` and `recent1`
  - `2..5`: `dist = distSym - 1` (`1..4`; does **not** update `recent0`/`recent1`)
  - `6..41` (`k = distSym - 6`): `dist = impDistBase[k] + readBits(impDistExtra[k])` (`5..1,048,576`; extra bits `1, 1, 2, 2, ..., 18, 18`); shifts `recent1 = recent0; recent0 = dist`.
- **Match copy:** If `0 <= dist <= out`, copy `length` bytes forward from `buf[out - dist]` (allowing overlapping self-copy), clamped at `end`.
- **Delta post-filter (`impDeltaApply`, when `applyFilter == true`):** For each recorded `{pos, dist}` with `dist != 0`, iterate `p` from `pos` up to the next record's `pos` (or `start + blockLen`): `buf[p] += buf[p - dist]` (treating `p - dist < 0` as `0`).

---

## 7. Compression Method 2: BWT + MTF + Huffman (`impBWTDecode`)

### Block Sub-Header
1. `add` (`8` bits): additive constant added modulo 256 to every output byte after inverse BWT.
2. `tableCount` (`3` bits, valid `1..7`).
3. For each of `tableCount` tables: decode `258` (`0x102`) code lengths via `impReadLengths(r, row, 0x102, 1, 0)` and build a 9-bit Huffman tree.
4. **Byte-align** (`r.align()`).

### Decoding & Inverse BWT (`blockLen <= 0x00FFFFFF`)
Initialize `mtf[i] = i` (`0..255`) and table-selector MTF list `sel[i] = i` (`0..7`). Decode `blockLen + 1` positions (`out = start .. start + blockLen`):
- Every `50` (`0x32`) decoded symbols (including before symbol `0`), read a unary `1`-run terminated by `0` giving index `j < tableCount`, move `sel[j]` to `sel[0]`, and switch to `cur = sel[0]`.
- Decode `sym` (`0..257`) from `huffs[cur]`:
  - `0` or `1`: bijective base-2 zero-run emitting `runMult << sym` copies of `mtf[0]`; double `runMult` (cap `0x1000000`).
  - `2..256` (`< 0x101`): emit `b = mtf[sym - 1]`, move `b` to `mtf[0]`, reset `runMult = 1`.
  - `257` (`0x101`): **explicit primary-index sentinel** — record `primary = out - start`, advance `out++` without incrementing byte counts, reset `runMult = 1`.
- **Inverse BWT:** Reserve bucket slot `0` for the sentinel (`idx[0] = 1`, `idx[i+1] = idx[i] + counts[i]`). For every `k != primary`, store `transform[k] = (b << 24) | idx[b]++`; set `transform[primary] = 0`. Walk backwards `k = blockLen - 1` down to `0` from `ptr = 0`:
  ```text
  ptr = transform[ptr & 0xFFFFFF]
  buf[start + k] = byte(((ptr >> 24) + add) & 0xFF)
  ```

---

## 8. x86 `CALL` (`0xE8`) Branch Un-Filter (`impBranchConvert`)

Applied per member after extracting from the solid stream when `(attr & 0x06) != 0`, with operand `width = 4` if `(attr & 0x04) != 0`, else `width = 2`. Scanning `i = 0` while `i < len(data) - width`:
- Read `b = data[i]; i++`. If `b != 0xE8`, continue.
- **16-bit (`width == 2`):** Read `v = uint16 LE(data[i:i+2])`, write `uint16 LE((v - uint16(i)) & 0xFFFF)`, advance `i += 2`.
- **32-bit (`width == 4`):** Read signed `v = int32 LE(data[i:i+4])`:
  - If `v < 0 && -i <= int(v)`: write `uint32 LE(total - int(v) - i - 1)`
  - Else if `uint32(v) < uint32(total)`: write `uint32 LE(int(v) - i)`
  - Else: leave unchanged
  - Advance `i += 4`.

---

## 9. Checksums & Unsupported Variants

- **Header & Directory Record CRC-16:** Low 16 bits of standard IEEE CRC-32 (`0xEDB88320`) computed over the full structure with its 2-byte checksum field replaced by `0x00, 0x00`.
- **File Payload CRC-32:** Standard IEEE CRC-32 over the final extracted (post-branch-unfilter) bytes.
- **Unsupported:** Multi-volume archives (`flags & 0x0001`), encrypted archives (`flags & 0x0004`), directory record versions `>= 0x010B`, solid block methods `> 3`, and directory chunk methods `>= 2`.
