# Now Compress Classic Macintosh Archive Format Specification

> **Status:** Complete specification covering Now Compress Classic Macintosh solid archives, preorder HFS directory trees, per-file block tables with shifted-offset delta recovery, dual resource/data forks, 32 KiB sliding-window checkpointing, and all four block codecs (Stored, Nibble-Canonical Huffman, Old LZSS, and NewLZSS).  
> **Reference implementation:** [nowcompress.go](nowcompress.go)

---

## 1. Archive Layout

All multi-byte integers in Now Compress are **big-endian**. Timestamps are Classic Macintosh HFS timestamps (unsigned 32-bit seconds since `1904-01-01 00:00:00 UTC`; `0` = unset).

```text
+--------------------------------------------------+
| Archive Header (24 bytes)                        |  offset 0x00
|   magic 0x0002, totalEntries (BE32 at 0x08)      |
+--------------------------------------------------+
| Directory Table (totalEntries * 110 bytes)       |  offset 0x18
|   Preorder depth-first HFS folders & files       |
|   Each 110-byte record ends with 32-bit byte sum |
+--------------------------------------------------+
| File 1 Block Table Header (at file[0].dataStart) |
|   File 1 Compressed/Stored Blocks                |
| File 2 Block Table Header (at file[1].dataStart) |
|   File 2 Compressed/Stored Blocks                |
| ...                                              |
+--------------------------------------------------+
```

> **Solid Stream Semantics:** Although each file has its own `dataStart` block table, all decompressed block outputs across the archive concatenate into a **single contiguous solid byte stream** (and share a persistent 32 KiB sliding window with checkpoint restore). Files are sliced sequentially from this decoded solid stream in directory preorder.

---

## 2. Archive Header & Directory Table

### Archive Header (24 bytes)

| Offset | Size | Type | Field | Description |
|-------:|-----:|------|-------|-------------|
| `0x00` | 2 | `uint8[2]` | `magic` | `0x00, 0x02` |
| `0x02` | 6 | `uint8[6]` | `reserved1` | Archive metadata / padding |
| `0x08` | 4 | `uint32 BE` | `totalEntries` | Total directory records (`1..65535`, folders + files combined) |
| `0x0C` | 12 | `uint8[12]` | `reserved2` | Archive metadata / padding |

### Directory Entry Record (110 bytes each, starting at offset `0x18`)

| Offset | Size | Type | Field | Description |
|-------:|-----:|------|-------|-------------|
| `0x00` | 1 | `uint8` | `nameLen` | Pascal filename length (`1..31`; first entry bytes `>= 0x20` validated on probe) |
| `0x01` | 31 | `char[31]` | `name` | Entry name (`name[0..nameLen-1]`; Mac `:` converted to `/`) |
| `0x20` | 4 | `uint8[4]` | `reserved1` | Padding / metadata |
| `0x24` | 2 | `uint16 BE` | `flags` | **Bit 4 (`0x10`)**: `1` = directory (folder), `0` = file |
| `0x26` | 20 | `uint8[20]` | `finderInfo` | Classic Mac Finder metadata |
| `0x3A` | 4 | `uint32 BE` | `modTime` | Modification timestamp (Mac 1904 epoch seconds) |
| `0x3E` | 20 | `uint8[20]` | `reserved2` | Additional HFS metadata |
| `0x52` | 2 | `uint16 BE` | `numDirEntries` | For directories (`flags & 0x10`): number of immediate children following in preorder |
| `0x54` | 2 | `uint8[2]` | `reserved3` | Padding |
| `0x56` | 4 | `uint32 BE` | `dataSize` | Uncompressed data fork length in bytes |
| `0x5A` | 4 | `uint32 BE` | `rsrcSize` | Uncompressed resource fork length in bytes |
| `0x5E` | 4 | `uint8[4]` | `reserved4` | Metadata |
| `0x62` | 4 | `uint32 BE` | `dataStart` | Archive file offset of this file's Block Table Header |
| `0x66` | 4 | `uint32 BE` | `dataEnd` | End offset of this file's compressed span (`compTotal = dataEnd - dataStart`) |
| `0x6A` | 4 | `uint32 BE` | `checksum` | **32-bit unsigned byte sum** of record bytes `0x00..0x69` (`106` bytes) |

### Directory Traversal & Solid Fork Ordering
1. Walk `totalEntries` records recursively in depth-first preorder: whenever `flags & 0x10 != 0`, emit the directory and recursively consume its next `numDirEntries` child entries under that parent path (max depth `64`).
2. For each file entry, record `dataStart` into `fileStarts[]` and allocate its slices from the solid output stream in **resource-fork-first order**:
   - If `rsrcSize > 0`: slice `[solidOffset, solidOffset + rsrcSize)` → `<fullPath>.rsrc`, advance `solidOffset += rsrcSize`.
   - If `dataSize > 0 || rsrcSize == 0`: slice `[solidOffset, solidOffset + dataSize)` → `<fullPath>`, advance `solidOffset += dataSize`.

---

## 3. Per-File Block Table & Offset Delta Recovery

Each `hdrOff = dataStart` points to a variable-length **Block Table Header** immediately preceding that file's compressed blocks:

```text
Offset relative to hdrOff:
  +0x00            uint32 BE   firstOff          (nominal offset of block 0 payload)
  +0x04 + 8*i      uint16 BE   entry[i].flags    (codec selection bits)
  +0x06 + 8*i      uint16 BE   entry[i].padding  (trailing pad bytes inside span)
  +0x08 + 8*i      uint32 BE   entry[i].nextOff  (nominal offset of next block)
  ...              (numEntries * 8 bytes total)
  +0x04 + 8*N      uint8[4]    tailBytes         (included in table checksum)
  +0x08 + 8*N      uint32 BE   tableChecksum     (32-bit unsigned byte sum of all preceding bytes)
```

Let `span = firstOff + delta - hdrOff - 4` (initially trying `delta = 0` when `firstOff >= hdrOff + 20`). A valid table satisfies `span >= 8`, `span % 8 == 0`, and `numEntries = span / 8 - 1` (`0..16384`).

Walk `i = 0 .. numEntries - 1` tracking `lastOff = firstOff` and `nextIsStart = true`:
- Accumulate the byte sum of `firstOff`, every byte of all `numEntries` descriptors, and the 4 `tailBytes`; it must equal `tableChecksum`.
- **Reset marker (`nextOff == lastOff`):** Produces no block; sets `nextIsStart = true` for the following non-empty block.
- **Data block (`nextOff > lastOff`):** Requires `nextOff - lastOff >= padding + 4`. Emits block descriptor:
  - File offset: `lastOff + delta`
  - Compressed payload length: **`nextOff - lastOff - padding - 4`** (each block is followed by `padding + 4` bytes of alignment/framing overhead)
  - Flags: `uint32(flags) | (0x10000 if nextIsStart else 0)`
  - Advance `lastOff = nextOff`, `nextIsStart = false`.

> **Empirical Quirk — Header Delta Recovery (`findHeaderDelta`):** In wild Now Compress archives (for example, archives stripped from `.sea` self-extractors or repacked), the absolute offsets `firstOff` and `nextOff` inside a file's Block Table Header are often shifted by a constant signed offset `delta` relative to the actual archive positions, causing direct parsing with `delta = 0` to fail validation.
>
> Because the table's `tableChecksum` is a plain 32-bit byte sum over `[hdrOff .. hdrOff + n*8 - 1]` stored immediately at `hdrOff + n*8`, decoders recover `delta` empirically without knowing `numEntries` in advance:
> 1. Sum the initial 16 bytes `hdr[hdrOff .. hdrOff+15]`.
> 2. Step `pos = hdrOff + 16, hdrOff + 24, ...` (`n = 2 .. 8191`): if `BE32(pos)` equals the running 32-bit byte sum, the checksum word has been found!
> 3. The actual payload starts immediately after the checksum at `hdrOff + n*8 + 4`, yielding:
>    ```text
>    delta = int32((hdrOff + n*8 + 4) - firstOff)
>    ```
> 4. Re-parse the block table using `delta` (individual block lengths `nextOff - lastOff - padding - 4` are shift-invariant, while each block's read offset becomes `lastOff + delta`).

---

## 4. Solid Window State & Block Dispatch

The solid decoder maintains two **32 KiB (`0x8000`)** byte buffers initialized to zero: `window` and `dictCache`. Maximum decoded output per block is `128 KiB` (`0x20000`).

For each block in `blocks`:
1. **Checkpoint Restore:** If `blk.flags & 0x10000 != 0` (`nextIsStart`), restore `window = dictCache`.
2. **Codec Dispatch** (checked in exact priority order):

| Condition on `blk.flags` | Pipeline |
|--------------------------|----------|
| `(flags & 0x20) != 0 && (flags & 0x1F) != 0` | **Nibble Huffman** (`256` symbols) → **Old LZSS** |
| `(flags & 0x20) != 0 && (flags & 0x1F) == 0` | **Nibble Huffman** (`256` symbols) only |
| `(flags & 0x20) == 0 && (flags & 0x40) != 0` | **NewLZSS** (references persistent `window`) |
| `(flags & 0x60) == 0 && (flags & 0x1F) != 0` | **Old LZSS** only |
| `(flags & 0x60) == 0 && (flags & 0x1F) == 0` | **Stored** (raw uncompressed bytes) |

3. **Window Slide & Checkpoint Save:** Shift `dec` into the tail of the 32 KiB `window` (if `len(dec) >= 0x8000`, copy the last `0x8000` bytes; otherwise shift `window` left by `len(dec)` and append `dec`). If `blk.flags & 0x10000 != 0`, snapshot `dictCache = window`.
4. Append `dec` to the solid output stream (truncating final output to `totalSolid`).

---

## 5. Block Codecs

### 5.1 Nibble-Packed Canonical Huffman (`unpackHuffman`)
Bits are read **MSB-first** from each byte. Canonical codes are assigned shortest-first starting from `0` (max code length `31`; a 1-symbol alphabet decodes that symbol directly).

1. `src[0]`: `endBits` — valid bits in the final 16-bit word of the bitstream.
2. `src[1..]`: Nibble code-length table for `numValues` symbols (`256` for data blocks, `20` for NewLZSS headers):
   - First `numValues / 2` bytes unpack two 4-bit code lengths per byte: `lengths[2*i] = b >> 4`, `lengths[2*i+1] = b & 0x0F`.
   - Next 1 byte `extra`: count of symbols whose code length exceeds `15`.
   - Next `extra` bytes: each byte `idx` adds `16` to `lengths[idx]`.
3. **16-Bit Alignment:** Let `pos = 1 + (numValues / 2) + 1 + extra`. If `pos` is odd, skip 1 alignment byte (`pos++`).
4. **Exact Bit-Length Calculation:**
   ```text
   bitStream = src[pos:]
   numBits   = len(bitStream) * 8
   if endBits != 0:
       numBits -= 16 - endBits
   ```
5. Decode symbols until `bitPos == numBits` (trailing bit mismatch is an error).

### 5.2 Old LZSS (`unpackLZSS`)
- Skips a **2-byte block prefix** (`src[0..1]`) and begins decoding at `pos = 2`.
- Control bytes are read on demand (`8` flag bits shifted **MSB-first**, testing `bits & 0x80`):
  - **`1` (Literal):** Emit `src[pos++]`.
  - **`0` (Match):** Read `b1 = src[pos++]`, `b2 = src[pos++]`:
    - `offset = ((b1 & 0xF8) << 5) | b2` (13-bit backward distance `1..8191`, within the current block output only).
    - `length = b1 & 0x07`; if `length == 0`, read an extra byte `length = src[pos++]`.
    - Final match length is `length + 2`. Copy `length` bytes byte-by-byte from `out[len(out) - offset]` (overlapping self-copy allowed).

### 5.3 NewLZSS (`unpackNewLZSS`)
Combines two canonical MSB-first Huffman trees (whose code lengths are themselves compressed with `unpackHuffman(..., 20)`) with the persistent **32 KiB solid `window`**.

1. **4-Byte Header:**
   - `src[0..1]` (`uint16 BE`): obfuscated header size — **`hdrSize = BE16(src[0:2]) - 0x2F59`**.
   - `src[2]`: unused / reserved byte.
   - `src[3]`: `endBits` (valid bits in final 16-bit word).
2. **Compressed Code-Length Table (`src[4 .. 4+hdrSize-1]`):**
   Decode with `unpackHuffman(..., maxOut=0x15A, numValues=20)`, producing exactly **`346` (`0x15A`) bytes**:
   - `hdr[0x000..0x121]` (`290` entries): canonical code lengths (max `20`) for `mainCode` (`0..255` literals, `256..289` length slots).
   - `hdr[0x122..0x159]` (`56` entries): canonical code lengths (max `20`) for `offCode` — **bias quirk:** every non-zero entry has `+2` added in the stream, so set `offLens[i] = hdr[0x122 + i] - 2` when non-zero!
3. **16-Bit Alignment & Bit Count:** `pos = 4 + hdrSize`; if `pos` is odd, `pos++`. Compute `numBits = len(src[pos:]) * 8 - (endBits != 0 ? 16 - endBits : 0)`.
4. **Decode Loop:** Initialize working buffer as `[window (32 KiB) | decoded output]`. While `bitPos < numBits`:
   - Decode `sym` from `mainCode`:
     - `sym < 256`: append literal `byte(sym)`.
     - `sym >= 256`: `lsel = sym - 256` (`0..33`), `length = lenBase[lsel] + readBits(lenExtra[lsel]) + 2`; decode `osel` (`0..55`) from `offCode`, `offset = offBase[osel] + readBits(offExtra[osel])` (`1 <= offset <= len(buf)`); copy `length` bytes byte-by-byte from `buf[len(buf) - offset]`.

#### NewLZSS Length Slot Table (`34` entries, `lsel = 0..33`)
| Slots | `lenExtra` | `lenBase` values (before `+ 2`) |
|-------|-----------:|---------------------------------|
| `0..15` | `0` | `0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F` |
| `16..17` | `1` | `0x10, 0x12` |
| `18..22` | `2` | `0x14, 0x18, 0x1C, 0x20, 0x24` |
| `23..25` | `3` | `0x28, 0x30, 0x38` |
| `26..29` | `4` | `0x40, 0x50, 0x60, 0x70` |
| `30..33` | `5` | `0x80, 0xA0, 0xC0, 0xE0` |

#### NewLZSS Offset Slot Table (`56` entries, `osel = 0..55`)
| Slots | `offExtra` | `offBase` values |
|-------|-----------:|------------------|
| `0..7` | `0` | `0x0000, 0x0001, 0x0002, 0x0003, 0x0004, 0x0005, 0x0006, 0x0007` |
| `8..11` | `1` | `0x0008, 0x000A, 0x000C, 0x000E` |
| `12..15` | `2` | `0x0010, 0x0014, 0x0018, 0x001C` |
| `16..19` | `3` | `0x0020, 0x0028, 0x0030, 0x0038` |
| `20..23` | `4` | `0x0040, 0x0050, 0x0060, 0x0070` |
| `24..27` | `5` | `0x0080, 0x00A0, 0x00C0, 0x00E0` |
| `28..35` | `8` | `0x0100, 0x0200, 0x0300, 0x0400, 0x0500, 0x0600, 0x0700, 0x0800` |
| `36..39` | `9` | `0x0900, 0x0B00, 0x0D00, 0x0F00` |
| `40..43` | `10` | `0x1100, 0x1500, 0x1900, 0x1D00` |
| `44..47` | `11` | `0x2100, 0x2900, 0x3100, 0x3900` |
| `48..51` | `12` | `0x4100, 0x5100, 0x6100, 0x7100` |
| `52..55` | `13` | `0x8100, 0xA100, 0xC100, 0xE100` |
