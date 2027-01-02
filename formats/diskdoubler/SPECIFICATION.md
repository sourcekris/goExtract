# Salient DiskDoubler (`0xABCD0054`, `DDAR`, `DDA2`, `.dd`) Format Specification

> **Status:** Complete specification covering Salient DiskDoubler single-file (`0xABCD0054`) and multi-file (`DDAR`, `DDA2`) Classic Macintosh archives, dual data/resource forks, `0x5A` XOR obfuscation, delta post-filtering, and compression methods `0` (Store), `1` (Compress LZW), `2`/`5` (Splay-Tree Huffman), `6`/`9` (ADn), `7` (Stac LZS), `8` (Compact Pro), and `10` (DDn).  
> **Reference implementation:** [diskdoubler.go](diskdoubler.go) (with shared codecs [cpt.go](../cpt/cpt.go), [lzstac.go](../../pkg/codec/lzstac/lzstac.go), [crc16.go](../../pkg/codec/crc16/crc16.go))

---

## 1. Archive Variants & Layout

All multi-byte integers in DiskDoubler headers and codecs are **big-endian**. Timestamps are Classic Macintosh HFS timestamps (unsigned 32-bit seconds since `1904-01-01 00:00:00 UTC`; `0` = unset). Mac `:` path separators inside filenames are converted to `/`.

DiskDoubler uses three top-level container formats distinguished by their 4-byte magic at offset `0`:

```text
Variant A: Single-File (0xABCD0054)          Variant B: Multi-File DDAR ("DDAR")
+------------------------------------+       +------------------------------------+
| 84-byte File Header (0xABCD0054)   |       | 78-byte DDAR Archive Header        |
|   CRC-16/XMODEM at [82..83]        |       |   CRC-16/XMODEM at [76..77]        |
+------------------------------------+       +------------------------------------+
| Data Fork Payload (dataComp bytes) |       | Repeat:                            |
+------------------------------------+       |   124-byte DDAR Member Record      |
| Rsrc Fork Payload (rsrcComp bytes) |       |   If dir or endDir: no payload     |
+------------------------------------+       |   Else if finderFlags & 0x20:      |
                                             |     raw dataSize + rsrcSize bytes  |
Variant C: Multi-File DDA2 ("DDA2")          |   Else:                            |
+------------------------------------+       |     84-byte 0xABCD0054 Header      |
| 62-byte DDA2 Archive Header        |       |     dataComp + rsrcComp bytes      |
|   CRC-16/XMODEM at [60..61]        |       +------------------------------------+
+------------------------------------+
| Repeat until entryType == 0xBBBB:  |
|   46-byte DDA2 Entry Prefix        |
|   If entryType & 0x8000 (dir):     |
|     +16B dir metadata (modTime)    |
|   Else (file):                     |
|     +10B pad/meta                  |
|     84-byte 0xABCD0054 Header      |
|     dataComp + rsrcComp bytes      |
|   (advance by entry totalSize)     |
+------------------------------------+
```

> **Empirical Quirk — Header CRC-16/XMODEM:** All three DiskDoubler header structures are validated with **CRC-16/XMODEM** (CCITT polynomial `0x1021`, non-reflected, initial value `0x0000`, no final XOR) — **not** CRC-16/ARC (`0xA001`) and **not** CCITT-FALSE (`init 0xFFFF`).
> - `0xABCD0054` single-file header: `CRC-16/XMODEM(hdr[0..81]) == BE16(hdr[82..83])`.
> - `DDAR` archive header: `CRC-16/XMODEM(hdr[0..75]) == BE16(hdr[76..77])`.
> - `DDA2` archive header: `CRC-16/XMODEM(hdr[0..59]) == BE16(hdr[60..61])`.
>
> **Legacy Zero-CRC Single-File Quirk:** Very early single-file `0xABCD0054` archives store `0x0000` at bytes `82..83` instead of a header CRC. When `BE16(hdr[82..83]) == 0`, parsers accept the header after validating `(dataMeth & 0x7F) <= 10`, `(rsrcMeth & 0x7F) <= 10`, and `84 + dataComp + rsrcComp <= fileSize`.

---

## 2. Container & Member Headers

### 2.1 Common File Header (`0xABCD0054`, 84 bytes)

Appears at offset `0` in single-file `.dd` archives, immediately after each compressed `DDAR` member record, and at `entryStart + 56` inside each `DDA2` file entry.

| Offset | Size | Type | Field | Description |
|-------:|-----:|------|-------|-------------|
| `0x00` | 4 | `uint32 BE` | `magic` | `0xABCD0054` |
| `0x04` | 4 | `uint32 BE` | `dataSize` | Uncompressed data fork size in bytes |
| `0x08` | 4 | `uint32 BE` | `dataComp` | Compressed data fork size in bytes |
| `0x0C` | 4 | `uint32 BE` | `rsrcSize` | Uncompressed resource fork size in bytes |
| `0x10` | 4 | `uint32 BE` | `rsrcComp` | Compressed resource fork size in bytes |
| `0x14` | 1 | `uint8` | `dataMeth` | Data fork compression method (`dataMeth & 0x7F`) |
| `0x15` | 1 | `uint8` | `rsrcMeth` | Resource fork compression method (`rsrcMeth & 0x7F`) |
| `0x16` | 1 | `uint8` | `info1` | Format info/version byte (`>= 0x2A` enables `0x5A` XOR obfuscation unless disabled by `info2`) |
| `0x17` | 1 | `uint8` | `reserved1` | Flags / unused |
| `0x18` | 4 | `uint32 BE` | `modTime` | Modification timestamp (Mac 1904 epoch seconds) |
| `0x1C` | 20 | `uint8[20]` | `macMeta` | Finder / HFS metadata |
| `0x30` | 2 | `uint16 BE` | `dataCRC` | Method-specific checksum for data fork |
| `0x32` | 2 | `uint16 BE` | `rsrcCRC` | Method-specific checksum for resource fork |
| `0x34` | 1 | `uint8` | `info2` | Bit 7 (`0x80`): suppresses `0x5A` XOR obfuscation when set |
| `0x35` | 1 | `uint8` | `reserved2` | Unused |
| `0x36` | 2 | `uint16 BE` | `dataDelta` | Post-decode delta filter for data fork (`0` = none, `1` = 8-bit prefix sum) |
| `0x38` | 2 | `uint16 BE` | `rsrcDelta` | Post-decode delta filter for resource fork (`0` = none, `1` = 8-bit prefix sum) |
| `0x3A` | 24 | `uint8[24]` | `reserved3` | Extra metadata / padding |
| `0x52` | 2 | `uint16 BE` | `headerCRC` | `CRC-16/XMODEM(hdr[0x00..0x51])` (or `0x0000` on legacy single-file headers) |

Payloads begin immediately at `hdrPos + 84`: the data fork spans `[hdrPos+84, hdrPos+84+dataComp)`, followed by the resource fork `[hdrPos+84+dataComp, hdrPos+84+dataComp+rsrcComp)`. When `rsrcSize > 0`, the resource fork is extracted alongside the data fork as `<name>.rsrc` (if `dataSize == 0 && rsrcSize > 0`, only the resource fork is emitted).

### 2.2 `DDAR` Multi-File Archive

- **Archive Header (78 bytes):** `0x00..0x03` = `"DDAR"` (`0x44444152`); `0x4C..0x4D` = `CRC-16/XMODEM(hdr[0x00..0x4B])`.
- **Member Loop (starting at offset `78`):** Peek 4 bytes (`BE32`):
  - `0xABCD0054`: **Redundant header quirk** — some `DDAR` archives contain a stray 84-byte `0xABCD0054` record (often at end-of-archive); advance `pos += 84` and continue.
  - Anything other than `0x44444152`: end of member list.
  - `0x44444152`: read **124-byte DDAR member record**:

| Offset | Size | Type | Field | Description |
|-------:|-----:|------|-------|-------------|
| `0x00` | 4 | `uint32 BE` | `magic` | `"DDAR"` (`0x44444152`) |
| `0x04` | 4 | `uint8[4]` | `reserved` | Record metadata |
| `0x08` | 1 | `uint8` | `nameLen` | Pascal filename length (clamped to `63`) |
| `0x09` | 63 | `char[63]` | `name` | Entry filename (`name[0..nameLen-1]`) |
| `0x48` | 1 | `uint8` | `isDir` | Non-zero: directory entry (pushes `name` onto directory stack) |
| `0x49` | 1 | `uint8` | `endDir` | Non-zero: end-of-directory marker (pops one component from directory stack) |
| `0x4A` | 4 | `uint32 BE` | `dataSize` | Uncompressed data fork size |
| `0x4E` | 4 | `uint32 BE` | `rsrcSize` | Uncompressed resource fork size |
| `0x52` | 4 | `uint8[4]` | `reserved2` | Creation time / metadata |
| `0x56` | 4 | `uint32 BE` | `modTime` | Modification timestamp (Mac 1904) |
| `0x5A` | 8 | `uint8[8]` | `typeCreator` | Finder type / creator metadata |
| `0x62` | 2 | `uint16 BE` | `finderFlags` | **Bit 5 (`0x20`)**: stored-in-place member (no `0xABCD0054` sub-header) |
| `0x64` | 18 | `uint8[18]` | `reserved3` | Finder metadata |
| `0x76` | 2 | `uint16 BE` | `dataCRC` | Data fork checksum (for stored members) |
| `0x78` | 2 | `uint16 BE` | `rsrcCRC` | Resource fork checksum (for stored members) |
| `0x7A` | 2 | `uint16 BE` | `recCRC` | Record trailer |

- **Stored vs. Compressed `DDAR` Members:**
  - If `finderFlags & 0x20 != 0`: raw uncompressed `dataSize` data fork bytes and `rsrcSize` resource fork bytes follow immediately (`method = 0`, `pos += dataSize + rsrcSize`).
  - If `finderFlags & 0x20 == 0`: an 84-byte `0xABCD0054` file header + `dataComp + rsrcComp` payload follows (`pos += 84 + dataComp + rsrcComp`).

### 2.3 `DDA2` Multi-File Archive

- **Archive Header (62 bytes):** `0x00..0x03` = `"DDA2"` (`0x44444132`); `0x3C..0x3D` = `CRC-16/XMODEM(hdr[0x00..0x3B])`.
- **Entry Records (starting at offset `62`, each begins with a 46-byte prefix):**

| Offset | Size | Type | Field | Description |
|-------:|-----:|------|-------|-------------|
| `0x00` | 4 | `uint32 BE` | `magic` | `"DDA2"` (`0x44444132`) |
| `0x04` | 2 | `uint16 BE` | `entryType` | `0xBBBB` = archive terminator; bit 15 (`0x8000`) = directory, clear = file |
| `0x06` | 1 | `uint8` | `nameLen` | Pascal filename length (clamped to `31`) |
| `0x07` | 31 | `char[31]` | `name` | Entry filename (`name[0..nameLen-1]`) |
| `0x26` | 4 | `int32 BE` | `rawLevel` | Nesting depth (`dirLevel = rawLevel - 2`; entries with `dirLevel < 0` are skipped) |
| `0x2A` | 4 | `uint32 BE` | `totalSize` | Total byte span of this entry (`>= 46`); next entry sits at `start + totalSize` |

- Before processing an entry with `dirLevel >= 0`, pop `max(0, lastDirLevel - dirLevel)` entries from `dirStack` and set `lastDirLevel = dirLevel`.
- **Directory (`entryType & 0x8000 != 0`):** Optional 16 bytes at `start + 46` store `modTime` (`uint32 BE`, Mac 1904) at relative bytes `12..15` (`start + 58..61`); pushes `name` onto `dirStack`.
- **File (`entryType & 0x8000 == 0`):** Contains an 84-byte `0xABCD0054` file header starting at **`start + 56`** (`10` bytes after the 46-byte prefix), followed by its fork payloads.

---

## 3. Obfuscation, Checksums, and Post-Decode Delta Filter

### `0x5A` XOR Obfuscation
Active whenever **`info1 >= 0x2A && (info2 & 0x80) == 0`**:
- **Method 1 (Compress):** XOR each of the 3 leading stream header bytes (`m1, m2, flags`) with `0x5A` before LZW decoding, and XOR every decoded output byte with `0x5A`.
- **Methods 2 & 5 (Splay-Tree):** XOR every decoded output byte with `0x5A` (compressed bitstream is untouched).

### Post-Decode Delta Filter (`dataDelta` / `rsrcDelta`)
Applied **after** decompression and **after** method checksum verification:
- `0`: none.
- `1`: 8-bit cumulative prefix sum (`acc = 0; for i: acc += out[i]; out[i] = acc`, modulo 256).

---

## 4. Compression Methods (`method & 0x7F`)

| ID | Name | Bit Order | Payload Checksum | Status |
|---:|------|-----------|------------------|--------|
| `0` | Store | — | None verified | Supported |
| `1` | Compress (LZW) | LSB-first | `Sum16(out) == uint16(crc - m1 - m2 - flags)` | Supported |
| `2` | Method-2 (256 Splay Trees) | MSB-first | `Sum16(out) == crc` | Supported |
| `3` | RLE | — | — | Named / unsupported |
| `4` | Huffman | — | — | Named / unsupported |
| `5` | Method-5 (N Splay Trees) | MSB-first | `Sum16(out) == crc` | Supported |
| `6` | ADS / AD2 (`ADn`) | MSB-first | Per-block header XOR | Supported |
| `7` | Stac LZS (bit-inverted) | MSB-first | None | Supported |
| `8` | Compact Pro (`0xFFF0`) | MSB-first | `CRC-16/ARC(out) == crc` | Supported |
| `9` | AD / AD1 (`ADn`) | MSB-first | Per-block header XOR | Supported |
| `10` | DDn (Split-Stream LZSS) | MSB-first | Per-block header XOR + block output XOR | Supported |

### Method 1: DiskDoubler Unix Compress LZW
Payload begins with 3 bytes `[m1, m2, flags]` (each XORed with `xorVal` if active), followed by an LSB-first variable-width LZW stream starting at `symSize = 9` bits (`maxBits = flags & 0x1F` in `9..16`; `blockMode = (flags & 0x80) != 0`; `reserved = 1` if `blockMode` else `0`; `numSyms = 256 + reserved`).

- After adding each dictionary entry (`numSyms++`), if `numSyms < (1 << maxBits)` and `(numSyms & (numSyms - 1)) == 0`, increment `symSize++`.
- **Empirical Quirk — ClearCode-Only 8-Symbol Alignment (`XADCompressHandle` semantics):** Unlike standard Unix `compress` (which pads to an 8-code group whenever `symSize` increases), DiskDoubler Method 1 **does not align on code-width increases**. It counts symbols in `symCount` and discards `(8 - (symCount % 8)) % 8` codes of the current width `symSize` **only** when encountering `ClearCode` (`256` in block mode), before resetting `numSyms = 257`, `prevSym = -1`, `symSize = 9`, `symCount = 0`.
- **Empirical Quirk — Adjusted `Sum16` Checksum:** After applying optional `0x5A` output XOR, the 16-bit unsigned byte sum of `out` must equal `uint16(int(fk.crc) - int(m1) - int(m2) - int(flags))` (where `m1, m2, flags` are the de-obfuscated header bytes).

### Methods 2 & 5: Order-1 Adaptive Splay-Tree Huffman
- Method 2 uses `numTrees = 256` trees over `raw[0:]`.
- Method 5 reads 1 leading byte `numTrees = raw[0]` (`0` means `256`) and decodes `raw[1:]`.
- Each tree has `256` internal nodes (`0..255`, root `1`) and `256` leaves (`256..511`), initialized as a balanced binary tree (`left[j] = 2*j`, `right[j] = 2*j+1`, `parents[2*j] = parents[2*j+1] = j`).
- Start at `currTree = 0`. For each output byte:
  1. Walk from `node = 1` reading 1 bit MSB-first (`0 -> left`, `1 -> right`) until `node >= 0x100`; emit `b = byte(node - 0x100)`.
  2. **Semi-splay update:** Starting at `n = node`, while `parent = parents[n] != 1`, swap `n` with its uncle (`sibling(parent)` under `gp = parents[parent]`), update `parents[n] = gp` and `parents[uncle] = parent`, and advance `n = gp` (stopping if `n == 1`).
  3. Switch context tree: `currTree = int(b) % numTrees`.
- After optional `0x5A` XOR, verify `Sum16(out) == fk.crc`.

### Methods 6 & 9: DiskDoubler `ADn` Block LZSS
Sequence of blocks (max `8,192` uncompressed bytes per block) until `outLen` bytes are produced.

**12-byte Block Header:**
| Offset | Size | Type | Description |
|-------:|-----:|------|-------------|
| `0x00` | 2 | `uint16 BE` | `compSize`: payload length following this 12-byte header |
| `0x02` | 2 | `uint16 BE` | `uncompSize`: block output size (`<= 0x2000`) |
| `0x04` | 5 | `uint8[5]` | Reserved |
| `0x09` | 1 | `uint8` | `flags`: bit 0 (`0x01`) = uncompressed stored block |
| `0x0A` | 1 | `uint8` | Reserved |
| `0x0B` | 1 | `uint8` | `hdrXOR`: XOR of header bytes `0x00..0x0A` |

If `flags & 1 != 0`, copy `uncompSize` raw bytes. Otherwise decode MSB-first bits into the block buffer `blkOut`:
- `0` + 8-bit literal byte.
- `1` + 1-bit `isFar` (`0` → 8-bit `offset`, `1` → 12-bit `offset`; `1 <= offset <= len(blkOut)`), followed by prefix-coded match length:
  - `0` → `2`, `100` → `3`, `101` → `4`, `11` + 4-bit `ex` → `ex + 5` (`5..20`).
  - Clamp `length` to `uncompSize - len(blkOut)`; requires `length <= offset` (matches do not self-overlap).

### Method 7: Bit-Inverted Stac LZS
- Leading header (`>= 18` bytes): `numEntries = BE32(raw[6..9])`. Skip `18 + 2 * numEntries` bytes to reach the LZS bitstream.
- **Bitwise inversion:** XOR every compressed payload byte with `0xFF`, decode with standard Stac LZS (MSB-first, 2 KiB ring buffer: `0` + 8-bit literal; `10` + 11-bit `offCode` → `dist = offCode`; `11` + 7-bit `offCode` → `0` is end-of-block, else `dist = offCode`; length prefix `00->2`, `01->3`, `10->4`, `1100->5`, `1101->6`, `1110->7`, `1111->8 + sum(4-bit nibbles while == 15)`), then XOR every decoded output byte with `0xFF`.

### Method 8: Compact Pro (`0xFFF0` Block Size)
- Starts with a **16-byte sub-header** `raw[0..15]`: compute the sum of all 16 bytes; if `sum == 0`, decode `raw[16:]` with **LZH + RLE8182**, else **RLE8182 only**.
- **Empirical Quirk — `0xFFF0` LZH Block Size:** Standard Compact Pro (`.cpt`) resets its 3 canonical Huffman tables (256 literals, 64 lengths, 128 high-offsets + 6 raw low-offset bits; 8 KiB sliding window; literals charge `2`, matches charge `3`) every `0x1FFF0` (`131,056`) budget units, whereas DiskDoubler Method 8 resets every **`0xFFF0`** (`65,520`) units! At each subsequent block boundary, byte-align and skip `2` bytes if `(bytePos - blockStart)` is even or `3` bytes if odd before reading the next three nibble-packed code tables.
- Output of the optional LZH stage is piped through Compact Pro **RLE8182** (`0x81 0x82 0x00` → literal `0x81, 0x82`; `0x81 0x82 cnt` (`cnt >= 2`) → repeat previous byte `cnt - 1` additional times; `0x81 0x81` → emit `0x81` and re-evaluate second `0x81` as escape).
- Checksum: **`CRC-16/ARC(out) == fk.crc`** (poly `0xA001` reflected, init `0x0000`).

### Method 10: DiskDoubler `DDn` Split-Stream Huffman LZSS
Uses a persistent **64 KiB (`65,536`-byte)** circular sliding window across blocks and an MSB-first bitstream.

**22-byte Block Header:**
| Offset | Size | Type | Description |
|-------:|-----:|------|-------------|
| `0x00` | 4 | `uint32 BE` | `uncompSize`: uncompressed bytes in this block |
| `0x04` | 2 | `uint16 BE` | `numLiterals`: number of literal bytes in literal sub-stream |
| `0x06` | 2 | `uint16 BE` | `numOffsets`: number of distance values in offset sub-stream |
| `0x08` | 2 | `uint16 BE` | `lenCompSize`: byte length of command/length sub-stream |
| `0x0A` | 2 | `uint16 BE` | `litCompSize`: byte length of literal sub-stream |
| `0x0C` | 2 | `uint16 BE` | `offCompSize`: byte length of offset sub-stream |
| `0x0E` | 1 | `uint8` | `flags`: bit 6 (`0x40`) = raw uncompressed block; bit 7 (`0x80`) = Huffman-coded literals |
| `0x0F` | 4 | `uint8[4]` | Reserved |
| `0x13` | 1 | `uint8` | `uncompCorrectXOR`: XOR of all decoded bytes in block (verified when `uncompSize <= 65536`) |
| `0x14` | 1 | `uint8` | Reserved |
| `0x15` | 1 | `uint8` | `hdrXOR`: XOR of header bytes `0x00..0x14` |

**Prefix-Code Table Format (`readDDnCode`):** Starts with a 32-bit big-endian packed header `head`:
- `numCodes = ((head >> 24) & 0xFF) + 1`, `numBytes = (head >> 13) & 0x7FF`, `maxLen = (head >> 8) & 0x1F`, `numBits = (head >> 3) & 0x1F`, `sparse = (head & 0x04) != 0`.
- Reads `numCodes` canonical MSB-first Huffman lengths (`<= maxLen`): if `sparse`, reads a 1-bit presence flag before each `numBits`-wide length (0 when absent); otherwise reads `numCodes` `numBits`-wide lengths unconditionally. Then seeks to `tableStart + 4 + numBytes`.

**Compressed Block (`flags & 0x40 == 0`) Sub-Streams (in order):**
1. **Offsets (`offCompSize` bytes):** `offCode` + `numOffsets` distance values. For decoded `slot`: if `slot < 4`, `offset = slot + 1`; else `nb = slot/2 - 1`, `offset = ((2 + (slot & 1)) << nb) + 1 + readBits(nb)`.
2. **Literals (`litCompSize` bytes):** If `flags & 0x80`, `litCode` + `numLiterals` Huffman-decoded bytes; otherwise `numLiterals` raw literal bytes.
3. **Lengths / Commands (`lenCompSize` bytes):** `lenCode` + command loop until `blockEnd`:
   - `code == 0`: emit 1 byte from `literals[litIdx++]`.
   - `1 <= code <= 127`: copy `length = code + 2` (`3..129`) bytes from `win[(outPos - offsets[offIdx++]) & 0xFFFF]`.
   - `code >= 128`: literal run — emit `length = 1 << (code - 128)` consecutive bytes from `literals[]`.
