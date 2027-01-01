# HIT 2.x (`.hit`) Format Specification

> **Status:** Complete specification reverse-engineered statically from Bogdan Ureche's `HIT.EXE` v2.10 DOS shareware archiver, covering Stored (mode 0), `hit-1` fixed-bit LZ77 (mode 1), and `hit-2`/`hit-3` block-based LZ77 + 13-bit reverse-canonical Huffman coding (mode 3).  
> **Reference implementation:** [hit.go](hit.go)

---

## 1. Archive Layout

All multi-byte integers are **little-endian**.

```text
+------------------------------------------+
| Magic "UB" (2 bytes: 0x55, 0x42)         |
+------------------------------------------+
| Member 1 Header + Payload                |
| Member 2 Header + Payload                |
| ...                                      |
| Optional End Marker (hdrLen == 0x0000)   |
+------------------------------------------+
```

> **Identification Warning:** Because the archive signature `"UB"` is only 2 bytes, parsers **must** verify the first member's `hdrLen` (`26..282`), 8-bit header checksum, valid mode/flags/version/minMatch, printable DOS filename, and payload bounds before accepting an archive.

---

## 2. Member Header (`26..282` bytes)

| Offset | Size | Type | Description |
|-------:|-----:|------|-------------|
| `0` | 2 | `uint16 LE` | `hdrLen`: total header length in bytes (`0` = end of archive; valid `26..282`) |
| `2` | 1 | `uint8` | `checksum`: 8-bit sum modulo 256 of all header bytes **excluding byte 2** (`hdr[0] + hdr[1] + sum(hdr[3..hdrLen-1])`) |
| `3` | 1 | `uint8` | `flags`: bit 7 (`0x80`) = encrypted, bit 6 (`0x40`) = CRC-32 (else CRC-16), bit 5 (`0x20`) = reserved (must be 0), bits 0..4 (`0x1F`) = compression mode (`0`, `1`, or `3`) |
| `4` | 1 | `uint8` | `minMatch`: match-length bias (`0` for Stored; `1..3` for LZ77 modes; actual min match length is `minMatch + 1`) |
| `5` | 4 | `uint32 LE` | `compSize`: compressed payload length in bytes |
| `9` | 4 | `uint32 LE` | `origSize`: uncompressed file length in bytes |
| `13` | 2 | `uint16 LE` | `dosTime`: MS-DOS packed modification time |
| `15` | 2 | `uint16 LE` | `dosDate`: MS-DOS packed modification date |
| `17` | 2 | `uint16 LE` | `dosAttr`: MS-DOS file attributes |
| `19` | 1 | `uint8` | `version`: archive creator version (`1..4`) |
| `20` | 4 | `uint32 LE` | Checksum of uncompressed payload: if `flags & 0x40`, full 32-bit **CRC-32/IEEE** (`hdr[20:24]`); otherwise 16-bit **CRC-16/ARC** in `hdr[22:24]` |
| `24` | 1 | `uint8` | `nameLen`: filename length in bytes (`1 <= nameLen <= hdrLen - 25`) |
| `25` | `nameLen` | `char[]` | Printable DOS filename / relative path |

Payload begins immediately at `pos + hdrLen` for `compSize` bytes.

---

## 3. Bitstream & Sliding Window

- **Bitstream (`HIT.EXE` seg `0x824`):** Reads **16-bit little-endian words** and shifts bits out **MSB-first** (bit 15 down to bit 0). If a single trailing byte remains at the end of the payload, it is loaded into the low 8 bits of the 16-bit word (`uint16(src[pos])`, still shifted from bit 15). Multi-bit integers are assembled MSB-first.
- **Sliding window:** `32,768` bytes (`windowMask = 0x7FFF`), zero-initialized.
- **Shared LZ77 Slot Tables (`DSEG 0x18e..0x289`):**
  - **29 Length slots (`0..28`):**
    - `lenBase  = [0,1,2,3,4,5,6,7, 8,10,12,14, 16,20,24,28, 32,40,48,56, 64,80,96,112, 128,160,192,224, 255]`
    - `lenExtra = [0×8, 1×4, 2×4, 3×4, 4×4, 5×4, 0]`
    - `matchLen = lenBase[slot] + readBits(lenExtra[slot]) + minMatch + 1`
  - **44 Distance slots (`0..43`):**
    - `distBase  = [0,1,2,3,4,5, 6,8,10, 12,16,20, 24,32,40, 48,64,80, 96,128,160, 192,256,320, 384,512,640, 768,1024,1280, 1536,2048,2560, 3072,4096,5120, 6144,8192,10240, 12288,16384,20480,24576,28672]`
    - `distExtra = [0×6, 1×3, 2×3, 3×3, 4×3, 5×3, 6×3, 7×3, 8×3, 9×3, 10×3, 11×3, 12×5]`
    - `dist = distBase[slot] + 1 + readBits(distExtra[slot])`

---

## 4. Compression Modes

### Mode 0: Stored
Raw uncompressed bytes (`minMatch == 0`, `compSize == origSize`).

### Mode 1 (`hit-1`): Fixed-Bit LZ77
Repeat until `origSize` bytes are emitted:
- Read `1` flag bit:
  - `1`: read `8` bits → literal byte.
  - `0`: read `5`-bit `lenSlot` (`0..28`) + `lenExtra[lenSlot]` bits → `matchLen`; read `6`-bit `distSlot` (`0..43`) + `distExtra[distSlot]` bits → `dist`; copy `matchLen` bytes from `(wpos - dist) & 0x7FFF`.

### Mode 3 (`hit-2` / `hit-3`): Block-Based LZ77 + Reverse-Canonical Huffman

#### Reverse-Canonical 13-Bit Huffman Tree (`seg 0x583`)
Unlike Deflate's ascending canonical codes starting at `0`, HIT assigns codes **descending from `0xFFFF`** (top-aligned in a 16-bit integer, max code length `13` bits):
1. Initialize `nextCode = 0xFFFF`.
2. If only 1 active symbol exists, force `minLen = maxLen = 1`.
3. For `l = minLen..maxLen`:
   - `step = 1 << (16 - l)`, `mask = 0xFFFF << (16 - l)`.
   - For each symbol `sym` with `lens[sym] == l` in ascending symbol order:
     - Assign prefix `(nextCode & mask) >> (16 - l)` of length `l` to `sym`.
     - Decrement `nextCode -= step`.

#### Block Tree Header (`readBlockTrees`)
Each block starts with a 17-symbol code-length tree, followed by 352 RLE-coded lengths (`288` lit/len + `64` dist):
1. Read `clCount = readBits(4) + 3` (`3..18`, valid `< 17` → `clCount + 1` entries in `clOrder`).
2. Read `1`-bit `shortFlag`: bit-width per length is `3` if `shortFlag == 1`, else `4`.
3. Read `clCount + 1` lengths into `clLens[clOrder[i]]` using permutation:
   `clOrder = [6, 0, 5, 7, 8, 14, 15, 16, 4, 3, 9, 10, 11, 12, 13, 2, 1]`.
4. Build `clTree` from `clLens[0..16]`.
5. Decode `352` lengths tracking `lastNonZero`:
   - `0..13`: literal length (`run = 1`).
   - `14`: `run = readBits(2) + 3`; repeat `lastNonZero` `run` times (**quirk:** if `idx + run == 352` exactly, HIT leaves the trailing run zeroed rather than filling `lastNonZero`!).
   - `15`: `run = readBits(3) + 3` zeros.
   - `16`: `run = readBits(7) + 11` zeros.
6. **Distance-length `+2` shift quirk:** Every non-zero entry in `lens[288..351]` was stored with `+2` added by the encoder — subtract `2` from each non-zero distance length before building `distTree`!
7. Build `litTree` from `lens[0..287]` and `distTree` from `lens[288..351]`.

#### Block Decoding Loop
Decode `sym` from `litTree` until `origSize` bytes are written:
- `sym == 287` (`EOB`): end of block — immediately read the next block's trees (`readBlockTrees`) and continue.
- `sym < 256`: emit literal byte `byte(sym)`.
- `256 <= sym <= 284`: `lenSlot = sym - 256`, read `lenExtra[lenSlot]` bits → `matchLen`; decode `distSlot` from `distTree`, read `distExtra[distSlot]` bits → `dist`; copy `matchLen` bytes from sliding window.
