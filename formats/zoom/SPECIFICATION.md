# Amiga Zoom (`ZOOM` / `ZOM5`, `.zom`) Disk Archive Format Specification

> **Status:** Complete specification covering both generations of Amiga Zoom compressed floppy disk archives — legacy `"ZOOM"` (v3+, 16-bit `xadCRC_1021_2`, backwards two-escape RLE) and `"ZOM5"` (v5, uninverted init-0 CRC-32, forward one-escape RLE) — including Amiga 68k struct alignment, 5-cylinder track boxes, optional 16-byte sector headers, and the frozen-tree adaptive Huffman + LZSS codec.  
> **Reference implementation:** [zoom.go](zoom.go)

---

## 1. Archive Layout & Geometry

All multi-byte integers are **big-endian** (Motorola 68000 native, with 2-byte struct alignment). Every `.zom` archive reconstructs a standard **80-cylinder Amiga Double-Density (DD) `.adf` disk image**:
- `2` heads × `11` sectors/track = `22` sectors/cylinder
- `512` bytes/sector → **`11,264` bytes/cylinder** (`trackSize`)
- `80` cylinders → **`901,120` bytes** total disk image (`diskSize`)

```text
+----------------------------------------------------+
| Archive Header                                     |  74 bytes ("ZOOM") or 76 bytes ("ZOM5")
|   72-byte body + 2B CRC16 (ZOOM) or 4B CRC32 (ZOM5)|
+----------------------------------------------------+
| Optional Embedded Text (if textLen > 0)            |  packedLen + (2B or 4B) CRC
+----------------------------------------------------+
| Track Box 0 (up to 5 cylinders):                   |
|   TrackHeader (38B body + 2B/4B CRC = 40B or 42B)  |
|   Track Box Payload (length bytes)                 |
| Track Box 1 ...                                    |
+----------------------------------------------------+
```

---

## 2. Checksum Algorithms (`ZOOM` vs. `ZOM5`)

> **Empirical Quirk — Non-Standard Checksum Variants:** Neither generation uses standard CRC-16/XMODEM or standard CRC-32/IEEE!
> - **`ZOOM` (`zoomCRC16` / `xadCRC_1021_2`):** Uses the standard non-reflected `0x1021` 256-entry lookup table (`crc1021Table[i]`), initial value `0x0000`, **but XORs the input byte into the low byte AFTER indexing the table by `crc >> 8` alone**:
>   ```c
>   uint16_t zoomCRC16(const uint8_t *data, size_t len) {
>       uint16_t crc = 0;
>       for (size_t i = 0; i < len; i++) {
>           crc = crc1021Table[crc >> 8] ^ ((uint16_t)(crc << 8) ^ data[i]);
>       }
>       return crc;
>   }
>   ```
>   Compare with standard CRC-16/XMODEM (`crc1021Table[(crc >> 8) ^ b] ^ (crc << 8)`): standard XMODEM fails every `"ZOOM"` header and track block!
> - **`ZOM5` (`zoomCRC32` / `XADCRC32_ID1`):** Reflected IEEE 802.3 CRC-32 (`0xEDB88320`) with **initial value `0x00000000`** and **no final XOR**:
>   ```c
>   uint32_t zoomCRC32(const uint8_t *data, size_t len) {
>       uint32_t crc = 0;
>       for (size_t i = 0; i < len; i++) {
>           crc = (crc >> 8) ^ ieeeCRC32Table[(crc ^ data[i]) & 0xFF];
>       }
>       return crc;
>   }
>   ```

---

## 3. Archive Header (`74` bytes `ZOOM` / `76` bytes `ZOM5`)

| Offset | Size | Type | Field | Description |
|-------:|-----:|------|-------|-------------|
| `0x00` | 4 | `char[4]` | `magic` | `"ZOOM"` (legacy) or `"ZOM5"` (v5) |
| `0x04` | 1 | `int8` | `from` | First cylinder number (`0..79`) |
| `0x05` | 1 | `int8` | `to` | Last cylinder number (`0..79`) |
| `0x06` | 1 | `int8` | `version` | Archive version (`>= 3` required for `"ZOOM"`) |
| `0x07` | 1 | `int8` | `onlyTracks` | Track-filter mode byte |
| `0x08` | 4 | `uint32 BE` | `flags` | **Bit 0 (`0x01`, `useHeaderF`)**: `1` = each stored sector includes a 16-byte Amiga sector header (`528` B/sector instead of `512` B/sector) |
| `0x0C` | 12 | `uint8[12]` | `reserved1` | Metadata / creation info |
| `0x18` | 4 | `uint32 BE` | `textLen` | Uncompressed embedded note length (`> 0` indicates an embedded text block precedes track data) |
| `0x1C` | 4 | `uint32 BE` | `packedLen` | Compressed byte length of embedded text block |
| `0x20` | 4 | `int32 BE` | `noteOff` | Embedded note offset |
| `0x24` | 1 | `int8` | `encrypted` | Non-zero = encrypted (unsupported) |
| `0x25` | 35 | `uint8[35]` | `reserved2` | Header metadata / padding |
| `0x48` | 2 or 4 | `BE16` / `BE32` | `headerCRC` | `ZOOM`: `zoomCRC16(hdr[0x00..0x47])` (2B); `ZOM5`: `zoomCRC32(hdr[0x00..0x47])` (4B) |

If `textLen > 0`, track box headers begin at `dataPos = headerSize + packedLen + crcBytes` (`crcBytes = 2` for `ZOOM`, `4` for `ZOM5`).

---

## 4. Track Box Header (`40` bytes `ZOOM` / `42` bytes `ZOM5`)

Zoom groups up to **`boxSize = 5` cylinders** into a single compressed track box. The fixed payload of `TrackHeader` is always **38 bytes** (`0x00..0x25`), followed by its 2-byte (`ZOOM`) or 4-byte (`ZOM5`) header CRC.

> **Empirical Quirk — Amiga 68k Struct Alignment:** Immediately after the 5-byte `tracks[5]` array (`0x00..0x04`), the Amiga 68000 compiler inserts **1 alignment padding byte at `0x05`** so `bits[5]` starts on an even 2-byte boundary (`0x06`).

### Shared Prefix (`0x00..0x1B`, 28 bytes)
| Offset | Size | Type | Field | Description |
|-------:|-----:|------|-------|-------------|
| `0x00` | 5 | `int8[5]` | `tracks[0..4]` | Cylinder indices in this box (`-1` ends active entries; `> cyl` skips empty zeroed cylinders) |
| `0x05` | 1 | `uint8` | `pad` | Amiga 68k 2-byte alignment padding |
| `0x06` | 20 | `uint32 BE[5]` | `bits[0..4]` | 22-bit sector presence mask per cylinder (bit `s` = sector `s`, `0..21`; unset sectors are zeroed) |
| `0x1A` | 2 | `uint16 BE` | `length` | Raw byte length of box payload immediately following this header |

### Generation-Specific Tail (`0x1C..0x29`)

| Offset | `ZOOM` (40 bytes total) | `ZOM5` (42 bytes total) |
|-------:|-------------------------|-------------------------|
| `0x1C` | `uint16 BE bytesWord` (`(b1 << 8) \| b2` for old RLE) | `uint16 BE squeezedLength` (`0` if RLE unused) |
| `0x1E` | `uint16 BE squeezedLength` (`0` if RLE unused) | `uint16 BE fatLength` (stored field) |
| `0x20` | `uint16 BE fatLength` (stored field) | `uint16 BE packed` (non-zero if LH stage enabled) |
| `0x22` | `uint16 BE packed` (non-zero if LH stage enabled) | `uint32 BE dataCRC` (`zoomCRC32` of raw payload) |
| `0x24` | `uint16 BE dataCRC` (`zoomCRC16` of raw payload) | *(low 2 bytes of `dataCRC`)* |
| `0x26` | `uint16 BE hdrCRC` (`zoomCRC16(raw[0x00..0x25])`) | `uint32 BE hdrCRC` (`zoomCRC32(raw[0x00..0x25])`) |

**Uncompressed Box Size (`fatLength`):** Always recomputed from the active sector bitmasks:
```text
sectors   = sum over i=0..4 while tracks[i] != -1 of popcount(bits[i] & 0x3FFFFF)
fatLength = sectors * (useHeaderF ? 528 : 512)
```

---

## 5. Two-Stage Track Box Decompression

For each box, read `length` raw bytes and verify `dataCRC` (`zoomCRC16` for `ZOOM`, `zoomCRC32` for `ZOM5`) **over the compressed payload** before decoding:

### Stage 1 (if `packed != 0`): Adaptive Huffman + LZSS (`lhDecode`)
Decodes to `destSize = (squeezedLength != 0) ? squeezedLength : fatLength`.
- **16-Bit Word Bitstream:** Input length must be even (`>= 2`). Reads **16-bit big-endian words** shifted **MSB-first** (`bitBuf & 0x8000`, `bitIndex` counting `15` down to `0`, refilling a fresh 16-bit word whenever `bitIndex` wraps past `0`).
- **Adaptive Huffman Tree:** `anzChar = 317` (`256` literals + `60` match lengths `seqMax = 60` + `1` EOS), `sizeTable = 633`, `rootNode = 632`. Initial leaves `0..316` hold `freq = 1` and negative symbol codes `son[i] = -(i + 1)` (`-1..-317`); internal nodes `317..632` pair children `(0,1), (2,3), ...`; sentinel `freq[633] = 0xFFFF`.
  - **Empirical Quirk — Frozen Tree at `freqLimit = 0x8000`:** Unlike standard LZHUF (which halves frequencies and rebuilds the tree), Zoom simply **stops calling `update()`** once `freq[rootNode] == 0x8000`!
- **Symbol Dispatch (leaf code `l < 0`):**
  - `-256 <= l <= -1`: literal byte `byte(-l - 1)` (`0x00..0xFF`).
  - `l <= -317`: **End-Of-Stream (EOS)** — break loop and verify `len(dest) == destSize`.
  - `-316 <= l <= -257`: LZSS match of `matchLen = -(l + 256)` (`1..60`) bytes:
    1. Pull 8 bits into `idx` (`0..255`), look up `k = dCodeLen[idx]`:
       - `hi = (k & 0xFF00) >> 2` (upper 6 bits of 12-bit distance: `0x000..0xFC0`)
       - `j = k & 0xFF` (`0..5`, shifting `j + 1` additional MSB-first bits into `idx`)
    2. `dist = (idx & 0x3F) | hi` (`1 <= dist <= len(dest)`).
    3. Copy `matchLen` bytes byte-by-byte from `dest[len(dest) - dist]`.

**`dCodeLen[256]` Distribution (`(hiCode << 8) | extraMinus1`):**
| `idx` Range | `extraMinus1` (`j`) | `hiCode` step | `hiCode` range |
|-------------|--------------------:|--------------:|----------------|
| `0x00..0x1F` (`32` entries) | `0` (`1` extra bit) | `32` per code | `0x00` |
| `0x20..0x4F` (`48` entries) | `1` (`2` extra bits) | `16` per code | `0x01..0x03` |
| `0x50..0x8F` (`64` entries) | `2` (`3` extra bits) | `8` per code | `0x04..0x0B` |
| `0x90..0xBF` (`48` entries) | `3` (`4` extra bits) | `4` per code | `0x0C..0x17` |
| `0xC0..0xEF` (`48` entries) | `4` (`5` extra bits) | `2` per code | `0x18..0x2F` |
| `0xF0..0xFF` (`16` entries) | `5` (`6` extra bits) | `1` per code | `0x30..0x3F` |

### Stage 2 (if `squeezedLength != 0`): RLE Decompression
Decodes to `fatLength` bytes:
- **`ZOM5` (`runDecodeNew` — Forward 1-Escape RLE):**
  - 4-byte prefix: 24-bit big-endian `wantLen` (`src[0..2]`, must equal `fatLength`) + 1-byte `packByte` (`src[3]`).
  - For each byte `b`: if `b != packByte`, emit `b`; else read `cnt`: if `cnt == 0`, emit literal `packByte`, else read `c` and emit `cnt + 1` copies of `c` (clamped to `fatLength`).
- **`ZOOM` (`runDecodeOld` — Backwards 2-Escape RLE):**
  - Uses `b1 = byte(bytesWord >> 8)` and `b2 = byte(bytesWord)` from the track header.
  - Scans **backwards** from `s = len(src) - 1` down to `0`, filling `out` backwards from `d = fatLength - 1` down to `0`:
    - `b == b1`: read `cnt = src[--s]` (`0` → `256`), read `val = src[--s]`, write `cnt` copies of `val` backwards.
    - `b == b2`: read `cnt = src[--s]` (`0` → `256`), write `cnt` zero bytes backwards.
    - Otherwise: write literal `b` at `out[--d]`.

---

## 6. Cylinder Reconstruction & Sector Scatter

Walk `cyl = 0 .. 79`, fetching a new `TrackHeader` whenever slot index `j < 0`:
- If `j >= 5` or `tracks[j] > cyl`: cylinder `cyl` is empty (remains zeroed); leave `j` unchanged and advance `cyl`.
- If `tracks[j] < cyl`: skip this slot (`j++`) and retry the same `cyl`.
- If `tracks[j] == cyl`: decode the box payload once (`!readData`) into `buf`, then copy cylinder `cyl` into `disk[cyl*11264 .. (cyl+1)*11264]`:
  - **`useHeaderF == 1`:** Cylinder `j` starts at `buf[j * 11616]` (`11,264` sector data bytes followed by `352` bytes of 16-byte sector headers); copy the first `11,264` bytes.
  - **`useHeaderF == 0`:** Sum set bits in `bits[0..j-1]` to get starting sector index `secOff`; for `s = 0..21`, if `bits[j] & (1 << s) != 0`, copy `512` bytes from `buf[secOff * 512]` to `disk[cyl*11264 + s*512]` and increment `secOff++`.
- After advancing `j++`: if `j == 5 && cyl < to`, skip `th.length` raw bytes if the box payload was never read, reset `j = -1`, and load the next `TrackHeader`.
