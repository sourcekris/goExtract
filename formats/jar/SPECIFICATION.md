# JARCS v0.94 (`.jar`) Archive Format Specification

> **Status:** Complete specification reverse-engineered from Junichi Uekawa's `UNJAR.EXE` v0.94, covering distributed and solid archives, optional comments, the custom `JunCRC` rolling checksum, `Auto` method wrappers, and all 7 codecs (`Store`, `SIXPACK`, `LZHUF`, `JUNRLE`, `JUNRLE-2`, `JSW003`, `JSW004A`). Unrelated to Java JAR (ZIP) or Robert Jung's JAR archiver.  
> **Reference implementation:** [jar.go](jar.go), [codec.go](codec.go) (with shared [lh1.go](../../pkg/codec/lzhuf/lh1.go))

---

## 1. Archive Layout

All archive and member header integers are **little-endian**. (Note: individual codec headers vary — `LZHUF` and `Auto` use little-endian, whereas `JSW003` and `JSW004A` store `origSize` in **big-endian**.)

```text
Distributed Mode (flags & 1 == 0):           Solid Mode (flags & 1 != 0):
+------------------------------------+       +------------------------------------+
| Archive Header (36 bytes / 0x24)   |       | Archive Header (36 bytes / 0x24)   |
+------------------------------------+       +------------------------------------+
| Archive Comment (commentLen bytes) |       | Archive Comment (commentLen bytes) |
+------------------------------------+       +------------------------------------+
| Member 1 Header (124 bytes / 0x7C) |       | Solid Compressed Stream            |
| Member 1 Payload (compSize bytes)  |       |   (compressed with solidMethod;    |
| Member 2 Header (124 bytes / 0x7C) |       |    optional solidCRC over raw body)|
| Member 2 Payload (compSize bytes)  |       |   Decompresses to a flat sequence  |
| ...                                |       |   of 124-byte Member Headers +     |
+------------------------------------+       |   Payloads (same format as left)   |
                                             +------------------------------------+
```

---

## 2. Headers

### 2.1 Archive Header (`36` bytes = `0x24`)

| Offset | Size | Type | Field | Description |
|-------:|-----:|------|-------|-------------|
| `0x00` | 6 | `char[6]` | `magic` | `"JARCS\x00"` (`4A 41 52 43 53 00`) |
| `0x06` | 2 | `uint8[2]` | `reserved1` | Padding |
| `0x08` | 4 | `uint32 LE` | `version` | Format version — must be `3` (v0.94) |
| `0x0C` | 4 | `uint32 LE` | `flags` | Bit 0 (`0x01`): `1` = solid archive, `0` = distributed archive |
| `0x10` | 4 | `int32 LE` | `solidMethod` | Compression method (`-2..5`) for solid body when `flags & 1 != 0` |
| `0x14` | 4 | `uint8[4]` | `reserved2` | Unused |
| `0x18` | 4 | `uint32 LE` | `solidCRC` | `JunCRC` of the compressed solid body `[bodyOff .. EOF)` |
| `0x1C` | 4 | `uint32 LE` | `hasSolidCRC` | Non-zero enables `solidCRC` check before solid decompression |
| `0x20` | 4 | `uint32 LE` | `commentLen` | Byte length of optional comment; body starts at `bodyOff = 36 + commentLen` |

### 2.2 Member Header (`124` bytes = `0x7C`)

Repeated back-to-back across `[bodyOff, fileSize)` in distributed mode, or across `[0, len(plainSolid))` in solid mode. Uncompressed member size is **not stored** in the header (except implicitly as `compSize` for `Store`, or inside self-framing codec headers).

| Offset | Size | Type | Field | Description |
|-------:|-----:|------|-------|-------------|
| `0x00` | 96 | `char[96]` | `name` | NUL-terminated ASCII filename (first NUL must be at index `>= 1`) |
| `0x60` | 4 | `int32 LE` | `method` | Compression method ID (`-2..5`) |
| `0x64` | 4 | `uint8[4]` | `reserved` | Unused |
| `0x68` | 4 | `uint32 LE` | `compSize` | Payload byte length immediately following this 124-byte header |
| `0x6C` | 4 | `uint32 LE` | `compCRC` | `JunCRC` of raw payload bytes |
| `0x70` | 4 | `uint32 LE` | `hasCompCRC` | Non-zero validates `compCRC` before decompression |
| `0x74` | 4 | `uint32 LE` | `origCRC` | `JunCRC` of decompressed output bytes |
| `0x78` | 4 | `uint32 LE` | `hasOrigCRC` | Non-zero validates `origCRC` after decompression |

---

## 3. `JunCRC` Checksum (`UNJAR.EXE @ 0x3819`)

JARCS does not use a polynomial CRC; instead it computes a **32-bit rolling bit-shifted additive sum** over a 24-entry shift cycle:

```c
static const uint8_t junCRCShifts[24] = {
    1, 7, 13, 19, 2, 8, 14, 20,
    3, 9, 15, 21, 4, 10, 16, 22,
    5, 11, 17, 23, 6, 12, 18, 0
};

uint32_t junCRC(const uint8_t *data, size_t len) {
    uint32_t crc = 0;
    int idx = 0;
    for (size_t i = 0; i < len; i++) {
        idx++;
        if (idx == 24) idx = 0;
        crc += (uint32_t)data[i] << junCRCShifts[idx];
    }
    return crc;
}
```

> **Empirical Quirk — Pre-Increment Index:** `idx` starts at `0` and is **incremented before indexing** `junCRCShifts`, so byte `0` shifts by `junCRCShifts[1] = 7`, byte `22` shifts by `0`, and byte `23` wraps around to `junCRCShifts[0] = 1`.

---

## 4. Compression Methods (`-2..5`)

| Method ID | Name | Framing / Endianness | Summary |
|----------:|------|----------------------|---------|
| `-2` | `Auto` | 4-byte `int32 LE` inner method + payload | Delegates to inner method (recursive, depth-capped) |
| `-1` | `Store` | Raw bytes | Uncompressed copy |
| `0` | `SIXPACK` | Self-terminating (EOS symbol `256`) | Philip G. Gage adaptive Huffman + 6-range LZSS |
| `1` | `LZHUF` | `"JU"` + `uint32 LE origSize` | Okumura/Yoshizaki adaptive `-lh1-` (4 KiB window) |
| `2` | `JUNRLE` | Until EOF | Fixed `0x00`-escape run-length encoding |
| `3` | `JUNRLE-2` | 1-byte `esc`, until EOF | Dynamic escape-byte run-length encoding |
| `4` | `JSW003` | `uint32 BE origSize`, `xa`, `xb` | Fixed-width MSB-first sliding-window LZ |
| `5` | `JSW004A` | `uint32 BE origSize`, `bits` | QScan single-byte ring-buffer index coder |

### Method `-2`: `Auto`
Reads a 4-byte signed little-endian `innerMethod` from `src[0..3]` and decompresses `src[4:]` using `innerMethod` (reference implementation caps nesting depth at `4`).

### Method `0`: `SIXPACK` (`UNJAR.EXE @ 0x6525..0x7410`)
Philip G. Gage's adaptive Huffman + LZSS codec:
- **Alphabet (`maxChar = 629`):** `0..255` literals, `256` EOS (`terminate`), `257..628` copy symbols (`6` distance tiers × `62` lengths `3..64`).
- **Distance Tiers:** `copyBits = [4, 6, 8, 10, 12, 14]`, `copyMin = [0, 16, 80, 336, 1360, 5456]`, `maxDist = 21,839`, circular window `maxBuf = maxDist + 64 = 21,903` bytes (zero-initialized).
- **Empirical Quirk — Mixed Bit Order:** Individual bits are pulled **MSB-first** from each input byte (`0x6525`) and used to walk the Huffman tree (`0 -> leftC`, `1 -> rghtC`), whereas multi-bit extra distance codes (`readCode(copyBits[t])`, `0x65E6`) assemble those bits **LSB-first** (`val |= (bit << i)` for `i = 0..n-1`)!
- **Adaptive Huffman Tree:** Root `1`, internal nodes `1..628` (`leftC[i] = 2*i`, `rghtC[i] = 2*i+1`), leaves `629..1257` (`leaf = 629 + sym`), all initial `freq[2..1257] = 1`. After decoding `sym`: increment `freq[leaf]`, recompute ancestor sums up to root `1` (if `freq[1] == 2000`, right-shift all `freq[1..1257] >>= 1`), then walk up swapping any node whose frequency exceeds its uncle's (`freq[a] > freq[uncle]`) and updating ancestor sums.
- **Copy Decode (`c >= 257`):**
  - `t = (c - 257) / 62`, `length = (c - 257) % 62 + 3` (`3..64`).
  - `dist = readCode(copyBits[t]) + length + copyMin[t]` (`1 <= dist <= 21903`).
  - Copy `length` bytes from `(wpos - dist) mod 21903`, appending to output and ring buffer.

### Method `1`: `LZHUF`
- **6-byte Header:** `src[0..1] = "JU"`, `src[2..5] = origSize` (`uint32 LE`).
- **Payload (`src[6:]`):** Standard 1989 Okumura/Yoshizaki adaptive `-lh1-` (MSB-first bitstream; 4 KiB ring buffer pre-filled with `0x20` spaces starting at `pos = 0`; 314-symbol adaptive Huffman tree with `freqLimit = 0x8000` reconstruction; symbols `>= 256` yield `length = sym - 253` (`3..60`) and static-prefix 6-bit high + 6-bit low position `dist + 1`).

### Method `2`: `JUNRLE` (`UNJAR.EXE @ 0x78C0`)
Byte-oriented RLE with fixed escape byte `0x00`:
- `b != 0x00` → emit literal `b`.
- `0x00, 0x00` → emit literal `0x00`.
- `0x00, cnt, val` (`cnt >= 1`) → emit `cnt` copies of `val`.

### Method `3`: `JUNRLE-2` (`UNJAR.EXE @ 0x7F7A`)
Byte-oriented RLE with a stream-selected escape byte (`src[0] = esc`; empty stream yields empty output):
- `b != esc` → emit literal `b`.
- `esc, esc` → emit literal `esc`.
- `esc, cntByte, val` (`cntByte != esc`): compute `cnt = (cntByte > esc) ? (cntByte - 1) : cntByte` (compensating for the reserved `esc` count slot) and emit `cnt` copies of `val`.

### Method `4`: `JSW003` (`UNJAR.EXE @ 0x8A9F..0x8CE5`)
Fixed-width MSB-first sliding-window LZ:
- **6-byte Header:** `origSize` (`uint32 BE`, `src[0..3]`), `xa` (`src[4]`, `1..16`, window bit width `winSize = 1 << xa`), `xb` (`src[5]`, `1..16`, length bit width).
- Zero-initialized ring buffer `win[winSize]`, `head = 0`. Repeat until `origSize` bytes are emitted:
  - Flag `1` + `8`-bit literal `b` → emit `b`, `win[head] = b`, `head = (head + 1) & (winSize - 1)`.
  - Flag `0` + `xa`-bit absolute ring index `pos` + `xb`-bit `length` (`1 <= length <= remaining`):
    > **Empirical Quirk — Non-Overlapping Snapshot Copy:** `JSW003` reads all `length` bytes from `win[(pos + i) & winMask]` into output and a temporary buffer **before** writing them into `win[head]`, so advancing `head` never clobbers unread source bytes within the same match.

### Method `5`: `JSW004A` (`UNJAR.EXE @ 0x96BF..0x98DE`)
QScan single-byte ring-buffer index coder:
- **5-byte Header:** `origSize` (`uint32 BE`, `src[0..3]`), `bits` (`src[4]`, `1..16`, `bufSize = 1 << bits`).
- Ring buffer `buf[bufSize]` initialized to `buf[i] = byte(i)` (mod 256), `head = 0`.
- MSB-first bitstream, repeated `origSize` times:
  - Flag `1` + `8`-bit literal `b`, **or** flag `0` + `bits`-bit index `idx` → `b = buf[idx & (bufSize - 1)]`.
  - Write `buf[head] = b`, `head = (head + 1) & (bufSize - 1)`, emit `b`.
