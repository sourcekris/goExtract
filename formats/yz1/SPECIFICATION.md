# DeepFreezer / Yamazaki Zipper (`.yz1`) Format Specification

> **Status:** Clean-room specification reconstructed via static analysis of Yamazaki's `yzdec.exe` v1.06.1 and `Yz1.dll` v0.32, verified against real DeepFreezer v1.00, v1.05, v1.06, and Win32 SFX archives.  
> **Reference implementation:** [yz1.go](yz1.go)

---

## 1. Overview

DeepFreezer (`.yz1`, magic `yz01`) is a Japanese Windows/DOS/Linux archiver created by YAMAZAKI@BinaryTechnology (1997–2000). It achieves high compression ratios on text files using a custom **order-1 context-indexed LZ77** dictionary paired with **two static Huffman tables** shared across the entire archive.

High-level file layout:

```text
+--------------------------------------------+
| Optional SFX executable stub (PE / MZ)     |  (SFX only)
+--------------------------------------------+
| 20-byte Archive Header ("yz01"...)         |
+--------------------------------------------+
| 560-byte Huffman Code-Depth Tables         |  768 main + 128 length (5 bits each)
+--------------------------------------------+
| Compressed Directory Block                 |  decodes to dirBlockSize bytes
+--------------------------------------------+
| Compressed Payload Chunk 0                 |  consecutive files summing <= maxFileSize
| Compressed Payload Chunk 1                 |  (ring buffers reset per chunk;
| ...                                        |   bitstream & Huffman tables persist)
+--------------------------------------------+
| Optional 4-byte BE32 Archive Length Footer |  (SFX only: archiveStart = fileSize - 4 - footer)
+--------------------------------------------+
```

All multi-byte integers in headers and directory tables are **big-endian**. The compressed bitstream is **MSB-first**.

---

## 2. Archive Header (20 bytes)

| Offset | Size | Endian | Field | Description |
|-------:|-----:|--------|-------|-------------|
| `0x00` | 4 | ASCII | `magic` | Literal `"yz01"` (`79 7A 30 31`) |
| `0x04` | 2 | ASCII | `version` | Minor version digits, e.g. `"00"` (v1.00), `"05"` (v1.05), `"06"` (v1.06) |
| `0x06` | 1 | byte | `flags` | Bit 2 (`(flags >> 2) & 1 == 1`, typically `'4'` vs `'0'`) indicates password encryption |
| `0x07` | 1 | byte | `passCheck` | 8-bit password verification byte when encrypted (`'0'` when unencrypted) |
| `0x08` | 4 | BE32 | `totalSize` | Total uncompressed bytes (`dirBlockSize + sum(fileSizes)`) |
| `0x0C` | 4 | BE32 | `dirBlockSize` | Uncompressed size of the directory metadata block |
| `0x10` | 4 | BE32 | `fileCount` | Number of file entries in the archive |

### Self-Extracting (SFX) Archives
If offset `0` does not start with `"yz01"`, `yzdec.exe` reads the last 4 bytes of the file as a big-endian `uint32` `archiveLen` and seeks to `fileSize - 4 - archiveLen`, where the 20-byte `"yz01"` header begins (for Win32 PE SFX archives like `deepf106.exe`, this also aligns with the PE overlay offset).

### Password Encryption (when `(hdr[6] >> 2) & 1 == 1`)
The raw compressed stream bytes (starting at offset 20) are XORed with a repeating 4-byte key derived from the password string. The 4-byte key and 8-bit `passCheck` checksum are derived as follows (using signed `int8` characters `c` at 0-based index `i`, initialized with `n = len(password)`):

```c
uint32_t s = n, x = n, d = n, m = n;
uint8_t  chk = (uint8_t)n;
for (int i = 0; i < n; i++) {
    int32_t v = (int8_t)pass[i] ^ i;
    s += v;
    x ^= v;
    d -= v;
    m *= v;
    chk += (uint8_t)(pass[i] ^ (uint8_t)i);
}
uint32_t key32 = d * s + m + x; // XOR bytes are big-endian bytes of key32
// Valid password iff chk == hdr[7]
```

---

## 3. Bitstream Format

Bits are read **MSB-first** into a 32-bit lookahead register `window`:
- Initially primed by shifting in the first 4 bytes (`32` bits) in big-endian order.
- Advancing by `n` bits shifts `window` left by `n` and pulls the next `n` MSB-first bits from the input into the low `n` bits of `window`.
- Bytes past EOF are treated as `0x00`.

---

## 4. Static Huffman Tables

Immediately after the 20-byte header, the bitstream contains two tables of **5-bit unsigned weights** (`0..31`):
1. **Main table:** `768` weights (`0..767`, `3,840` bits).
2. **Length table:** `128` weights (`0..127`, `640` bits).

Total header table size: `(768 + 128) * 5 = 4,480` bits = **560 bytes**.

### Codeword Construction Algorithm
Each weight represents an initial tree depth/priority. Both tables are built identically from `weights[0..N-1]`:

1. Initialize `nodes[i] = { weight: weights[i], sym: i, next: -1 }`, `code[i] = 0`, `bitLen[i] = 0`.
2. Sort `nodes[0..N-1]` **ascending** by `(weight, sym)` (unsigned comparison).
3. For `bx = N - 2` down to `0`:
   - Walk linked list starting at `nodes[bx]`: for each leaf symbol `s`, set `bitLen[s]++` and `code[s] >>= 1` (prepend `0` bit at MSB).
   - Walk linked list starting at `nodes[bx+1]`: for each leaf symbol `s`, set `bitLen[s]++` and `code[s] = (code[s] >> 1) | 0x80000000` (prepend `1` bit at MSB).
   - Decrement `nodes[bx].weight` by `1` (unsigned 32-bit wraparound).
   - Append `nodes[bx+1]` to the tail of `nodes[bx]`'s linked list (`tail.next = bx + 1`).
   - Insertion-sort `nodes[bx]` leftwards into `nodes[0..bx-1]` while `merged.weight <= nodes[j].weight` (unsigned 32-bit comparison).

All resulting codewords are **MSB-aligned** in `uint32` (`code[s]` occupies the top `bitLen[s]` bits of the 32-bit word).

### Decoding Symbols
- **Main symbol (`0..767`):** Matches top `bitLen` bits of `window` against `code[s] >> (32 - bitLen)` (can be accelerated with a 12-bit / 4,096-entry lookup table over entries sorted ascending by `code`).
- **Length value (`decodeLength()`):**
  - Checks symbols `0..126` in order; matching symbol `s` yields value `s`.
  - Symbol `127` is an **escape** for longer matches:
    1. Read 5-bit `widthMinus1`; let `nBits = widthMinus1 + 1` (`1..32`).
    2. Read `nBits` MSB-first bits as the unsigned length value.

---

## 5. Order-1 Context-Indexed LZ77 Codec

Each compressed chunk (the directory block, and each file batch) is decoded independently by resetting the dictionary state while **continuing** on the same bitstream and Huffman tables.

### Dictionary State (Reset per Chunk)
- `N = 256` slots per 1-byte context (`0..255`).
- `posTable[256][256]`: stores `prevPos + 1` (1-based offset into the current chunk's output buffer; `0` means empty).
- `lenTable[256][256]`: stores the length of the token (`1` for a literal, `matchLen` for a match) emitted immediately after `out[prevPos]`.
- `cursor[256]`: next ring-buffer write index (`0..255`) for each byte value.
- `outPos = 0`, `prevPos = 0`.

### Main Decode Loop (while `outPos < chunkSize`)
1. Decode main symbol `sym` (`0..767`).
2. Dispatch by range:
   - **`sym >= 512` (Literal):**
     - `out[outPos++] = byte(sym - 512)`
     - `matchLen = 1`
   - **`0 <= sym < 256` (Explicit-Length Backreference):**
     - `matchLen = decodeLength() + 2`
     - `pb = out[prevPos]`
     - `slot = (cursor[pb] + sym) % 256`
     - `srcPos = posTable[pb][slot]`
     - Copy `matchLen` bytes forward byte-by-byte from `out[srcPos .. srcPos+matchLen-1]` to `out[outPos .. outPos+matchLen-1]` (overlapping self-copy is allowed when `srcPos < outPos`).
     - `outPos += matchLen`
   - **`256 <= sym < 512` (Reused-Length Backreference with Oldest-Slot Rescue):**
     - `pb = out[prevPos]`
     - `slot = (cursor[pb] + sym) % 256` (equivalent to `(cursor[pb] + (sym - 256)) % 256`)
     - `matchLen = lenTable[pb][slot]`
     - `srcPos = posTable[pb][slot]`
     - **Slot rescue:** if `posTable[pb][cursor[pb]] != 0`, copy `posTable[pb][cursor[pb]]` and `lenTable[pb][cursor[pb]]` into `posTable[pb][slot]` and `lenTable[pb][slot]` before the ring-buffer update overwrites `cursor[pb]`.
     - Copy `matchLen` bytes forward byte-by-byte from `out[srcPos]` to `out[outPos]`.
     - `outPos += matchLen`
3. **Dictionary update:**
   - If `prevPos < outPos - 1`:
     - `b = out[prevPos]`
     - `posTable[b][cursor[b]] = prevPos + 1`
     - `lenTable[b][cursor[b]] = matchLen`
     - `cursor[b] = (cursor[b] + 1) % 256`
     - `prevPos = outPos - 1`

### Integrity Checks
DeepFreezer stores no CRC-16/CRC-32. Instead, valid streams satisfy:
- Every decoded symbol matches a valid Huffman code.
- Every backreference has `1 <= srcPos < outPos` and `outPos + matchLen <= chunkSize`.
- `sum(fileSizes)` equals `totalSize - dirBlockSize`.

---

## 6. Directory Block & Multi-Chunk File Batching

### Decompressed Directory Block (`dirBlockSize` bytes)
| Offset | Size | Endian | Field |
|-------:|-----:|--------|-------|
| `0` | `4 * fileCount` | BE32[] | `fileSizes[0..fileCount-1]` |
| `4 * fileCount` | `4 * fileCount` | BE32[] | `fileTimes[0..fileCount-1]` (Unix epoch seconds) |
| `8 * fileCount` | remaining | ASCII/Shift-JIS | `fileCount` NUL-terminated relative paths (`\` separator) |

> **Shift-JIS quirk:** When converting `\` (`0x5C`) path separators to `/`, decoders must skip the second byte following Shift-JIS lead bytes (`(b & 0xF0)` in `{0x80, 0x90, 0xE0}`), because `0x5C` can occur as a Shift-JIS trail byte.

### Solid Chunk Batching
Let `maxFileSize = max(fileSizes[0..fileCount-1])`. DeepFreezer greedily packs consecutive files into chunks whose combined uncompressed size does not exceed `maxFileSize`:

```text
i = 0
while i < fileCount:
    start = i
    chunkSize = 0
    while i < fileCount and chunkSize + fileSizes[i] <= maxFileSize:
        chunkSize += fileSizes[i]
        i++
    chunk = decodeChunk(chunkSize)   // resets ring buffers, keeps bitstream & Huffman tables
    slice chunk into files[start .. i-1] according to fileSizes[]
```
