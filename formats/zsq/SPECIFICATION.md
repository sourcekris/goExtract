# ZSQ / ZSQUSQ (`"WACK"`, `.tzt`) Format Specification

> **Status:** Complete specification covering the 1985 ZSQ (`ZSQUSQ`) single-file compressed archive format, its `"WACK"` header, 16-bit additive checksum, MSB-first 12-bit code packing, and SEA ARC Method 5 ("ARC5-LZW") 12-bit mid-square hashed LZW dictionary.  
> **Reference implementation:** [zsq.go](zsq.go) (with [crc16.go](../../pkg/codec/crc16/crc16.go) and [archtime.go](../../pkg/codec/archtime/archtime.go))

---

## 1. Archive Layout

Header integer fields are **little-endian**. Compressed 12-bit LZW codes are packed **big-endian (MSB-first)**.

```text
+----------------------------------------------------+
| Fixed Header Lead (8 bytes)                        |  offset 0x00
|   "WACK" (4B) + checksum (LE16) + hdrLen (LE16)    |
+----------------------------------------------------+
| Variable Metadata (hdrLen bytes, 5..260)           |  offset 0x08
|   dosDate (LE16) + dosTime (LE16) + filename       |
+----------------------------------------------------+
| 12-Bit Packed Mid-Square Hashed LZW Stream         |  offset 8 + hdrLen .. EOF
|   (uncompressed size not stored; decode to EOF)    |
+----------------------------------------------------+
```

---

## 2. File Header (`8 + hdrLen` bytes, minimum `14` bytes)

| Offset | Size | Type | Field | Description |
|-------:|-----:|------|-------|-------------|
| `0x00` | 4 | `char[4]` | `magic` | `"WACK"` (`57 41 43 4B`) |
| `0x04` | 2 | `uint16 LE` | `checksum` | **16-bit unsigned byte sum** (`Sum16`, modulo `65536`) of all uncompressed payload bytes |
| `0x06` | 2 | `uint16 LE` | `hdrLen` | Byte length of the variable metadata section (`5 <= hdrLen <= 260`; `8 + hdrLen <= fileSize`) |
| `0x08` | 2 | `uint16 LE` | `dosDate` | MS-DOS packed modification date (bits 15..9 = year-1980, bits 8..5 = month, bits 4..0 = day) |
| `0x0A` | 2 | `uint16 LE` | `dosTime` | MS-DOS packed modification time (bits 15..11 = hour, bits 10..5 = minute, bits 4..0 = sec/2) |
| `0x0C` | `hdrLen - 4` | `char[]` | `name` | NUL-terminated printable ASCII filename (`0x20..0x7E`, non-empty after stripping trailing NUL/whitespace) |

> **Timestamp Field Order:** Unlike ZIP or LHA headers (which place `dosTime` before `dosDate`), ZSQ stores **`dosDate` first (`0x08`) followed by `dosTime` (`0x0A`)**.

Uncompressed output size is **not** stored in the header; decoding terminates at the end of the 12-bit code stream and verifies `Sum16(output) == checksum`.

---

## 3. 12-Bit MSB-First Code Packing

Pairs of 12-bit codes `(c0, c1)` are packed big-endian across every 3 bytes `[b0, b1, b2]`:

```text
Byte 0: [ c0 bits 11..4 ]
Byte 1: [ c0 bits 3..0  | c1 bits 11..8 ]
Byte 2: [ c1 bits 7..0  ]
```

- First code of a pair requires `pos + 2 <= len(src)`: `c0 = (uint16(b0) << 4) | (uint16(b1) >> 4)`, saving `nib = b1 & 0x0F`.
- Second code of a pair requires `pos < len(src)`: `c1 = (uint16(nib) << 8) | uint16(b2)`.
- If fewer bytes remain than required for the next 12-bit code (including a trailing 0-padded low nibble after an odd number of codes), the stream terminates cleanly.

---

## 4. 12-Bit Mid-Square Hashed LZW (`ARC5-LZW`)

> **Empirical Quirk — Hashed Dictionary Including Single-Byte Roots:** Standard LZW assigns codes `0..255` directly to literal bytes and allocates multi-byte phrases sequentially from `256` upward. ZSQ (matching SEA ARC Method 5) instead stores **all 4,096 dictionary entries — including the initial 256 single-byte literals — inside an open-addressed 4,096-slot hash table**, using the **hash table slot index (`0x000..0xFFF`) directly as the 12-bit wire code**!

### Table Structure (`4,096` slots, `noPred = 0xFFFF`)
Each slot holds `{ used bool, next uint16, parent uint16, value byte }`.

### Mid-Square Hash Function
```c
uint16_t midSquareHash(uint16_t pred, uint8_t foll) {
    uint64_t local = (uint16_t)(pred + (uint16_t)foll) | 0x0800;
    return (uint16_t)(((local * local) >> 6) & 0x0FFF);
}
```
Note the exact **16-bit unsigned wraparound** of `pred + foll` *before* ORing with `0x0800`: for root insertions (`pred = 0xFFFF`), `uint16(0xFFFF + i)` wraps to `(i - 1) & 0xFFFF` (`0xFFFF` for `i = 0`, `0x0000` for `i = 1`, etc.), and squaring requires at least 32-bit intermediate precision before shifting right by `6`.

### Insertion & Collision Resolution (`insert(pred, foll)`)
1. Compute `idx = midSquareHash(pred, foll)`.
2. If `!tab[idx].used`:
   - Store `{ used: true, next: 0, parent: pred, value: foll }` at `tab[idx]`, increment `codeCount`, return `idx`.
3. Otherwise (collision):
   - Follow the existing chain to its tail: `while tab[idx].next != 0 { idx = tab[idx].next }` (rejecting cycles exceeding `4,096` steps).
   - Start probing at **`probe = (idx + 101) & 0x0FFF`**, then probe linearly **`probe = (probe + 1) & 0x0FFF`** until an unused slot `!tab[probe].used` is found.
   - Link `tab[idx].next = probe`, store `{ used: true, next: 0, parent: pred, value: foll }` at `tab[probe]`, increment `codeCount`, return `probe`.

### Dictionary Initialization & Freezing
- Before reading any codes, populate all 256 root single-byte entries in strictly ascending byte order:
  ```text
  for i = 0 .. 255:
      insert(0xFFFF, byte(i))
  ```
  Because insertion order resolves collisions deterministically, roots occupy 256 fixed non-contiguous slot indices across `0..4095`.
- **No Clear/Reset Code:** Once `codeCount == 4096`, the dictionary is **frozen** for the remainder of the file (decoding continues without inserting new entries).

### Decoding Algorithm
1. Read `first` (12-bit code); if stream is empty, return empty output. Verify `tab[first].used && tab[first].parent == 0xFFFF`.
2. Set `oldCode = first`, `finChar = tab[first].value`; emit `finChar`.
3. Loop while another 12-bit `inCode` is available:
   - Set `code = inCode`, `unknown = false`.
   - **KwKwK special case:** If `!tab[code].used`: set `lastChar = finChar`, `code = oldCode`, `unknown = true`.
   - Walk `parent` pointers back to `noPred` (`0xFFFF`), pushing `tab[code].value` onto a `4,096`-byte LIFO stack (rejecting chains longer than `4,096` or pointing to unused slots).
   - Set `finChar = tab[code].value` (the first byte of the decoded string) and emit `finChar`, followed by popping and emitting all bytes on the stack.
   - If `unknown`: set `finChar = lastChar` and emit `finChar`.
   - If `codeCount < 4096`: call `insert(oldCode, finChar)`.
   - Set `oldCode = inCode`.
4. Verify `Sum16(output) == checksum` (16-bit unsigned sum of all emitted bytes).
