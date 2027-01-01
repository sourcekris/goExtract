# DJarc (`.dja`) & DJcomp (`.djc`) Format Specification

> **Status:** Complete container and LZW codec specification for the Merit Software / Polarware DOS `DJarc` multi-file archive and `DJcomp` standalone compressed stream format (used in titles such as *Electric Crayon*).  
> **Reference implementation:** [djarc.go](djarc.go)

---

## 1. Two Container Variants

All multi-byte integers are **little-endian**. A file may be either a standalone `DJcomp` compressed member or a multi-file `DJarc` archive whose members are themselves `DJcomp` streams (or raw entries).

### Variant A: Standalone `DJcomp` Stream
```text
+------------------------------------------+
| Magic "DJcomp\x00\x00" (8 bytes)         |
| Filename char[14] (NUL-padded ASCII)     |
| method   (uint16 LE: 0=Store, 1=LZW)     |
| origSize (uint32 LE)                     |
| flags    (uint32 LE)                     |
+------------------------------------------+
| Payload (remainder of stream / entry)    |
+------------------------------------------+
```
Total header size: **32 bytes**.

### Variant B: Multi-File `DJarc` Archive
```text
+------------------------------------------+
| Magic "DJarc \x00\x00" (8 bytes)         |
| count (uint16 LE: number of entries)     |
+------------------------------------------+
| Directory Table (count * 21 bytes):      |
|   offset (uint32 LE)                     |
|   size   (uint32 LE)                     |
|   name   char[13] (NUL-padded DOS 8.3)   |
+------------------------------------------+
| Entry 1 Data (at entry[0].offset)        |
| ...                                      |
| Entry N Data (at entry[N-1].offset)      |
+------------------------------------------+
```
Each directory entry points to `size` bytes at `offset`. If those bytes begin with `"DJcomp\x00\x00"`, they are parsed as a `DJcomp` header + compressed payload (using the directory name as fallback if the inner filename is blank); otherwise the slice is treated as raw stored data.

---

## 2. Compression Methods

### Method 0: Stored
Raw uncompressed bytes (`origSize` bytes starting at `payloadOff`).

### Method 1: GIF-Style LSB-First LZW (`9..12` bits)
- **Bit order:** **LSB-first** byte stream.
- **Dictionary size:** `4096` entries (`12` bits max); `0..255` are literal bytes.
- **Special codes:**
  - `256` (`CLEAR`): reset `codeBits = 9`, `nextCode = 258`, clear previous-code state.
  - `257` (`EOI`): end of compressed stream.
- **Implicit width bump:** Immediately after adding entry `nextCode` (before reading the next code), if `nextCode == (1 << codeBits)` and `codeBits < 12`, increment `codeBits` by `1` (classic GIF "early-change" / decoder-side bump timing: width jumps from `9 -> 10` when `nextCode` reaches `512`, `10 -> 11` at `1024`, `11 -> 12` at `2048`).
- **Dictionary full:** Once `nextCode == 4096`, stop adding entries until a `256` (`CLEAR`) code arrives. Standard KwKwK handling applies (`code == nextCode` emits `string(oldCode) + firstChar`).
