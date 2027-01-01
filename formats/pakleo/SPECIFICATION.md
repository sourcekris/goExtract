# PAKLEO / LEOLZW (`.pll`) Format Specification

> **Status:** Complete archive, CRC-32/PL, and `-ll1-` LZW specification for Leonardus Leonardi / ThunderSoft's PAKLEO v1.05/v1.06 DOS archiver and `PLL2EXE` self-extracting executables.  
> **Reference implementation:** [pakleo.go](pakleo.go)

---

## 1. Archive Layout

All multi-byte integers are **little-endian**.

```text
+----------------------------------------------------+
| 37-byte ASCII Preamble:                            |
|   "LEOLZW - (c) Leonardus Leonardi 1993\x1A"       |
+----------------------------------------------------+
| Member 1 Header + Filename + Payload               |
| Member 2 Header + Filename + Payload               |
| ...                                                |
| Optional End-of-Archive Marker (0x00)              |
+----------------------------------------------------+
```

> **Note:** Check the first 6 bytes (`"LEOLZW"`) and skip the full 37-byte preamble (ending with DOS `^Z` `0x1A`) to reach the first member header. Some archives terminate immediately at EOF while others end with a single `0x00` byte.

### Self-Extracting Archives (`PLL2EXE`)
`PLL2EXE` prepends an MZ DOS extractor stub directly ahead of the 37-byte `"LEOLZW..."` preamble. Scanning past the MZ header for `"LEOLZW"` and verifying the member chain cleanly identifies embedded PAKLEO SFX archives.

---

## 2. Member Header

Each member header has 26 fixed bytes followed by a variable-length DOS path:

| Offset | Size | Type | Description |
|-------:|-----:|------|-------------|
| `0` | 2 | `uint16 LE` | Header size / lead bytes (non-zero; `0x00` byte signals end of archive) |
| `2` | 5 | `char[5]` | Compression method ID: `"-ll0-"` (Store) or `"-ll1-"` (LZW) |
| `7` | 4 | `uint32 LE` | `compSize`: compressed payload length in bytes |
| `11` | 4 | `uint32 LE` | `origSize`: uncompressed payload length in bytes |
| `15` | 2 | `uint16 LE` | `dosTime`: MS-DOS packed modification time |
| `17` | 2 | `uint16 LE` | `dosDate`: MS-DOS packed modification date |
| `19` | 2 | `uint16 LE` | `dosAttr`: MS-DOS file attributes |
| `21` | 4 | `uint32 LE` | `crc32`: **CRC-32/PL** of the uncompressed file |
| `25` | 1 | `uint8` | `nameLen`: length of the filename/relative path in bytes (`>= 1`) |
| `26` | `nameLen` | `char[]` | Filename (may include subdirectory components separated by `\`) |

Payload immediately follows at `pos + 26 + nameLen` for `compSize` bytes.

---

## 3. Checksum: CRC-32/PL

PAKLEO uses the standard reflected IEEE 802.3 CRC-32 polynomial (`0xEDB88320`), **without** initial pre-conditioning or final bitwise inversion:
- Initial CRC register: `0x00000000` (not `0xFFFFFFFF`)
- Final XOR: `0x00000000` (not `0xFFFFFFFF`)

In terms of Go's standard `crc32.Update(crc, crc32.IEEETable, data)` (which wraps the raw shift register with `^` on entry and exit):

```go
crc32PL = ^crc32.Update(^uint32(0), crc32.IEEETable, data)
```

---

## 4. Compression Methods

### `"-ll0-"`: Store
Raw uncompressed bytes (`compSize == origSize`).

### `"-ll1-"`: MSB-First Explicit-Width LZW (`9..14` bits)
- **Bit order:** **MSB-first** stream (bytes shifted into the low 8 bits of an accumulator; codes extracted from the top `codeBits` bits).
- **Initial state:** `codeBits = 9`, `nextCode = 259`, `maxBits = 14` (`16384` entries).
- **Control codes:**
  - `256` (`STOP`): end of stream (verify `outPos == origSize`).
  - `257` (`INC`): increment `codeBits` by `1` (must not exceed `14`). Notice bit-width increases are signalled explicitly rather than implicitly at power-of-two dictionary boundaries.
  - `258` (`CLEAR`): reset `codeBits = 9`, `nextCode = 259`, and clear previous-code state.
- **Dictionary decoding:** Standard Welch LZW with KwKwK handling (`code == nextCode` expands as `string(oldCode) + firstChar`). When `nextCode < 16384`, add `(oldCode, firstChar)` at `nextCode++` after emitting each non-initial symbol.
