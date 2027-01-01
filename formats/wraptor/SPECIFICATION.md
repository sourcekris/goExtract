# Commodore 64/128 WRAptor (`.wra` / `.wr3`) Format Specification

> **Status:** Reverse-engineered specification of Bill Lucier's C64/C128 WRAptor archiver, including dynamic-width absolute-offset LZSS decompression and GEOS Convert 2.5 (`.cvt`) container reconstruction.  
> **Reference implementation:** [wraptor.go](wraptor.go)

---

## 1. Archive Structure

A WRAptor archive is a concatenation of self-framed file entries, each beginning with the 4-byte signature `"\xFFBL\xFF"` (Bill Lucier's initials).

```text
+---------------------------------------+
| Magic "\xFFBL\xFF" (4 bytes)          |
| Filename (ASCII/PETSCII, NUL-term)    |
| File Type (1 byte: 1..4)              |
| Dynamic-Width LZSS Bitstream          |  MSB-first, ends on EOF code, byte-aligned
| Trailing Checksum (2 bytes)           |
+---------------------------------------+
| Next Entry ...                        |
+---------------------------------------+
```

### File Type Byte
| Value | C64 Type | Output Extension |
|------:|----------|------------------|
| `1` | `SEQ` (Sequential) | `.seq` |
| `2` | `PRG` (Program) | `.prg` |
| `3` | `USR` (User / sometimes GEOS) | `.usr` (or `.cvt` if GEOS signature detected) |
| `4` | `GEOS` (GEOS file) | `.cvt` |

---

## 2. Dynamic-Width Absolute-Offset LZSS Codec

Bits are read **MSB-first** (`bit 7` down to `bit 0` of each byte). Unlike typical sliding-window LZSS that encodes relative distances, WRAptor encodes **1-based absolute offsets from the start of the decompressed file**, widening the offset field width dynamically on demand.

- Initial offset bit width: `readBits = 8`.
- Loop until EOF marker:
  1. Read 1 tag bit `tb`:
     - **`tb == 0` (Literal):** Read 8 bits and append that byte to `out`.
     - **`tb == 1` (Match or Control):** Read `readBits` bits as unsigned `dictOff`:
       - **`dictOff == 0` (Control code):** Read 1 control bit `flag`:
         - `flag == 0`: **End of stream** — stop decoding and align to the next byte boundary.
         - `flag == 1`: **Widen offset field** — increment `readBits++` (capped at 24 bits for safety).
       - **`dictOff > 0` (Backreference):**
         - Read 5 bits as `repLen` (`0..31`).
         - Copy `repLen` bytes forward starting at 0-based index `dictOff - 1` (`out[dictOff - 1 + i]`, appending `0x00` if past current length).
- After byte-aligning past the EOF control code, skip the **2-byte trailing checksum** to reach the start of the next `"\xFFBL\xFF"` entry.

---

## 3. GEOS & USR Post-Processing

### GEOS Detection & Convert 2.5 (`.cvt`) Reconstruction
An entry is treated as GEOS if `ftype == 4`, **or** if `ftype == 3` (`USR`) and the decompressed stream has `len(dec) > 11 && dec[1] != 0 && dec[9] == 0x03 && dec[10] == 0x15` (the GEOS icon header signature at the start of the 254-byte info block).

Decompressed GEOS payload layout:
- `dec[0..9]`: 9-byte GEOS directory tail (byte `0` = structure: `0` = sequential, `1` = VLIR; bytes `1..8` = GEOS type, timestamp, etc.).
- `dec[9..263]`: 254-byte GEOS info block (`info[0x42]` holds the C64 file type byte, defaulting to `0x83` if zero).
- If VLIR (`dec[0] == 1`): `dec[263..517]` is the 254-byte VLIR record table, followed by record data sectors.
- Otherwise (Sequential): `dec[263..]` is sequential file data.

To emit a standard GEOS **Convert 2.5 (`.cvt`)** file, prepend a 30-byte Commodore 1541 directory entry header (`fileType`, dummy T/S `01 01`, 16-byte `0xA0`-padded filename, dummy info T/S `01 02`, and `dec[0..9]`), followed by the 254-byte info block, optional 254-byte VLIR record table, and payload bytes.

### Non-GEOS `USR` Header Stripping
Some non-GEOS `USR` entries carry a 9-byte zeroed/timestamp prefix (`dec[0] in {0,1}`, `dec[1] == 0`, `dec[2..6] < 100`) before the raw `USR` body; strip those 9 bytes to recover the raw file payload.
