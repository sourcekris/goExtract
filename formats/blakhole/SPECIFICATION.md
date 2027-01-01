# ZipTV BlakHole (`.bh`) Format Specification

> **Status:** Reverse-engineered container specification verified against real ZipTV BlakHole `.bh` samples.  
> **Reference implementation:** [blakhole.go](blakhole.go)

---

## 1. Overview

BlakHole (`.bh`) is a legacy Windows archive format created by **ZipTV** compression components. An archive consists of a sequential stream of self-describing member records, each with a variable-length local header followed immediately by its compressed payload. All multi-byte integers are **little-endian**.

```text
+-----------------------------------+
| Member 1 Header (hdrSize bytes)   |
| Member 1 Payload (compSize bytes) |
+-----------------------------------+
| Member 2 Header (hdrSize bytes)   |
| Member 2 Payload (compSize bytes) |
+-----------------------------------+
| ...                               |
+-----------------------------------+
| Optional <= 4 bytes EOF padding   |
+-----------------------------------+
```

---

## 2. Member Header Layout

Minimum fixed header size is **37 bytes**, followed by the member filename and optional comment.

| Offset | Size | Endian | Field | Description |
|-------:|-----:|--------|-------|-------------|
| `0x00` | 4 | raw | `magic` | `"BH\x05\x07"` (`42 48 05 07`) |
| `0x04` | 2 | LE16 | `hdrSize` | Total header size in bytes (`>= 37 + nameLen + commentLen`) |
| `0x06` | 2 | LE16 | `version` | Version / min-version bytes |
| `0x08` | 2 | LE16 | `flags` | Bit 0 (`0x0001`): password-encrypted entry |
| `0x0A` | 1 | u8 | `method` | Compression method: `0` = Store, `8` = raw DEFLATE (RFC 1951) |
| `0x0B` | 4 | LE32 | `dosDateTime` | MS-DOS date/time stamp |
| `0x0F` | 4 | LE32 | `compSize` | Compressed payload length in bytes |
| `0x13` | 4 | LE32 | `origSize` | Uncompressed payload length in bytes |
| `0x17` | 4 | LE32 | `crc32` | Standard IEEE 802.3 CRC-32 of uncompressed data |
| `0x1B` | 4 | LE32 | `extAttr` | External file attributes (bit 4 / `0x10` = directory) |
| `0x1F` | 2 | LE16 | `reserved` | Internal attributes / reserved |
| `0x21` | 2 | LE16 | `nameLen` | Length of filename field in bytes |
| `0x23` | 2 | LE16 | `commentLen` | Length of comment field in bytes |
| `0x25` | `nameLen` | ASCII | `name` | Relative path (trailing NULs trimmed; `\` or `/` separators) |
| `0x25+nameLen` | `commentLen` | ASCII | `comment` | Optional member comment |

The compressed payload begins at `memberOffset + hdrSize` and spans `compSize` bytes.

---

## 3. Extraction Notes

- **Directory detection:** An entry is a directory if `(extAttr & 0x10) != 0` or its raw name ends with `/` or `\`.
- **Methods:**
  - `0` (`Store`): raw uncompressed bytes (`compSize == origSize`).
  - `8` (`Deflate`): raw RFC 1951 DEFLATE stream (no zlib/gzip wrapper).
- **Integrity:** Verify `CRC-32/IEEE(uncompressed) == crc32` and `len(uncompressed) == origSize`.
- **Trailing bytes:** Some real-world `.bh` archives carry up to 4 trailing bytes after the final valid member.
