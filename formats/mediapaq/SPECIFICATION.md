# MasterClips / IMSI MediaPaq DCF Catalog (`.dcf` / `.paq`) Format Specification

> **Status:** Reverse-engineered container specification verified against real MasterClips / IMSI `.dcf` and `.paq` catalog archives.  
> **Reference implementation:** [mediapaq.go](mediapaq.go)

---

## 1. Overview

MediaPaq DCF/PAQ files (`EKIF` magic) are multimedia clipart catalog containers used by IMSI MasterClips. They store an object data area followed by a trailing Table of Contents (TOC) and a single NUL terminator byte. All multi-byte integers are **little-endian**.

```text
+------------------------------------------+  offset 0
| 12-byte File Header ("EKIF" + tocOffset) |
+------------------------------------------+  offset 12
| Media Record Extents (indexed & gaps)    |
+------------------------------------------+  offset tocOffset
| TOC Header (6 bytes) + TOC Entries       |
+------------------------------------------+  offset fileSize - 1
| Trailing 0x00 NUL terminator (1 byte)    |
+------------------------------------------+
```

---

## 2. File Header (12 bytes)

| Offset | Size | Endian | Field | Description |
|-------:|-----:|--------|-------|-------------|
| `0x00` | 4 | ASCII | `magic` | Literal `"EKIF"` (`45 4B 49 46`) |
| `0x04` | 4 | LE32 | `unknown` | Format flags / version |
| `0x08` | 4 | LE32 | `tocOffset` | Byte offset to TOC (`12 <= tocOffset <= fileSize - 7`) |

The very last byte of the file (`fileSize - 1`) must be `0x00`.

---

## 3. Table of Contents (at `tocOffset`)

| Offset | Size | Endian | Field | Description |
|-------:|-----:|--------|-------|-------------|
| `0x00` | 2 | LE16 | `entryCount` | Number of TOC entries |
| `0x02` | 4 | LE32 | `reserved` | Header metadata |
| `0x06` | variable | struct[] | `entries` | `entryCount` sequential TOC entries, ending cleanly at `fileSize - 1` |

Each TOC entry:

| Offset | Size | Endian | Field | Description |
|-------:|-----:|--------|-------|-------------|
| `+0x00` | 2 | LE16 | `marker` | Constant `0x009B` |
| `+0x02` | 4 | LE32 | `recordOffset` | Offset of record in object area (`>= 12`) |
| `+0x06` | 4 | LE32 | `recordLength` | Length of record (`recordOffset + recordLength <= tocOffset`) |
| `+0x0A` | 2 | LE16 | `nameLen` | Length of ASCII display name |
| `+0x0C` | `nameLen` | ASCII | `name` | Entry display name |

### Unindexed Extent Recovery
Real catalogs frequently contain valid media records in the gaps between TOC-indexed spans (`12 .. tocOffset`). Sorting TOC entries by `recordOffset` and walking both indexed spans and non-empty gaps recovers all records cleanly.

---

## 4. Record Formats

### Type A: Media Asset Record (`0x0096`)
| Offset | Size | Endian | Field | Description |
|-------:|-----:|--------|-------|-------------|
| `0x00` | 2 | LE16 | `recordSig` | `0x0096` |
| `0x02` | 4 | LE32 | `tag` | `0x00000023`, `0x00000024`, or `0x00000025` |
| `0x06` | 2 | LE16 | `appID` | `0x03E7` (`999`) |
| `0x08` | variable | ASCIIZ | `label` | NUL-terminated original filename / label |
| ... | variable | payload | `resources` | Optional preview image + optional native asset |

#### Embedded Preview & Native Asset Framing
1. **Preview image:** Preceded by a 4-byte LE32 `declLen` immediately before a recognized raster signature (`GIF87a`/`GIF89a` ending in `0x3B`, `BM` with matching BMP size, TIFF `II*\0`/`MM\0*`, JPEG `FF D8 FF` ending in `FF D9`, or PNG ending in `IEND`+CRC).
2. **Trailing framing after preview (`rem = len(rec) - (previewPos + declLen)`):**
   - `rem` in `{0, 6, 18}`: preview-only record (no native asset).
   - `rem > 6`, `LE32(rec[end:end+4]) == rem - 6`, `LE16(rec[end+4:end+6]) == 1`: native payload begins at `end + 6`.
   - `rem > 18`, `LE32(rec[end:end+4]) == rem - 18`: native payload begins at `end + 18`.
3. **Native-only record (no raster preview):** Look for marker `F7 FF FF FF` (`0xFFFFFFF7`) after `label`, followed by `LE32(nativeLen)` and `LE16(0x0001)` where `markerPos + 10 + nativeLen == len(rec)`.
4. **Native payload formats:**
   - Placeable WMF (`D7 CD C6 9A`) -> `.wmf`
   - Single-entry ZIP (`PK\x03\x04`) -> unwrap the single member inside the ZIP!
   - Otherwise classify by magic or fallback to the label's extension.

### Type B: DCT Catalog Index Record (225 bytes)
Starts with `00 00 00` followed by a NUL-terminated category/index string (`225` bytes total). Catalogs containing only metadata/index records yield a synthesized `catalog.txt` listing.
