# Amiga Shrink (`IFF-CDAF`, `.shr`) Format Specification

> **Status:** Reverse-engineered specification reconstructed from Matthias Meixner's Amiga Shrink archiver and `libxad` `IFF-CDAF`, verified bit-for-bit against `unar` across real `.shr` archives.  
> **Reference implementation:** [shrink.go](shrink.go)

---

## 1. IFF-CDAF Container Layout

Amiga Shrink uses an Amiga IFF `FORM` container with form type `"CDAF"`. All integers are **big-endian**, and all IFF chunk payloads are **word-aligned** (padded with 1 byte if odd length).

```text
+--------------------------------------------+
| "FORM" (4B) + formLen (BE32) + "CDAF" (4B) |
+--------------------------------------------+
| "NAME" (4B) + nameLen (BE32) + "shrink..." |  padded to even length
+--------------------------------------------+
| Entry 1:                                   |
|   "FILE" chunk (30B header + padded name)  |
|   [Optional "NOTE" comment chunk]          |
|   "BODY" chunk (compressed/stored data)    |
+--------------------------------------------+
| Entry 2 ...                                |
+--------------------------------------------+
```

> **Real-world `formLen` quirk:** Original Amiga Shrink writes `formLen = fileSize - 4` instead of the standard IFF `fileSize - 8`. Decoders must clamp `formEnd = 8 + formLen` to `fileSize` whenever `formEnd` overshoots `fileSize` by up to 4 bytes.

### `NAME` Chunk
Must start with ASCII `"shrink"` (`nameLen >= 6`).

### `FILE` Chunk Header (30 bytes fixed + variable padded filename)

| Offset | Size | Endian | Field | Description |
|-------:|-----:|--------|-------|-------------|
| `0x00` | 4 | ASCII | `chunkID` | `"FILE"` |
| `0x04` | 4 | BE32 | `chunkSize` | Chunk payload length (`>= 22`) |
| `0x08` | 1 | u8 | `reserved` | Header flags |
| `0x09` | 1 | u8 | `method` | `0` = Store; `1..12` = DeShrink with window size `1 << (10 + method)` (2 KiB .. 4 MiB) |
| `0x0A` | 1 | u8 | `flags` | Entry flags |
| `0x0B` | 1 | u8 | `deleted` | `255` (`0xFF`) marks a deleted entry (skip during listing/extraction) |
| `0x0C` | 2 | BE16 | `attr` | Amiga protection bits / attributes |
| `0x0E` | 4 | BE32 | `origSize` | Uncompressed file size in bytes |
| `0x12` | 6 | u8[6] | `modTime` | `[year-1900, month(1..12), day(1..31), hour, minute, second]` (UTC) |
| `0x18` | 2 | BE16 | `crc16` | `CRC-16/ARC` (poly `0xA001` reflected, init `0x0000`) when non-zero |
| `0x1A` | 4 | BE32 | `reserved2` | Padding / extra metadata |
| `0x1E` | variable | ASCII | `name` | Length `((chunkSize - 22) + 1) & ~1`, NUL-padded |

### `BODY` Chunk
- For `method == 0` (`Store`): raw uncompressed bytes (`origSize` bytes).
- For `method == 1..12` (`DeShrink`): a 4-byte prefix (skipped) followed by the DeShrink arithmetic bitstream (`body[4:]`).

---

## 2. DeShrink Adaptive Arithmetic + LZ77 Codec

### Range Coder State
- `bitbuf`: initialized to first 4 bytes of compressed stream (big-endian `uint32`).
- `bitcount`: initialized to `0x80000000`.
- Renormalization: while `bitcount < 0x01000000`, shift `bitbuf = (bitbuf << 8) | nextByte()` and `bitcount <<= 8`.
- Auxiliary equiprobable bit reader (`getBits(n)`): splits `bitcount >>= 1` per bit; if `bitbuf >= bitcount`, bit is `1` and `bitbuf -= bitcount`, else `0`, renormalizing after each bit.

### Frequency Tree (`data[1..1007]`)
- Complete binary cumulative-frequency tree with `504` leaves at indices `504..1007` (symbol `sym` lives at leaf `504 + sym`) and internal node sums `data[i] = data[2*i] + data[2*i+1]` with total frequency at `data[1]`.
- Initial weights:
  - Leaves `0..260`: `3` for printable ASCII `32..126`, `1` otherwise.
  - Leaves `260` (`data[764]`) and `393` (`data[897]`): `1`.
  - Additional match symbols are dynamically activated (weight `+1`) as output position `pos` crosses progressive window thresholds (`j = 0..47`, then `60, 124, 252, ...`).
- After decoding leaf `m`, add `inc = 3 + (data[1] >> 10)` up to root; whenever `data[1] >= 0x2000`, halve all non-zero leaves (`(w >> 1) + 1`) and rebuild sums.

### Symbol Table (`sym = m - 504`, `0..503`)
Uses base-offset table `shrinkData[k] = (4 << k) - 4` for `k = 0..14` (`0x0000, 0x0004, 0x000C, ..., 0xFFFC`).

| Symbol Range | Meaning | Length (`cnt`) | Distance (`dist`) |
|--------------|---------|----------------|-------------------|
| `0..255` | Literal byte `byte(sym)` | `1` | — |
| `256..259` | RLE repeat of previous byte (`k = sym - 256`) | `2 + getBits(k+2) + shrinkData[k]` | `1` |
| `260` | Long RLE repeat of previous byte | `getBits(16)` | `1` |
| `261..308` | 2-byte match | `2` | `sym - 259` (`2..49`) |
| `309..336` | 3-byte match (`k = sym - 309`) | `3` | `((getBits(k>>2) << 2) \| (k & 3)) + shrinkData[k>>2] + 3` |
| `337..392` | Long match (`t = sym - 337`, `k = t / 14`, `r = t % 14`) | `getBits(k+2) + shrinkData[k] + 8` | `getBits(r+2) + shrinkData[r] + cnt` |
| `393` | Arbitrary escape match | `getBits(16)` | `getBits(16)` |
| `394..419` | 4-byte match (`k = sym - 394`) | `4` | `((getBits(1+(k>>1)) << 1) \| (k & 1)) + shrinkData[k>>1] + 4` |
| `420..447` | 5-byte match (`k = sym - 420`) | `5` | same formula `+ 5` |
| `448..475` | 6-byte match (`k = sym - 448`) | `6` | same formula `+ 6` |
| `476..503` | 7-byte match (`k = sym - 476`) | `7` | same formula `+ 7` |

Matches copy `cnt` bytes forward from circular buffer `window[(pos - dist) & (winSize - 1)]`, updating `window` as each byte is emitted.
