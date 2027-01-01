# HPACK Level 1 (`.hpk`) Format & LZA Codec Specification

> **Status:** Complete Level 1 archive & LZA codec specification based on Peter Gutmann's HPACK v0.78/v0.79 (`ARCHIVE_TYPE = 3`, LZA' release), including the de-obfuscated order-1/order-0 adaptive LRU literal model (`lza/model.c`) and signed security trailer layout.  
> **Reference implementation:** [hpack.go](hpack.go), [lza.go](lza.go)

---

## 1. Archive Layout

All multi-byte integers in HPACK are **big-endian**.

```text
+------------------------------------------+
| Magic "HPAK" (4 bytes)                   |
+------------------------------------------+
| File 1 data  [+ File 1 auxData tags]     |
| ...                                      |
| File N data  [+ File N auxData tags]     |
+------------------------------------------+
| Dir 1 data .. Dir M data (optional)      |
+------------------------------------------+
| Directory Block (dirInfoSize bytes):     |
|   - M directory headers                  |
|   - N file headers                       |
|   - M NUL-terminated directory names     |
|   - N NUL-terminated file names          |
+------------------------------------------+
| Short Trailer (10 bytes):                |
|   noDirHdrs(2), noFileHdrs(2),           |
|   dirInfoSize(4), dirCRC16(2)            |
+------------------------------------------+
| [If SPECIAL_SECURED:]                    |
|   Security signature packet (secInfoLen) |
|   secInfoLen (BE16, 2 bytes)             |
+------------------------------------------+
| specialInfo (1 byte)                     |
| Magic "HPAK" (4 bytes)                   |
+------------------------------------------+
| Optional CP/M ^Z (0x1A) EOF padding      |  up to 1024 bytes
+------------------------------------------+
```

### Trailing EOF Padding
HPACK tolerates up to `1024` trailing `0x1A` bytes (Xmodem/Ymodem CP/M padding) after the final `"HPAK"`. Strip trailing `0x1A` bytes first to locate `endPos`.

### Final Trailer & Security Trailer
Read the last 15 bytes ending at `endPos`:
- `tr[0..2]`: `noDirHdrs` (BE16)
- `tr[2..4]`: `noFileHdrs` (BE16)
- `tr[4..8]`: `dirInfoSize` (BE32)
- `tr[8..10]`: `checksum` (BE16) — **or** `secInfoLen` if `SPECIAL_SECURED` is set!
- `tr[10]`: `specialInfo` byte:
  - `0x01`: `SPECIAL_MULTIPART` (part of a multi-part volume)
  - `0x02`: `SPECIAL_MULTIEND` (last part of multi-part volume)
  - `0x04`: `SPECIAL_SECURED` (archive has RSA/authentication signature packet)
  - `0x08`: `SPECIAL_ENCRYPTED` (entire archive encrypted)
  - `0x10`: `SPECIAL_BLOCK` (solid / unit compression mode `-U`)
  - `0xE0`: prototype level (`0x60` = LZA' release v0.78/v0.79)
- `tr[11..15]`: `"HPAK"`

If `specialInfo & 0x04` (`SPECIAL_SECURED`) is set:
- `secInfoLen = uint16(tr[8..10])`
- The real 10-byte short trailer sits at `shortTrailerPos = endPos - 15 - secInfoLen - 2`.
- Otherwise `shortTrailerPos = endPos - 15`.

The directory block occupies `[shortTrailerPos - dirInfoSize, shortTrailerPos)`.  
**Directory checksum:** `CRC-16/ARC` (polynomial `0xA001` reflected, init `0x0000`) computed over `dirBlock || shortTrailer[0:8]` must equal `shortTrailer[8:10]`.

---

## 2. Directory Block Entries

### Directory Headers (`noDirHdrs` entries, 1-indexed; `0` = root)
1. `dirInfo` (1 byte):
   - `0xC0` (`DIR_OTHER_LEN`): width of `(parentIndex, dataLen)`:
     - `0x00`: omitted (`parentIndex = 0`, `dataLen = 0`)
     - `0x40`: `u8`, `u8`
     - `0x80`: `u8`, `BE16`
     - `0xC0`: `BE16`, `BE32`
   - `0x20` (`DIR_SPECIAL`): followed by `hType` (`BE16`; `0` = normal, `1` = dummy)
   - `0x10` (`DIR_LINKED`): followed by `linkID` (`BE16`)
   - `0x08` (`DIR_UNICODE`): directory name is NUL-terminated big-endian UTF-16
2. `parentIndex`, `dataLen` (per `DIR_OTHER_LEN`)
3. `dirTime` (`BE32`, Unix epoch seconds)
4. Optional `hType` (`BE16`), optional `linkID` (`BE16`)

### File Headers (`noFileHdrs` entries)
Data offsets accumulate sequentially starting at offset `4` (`"HPAK"`), advancing by `dataLen + auxDataLen` per entry.

1. `archiveInfo` (`BE16`):
   - `0x8000` (`ARCH_ORIG_LEN`): `1` = `fileLen` is BE32, `0` = BE16
   - `0x4000` (`ARCH_COPR_LEN`): `1` = `dataLen` is BE32, `0` = BE16
   - `0x3000` (`ARCH_OTHER_LEN`): width of `(dirIndex, auxDataLen)`:
     - `0x0000`: omitted (`dirIndex = 0`, `auxDataLen = 0`)
     - `0x1000`: `u8`, `u8`
     - `0x2000`: `u8`, `BE16`
     - `0x3000`: `BE16`, `BE32`
   - `0x0800` (`ARCH_SPECIAL`): followed by `hType` (`BE16`; `0` = normal, `1` = dummy, `2..4` = comments)
   - `0x0400` (`ARCH_EXTRAINFO`): followed by `extraInfo` byte (see below)
   - `0x0200` (`ARCH_ISTEXT`): text-mode flag (affects LZA position offset calculation, low-pos adaptation, and sentinel)
   - `0x01C0` (`ARCH_STORAGE`): `0 << 6` = Stored, `1 << 6` = LZA Packed
   - `0x003F` (`ARCH_SYSTEM`): originating OS enum
2. `dirIndex`, `auxDataLen` (per `ARCH_OTHER_LEN`)
3. `fileTime` (`BE32`, Unix epoch seconds)
4. `fileLen` (`BE16` or `BE32`), `dataLen` (`BE16` or `BE32`)
5. Optional `hType` (`BE16`)
6. If `ARCH_EXTRAINFO` is set:
   - `extraInfo` (`u8`): `0x80` secured, `0x40` encrypted, `0x20` linked, `0x10` UTF-16 filename, `0x0F` = `extraInfoLen`
   - If `extraInfo & 0x20` (`EXTRA_LINKED`): `linkID` (`BE16`, **not** counted in `extraInfoLen`)
   - `extraInfoLen` OS-specific metadata bytes

### Name Tables
Immediately following the headers: `noDirHdrs` NUL-terminated directory names, then `noFileHdrs` NUL-terminated file names (8-bit ASCII or big-endian UTF-16 depending on `DIR_UNICODE` / `EXTRA_UNICODE`).

---

## 3. Storage Methods

### Method 0: Stored (`FORMAT_STORED`)
- Zero-length files (`fileLen == 0`): `dataLen == 0` (no CRC stored).
- Non-empty files: `dataLen == fileLen + 2` — raw payload bytes followed by a 2-byte big-endian `CRC-16/ARC` checksum.

### Method 1: LZA (`FORMAT_PACKED`)
Combines a 32 KiB sliding-window LZSS dictionary with a 16-bit adaptive arithmetic coder across four models.

#### Trailing Integrity Sentinel
Every LZA stream encodes `totalBytes = fileLen + 4` output bytes. The last 4 decoded bytes are NOT written to the output file; they must match:
- Text files (`ARCH_ISTEXT` set): `" the"` (`20 74 68 65`)
- Binary files (`ARCH_ISTEXT` clear): `"\x00\x00\x00\x00"`

#### Window Size Selection
Computed **after** adding 4 sentinel bytes (`totalBytes = fileLen + 4`):
- If `SPECIAL_BLOCK` (`-U`): `windowSize = 0` (256 high-pos symbols / 32 KiB)
- Else: `0` if `totalBytes > 16384`, `1` if `totalBytes > 8192`, `2` otherwise (`256 >> windowSize` high-pos symbols).

#### 16-Bit Arithmetic Range Decoder
- State: `low = 0x0000`, `high = 0xFFFF`, `value = BE16(src[0:2])`, `inBuf = src[2]`, `bitsToGo = 8`, `pos = 3`.
- On renormalization (`discardBits`): shift out while MSB of `low`/`high` match, or underflow (`(low & ~high) & 0x4000 != 0`, flipping bit 14 of `value` and clamping `low &= 0x3FFF`, `high |= 0x4000`).
- **Critical EOF padding quirk:** When input bytes are exhausted (`pos >= len(src)`), `inBuf` is refilled with `0xFF` if `value & 1 != 0`, else `0x00` (sign-extending the LSB of `value`).

#### The Four Adaptive Models (De-obfuscated)
1. **Literal / Escape Model (`0..255` literals, `256` = `LZSS_ESC`):**
   - **Order-1 context list** keyed by `prevSym` (`0..256`), backed by a fixed **6,000-node pool** with **LRU eviction** of symbol nodes.
   - Each active context has a header node (`freq = 0`), an escape node (`freq = 10`, initially), and 1+ symbol child nodes (`freq = 10` on insert). Distinguishing a symbol match from an escape checks `nodes[nodes[cur].prev].freq != 0` (only the header node has `freq == 0`).
   - When the pool reaches 6,000 nodes, the least-recently-used symbol node is evicted; if it was the last symbol in its context, both its header and escape nodes are freed into a 2-slot free cache for immediate reuse.
   - On escape or unseen context, falls back to an **order-0 Witten-Neal-Cleary model** over `257` symbols (`inc = 10`, `MAX_FREQ = 16383`, halving counts when `total > MAX_FREQ - 10`), then inserts `(prevSym, sym)` into the order-1 context.
2. **Match Length Model (`order0`, 60 symbols, `inc = 10`):** decoded `length = sym + 5` (`MATCH_THRESHOLD = 5`).
3. **High Position Model (`order0`, `256 >> windowSize` symbols):** `inc = 2` while `modelByteCount < 20000`, else `5`.
4. **Low Position Model (`order0`, 128 symbols):** `inc = 1` while `modelByteCount < 30000`, else `10`; **not updated** when `ARCH_ISTEXT` is set!

#### LZSS Position Calculation
```text
rawPos = (decodeHighPos() << 7) | decodeLowPos()
pos = bufIndex - rawPos
if isText:
    pos -= matchLen          // text mode offsets from end of match, not start
pos &= 0x7FFF
```

#### Solid Block Mode (`SPECIAL_BLOCK = 0x10`)
- All packed files share a single 32 KiB `textBuf`, `bufIndex`, `modelByteCount`, and order-1/highPos/length models across the archive in file-header order.
- Between files, **only** the `lowPosModel` is reset (in case consecutive files alternate between text and binary mode), and the arithmetic range decoder re-initializes from the start of each file's compressed stream.
