# Stig Valentini X1 Archive v0.95a (`.x`) Format Specification

> **Status:** Complete specification reverse-engineered from Stig Valentini's `X1DOS.EXE` v0.95a, covering standalone and solid-group variable-length headers, path/extension delta coding, Store (`0`), the 64 KiB XLZ (`1`) arithmetic-coded LZ77 codec (HA ASC variant), 8-bit header checksums, and dual compressed/uncompressed IEEE CRC-32 verification.  
> **Reference implementation:** [x.go](x.go)

---

## 1. Archive Layout

All multi-byte header integers are **little-endian**. The XLZ arithmetic bitstream is **MSB-first**.

An archive consists of one or more **Groups**. A standalone file is a 1-file group; a **solid group** chains multiple consecutive member headers (with `flags & 0x40` set on all but the final member) before a single shared compressed payload:

```text
+--------------------------------------------------+
| Standalone Member (1-file group):                |
|   Magic "X1" (2 bytes: 58 31)                    |
|   Member Header (flags & 0x40 == 0) + Filename   |
|   Compressed Payload (compSize bytes)            |
+--------------------------------------------------+
| Solid Group (K files sharing one payload):       |
|   Magic "X1" (2 bytes)                           |
|   Member 1 Header (flags & 0x40 == 1) + Filename |  (omits compCRC, compSize, method)
|   Member 2 Header (flags & 0x40 == 1) + Filename |  (NO "X1" magic!)
|   ...                                            |
|   Member K Header (flags & 0x40 == 0) + Filename |  (NO "X1" magic; carries group compCRC/compSize/method)
|   Shared Group Payload (compSize bytes)          |  decodes to sum(origSize[1..K])
+--------------------------------------------------+
| ... (stops cleanly if next 2 bytes != "X1")      |
+--------------------------------------------------+
```

---

## 2. Variable-Length Member Header

Starts immediately after `"X1"` for the first header of a group, or directly after the preceding member's filename when continuing a solid group (`inSolid == true`).

### 2.1 Flags Byte (`buf[0]`)

| Mask | Name | Description |
|-----:|------|-------------|
| `0x03` | `nameMode` | Path/extension delta-coding mode (`0..3`) relative to previous raw filename (§2.3) |
| `0x04` | `hasDate` | `1` = 2-byte `dosDate` field is present (else `0`) |
| `0x08` | `hasOSAttr` | `1` = 3-byte `(osType, attr)` field is present |
| `0x10` | `is16BitSize` | `1` = `origSize` is `uint16 LE` (and `compSize` is `uint16 LE` **only** when `!inSolid`; solid-group terminators always use `uint32 LE` for `compSize`!) |
| `0x20` | `is8BitName` | `1` = `nameLen` is `uint8`; `0` = `uint16 LE` |
| `0x40` | `isSolidCont` | `1` = solid group continuation (more files follow in this group; omits `compCRC`, `compSize`, `method`) |
| `0x80` | `encrypted` | `1` = encrypted archive (unsupported) |

### 2.2 Sequential Field Layout (`bodyStart`)

Fields are packed back-to-back with no padding:

| Order | Size | Type | Field | Condition |
|------:|-----:|------|-------|-----------|
| 1 | `1` | `uint8` | `flags` | Always present |
| 2 | `1` | `uint8` | `checksum` | Always present; chosen so `sum(buf[0..fixedLen-1]) mod 256 == 0` |
| 3 | `2` | `uint16 LE` | `dosTime` | Always present (MS-DOS packed modification time) |
| 4 | `4` | `uint32 LE` | `origCRC` | Always present (IEEE CRC-32 of this file's uncompressed data) |
| 5 | `4` | `uint32 LE` | `compCRC` | Present **only if `!isSolidCont`** (IEEE CRC-32 of compressed group payload) |
| 6 | `2` or `4` | `uint16/32 LE` | `origSize` | Always present (`2` bytes if `is16BitSize`, else `4` bytes) |
| 7 | `2` or `4` | `uint16/32 LE` | `compSize` | Present **only if `!isSolidCont`** (`2` bytes if `is16BitSize && !inSolid`, else `4` bytes) |
| 8 | `1` or `2` | `uint8/16 LE` | `nameLen` | Always present (`1` byte if `is8BitName`, else `2` bytes; must be `> 0`) |
| 9 | `1` | `uint8` | `method` | Present **only if `!isSolidCont`** (`0` = Store, `1` = XLZ; backfilled onto all members in the group) |
| 10 | `2` | `uint16 LE` | `dosDate` | Present **only if `hasDate`** (MS-DOS packed modification date) |
| 11 | `3` | struct | `osAttr` | Present **only if `hasOSAttr`**: byte `0` = `osType`; if `0` (DOS), `attr = uint16(byte[1])`; if `3`, `attr = uint16 LE(byte[1:3])` |
| 12 | `nameLen` | ASCII | `rawName` | **Excluded** from header checksum; `rawName[0]` must be non-zero |

A member is treated as a directory entry when `(attr & 0x10) != 0 && origSize == 0`.

### 2.3 Path & Extension Delta Reconstruction (`reconstructName`, `X1DOS @ 0x134DD`)
Let `prev` be the previous entry's reconstructed raw filename and `dirLen` be the length of `prev`'s directory prefix up to and including its last `'\\'`, `'/'`, or `':'` (`0` if none):
- **`mode == 0`** (or `prev == ""`): `raw`
- **`mode == 1`:** `prev[:dirLen] + raw`
- **`mode == 2`:** `prev[:dirLen] + raw + prev[extIdx:]`, where `extIdx` is the first `'.'` at or after `dirLen` (or `len(prev)` if none).
- **`mode == 3`:** If `prev` ends with `'\\'` or `'/'`, strip the last directory component from `dirLen` back to the prior separator (`d`); find `extIdx` (first `'.'` at or after `d`); return `prev[:d] + raw + prev[extIdx:]`.

After updating `prevRawName`, paths are normalized by converting `'\\'` to `'/'` and stripping leading `'/'`.

---

## 3. Compression Methods

### 3.1 Method `0`: Store
Raw uncompressed group bytes (`len(payload) == sum(origSize)`).

### 3.2 Method `1`: XLZ (`X1DOS.EXE @ 0x291D0`)
XLZ is a **32-bit arithmetic-coded LZ77** codec derived from Harri Hirvola's **HA ASC** algorithm, using a `63,968`-byte (`0xF9E0`) circular sliding window and adaptive binary frequency trees.

#### 32-Bit Arithmetic Range Decoder (`xlzArith`)
- **Bitstream (`nextBit`):** Reads input bytes MSB-first (zero-padded past EOF).
- **State:** `l = 0x00000000`, `h = 0xFFFFFFFF`, `v` primed by shifting in `32` MSB-first bits.
- **Query:** `thresholdVal(tot) = ((uint64(v - l) + 1) * tot - 1) / (uint64(h - l) + 1)`.
- **Update (`in(low, high, tot)`):**
  - `r = uint64(h - l) + 1`
  - `h = l + uint32((r * high) / tot - 1)`
  - `l = l + uint32((r * low) / tot)`
  - Renormalize while `((l ^ h) & 0x80000000) == 0` (shift `l`, `h | 1`, `v | nextBit()` left by 1) or underflow `(l & 0x40000000) != 0 && (h & 0x40000000) == 0` (`l = (l << 1) & 0x7FFFFFFF`, `h = (h << 1) | 0x80000001`, `v = ((v << 1) ^ 0x80000000) | nextBit()`).

#### Binary Frequency Trees (`xlzTab*`)
Each model of size `n` is stored in a `2*n`-element `uint16` segment tree (leaves at `n .. 2*n-1`, internal sums at `1 .. n-1`, total at `tab[1]`). Updating `sym` adds `step` along ancestors; when `tab[1] >= maxTot`, all leaves `> 1` are halved (`tab[i] >>= 1`) and internal sums are rebuilt.

#### Adaptive Models & Constants
- **4-State Token-Type Model (`ctx` in `0..3`):** `tta[4]` (literal) and `ttb[4]` (match), all initialized to `40` (`xlzTTStep = 40`, `xlzTTMax = 6000`).
  - Let `tot2 = tta[ctx] + ttb[ctx]`, `tot = tot2 + 1`, `tv = thresholdVal(tot)`:
    - `tv < tta[ctx]`: **Literal** (`tta[ctx] += 40`; if pre-increment `tot2 >= 6000`, halve both `tta[ctx]` and `ttb[ctx]` if `> 1`; `ctx = [0, 2, 0, 2][ctx]`).
    - `tta[ctx] <= tv < tot2`: **Match** (`ttb[ctx] += 40`; same scaling check on `tot2 >= 6000`; `ctx = [1, 3, 1, 3][ctx]`).
    - `tv == tot2`: **EOF** (terminates stream; output length must equal `grp.origSize`).
- **Literal Model (`ctab`, `ctab1`, `256` symbols, `step = 1`, `maxTot = 1000`, `ces = 1`):**
  - `ctab` starts all `0`; `ctab1` (unseen symbols) starts all `1`.
  - Decode `ctv` in `[0, ctab[1] + ces)`:
    - `ctv >= ctab[1]` (escape): decode `sym` from `ctab1`, zero `ctab1[sym]`; if `ctab1[1] != 0`, `ces++`, else `ces = 0`; boost unseen neighbors `k` in `[max(0, sym - 8), min(255, sym + 8))` by `+1` in `ctab1`.
    - Else: decode `sym` from `ctab`.
  - Update `ctab[sym] += 1`.
  - **HA `asc.c` `ces` Resurrection Quirk (`X1DOS @ 0x4057a`):** When `ctab[256 + sym] == 3`, execute `if ces > 1 { ces-- } else { ces = 1 }`. Even after all 256 byte values have appeared (`ces == 0`), any symbol reaching count `3` resets `ces = 1`, adding `1` to `ctot` for subsequent literals.
  - Append `byte(sym)` to output and circular window `win[0..0xF9DF]`, incrementing `ccnt` up to `0xF9E0`.
- **Match Position Model (`ptab`, `17` symbols, `step = 24`, `maxTot = 6000`):**
  - Initially only symbol `0` is active (`+24`); track `pmax = 1, pstep = 0, npt = 1`.
  - Before decoding each match, while `pmax < ccnt`, activate `npt` (`+24`), `npt++`, `pstep = pmax`, `pmax += pmax` (clamping `uint16` wrap `0` to `0xFFFF`).
  - Decode `pSym` from `ptab` and update `+24`.
  - If `pSym <= 1`: `dist = pSym`.
  - Else: `base = 1 << (pSym - 1)`, `span = (base == pstep) ? (ccnt - pstep) : base`; decode uniform `off` in `[0, span)` → `dist = base + off`.
  - Window copy starts at `(wPos - (dist + 1)) mod 0xF9E0`.
- **Match Length Model (`ltab`, `ltab1`, `64` symbols, `step = 8`, `maxTot = 6000`, `les = 8`):**
  - `ltab` starts all `0`; `ltab1` starts all `1`.
  - Decode `ltv` in `[0, ltab[1] + les)`:
    - `ltv >= ltab[1]` (escape): decode `lSym` from `ltab1`, zero `ltab1[lSym]`; if `ltab1[1] != 0`, `les += 8`, else `les = 0`; boost unseen neighbors `k` in `[max(0, lSym - 4), min(63, lSym + 4))` by `+1` in `ltab1`.
    - Else: decode `lSym` from `ltab`.
  - Update `ltab[lSym] += 8`.
  - **HA `asc.c` `les` Resurrection Quirk:** When `ltab[64 + lSym] == 0x18` (`24`), execute `if les > 8 { les -= 8 } else { les = 1 }`.
  - **Length mapping (non-monotonic slot `0x0F`):**
    - `lSym` in `0x00..0x0E`: `matchLen = lSym + 3` (`3..17`).
    - `lSym == 0x0F`: `matchLen = 0x30F + 3 = 786` (maximum match length).
    - `lSym` in `0x10..0x3F`: decode uniform `extra` in `[0, 16)` → `matchLen = ((lSym - 0x10) << 4) + extra + 18` (`18..785`).
  - Advance `ccnt = min(ccnt + matchLen, 0xF9E0)` and copy `matchLen` bytes byte-by-byte through the circular window (supporting overlapping self-copies).

---

## 4. Checksums & Unsupported Variants

- **Header Checksum (`buf[1]`):** Unsigned 8-bit sum of all fixed header body bytes `buf[0..fixedLen-1]` (excluding `"X1"` and excluding `rawName`) must equal `0x00` modulo 256.
- **Compressed Group CRC (`compCRC`):** Standard IEEE CRC-32 verified over the raw compressed group payload **before** decompression.
- **Uncompressed File CRC (`origCRC`):** Standard IEEE CRC-32 verified individually over each file's slice of the decoded group stream.
- **Unsupported:** Encrypted archives (`flags & 0x80`) and compression methods other than `0` (Store) and `1` (XLZ).
