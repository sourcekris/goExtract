# RAO Inc. ERI v5.1 (`.eri`) Format Specification

> **Status:** Complete specification for Alexander Ratushnyak / RAO Inc.'s ERI v5.1 archiver, covering the headerless sequential container, stateful DOS directory prefixes, Stored members, and the general BWT + linear-decay WFC + 8-level binary wavelet tree + binary-interpolative range coder pipeline with delta and 16/32-bit x86 `E8`/`E9` post-filters.  
> **Reference implementation:** [eri.go](eri.go), [codec.go](codec.go)

---

## 1. Archive Layout

ERI has **no global archive header or magic bytes**. An archive is a sequential stream of optional inline directory prefixes followed by 28-byte member headers and their payloads. All multi-byte header integers are **little-endian**; the range-coder bitstream consumes bytes **big-endian** (MSB-first).

```text
+--------------------------------------------------+
| [Optional Drive Prefix "A:".."Z:"]               |  resets currentDir = ""
| [Optional '\'-Terminated Path Segments]          |  updates stateful currentDir
| Member 1 Fixed Header (28 bytes)                 |  8.3 name, attr, DOS time/date, sizes, checksum
| Member 1 Payload (memberSize - 28 bytes)         |  Stored or ERI-BWT compressed stream
+--------------------------------------------------+
| [Optional Drive/Path Prefix]                     |
| Member 2 Fixed Header (28 bytes)                 |
| Member 2 Payload                                 |
+--------------------------------------------------+
| ... (repeats until EOF)                          |
+--------------------------------------------------+
```

> **Identification Note:** Because ERI has no magic signature, parsers validate strict 8.3 space-padded DOS filenames, legal MS-DOS date/time ranges, exact `memberSize` framing to EOF, and confirm either the 4-byte ERI checksum on the first Stored member, valid Stage-1 wavelet header bounds (`blockLen > 0`, `ones[1..8] <= blockLen`) on the first `ERI-BWT` member, or the encrypted attribute flag.

---

## 2. Directory Context Prefixes & Member Header

### 2.1 Stateful Directory Context Prefix
Before each 28-byte member header, ERI may emit directory-switch tokens that update a persistent `currentDir` variable:
1. **Optional Drive Prefix:** If the next 2 bytes match `'A'..'Z'` followed by `':'`, advance `2` bytes and reset `currentDir = ""`.
2. **Optional `\`-Terminated Segments:** Repeatedly inspect up to `13` bytes ahead for `'\\'`:
   - If `'\\'` is not found, stop scanning path prefixes.
   - **13th-byte rule (`ERI 0x26C5B..0x26C69`):** A `'\\'` at index `12` (the 13th byte) is accepted **only** if byte `8` is `'.'` (a full `8.3` directory name).
   - Segment bytes must be valid DOS filename characters (no control chars `< 0x20` or `0x7F`, no space, and none of `/ \ : * ? " < > |`; an empty segment is allowed for a leading `'\\'`).
   - Safety bounds: at most `32` segments and `260` bytes total.
   - When one or more segments are read, they replace `currentDir` (converting `'\\'` to `'/'` and stripping leading `'/'`).

### 2.2 Fixed Member Header (28 bytes)

| Offset | Size | Type | Field | Description |
|-------:|-----:|------|-------|-------------|
| `0x00` | 8 | ASCII | `stem` | Right space-padded DOS filename stem (non-empty; no non-space byte allowed after padding begins) |
| `0x08` | 3 | ASCII | `ext` | Right space-padded DOS extension (may be all spaces; joined with `'.'` if non-empty) |
| `0x0B` | 1 | `uint8` | `attr` | Flags: `0x10` = directory (when `origSize == 0 && compSize == 0`), `0x40` = encrypted, `0x80` = prepend `currentDir` to filename |
| `0x0C` | 2 | `uint16 LE` | `dosTime` | MS-DOS modification time (`sec <= 58`, `min <= 59`, `hour <= 23`) |
| `0x0E` | 2 | `uint16 LE` | `dosDate` | MS-DOS modification date (`day 1..31`, `month 1..12`) |
| `0x10` | 4 | `uint32 LE` | `origSize` | Uncompressed file size in bytes |
| `0x14` | 4 | `uint32 LE` | `memberSize` | Total member size **including the 28-byte header** (`memberSize >= 28`; `compSize = memberSize - 28`) |
| `0x18` | 4 | `[4]byte` | `checksum` | Custom 4-byte ERI checksum of the uncompressed payload (§7) |

The payload occupies `[hdrOff + 28, hdrOff + memberSize)`, and the next member (or directory prefix) begins immediately at `hdrOff + memberSize`.

---

## 3. Payload Framing & Compression Pipeline

- **Encrypted (`attr & 0x40 != 0`):** Not supported.
- **Stored (`compSize == origSize`):** Raw uncompressed bytes (`origSize` bytes).
- **Compressed (`compSize != origSize`, requires `compSize >= 4`):**

| Offset | Size | Type | Field | Description |
|-------:|-----:|------|-------|-------------|
| `0x00` | 1 | `uint8` | `b0` | Bits `23..16` of 24-bit BWT `primaryIdx` |
| `0x01` | 1 | `uint8` | `bh` | Mode/flag byte (`>= 0xF8` = general `ERI-BWT`; `< 0xF8` = unsupported image mode `ERI-IMG-0xXX`) |
| `0x02` | 1 | `uint8` | `b2` | Bits `7..0` of 24-bit BWT `primaryIdx` |
| `0x03` | 1 | `uint8` | `b3` | Bits `15..8` of 24-bit BWT `primaryIdx` |
| `0x04` | 0 or 1 | `uint8` | `rawPF` | Present **only** when `(bh & 0x02) == 0`; `postFilter = uint8(-int8(rawPF))` (non-zero enables post-filter) |
| var | 0 or `2 + 3*excCnt` | struct | `excTable` | Present **only** when `(bh & 0x04) == 0`: `excCnt` (`uint16 LE`) followed by `excCnt` 24-bit LE x86 filter exception deltas |
| var | remaining | blocks | `stage1` | One or more concatenated Stage-1 wavelet blocks until end of payload |

- **BWT primary index layout:** `primaryIdx = (uint32(b0) << 16) | (uint32(b3) << 8) | uint32(b2)` (notice `b2` is the low byte and `b3` is the middle byte).
- **`bh` (`0xF8..0xFF`) flag bits:**
  - `0x01`: `forward` — BWT inverse reconstruction direction (`1` = forward, `0` = reverse).
  - `0x02`: `runWFC` — enables Stage-2 WFC decoding (`1` = WFC enabled; `0` = WFC bypassed).
  - `0x04`: `noExc` — `0` = x86 exception table is present in the header; `1` = omitted.

Decoding order: **Stage 1 (Range + Wavelet)** → **Stage 2 (WFC, if `runWFC`)** → **Stage 3 (Inverse BWT)** → **Stage 4 (Delta or x86 E8/E9 Post-Filter, if enabled)**.

---

## 4. Stage 1: Binary-Interpolative Range Coder & 8-Level Wavelet Tree

Each Stage-1 block starts with a **36-byte header**:

| Offset | Size | Type | Field | Description |
|-------:|-----:|------|-------|-------------|
| `0x00` | 4 | `uint32 LE` | `blockLen` | Output bytes produced by this Stage-1 block (`> 0`) |
| `0x04` | 32 | `8 × uint32 LE` | `ones[1..8]` | Total number of `1` bits in each of the 8 wavelet levels (`ones[k] <= blockLen`) |

### 4.1 Adaptive Range Decoder (`rangeDec`)
- State: `rng = 0xFFFFFFFF` (`uint32`), `code` (`uint64`) initialized by shifting in the first `8` bytes starting at block offset `36` big-endian (bytes past EOF read as `0x00`).
- Context trees `roots[32][32]`: lazily allocated binary trees keyed by `(dl, rootIdx)`:
  - Clamp `dl = min(dl, 7)`. If `maxVal == 1`, use fixed probability `p = 0x80000000`. Else if `dl == 0`, set `ebp = maxVal + 2` (otherwise `ebp = maxVal`), and if `maxVal < 14`, override `dl = 31`.
  - `rootIdx = (bits.Len32(ebp) - 1) >> 1` (0 when `ebp == 0`).
  - New nodes initialize `c0 = initTab[dl]`, `cTotal = 2 * c0`, with `initTab` (`eri @ 0x20720`):
    - `[0]=0x08`, `[1]=0x1800`, `[2]=0x100`, `[3]=0x40`, `[4]=0x20`, `[5]=0x18`, `[6..30]=0x10`, `[31]=0x20000000`.
- **Decoding an integer in `[0, maxVal]` (`decodeInt`):**
  Initialize `span = maxVal + 1`, `val = 0`, `flag = 0`, `half = span >> 1`. While `half > 0`:
  1. Compute `p = 0x80000000` (if `maxVal == 1`) or `uint32(int32(roundToEven(float64(uint64(half) << 32) * c0 / (span * cTotal)))) << 1` (matching x87 FPU round-to-nearest-even), and increment `cTotal++`.
  2. Compute `qCode = uint32(code / uint64(rng))` and `prod = uint64(p) * uint64(rng)`:
     - **`qCode < p`:** `c0++`, `span = half`, `lowFrac = uint32(prod)`, `newRng = uint32(prod >> 32)`, follow `node.left`.
     - **`qCode >= p`:** If `(flag & 0xFF) < 0xFF` (first step), set `flag = 0xC28BD000` (enables end-of-loop reflection `maxVal - val`) and follow `node.left`; else `val += half` and follow `node.right`. Update `span -= half`, `code -= prod`, `lowFrac = -uint32(prod)`, `newRng = rng - uint32(prod >> 32) - (uint32(prod) != 0 ? 1 : 0)`.
  3. Renormalize while `newRng < 0x01000000`: `lowFrac = rotl32(lowFrac, 8)`, `newRng = (newRng << 8) | (lowFrac & 0xFF)`, `code = (code << 8) | readByte()`.
  4. Set `rng = newRng`, `flag |= 0xFF`, `half = span >> 1`.
  5. At exit, if `((flag >> 8) & 0xFF) != 0`, return `maxVal - val`, else `val`.

### 4.2 Interpolative Bit-Run Decoding & 255-Node Wavelet Reconstruction
- For each wavelet level `k = 1..8`:
  - `cnt = blockLen + 1 - ones[k]`. Decode array `arr[0..cnt-1]` summing to `ones[k]` recursively: for `[lo, hi)` of length `> 1`, `dl = bits.Len32(hi - 1 - lo) - 1`, `mid = lo + (1 << dl)`, decode `leftSum = decodeInt(dl, total)` and recurse on `[lo, mid)` and `[mid, hi)`.
  - Append sentinel `arr[cnt] = 0xFFFFFFFF`, split at `half = ((cnt + 1) &^ 1) >> 1`.
  - Interleave `0`-runs from `arr[0..half-1]` (`arr[0]` for `i == 0`, `arr[i] + 1` for `i > 0`) and `1`-runs from `arr[half..]` (`arr[i + half] + 1`, stopping on `0xFFFFFFFF`), packing bits LSB-first into 32-bit words `bitsOut` (right-shifting the final partial word).
- **255-Node Wavelet Tree:**
  - Nodes are numbered `254` (root, `nodeCounts[254] = blockLen`) down to `0` across 8 levels with base indices `levelBase = [254, 252, 248, 240, 224, 192, 128, 0]`.
  - Scan the upper `127` internal nodes (`254` down to `128`), counting `1` bits in each node's slice of `bitsOut` to compute exact child counts (`right = onesCnt`, `left = n - onesCnt`).
  - Assign sequential bit cursors across all `255` nodes (`254` down to `0`), then emit `blockLen` bytes by traversing 8 levels (MSB bit to LSB bit) per byte.

---

## 5. Stage 2: Linear-Decay WFC & Zero-Run Decoder (`decodeWFC`)

Executed when `(bh & 0x02) != 0` over the concatenated Stage-1 buffer `buf[0..n-1]` (`n >= 5`):

### Trailer Layout (at end of `buf`)
- `buf[n-1]`: `cfg = buf[n-1] ^ 0x06`:
  - `hasPostFilter = (cfg & 0x80) != 0`
  - `al = (cfg & 0x7F) ^ 0x40`
  - `step = ((al - 1) & 0x3F) + 1` (`1..64`, sliding decay window length)
  - `shiftBits = al >> 6` (`0` or `1`, packs low/high fields in `pHead` bytes)
- `buf[n-4..n-2]`: 24-bit LE `initECX`
- If `hasPostFilter`: `buf[n-5]` stores `^postFilterByte` (bitwise NOT of post-filter selector).

### Meet-in-the-Middle Sub-Stream Partition
With `maxHigh = 0xFF >> shiftBits`, `esc1 = maxHigh - 1`, `lowMask = 0xFF >> (8 - shiftBits)`, scan forward from `esi = 0` and backward from `edi = n - 4` (or `n - 5` if `hasPostFilter`), accumulating token counts in `ecx` and escape counts `counts[0..3]` until `esi + ecx == edi`. This partitions `buf` into six sub-streams:
- `pHead` (forward from `0` to `pHeadEnd = esi`): packed `(high, low)` control bytes (`high` = count of `pMid` rank tokens before `low`, with 1-byte escape at `esc1` from `pHigh1` and split 2-byte escape at `esc1 + 1` from `pHigh2`; `low` = direct rank `1..lowMask` or escape byte `+ (lowMask + 1)` from `pMid`).
- `pMid` (forward from `pHeadEnd`): rank bytes (`+ 1`).
- `pTail` (backward from trailer to `pTailEnd = edi`): zero-run lengths emitting `zrun + 1` copies of list `head`:
  - `tb < 0xFE`: `zrun = tb`
  - `tb == 0xFE`: 16-bit split escape from `pTail2` (`+ 0xFE`)
  - `tb == 0xFF`: 24-bit split escape from `pTail3` with `hi + 1` (`+ 0xFE`)

### Windowed Frequency Count (WFC) Model
Maintain a circular 256-symbol linked list `0 -> 1 -> ... -> 255 -> 0` (`head = 0`) with a 256-byte zero prefix in `outBuf`, `cnt[0] = step`, and `score[0] = step*(step+1)/2`. On each emitted symbol `sym` (rank `0` = `head`, or `1..256` steps from `head`):
1. Append `sym` to `outBuf`; decrement `cnt[outBuf[len - (step + 1)]]`.
2. Add `step` to `score[sym]` and increment `cnt[sym]`.
3. If `sym` was not emitted as `head`, move `sym` forward to maintain descending `score` order (`score[sym] >= score[cur]`).
4. Walk from `head` subtracting `cnt[cur]` from `score[cur]` until `step` total window counts have been decayed.

---

## 6. Stage 3 & Stage 4: Inverse BWT and Post-Filters

### 6.1 Inverse BWT (`inverseBWT`)
Compute standard LF-mapping `t[i] = c[src[i]]++` over the `n = origSize` bytes (`primaryIdx <= n`). Starting at `idx = 0`:
- **`forward == false` (`bh & 0x01 == 0`):** Write `n - primaryIdx` bytes backwards from `n - primaryIdx - 1` down to `0`, then `primaryIdx` bytes backwards from `n - 1` down to `n - primaryIdx`.
- **`forward == true` (`bh & 0x01 == 1`):** Write `n - primaryIdx` bytes forwards from `primaryIdx` to `n - 1`, then `primaryIdx` bytes forwards from `0` to `primaryIdx - 1`.

### 6.2 Post-Filters (when `hasPostFilter == true`)
- **Delta-N (`postFilter >= 0xF0`):** `lag = 256 - int(postFilter)` (`1..16`); compute `plain[i] += plain[i - lag]` for `i = lag .. len(plain)-1`.
- **x86 16/32-bit `E8`/`E9` Filter (`postFilter < 0xF0`, active when `len(plain) > 0x24`):**
  - Let `v = uint8(-int8(postFilter))`, `is32 = (v >= 0x17)`, `u = is32 ? (v - 0x15) : (v - 0x0F)`.
  - `filterE8 = (u & 2) != 0`, `filterE9 = (u & 4) != 0`.
  - Operates on `plain[0x20 : len(plain) - 4]` (`ebp = len(plain) - 0x24` bytes, excluding the first 32 and last 4 bytes).
  - Exception positions (`hasExc`): cumulative 24-bit LE deltas relative to `ebx = i - 1`; when `ebx == nextExc`, skip modifying the operand and set `nextExc = ebx + readU24()`.
  - **32-bit mode:** For each `0xE8`/`0xE9` at relative offset `ebx`, read `edi = uint32 LE`: if `edi < ebp`, `edi -= ebx`; else `edi += ebx` (skip if `edi >= ebx`, else `edi = edi + ebp - ebx`). If not excepted and opcode enabled, write `edi` back and skip 4 operand bytes.
  - **16-bit mode:** If `ebp < 0x10000`, processes the first `min(0x10000 - ebp, ebp)` bytes with wrap check `di < uint16(ebp)`, then processes any remaining bytes unconditionally (`di -= uint16(ebx)`), skipping 2 operand bytes on rewrite.

---

## 7. Checksum & Unsupported Variants

### 7.1 Custom 4-Byte Rolling Checksum (`eriChecksum`)
Seeded with `sum = [0x9F, 0xAD, 0xAA, 0xA0]` and `idx = 0`. For every uncompressed byte `b`:
```c
sum[idx] += b;
idx = (idx + 1) & 3;
sum[idx] ^= (uint8_t)(b + 1);
```
Must match `hdr[24:28]` byte-for-byte.

### 7.2 Unsupported Variants
- Password-encrypted members (`attr & 0x40`, created with `ERI a -g<pass>`).
- Specialized image compression modes (`bh < 0xF8`, listed as `ERI-IMG-0xXX`).
