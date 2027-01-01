# YBS 0.03f (`.ybs`) Format Specification

> **Status:** Complete specification reverse-engineered statically from Vadim Yoockin's `YBS.EXE` v0.03f (Sep 2000, DJGPP 32-bit COFF), covering the solid multi-file block container, x86 E8/E9 filter, suffix-array forward/reverse BWT, Binder-style 48-context adaptive Distance Coding, binary-split frequency header coding, and 24-bit carryless range coder.  
> **Reference implementation:** [ybs.go](ybs.go)

---

## 1. Archive Layout

Header and block metadata use an **LSB-first 32-bit bitstream** (flushed to byte boundaries at designated reset points). All integer fields outside bitstreams are **little-endian**.

```text
+------------------------------------------+
| Magic "YBS" (3 bytes)                    |
| Global Header Bitstream (19..22 bits)    |  byte-aligned (padded with 0 bits)
+------------------------------------------+
| File Table:                              |
|   Repeat:                                |
|     filename (NUL-terminated ASCII)      |
|     origSize (uint32 LE)                 |
|     atime    (uint32 LE, Unix epoch)     |
|     mtime    (uint32 LE, Unix epoch)     |
|   Terminator: 0x00 byte                  |
+------------------------------------------+
| Block 1:                                 |
|   Block & Chunk Descriptor Bitstream     |  byte-aligned
|   Sub-Block 1 .. Sub-Block K             |
|   Block CRC-32/IEEE (uint32 LE)          |
| ...                                      |
| Block M (until EOF)                      |
+------------------------------------------+
```

---

## 2. Global Header Bitstream (LSB-First)

Starting at byte offset `3`:
1. `blockUnits` (`14` bits): `maxBlockSize = blockUnits << 11` (multiples of 2 KiB; `1..8192` → 2 KiB..16 MiB). Define `maxBlockBits = bitlen(maxBlockSize)` where `bitlen(x)` is standard binary bit-length (`0->0, 1->1, 2..3->2, ...`).
2. `noFilter` (`1` bit):
   - If `0`: read `flag45` (`1` bit) and `multiSubBlocks` (`1` bit).
3. `skipBWT` (`1` bit):
   - If `0`: read `bwtDir` (`1` bit). Set `bwtRev = (bwtDir == 0)` (note `0` = reverse-sorted BWT, YBS default; `1` = forward-sorted BWT via `-r`).
4. `rawEntropy` (`1` bit): if `1`, Range + Distance Coding are bypassed (sub-blocks store raw BWT output or raw original bytes).
5. If `noFilter == 0`:
   - `e8e9FilterEnabled` (`1` bit): enables per-chunk x86 CALL/JMP filter headers.
   - `extraChunkFlag` (`1` bit): enables an unused 2-bit per-chunk flag field.
6. **Byte-align** (discard remaining bits in the current header byte; valid encoders pad unused high bits with `0`).

---

## 3. Solid Block & Chunk Descriptor Bitstream

Let `fileIdxBits = bitlen(numFiles - 1)` (`0` when `numFiles == 1`). While bytes remain in the archive:

1. `numChunks = 1`; if `fileIdxBits > 0`, `numChunks = readBits(fileIdxBits) + 1`.
2. For `c = 0 .. numChunks - 1`:
   - `fileIdx = 0`; if `fileIdxBits > 0`, `fileIdx = readBits(fileIdxBits)`.
   - `origLen = file[fileIdx].remaining`.
   - If `c == numChunks - 1`: read `1` bit `fullFile`; if `0`, read `origLen = readBits(min(bitlen(file[fileIdx].remaining), maxBlockBits))`.
   - `decLen = origLen`; read `1` bit `sameLen`; if `0`, read `decLen = readBits(bitlen(origLen + (origLen >> 2)))`.
   - Subtract `origLen` from `file[fileIdx].remaining`; add `decLen` to `totalBlockSize`.
   - If `noFilter == 0`:
     - If `e8e9FilterEnabled == 1 && origLen > 0x7FF`:
       - `filterType = readBits(2)`:
         - `0`: none
         - `1`: E8+E9 with two distinct escapes: `escE9 = readBits(8)`, `escE8 = readBits(8)`
         - `2`: E8+E9 with shared escape: `esc = readBits(8)`, `escE9 = escE8 = esc`
         - `3`: E8-only with escape: `esc = readBits(8)`, `escE9 = escE8 = esc`
     - If `extraChunkFlag == 1`: read `2` bits (unused).
3. **Sub-block partition:**
   - If `multiSubBlocks == 0`: a single sub-block `{off: 0, size: totalBlockSize}`.
   - If `multiSubBlocks == 1`: while `off < totalBlockSize`, read `subLen = readBits(bitlen(totalBlockSize - off))`, append `{off, size: subLen}`, and advance `off += subLen`.
4. **Byte-align** (reset bit buffer).

After decoding all sub-blocks into `blockBuf[0..totalBlockSize-1]`, read `wantCRC` (`uint32 LE`) and verify it equals `crc32.ChecksumIEEE(blockBuf[:totalBlockSize])` (or `1` when `totalBlockSize == 0`).

---

## 4. Sub-Block Decoding

For each sub-block of size `subSize > 0`:
1. If `skipBWT == 0`:
   - `stored = readBits(1)` (LSB-first).
   - If `stored == 0`: `primaryIdx = readBits(bitlen(subSize))`.
   - **Byte-align** (reset bit buffer).
2. **Entropy layer:**
   - If `rawEntropy == 0 && stored == 0`:
     - Initialize the 24-bit range decoder: discard `1` dummy leading byte, then read `3` bytes big-endian into `code` (`rng = 0xFFFFFF`).
     - Decode the 256-entry byte frequency histogram `freq[0..255]` (§5.2).
     - Run adaptive Distance Coding (`decodeDC`, §6) to reconstruct `subSize` bytes.
   - Else (`rawEntropy == 1 || stored == 1`):
     - Read `subSize` raw bytes directly.
3. **Inverse BWT (`skipBWT == 0 && stored == 0`):**
   - Compute cumulative bucket starts `cum[b] = sum_{k<b} freq[k]`.
   - YBS uses **suffix-array BWT** (non-cyclic, implicit `$ < 0x00` sentinel at EOF), so `primaryIdx` is always inserted into its bucket **first**, followed by `0..primaryIdx-1`, then `primaryIdx+1..subSize-1`:
     - **`bwtRev == true` (default, FL-mapping):** `link[cum[b]++] = i`; walk `subSize` steps from `p = primaryIdx`: `p = link[p]; dst[k] = src[p]`.
     - **`bwtRev == false` (`-r`, LF-mapping over reversed text):** `link[i] = cum[b]++`; walk `subSize` steps from `p = primaryIdx`: `dst[k] = src[p]; p = link[p]`.

---

## 5. 24-Bit Range Coder & Frequency Header

### 5.1 Primitives (`rng` in `0x010000..0xFFFFFF`, `code` in `0..rng-1`)
- **Uniform (`decodeUniform(total)`):**
  Shift `ebx = total` left by 8-bit steps (`shift` decreasing from `32`) while `ebx <= rng`. Compute `q = (uint64(rng) << 32) / uint64(ebx)`; if `q >= 0x1000000`, `shift -= 8; q >>= 8`. Set `rng = uint32(q)`. Shift `shift / 8` big-endian bytes into `val64 = code`. Return `sym = val64 / rng`, `code = val64 % rng`.
- **Modelled (`decodeModel(m)`):**
  `step = rng / m.total`, `rem = rng % m.total`. Symbol `0` receives the extra remainder (`[0, m.freqs[0]*step + rem)`), while symbols `s >= 1` span `[rem + cum*step, rem + (cum + m.freqs[s])*step)`. Renormalize while `rng < 0x10000`: `rng <<= 8; code = (code << 8) | readByte()`.
- **Model adaptation:** After decoding `sym`, `m.freqs[sym] += m.inc; m.total += m.inc` (`inc = 3`). If `m.total & 0x2000 != 0` (`>= 8192`), halve all active entries: `m.freqs[i] = (m.freqs[i] + 1) >> 1` and recompute `m.total`.

### 5.2 Binary-Split Frequency Header (`decodeFreqs`)
Initialize `cdf[0] = 0`, `cdf[256] = subSize`, `p0 = 8`, `ptot = 16`. For `step = 256, 128, ..., 2` (`half = step >> 1`) and `lo = 0, step, ... < 256`:
- `tot = cdf[lo+step] - cdf[lo]`; if `tot == 0`, set `cdf[lo+half] = cdf[lo]`.
- `q = (tot + 2) >> 2`. If `q == 0`, `v = decodeUniform(tot + 1)`.
- Else decode a binary flag `bit` with frequencies `(p0, ptot - p0)`:
  - `bit == 1` (outer quarters): `v = decodeUniform(2*q)`; if `v >= q`, `v += tot - 2*q + 1`; `ptot += 2`.
  - `bit == 0` (inner half): `v = decodeUniform(tot - 2*q + 1) + q`; `p0 += 2; ptot += 2`.
- `cdf[lo+half] = cdf[lo] + v`. Finally `freq[i] = cdf[i+1] - cdf[i]`.

---

## 6. Adaptive Distance Coding (`decodeDC`)

- **Persistent state across sub-blocks:** YBS maintains **48 primary context models** (`n = bitlen(subSize) + 1`, up to 26 symbols; initialized from YBS's static `.data` table in `0x1b378` pointer order), **4 extra-bit models** (`ex2`, `ex4`, `ex8`, `ex8b` of sizes `2, 4, 8, 8`), `runMetric` (init `0`), and `avg[256]` (init `0`). Importantly, **learned frequencies and `runMetric` carry over across sub-blocks and blocks** within an archive — `initModels(n)` only updates `m.n` and recomputes `m.total`!
- **Distance representation (`decodeDistance(ctx)`):**
  Decode magnitude class `sym` from `models[ctx]`:
  - `sym <= 1`: `val = sym`
  - `sym == 2`: `val = 2 | decodeModel(ex2)`
  - `sym == 3`: `val = 4 | decodeModel(ex4)`
  - `sym == 4`: `val = 8 | decodeModel(ex8)`
  - `sym >= 5`: `hi3 = decodeModel(ex8b)`, `loMask = 0xFFFFFF >> (28 - sym)`, `lo = decodeUniform(loMask + 1)`, `val = (1 << (sym - 1)) | (hi3 << (sym - 4)) | lo`.
- **Per-symbol mean tracker:** `w[0..255] = 8`, `sum[0..255] = 128`, reciprocal table `recip[k] = 0x4000 / k`. On each symbol `sym` vs `refAvg` (`16` in Phase 1, `avg[curSym]` in Phase 2): add `6*sym` to `sum`, `6` to `w`; if `|sym - refAvg| > 1` apply acceleration (`diff > 0`: add `5*diff` to `w`, `5*diff*sym` to `sum`, `|diff|` to `runMetric`; halve `w, sum` once for `|diff| > 3` and twice for `|diff| > 9`); decrement `runMetric` if non-zero; halve `w, sum` if `w > 127`; `avg = (sum * recip[w]) >> 14`.
- **Phase 1 (first occurrences):** For `c = 0..255`, if `freq[c] > 0`, decrement `remFreq[c]`, decode initial distance in context `11` (or `47` if `runMetric > 4`) — except when `c == 255` and `nextPos[0] != -subSize`, which forces `-subSize` directly without coding — and insert `(pos, c)` into sorted `(nextPos, nextSym)`, bumping `pos++` past every already-placed entry `<= pos`.
- **Phase 2 (reconstruction):** Walk `pos = -subSize .. -1`. Emit `curSym = nextSym[0]`. While `pos < nextPos[1] - 1`, decrement `remFreq[curSym]` (implicit same-byte run). At `pos == nextPos[1] - 1`: if `remFreq[curSym] == 0`, shift `nextPos`/`nextSym` left (setting `nextPos[255] = 1`); else decrement `remFreq[curSym]`, select context `0..47` from `min(avg[curSym], 11)` plus lookahead tiers (`+12`, `+24`, or `+36` if `runMetric > 4`), decode distance `d`, set `newPos = pos + 1 + d`, and bubble `(newPos, curSym)` right past `nextPos[i] <= newPos` incrementing `newPos++` for each passed symbol.

---

## 7. x86 E8/E9 Post-Filter (`undoE8E9Filter`)

Applied per chunk after block CRC verification when `noFilter == 0 && filterType != 0 && len(chunk) > 4`, tracking `pos` starting at the cumulative byte offset already written to that file:
- Scan `i = 0 .. len(chunk) - 5` (incrementing both `i` and `pos`):
  - If `buf[i] == 0xE8 && buf[i+1] == escE8`:
    `addr = ((buf[i+2] ^ 0xAA) << 16) | (buf[i+3] << 8) | buf[i+4]`; write `uint32 LE(addr - pos)` into `buf[i+1:i+5]`, advance `i += 4, pos += 4`.
  - Else if `filterType != 3 && buf[i] == 0xE9 && buf[i+1] == escE9`:
    same using `buf[i+2] ^ 0x99`.
