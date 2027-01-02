# RKIVE v1.92b1 (`.rkv`) Format Specification

> **Status:** Complete archive container, trailer hash, columnar directory, LZ77+Fenwick stream, Fast literal model, and PPM/SEE/LOE literal model specification reverse-engineered from Malcolm Taylor's `RKIVE.EXE` v1.92beta1 (`verWord = 0x1192`). Multi-volume archives, encrypted/password-locked archives, and multimedia image filters (`flags & 0x0600`) are documented but not decoded by the reference implementation.  
> **Reference implementation:** [rkv.go](rkv.go), [codec.go](codec.go)

---

## 1. Archive Layout

All multi-byte integer fields outside bitstreams are **little-endian**. RKIVE is a **solid** archive format storing all member data in one continuous compressed stream starting at `dataStart`, followed by a separately initialized compressed directory stream at `dirOff`, and terminated by a 36-byte footer.

```text
+--------------------------------------------------+  offset 0
| [Optional prefix / SFX stub]                     |  dataStart bytes (normally 0)
+--------------------------------------------------+  offset dataStart
| Solid Data Stream                                |
|   3-byte (24-bit LSB) stream header              |
|   17-bit Arithmetic + LZ77 + Fast/PPM stream     |
+--------------------------------------------------+  offset dirOff
| Directory Stream                                 |
|   3-byte (24-bit LSB) stream header              |
|   5 columnar passes (names, flags, sizes,        |
|   DOS timestamps, CRC-32s)                       |
+--------------------------------------------------+  EOF - 36
| Trailer Integrity / Key Hash (16 bytes)          |  le(SHA1(key[16] || trailerRaw))[1..17]
+--------------------------------------------------+  EOF - 20
| Archive Trailer (20 bytes, ends with "RK")       |
+--------------------------------------------------+  EOF
```

---

## 2. Archive Footer & Integrity Hash

The final **36 bytes** of the archive consist of a 16-byte hash followed by a 20-byte trailer:

| Offset from EOF | Size | Type | Field | Description |
|---:|---:|---|---|---|
| `-36` | 16 | `u8[16]` | `storedHash` | Keyed SHA-1 verification slice (see below) |
| `-20` | 4 | `u32 LE` | `dataStart` | File offset of the solid data stream |
| `-16` | 4 | `u32 LE` | `dirOff` | File offset of the compressed directory stream |
| `-12` | 2 | `u16 LE` | `dirVol` | Volume index containing the directory (`0` for single-volume) |
| `-10` | 4 | `u32 LE` | `numFiles` | Total number of directory entries (files + directories) |
| `-6` | 2 | `u16 LE` | `numVols` | Additional volume count (`0` for single-volume) |
| `-4` | 2 | `u16 LE` | `verWord` | Format version word (`0x1192` = v1.92 beta 1) |
| `-2` | 2 | ASCII | `magic` | `"RK"` (`52 4B`) |

### Default Unencrypted Trailer Hash
Construct a 36-byte buffer `in = key[0..15] || trailerRaw[0..19]`, where `key` is `16` zero bytes (`0x00`) for unlocked, unencrypted archives. Compute `sum = SHA1(in)`, byte-swap each of the five big-endian 32-bit digest words into little-endian (`le[0..19]`), and compare `le[1..17]` (16 bytes, skipping byte 0 and bytes 17..19) against `storedHash`. A mismatch indicates a password-locked or encrypted archive (or corrupt trailer).

---

## 3. Directory Stream Layout

Bytes `[dirOff, EOF - 36)` form a self-contained RKIVE compressed stream (§4) encoding `n = numFiles` entries in **five sequential columnar passes**:

1. **Filenames (`n` entries):**
   - Read `b0` (`u8`). If `b0 == 0xFF`, read `w` (`u16 LE`) and set `nameLen = w + 0x100`; otherwise `nameLen = b0 + 1`.
   - Read `nameLen` ASCII bytes (backslashes normalized to `/`).
2. **Flags / Attributes (`2 * n` bytes, byte-sliced):**
   - Read `n` high bytes (`flags[i] = uint16(b) << 8`), then `n` low bytes (`flags[i] |= uint16(b)`).
   - Known `flags` bits:
     | Bit Mask | Meaning |
     |---:|---|
     | `0x0010` | Directory entry (no payload bytes in data stream; no CRC check) |
     | `0x0040` | Reset literal model (`resetLitModel()`) before decoding this member |
     | `0x0080` | Enable byte-delta post-filter (`readDelta`, §7) |
     | `0x0100` | Text hint (`textHint = true`, modifies PPM order-selection in modes 9–10) |
     | `0x0600` | Multimedia image filter *(unsupported by reference extractor)* |
3. **Sizes (`8 * n` bytes, 4 MSB-to-LSB passes):**
   - For `shift` in `{24, 16, 8, 0}`: for `i = 0 .. n - 1`, read 2 bytes `(b0, b1)`, setting `origSize[i] |= b0 << shift` and `compSize[i] |= b1 << shift`.
4. **Timestamps (`4 * n` bytes):**
   - For `i = 0 .. n - 1`, read `timeLo` (`u16 LE`, DOS time) followed by `timeHi` (`u16 LE`, DOS date).
5. **Checksums (`4 * n` bytes):**
   - For `i = 0 .. n - 1`, read `crc32` (`u32 LE`).

---

## 4. Stream Header, Bitstream & 17-Bit Arithmetic Coder

### 4.1 LSB-First Bitstream (`rkvBitReader`) & 24-Bit Stream Header
Both the solid data stream and directory stream begin with a 3-byte (**24-bit**, LSB-first within each byte) header:

| Bits | Width | Field | Formula / Range |
|---:|---:|---|---|
| `0..3` | 4 | `mode` | Compression mode (`0..2`, `4..6`, `8..10`; `3`, `7`, `>10` unsupported) |
| `4..13` | 10 | `bufUnits` | Sliding window size `bufSize = (bufUnits + 1) << 14` (`16 KiB..16 MiB`; limit `32 MiB`) |
| `14..23` | 10 | `tabUnits` | Hash-1 slots per bucket `table1Size = (tabUnits + 1) << 4` (`16..16,384`; limit `32,768`) |

**EOF Overrun Quirk:** When `pos` advances past `len(data)`, `rkvBitReader` clamps `pos = len(data) - 1`, re-reads the final byte, and increments `overrun` (decoding aborts if `overrun > 64`).

### 4.2 17-Bit Moffat/WNC Arithmetic Coder (`rkvAC`)
Immediately following the 24-bit stream header (byte offset `3`), `rkvAC` initializes `low = 0`, `high = 0x1FFFF`, and shifts **17 bits** MSB-first into `code` (`code = (code << 1) | readBit()`).
- **Renormalization:** Loop while `high < 0x10000` (shift 0), `low >= 0x10000` (subtract `0x10000`), or `low >= 0x8000 && high < 0x18000` (underflow, subtract `0x8000`): `low <<= 1; high = (high << 1) + 1; code = (code << 1) + readBit()`.
- **Multi-symbol:** `rng = high - low + 1`, `getTarget(tot) = ((code - low) * tot + tot - 1) / rng`. `removeSymbol(cum, freq, tot)` sets `newHigh = min(high, low + (cum+freq)*rng/tot - 1)`, `newLow = min(newHigh - 1, low + cum*rng/tot)`, then renormalizes.
- **Binary ratio (`decodeBitRatio(num, den)`):** `mid = min(high - 1, low + rng*num/den)`; returns `true` (`low = mid`) if `code >= mid`, else `false` (`high = mid - 1`).
- **13-bit probability (`decodeBitProb13(prob)`):** Identical with `mid = min(high - 1, low + ((rng * prob) >> 13))`.

---

## 5. Compression Modes & LZ77 Engine

### 5.1 Mode Parameter Table

| `mode` | CLI / Name | `minMatch` | `useHash2` | `useExtCtx` | Literal Coder | `maxOrder` | Pool Caps (`ctx` / `sym` / `hash8`) |
|---:|---|---:|:---:|:---:|---|---:|---|
| `0` | Fast-1 (`-mf1`) | 4 | No | No | Fast (`rkvFastLitModel`) | — | — |
| `1` | Fast-2 (`-mf2`) | 4 | No | No | Fast (`rkvFastLitModel`) | — | — |
| `2` | Fast-3 (`-mf3`) | 4 | Yes | No | Fast (`rkvFastLitModel`) | — | — |
| `4` | Binary-1 (`-mb1`) | 5 | No | No | PPM + SEE (`tab2`) | 4 | `0x4923` / `0x24900` / — |
| `5` | Binary-2 (`-mb2`) | 5 | Yes | No | PPM + SEE (`tab2`) | 4 | `0x6184` / `0x32460` / — |
| `6` | Binary-3 (`-mb3`) | 5 | Yes | Yes | PPM + 3-table SEE | 4 | `0x30D40` / `0x125070` / — |
| `8` | Text-1 (`-mt1`) | 16 | No | No | PPM + 3-table SEE | 6 | `0x16DAF` / `0x691E0` / — |
| `9` | Text-2 (`-mt2`) | 22 | No | Yes | PPM + 3-table SEE + LOE | 7 | `0x3F7A0` / `0x16E360` / — |
| `10` | Text-3 (`-mt3`) | 30 | No | Yes | PPM + 3-table SEE + LOE | 8 | `0x32E33` / `0x1CF660` / `0x7A181` |

*(Quirk: In `RKIVE.EXE` v1.92b1, mode `6` omits a `break` in its switch statement and inherits the default `0x30D40`/`0x125070` pool caps.)*

### 5.2 Sliding Window & Hash-Chain LZ77
- **Initialization:** Window `buf[bufSize]` is pre-filled at offsets `0..0x63` (`100` bytes) with ASCII space `0x20`; `wpos = rpos = 0x64`.
- **Sliding:** Whenever `wpos > bufSize - 0x800`, shift the window left by `shift = min(bufSize >> 2, 0x30D40)` (`<= 200,000` bytes), subtracting `shift` from all active hash-bucket positions and pruning entries with shifted position `< 8`.
- **Hash functions:**
  - `hash1` (`256` buckets × `table1Size` circular slots): `h1(pos) = ((buf[pos-2] << 1) & 0x80) | buf[pos-1]`.
  - `hash2` (`8192` buckets × `32` circular slots, active when `useHash2`):
    `h2(pos) = ((buf[pos-2] | (buf[pos-3] << 8)) ^ (((buf[pos-3] << 8) | (buf[pos-4] << 16)) >> 11)) & 0x1FFF`.
- **Flag model (`rkvFlagModel`):** 64-context table (`512` `uint16` frequencies, `2` symbols if `!useHash2` else `3`, step `+5`, cap starts at `0x190` growing by `+0x19` up to `0x258`). Context shifts by `ctx = ((ctx + sym) << 3) & 511`.
  - `flag == 0` (**Literal**): insert `wpos` into `hash2` and `hash1`, decode 1 literal byte into `buf[wpos++]`.
  - `flag == 1` (**Hash-1 Match**): decode bucket recency index `idx` from `posModel1` (range `0..cnt1[h1]-1`, omitted if `cnt1[h1] == 1`), `slot = (head1[h1] - idx) mod table1Size`, `prevLen = len1[h1][slot]`, `mlen = lenModel1.decode(0x3FF) + minMatch + prevLen - 2`. If `idx < table1Size - 3`, store `len1[h1][slot] = min(255, mlen - minMatch + 1)`. Copy `mlen` bytes from `pos1[h1][slot]`.
  - `flag == 2` (**Hash-2 Match**): same using `posModel2` (`table2Size = 32`), `lenModel2`, and `len2[h2][slot]` (always updated).
  - **Match hash insertion rule:** The first `2` copied bytes are inserted into **both** `hash2` and `hash1`; all remaining bytes of the match are inserted into **`hash2` only**.
- **Adaptive Fenwick models (`rkvFenwickModel`):** Used for `lenModel1/2` (`size = 1024, cap = 0x4B0, step = 0xFA, maxCap = 0x1F40`), `posModel1` (`size = nextPow2(table1Size), cap = 0x4B0, step = 0xE6, maxCap = 0x1F40`), and `posModel2` (`size = 32`, same caps). Uses a binary escape check `decodeBitRatio(tot, tot + esc)` (forced novel when `esc == 0`; skipped when `numSeen == size`) followed by either Fenwick prefix lookup over `[0..maxSym]` or uniform selection among unseen symbols.

---

## 6. Literal Coders

### 6.1 Fast Literal Model (`mode <= 3`, `rkvFastLitModel`)
- **Order-1.5 context (`2048` contexts):** `ctxIdx = ((b[-3] << 4) & 0x400) | ((b[-2] << 2) & 0x300) | b[-1]`. Each context maintains a 256-entry Fenwick tree (`cap = 0x64`, `step = 0x52` decreasing by `3` down to `0x37`, max `cap = 0x640`), `esc`, and singleton count `single`. Escape uses `(tot - single)/tot` when `0 < single < tot`, else `tot/(tot + esc)`.
- **Order-0 fallback with exclusion:** Escaped contexts exclude all bytes seen in `ctxIdx`, using `(o0Tot - o0Single)/o0Tot` or `(2*o0Tot - o0Esc)/(2*o0Tot)` to escape to a uniform distribution over globally unseen bytes (`256 - o0Num`).

### 6.2 PPM / SEE / LOE Literal Model (`mode >= 4`, `rkvPPMModel`)
- **Context hierarchy (`ctx[0..9]`):**
  - `ctx[0]`: Order-0 flat frequency table (`o0Cap = 0x258`, grows by `+0x14` to `0x708`).
  - `ctx[1]`: 512 static order-1 LRU nodes indexed by `b[-1] | ((b[-3] << 1) & 0x100)` (`limitShift = 6`).
  - `ctx[4..7]`: Order-2..5 trie rooted in 65,536-entry LRU `tab2[b[-1] | (b[-2] << 8)]` (`initLimit = 0x8C`), descending via MTF child lists on `b[-3]` (`0x78`), `b[-4]` (`0x96`), `b[-5]` (`0x96`) up to `maxOrder`.
  - `ctx[8]` (`maxOrder == 8` only): 65,536-bucket LRU hash table `tab8` hashed as `(w1 << 1) ^ (w1 >> 14) ^ (w0 >> 16) ^ (w0 >> 1)` over the 8-byte history `(w0 = LE32(b[-4..-1]), w1 = LE32(b[-8..-5]))`, chaining exact 8-byte matches (`limitShift = 0x0C`).
  - **Extended gapped 2-byte contexts (`useExtCtx == true`):** three 65,536-entry LRU tables (`initLimit = 0x50`): `tabA -> ctx[2]` by `(b[-3], b[-4])`, `tabB -> ctx[3]` by `(b[-4], b[-8])`, `tabC -> ctx[9]` by `(b[-2], b[-3])`.
  - **Direct single-symbol predictor caches:** When `!useExtCtx`, `predCache2[b[-2], b[-3]]` and `predCache3[b[-3], b[-4]]` compete by hit-rate (`hit/(hit+miss)`); when `mode > 4`, `predS1[b[-2]]`, `predS2[b[-3]]`, `predS3[b[-4]]` compete similarly (using 256-entry adaptive `adaptHit/Miss` tables when `hit <= 15 && miss <= 15`, requiring `hit > 2`).
- **Exact Pool & LRU Eviction:** Context nodes (`0x1861` per chunk), hash-8 nodes (`0x1861` per chunk), and symbol list nodes (`0x4920` per chunk) allocate up to mode-specific caps (§5.1). When a pool exhausts, eviction deterministically frees the LRU tail of `tab8` (if `t8Count > 80 * t2Count`), else `tab2` (if `t2Count > 3 * max(tA, tB, tC)`), else the largest of `tabA/B/C`. Matching these exact pool sizes and eviction rules is **mandatory** for lossless decoding.
- **Secondary Escape Estimation (`rkvSEE`):**
  - Uses precomputed integer log tables (`rkvLog2Tab[5000] = round(2048*log2(i))`, `rkvExp2Tab[6656] = min(8191, round(8192*2^(-i/512)))`, `rkvLogAddTab[6500] = round(2048*log2(1 + 2^(-i/512)))`) and quantized buckets `rkvNumSymB1/B2`, `rkvTotB1/B2`.
  - Modes `4..5` evaluate `tab2[order][b1Tot<<4 | b1Num]` alone. Modes `6..10` cascade `tab0` (indexed by high bits of `ctxFlags`), `tab1` (indexed by low 5 bits of `ctxFlags`), and `tab2`, combining log-probabilities via `logSum(bias + logP, logM_prev)` and updating `bias` (clamped to `±0x14000`) and counts (`+3`, halving at `rkvSEECap[order]`). Escape bit is decoded via `decodeBitProb13(rkvExp2Tab[(-val)/4])`.
- **Order-Selection Policies:**
  - **Binary modes (`4..6`):** Try `ctx[4]`, then `pred23` (modes `4..5`) or best LOE of `ctx[2]` vs `ctx[3]` (mode `6`), then `ctx[1]`, then `predS` (modes `5..6`), then `ctx[0]`.
  - **Text-1 (`mode == 8`):** Fixed descending order `6 → 5 → 4 → pred23 → 1 → predS → 0`.
  - **Text-2/3 (`mode == 9, 10`):** **Local Order Estimation (`evalLOE`)** scores each active context as `seeVal + log2(head.freq) - log2(tot) + 0x100000`. Selects among orders `8` (mode 10), `7`, `6`, `5`, `4`, best gapped context `{2, 3, 9}` (evaluated early if `textHint`, else late with `-log2(10)` penalty and `head.freq > 3` gate), `1`, `predS`, and `0`, with per-order margins `log2(8), log2(5), log2(4), log2(3), log2(2)`.

---

## 7. Post-Filter, Checksums & Extraction Details

- **Chunked extraction:** Member payloads are read in `0x1770` (`6000`-byte) chunks from the shared solid `rkvStreamDecoder`.
- **Delta filter (`flags & 0x0080`):** Applies a running modulo-256 cumulative byte sum (`deltaLast += v; dst[i] = deltaLast`). `deltaLast` persists across chunks within the stream decoder.
- **Per-file CRC-32:** **MSB-first (non-reflected) CRC-32** with polynomial `0x04C11DB7`, initialized to `0xFFFFFFFF`, and bitwise-inverted (`^crc`) at the end of each file to match directory `crc32`.
- **Unsupported features:** Multi-volume archives (`numVols != 0 || dirVol != 0`), encrypted or password-locked archives (non-zero SHA-1 key), modes `3`, `7`, or `> 10`, and multimedia image filters (`flags & 0x0600 != 0`).
