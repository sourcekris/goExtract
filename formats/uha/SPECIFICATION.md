# UHARC v0.2 & v0.6b (`.uha`) Format Specification

> **Status:** Complete specification covering Uwe Herklotz's UHARC v0.2 and v0.6b solid archive containers, table scrambling ciphers, metadata tables, Store/RLE/LZW/LZ78/LZP/ALZ codecs, and x86/multimedia/fax post-filters. UHARC v0.6b PPM (`-mx`) and encrypted archives are documented at the container/flag level but not decoded by the reference implementation.  
> **Reference implementation:** [uha.go](uha.go), [uha02.go](uha02.go), [uha02_dec3.go](uha02_dec3.go), [rle_lz78.go](rle_lz78.go), [lzp.go](lzp.go), [alz.go](alz.go), [rangecoder.go](rangecoder.go), [filter.go](filter.go), [ppm.go](ppm.go)

---

## 1. Archive Layouts

All multi-byte integer fields in both UHARC versions are **little-endian**. Both versions are strictly **solid** archives: all member file payloads are concatenated (after per-file pre-filtering) and compressed as a single stream, followed by obfuscated directory/attribute/CRC tables at the end of the file.

### 1.1 UHARC v0.6b Layout (`"UHA\x06"`)

```text
+--------------------------------------------------+  offset 0
| Archive Header (39 bytes)                        |
|   Bytes  0..3 : Magic "UHA" + 0x06               |
|   Bytes  4..34: XOR-obfuscated header body       |
|   Bytes 35..36: w35 (attrs CRC-16, unobfuscated) |
|   Bytes 37..38: check16 (header CRC-16 & seed)   |
+--------------------------------------------------+  offset 39 (dataOff)
| Solid Compressed Payload                         |
|   psize bytes (or usize bytes when order == 0)   |
+--------------------------------------------------+  crcOff = 39 + psize
| File CRC-32 Table ("aux")                        |
|   4 * fileCount bytes (v0.6b S-box scrambled)    |
+--------------------------------------------------+  namesOff = crcOff + 4*fileCount
| Names Table ("namesRaw")                         |
|   namesPacked bytes (scrambled, LZP order 0x11)  |
+--------------------------------------------------+  attrsOff = namesOff + namesPacked
| Attributes Table ("attrsRaw")                    |
|   attrsPacked bytes (scrambled, LZP order 0x11)  |
+--------------------------------------------------+  EOF = attrsOff + attrsPacked
```

### 1.2 UHARC v0.2 Layout (`"UHA\x02"`)

```text
+--------------------------------------------------+  offset 0
| Archive Header (48 bytes)                        |
|   Bytes  0..3 : Magic "UHA" + 0x02               |
|   Bytes  4..43: XOR-obfuscated header body       |
|   Bytes 44..47: hdrCRC (CRC-32/IEEE & seed)      |
+--------------------------------------------------+  offset 48 (dataOff)
| Solid Compressed Payload                         |
|   dataLen bytes (or totalSize bytes if method=0) |
+--------------------------------------------------+  tab0Off = 48 + dataLen
| tab0: File CRC-32 Table                          |
|   4 * fileCount bytes (v0.2 scrambled, stored)   |
+--------------------------------------------------+  tab1Off = tab0Off + 4*fileCount
| tab1: Names Table                                |
|   cmpSz1 bytes (v0.2 scrambled, LZW method 7)    |
+--------------------------------------------------+  tab2Off = tab1Off + cmpSz1
| tab2: Timestamps Table                           |
|   cmpSz2 bytes (v0.2 scrambled, LZW method 2)    |
+--------------------------------------------------+  tab3Off = tab2Off + cmpSz2
| tab3: Sizes, Dir Indices & Attributes Table      |
|   cmpSz3 bytes (v0.2 scrambled, LZW method 7)    |
+--------------------------------------------------+  EOF = tab3Off + cmpSz3
```

---

## 2. Archive Headers & Checksums

### 2.1 UHARC v0.6b Header (39 bytes)

Before reading fields `4..34`, descramble them using `seed = raw[37]`:

```text
for i = 0 .. 30:
    dec[4 + i] = raw[4 + i] ^ uint8(uint32(seed) + uint32(i * i))
```

Verify `check16 == uint16(CRC32_IEEE(dec[4:35]) & 0xFFFF)`. Bytes `35..38` are stored unobfuscated.

| Offset | Size | Type | Field | Description |
|---:|---:|---|---|---|
| `0` | 3 | ASCII | `magic` | `"UHA"` (`55 48 41`) |
| `3` | 1 | `u8` | `version` | `0x06` for UHARC 0.6b |
| `4` | 4 | `u8[4]` | *(reserved)* | Obfuscated and covered by `check16`; unused by extractor |
| `8` | 1 | `u8` | `flags` | Archive flags (`flags & 0x06 != 0` indicates encryption) |
| `9` | 1 | `u8` | `family` | Post-filter bitmask: `0x01` EXE, `0x02` Multimedia, `0x80` Fax |
| `10` | 1 | `u8` | `order` | Compression method / dictionary order (§5) |
| `11` | 2 | `u16 LE` | `ndirs` | Number of directory entries in `names` (must be `>= 1` if `fileCount > 0`) |
| `13` | 4 | `u32 LE` | `usize` | Total uncompressed solid stream size |
| `17` | 4 | `u32 LE` | `psize` | Compressed solid payload size |
| `21` | 3 | `u24 LE` | `fileCount` | Number of files in archive |
| `24` | 3 | `u24 LE` | `namesUnpacked` | Uncompressed size of `names` table |
| `27` | 3 | `u24 LE` | `namesPacked` | Compressed size of `namesRaw` |
| `30` | 3 | `u24 LE` | `attrsPacked` | Compressed size of `attrsRaw` (uncompressed size is `11 * fileCount`) |
| `33` | 2 | `u16 LE` | `w33` | Low 16 bits of `CRC32_IEEE(aux \|\| names)` |
| `35` | 2 | `u16 LE` | `w35` | Low 16 bits of `CRC32_IEEE(attrs)` *(unobfuscated)* |
| `37` | 2 | `u16 LE` | `check16` | Low 16 bits of `CRC32_IEEE(dec[4:35])` *(unobfuscated; byte 37 is XOR seed)* |

### 2.2 UHARC v0.2 Header (48 bytes)

Before reading fields `4..43`, descramble them using `key = raw[44]`:

```text
for i = 0 .. 39:
    dec[4 + i] = raw[4 + i] ^ uint8(uint32(key) + uint32(i * i))
```

Verify `hdrCRC == CRC32_IEEE(dec[4:44])`. Bytes `44..47` are unobfuscated.

| Offset | Size | Type | Field | Description |
|---:|---:|---|---|---|
| `0` | 3 | ASCII | `magic` | `"UHA"` (`55 48 41`) |
| `3` | 1 | `u8` | `version` | `0x02` for UHARC 0.2 |
| `4` | 2 | `u16 LE` | `dosTime` | Archive DOS timestamp (time) |
| `6` | 2 | `u16 LE` | `dosDate` | Archive DOS timestamp (date) |
| `8` | 1 | `u8` | `reserved` | Reserved / flags byte |
| `9` | 1 | `u8` | `method` | Compression method (`0` Store, `1` RLE, `2..7` LZW, `8..43` ALZ/Core 3) |
| `10` | 2 | `u16 LE` | `ndirs` | Number of directory entries in `tab1` |
| `12` | 4 | `u32 LE` | `fileCount` | Number of files in archive |
| `16` | 4 | `u32 LE` | `totalSize` | Total uncompressed solid stream size |
| `20` | 4 | `u32 LE` | `dataLen` | Compressed solid payload size |
| `24` | 4 | `u32 LE` | `namesLen` | Uncompressed size of `tab1` |
| `28` | 4 | `u32 LE` | `cmpSz1` | Compressed size of `tab1` |
| `32` | 4 | `u32 LE` | `cmpSz2` | Compressed size of `tab2` |
| `36` | 4 | `u32 LE` | `cmpSz3` | Compressed size of `tab3` |
| `40` | 4 | `u32 LE` | `contentsCRC` | `CRC32_IEEE(tab0 \|\| tab1 \|\| tab2 \|\| tab3)` over decoded tables |
| `44` | 4 | `u32 LE` | `hdrCRC` | `CRC32_IEEE(dec[4:44])` *(unobfuscated; byte 44 is XOR seed)* |

---

## 3. Metadata Table Scrambling & Member Layouts

### 3.1 v0.6b Table Scrambling (`uhaDescramble`)

Each of `aux`, `namesRaw`, and `attrsRaw` is independently descrambled in-place starting from a fixed 256-byte S-box `s = uhaInitSBox` (`0xC3, 0xAE, 0x65, 0x6B, ...`, full table in [uha.go](uha.go#L33-L50)) with `i = 0`, `j = 0xFE`:

```text
for k = 0 .. len(buf)-1:
    j = (j + 1) & 0xFF
    i = (i + 1) & 0xFF
    b = s[i]
    t = (s[(i - 1) & 0xFF] + b) & 0xFF
    s[i] = t
    buf[k] ^= t
    s[j] = (s[j] - b) & 0xFF
```

After descrambling:
- `names` is decoded from `namesRaw` using **v0.6b LZP** (§5.4) with `order = 0x11` (512 KiB ring), `usize = namesUnpacked`, `memberEnds = nil`.
- `attrs` is decoded from `attrsRaw` using **v0.6b LZP** with `order = 0x11`, `usize = 11 * fileCount`, `memberEnds = nil`.
- Integrity checks: `uint16(CRC32_IEEE(attrs)) == w35` and `uint16(CRC32_IEEE(aux || names)) == w33`.

### 3.2 v0.6b Decoded Member Tables (`fc = fileCount`)

- **`aux` (`4 * fc` bytes):** `fc` little-endian `uint32` IEEE CRC-32 checksums, one per member.
- **`names` (`namesUnpacked` bytes):** `ndirs` Pascal strings (`[len: u8][bytes: len]`) defining the directory table `dirs[0..ndirs-1]`, immediately followed by `fc` Pascal strings defining base filenames. Backslashes are normalized to `/`.
- **`attrs` (`11 * fc` bytes, columnar):**

| Slice Range | Field | Encoding |
|---|---|---|
| `[0 .. 2*fc)` | `dosDate[f]` | `u16 LE` at `2*f` |
| `[2*fc .. 4*fc)` | `dosTime[f]` | `u16 LE` at `2*fc + 2*f` |
| `[4*fc .. 5*fc)` | `dirIdx` low byte | `attrs[4*fc + f]` |
| `[5*fc .. 6*fc)` | `dirIdx` high byte | `dIdx = attrs[4*fc+f] \| (attrs[5*fc+f] << 8)` |
| `[6*fc .. 10*fc)` | `sizeDelta[f]` | 4 byte-sliced planes (`6*fc`, `7*fc`, `8*fc`, `9*fc`), forming `v` (`u32`); `size[f] = prev - v` (mod 2^32, `prev` starts at `0`) |
| `[10*fc .. 11*fc)` | `dosAttr[f]` | 1-byte DOS file attribute |

Full member path is `dirs[dIdx] + "/" + fname` (if `dirs[dIdx]` is non-empty and does not already end with `/`), with leading `/` trimmed.

### 3.3 v0.2 Table Scrambling (`uha02Descramble`) & Member Tables

Each of `tab0..tab3` is independently descrambled using a 256-byte S-box derived from `"UHARC Default Password"` (22 bytes):
1. Fill `sb[i] = pwd[i % 22]` for `i = 0..255`.
2. For `off = 0, 8, 16, ..., 248`: compute `rawCRC = ^CRC32_IEEE(sb[:])` and `invCRC = ^rawCRC`; XOR `sb[off..off+3]` with `LE32(rawCRC)` and `sb[off+4..off+7]` with `LE32(invCRC)`.
3. Stream-decrypt with `pos = uint8(0)`:
   ```text
   for i = 0 .. len(buf)-1:
       a = sb[pos]; pos++
       sb[pos] += a
       buf[i] ^= sb[pos]
   ```

Decompression and layout of the four v0.2 tables (`fc = fileCount`):
- **`tab0`:** Stored (`4 * fc` bytes) — per-file `CRC-32/IEEE` (`u32 LE`).
- **`tab1`:** v0.2 LZW method `7` (`cmpSz1 -> namesLen` bytes) — `ndirs` Pascal directory strings followed by `fc` Pascal filenames.
- **`tab2`:** v0.2 LZW method `2` (`cmpSz2 -> 4 * fc` bytes) — `dosTime[0..fc-1]` (`u16 LE`) followed by `dosDate[0..fc-1]` (`u16 LE`). *(Note: time precedes date, opposite of v0.6b.)*
- **`tab3`:** v0.2 LZW method `7` (`cmpSz3 -> 7 * fc` bytes):
  - `[0 .. 4*fc)`: `delta[f]` (`u32 LE` directly, not byte-sliced); `size[f] = prev - delta[f]` (mod 2^32, `prev` starts at `0`).
  - `[4*fc .. 5*fc)` and `[5*fc .. 6*fc)`: low and high bytes of `dirIdx[f]`.
  - `[6*fc .. 7*fc)`: `dosAttr[f]`.
- Integrity check: `CRC32_IEEE(tab0 || tab1 || tab2 || tab3) == contentsCRC`.

---

## 4. Shared Range Coder (v0.6b LZP & ALZ)

Both v0.6b LZP and ALZ use a **32-bit carryless byte-renormalizing range decoder** (`uhaRC`):
- **Initialization:** `rng = 0xFFFFFFFF`, `code = 0`; shift `5` initial bytes big-endian into `code` (the 1st byte shifts out during the 5th shift, discarding the encoder's dummy leading byte).
- **Renormalization:** While `rng < 0x01000000`, `code = (code << 8) | readByte()`, `rng <<= 8` (EOF pads with `0x00` and sets `exhausted`).
- **Variable-total symbol (`threshold(total)` / `remove(low, high)`):**
  `rng /= total`, `t = code / rng`; then `code -= rng * low`, `rng *= (high - low)`, renormalize.
- **Uniform (`uniform(total)`):** `t = threshold(total); remove(t, t + 1)`.
- **12-bit adaptive binary (`decodeBit12(split)` / `bit12Shift(&prob, shift)`):**
  `r = rng >> 12`; `bound = r * prob`. If `code < bound`, emit `0`, `rng = bound`, `prob += (4096 - prob) >> shift`; else emit `1`, `code -= bound`, `rng = r * (4096 - prob)`, `prob -= prob >> shift`. Renormalize.
- **General adaptive binary (`decodeBinary(split, total)`):**
  `r = rng / total`, `bound = r * split`; bit `0` if `code < bound` (`rng = bound`), else bit `1` (`code -= bound`, `rng = r * (total - split)`).

---

## 5. Compression Methods & Codecs

### 5.1 Method / Order Dispatch Tables

**UHARC v0.6b (`order`):**

| `order` | Codec | Parameterization |
|---:|---|---|
| `0` | Store | Raw solid stream (`usize` bytes) |
| `1` | RLE | Dynamic-escape RLE (§5.2) |
| `2..7` | LZ78 | MSB-first LZ78 with leaf pruning; dict `1 << (order + 8)` (`1 KiB..32 KiB`) (§5.3) |
| `8..23` | LZP | Range-coded LZP; ring `1 << (order + 2)` (`1 KiB..32 MiB`) (§5.4) |
| `24..39` | PPM | UHARC `-mx` PPM *(unsupported by goExtract)* |
| `40..87` | ALZ | Range-coded ALZ + multimedia side models; 3 speed tiers (`40..55`, `56..71`, `72..87`), dict `1 << (((order - 40) % 16) + 10)` (`1 KiB..32 MiB`) (§5.5) |

**UHARC v0.2 (`method`):**

| `method` | Codec | Parameterization |
|---:|---|---|
| `0` | Store | Raw solid stream (`totalSize` bytes) |
| `1` | RLE | Identical to v0.6b RLE (§5.2) |
| `2..7` | LZW | LSB-first phased-binary LZW; `maxBits = method + 8` (`10..15` bits, `1 KiB..32 KiB` dict) (§5.6) |
| `8..43` | ALZ (Core 3) | 16-bit bitwise range-coded LZ + Fenwick PPM + MM predictor; 3 recent-list sizes (`8..19`: 5, `20..31`: 8, `32..43`: 16), dict `1 << (((method - 8) % 12) + 10)` (`1 KiB..2 MiB`) (§5.7) |

### 5.2 Dynamic-Escape RLE (v0.2 Method 1 & v0.6b Order 1)

Maintains a moving escape base `bl` (initialized to `0xED`), defining `escB = bl` and `escTag = uint8(bl + 1)`.
For each input byte `b`:
- `b == escB`: read `val`, emit `3` copies of `val`.
- `b == escTag`: read control byte `c`:
  - `0x00`: emit `escB`, then `bl -= 0x40` (mod 256).
  - `0x01`: emit `escTag`, then `bl -= 0x40`.
  - `0x02`: emit `escB, escB`, then `bl -= 0x40`.
  - `0x03`: emit `escTag, escTag`, then `bl -= 0x40`.
  - `0xFF`: read `cnt` (`u16 LE`) and `val` (`u8`), emit `cnt` copies of `val`.
  - `0x04..0xFE`: read `val` (`u8`), emit `c` copies of `val`.
- Otherwise: emit `b` verbatim.

### 5.3 v0.6b LZ78 (`order = 2..7`)

- **Bitstream:** MSB-first, packed into bytes (`(bitbuf << 8) | in[ip]`).
- **Dictionary:** `b = 1 << (order + 8)` nodes `{w0, w2, ch}` initialized with `0..0x101` (`w0 = w2 = 0x100`, `ch = byte(i)`), `nextFree = 0x101`, `prev = 0x100`, `flag = 0`, `bits = 9`.
- **Phased-binary code decoding (`ncode = 1 << bits`):**
  - If `flag != 0 && bits != 9`: read 1 bit. If `0`, read 8-bit literal `code`, `flag += 15`. If `1`, read `v = readBits(bits - 1)`; if `v + 1 >= ncode - (nextFree + 1)`, read 1 flip bit and if `1` set `v = (ncode - 1) - v`; `flag >>= 1`, `code = v + 256`.
  - Else: read phased-binary `v` over `[0, nextFree]`; if `v < 0x100 && bits != 9`, set `flag = 1`; `code = v`.
  - Codes `> nextFree` are silently skipped.
- **Special codes:**
  - `0x100`: Reset dictionary (`nextFree = 0x101`, `prev = 0x100`, `flag = 0`, `bits = 9`).
  - `0x101`: RLE run. Prefix-coded length `rlen`:
    - `1` + 8 bits → `v`
    - `01` + 12 bits → `v + 0x100`
    - `001` + 16 bits → `v + 0x1100`
    - `000` + 16-bit `lo` + 16-bit `hi` → `lo + (hi << 16) + 0x1100`
    - Add `0x100` to `rlen`, read 8-bit `bval`, emit `rlen` copies of `bval`.
- **Dictionary expansion & pruning:** Standard KwKwK handling (`code == nextFree` uses `prev` + `rootb`). When `nextFree == b`, `lz78Prune` discards leaf nodes (entries whose `w0 == 0x100`), compacts surviving entries into `[0..m)`, re-links parent pointers, shrinks `bits` while `(1 << (bits - 1)) >= m`, sets `prev = 0x100`, and decrements `nextFree` by 1.

### 5.4 v0.6b LZP (`order = 8..23`)

- **Ring buffer & bit inversion:** Ring size `ringSize = 1 << (order + 2)` (`ringMask = ringSize - 1`). Internal bytes in `ring` and `lastWord` are **bitwise inverted** relative to output bytes (`out[outPos] = ^b`).
- **Context & match prediction (`tryMatch`):**
  - Hash `h = (lastWord ^ (lastWord >> 13)) & 0x3FFFF` into a `262,144`-entry `(position, signature)` table (`hashSeen[h]` stores previous match length rank), plus a `65,536`-entry 2-byte pair table (`lastPosByPair`, `pairSeen`).
  - Candidate priority:
    1. Continuing a 255-byte match run (`matchRunCount != 0`): `predPos = ringWritePos - lastMatchDistance` (decision model `48`, or `49` if `matchRunCount > 2`).
    2. Exact 4-byte hash signature match (`decisionIndex = 1`).
    3. `lastMatchDistance` if distance wrap gap `>= 0x104` and 4-byte recent history matches any of masks `0x0000FFFF`, `0xFFFF00FF`, `0xFFFFFF00` (`decisionIndex = 9`).
    4. 2-byte `lastPosByPair` (`decisionIndex = 17`).
  - Candidates with forward wrap gap `((predPos - ringWritePos) & ringMask) < 256` are rejected.
  - Non-run `decisionIndex` is shifted by `+23` if `wasSeen == 0` (else `-1`), then `+ lastAdjustment` (3-bit FSM updated via `lzpLastAdjTrans`), clamped to `0..49`.
  - **Exclusion shortcut:** If `previousLiteralPtr >= 0` and `ring[previousLiteralPtr] == ring[predPos]`, no bit is read; `decisionProb[decisionIndex]` receives a synthetic `1` (`total += 64`), `lastAdjustment` advances with bit `1`, and decoding falls through to literal.
  - **Decision & length coding:** `decisionProb[50]` uses `decodeBinary(split, total)` (`+64` step, halve at `16384`). Bit `0` = match; length symbol (`1..255`, where `255` continues `matchRunCount++`) is decoded by traversing binary tree `lzpRankNextState` starting at `state = 6` using 12-bit adaptive probs `rankProb[10][512]` (shift `6`, init `2560 - 64*g`).
- **Literal coding (`lzpCtxModel`):**
  - `319` contexts (`0..317` primary, `318` escape) maintained with 256-entry Fenwick trees (`freq` + `tree`, step `32` for direct, `16` for escape on novel symbol, rescale at `16384`).
  - Context selection from `lastWord & 0xFFFF`: `0xFFFF -> 314`, `0xD1DF -> 315`, `0xD3DF -> 316`, `lo == 0xDF && textClass(hi) != 0 -> 317`, `textClass(lo) == 0 && textClass(hi) != 0 -> lo + 123`, else `lo` (where `textClass(b) == 0` for inverted ASCII letters `133..158` and `165..190`).
  - Excludes `predicted = ring[previousLiteralPtr]` when active; on escape, walks symbols `255..0` excluding all symbols with `freq[ctx][s] != 0` and `predicted`.
- **Member-boundary resets:** Whenever `outPos >= nextBoundary` (advancing by at least `0x10000` bytes aligned to `memberEnds`, coalescing consecutive small files `< 0x4000` of non-increasing size), `model.init()` resets literal frequencies and each `decisionProb[i]` decays `(split+7)>>3`, `(total+15)>>3`.

### 5.5 v0.6b ALZ (`order = 40..87`)

- **Dictionary:** `dictSize = 1 << (((order - 40) % 16) + 10)` (`1 KiB..32 MiB`). The three order ranges (`40..55`, `56..71`, `72..87`) correspond to UHARC's fast/normal/best encoder effort levels and decode identically.
- **Stream initialization & block resets:** After `rc.init(src)`, immediately calls `handleEscape()` to read the initial mode selector (`uniform(11)`). Every `>= 0x20000` (128 KiB) aligned to `memberEnds`, `rebuildBlockModel()` clears primary literal contexts `0..0x300`, halves `tokenClass[0..65]` weights, rescales side/escape contexts `0x301..0x40B`, resets the SSE window (`bmAcc80 = 0x91ADC0`, `bmTable[i] = 0x9240`), and invokes `handleEscape()`.
- **Token classes (`0..4`):** Decoded via `tokenClass[66][6]` cumulative tables (`+88` step, rescale at `16384`), indexed by `64`/`65` during `repeatRun` (`1..2` / `>2`), else `literalMode` (`0..31` FSM via `alzLiteralModeNext`) or `32 + (hb >> 3)` when `literalMode <= 15` and 2-byte history `tokenHistory[last2bytes] & 0x38 != 0`:
  - `0`: Mode escape (`handleEscape`, reads `uniform(11)`):
    - `0`: Standard order-1/context literal coder (`ctx` in `0..0x1FF`, escape `0x3F9..0x400`).
    - `1..4`: Byte-delta / stride-1..4 side predictors (`sidePrimary = 1, 2, 3, 4`; selector `3` adds a 6-slot 2D linear RGB/audio predictor `s3PredTab` over stride-3/4 neighbors).
    - `5..6`: 1-channel adaptive 5-tap LPC + 6-candidate best-predictor selector (`mmScore6`/`mmSlotUpdate6`, selector `5` XORs bytes with `0x80` for unsigned 8-bit PCM).
    - `7..9`: Multi-channel adaptive 5-tap LPC (`7`: 2-ch unsigned PCM `^0x80`, `8`: 2-ch signed, `9`: 4-ch signed with swapped cross-channel delta `mmGlobal`/`mmGlobal2`).
    - `10`: Rescales alternate literal contexts `0x200..0x2FF` (escape `0x401`), sets `escapeChanged = true`, and keeps `escapeSelector = 0`.
  - `1`: Full-distance match. Decodes slot `1..44` via binary tree `alzFullDistanceNext` (`mSlotLong[64]`, shift `6`), computes `base = alzDistanceBase[slot-1]` and clamped `span = min(alzDistanceSpan[slot-1], outputPos - base + 1)`. If `span >= 4`, reads `lowBit` via `mLowBit` (shift `6`) and halves `span`; remaining offset is decoded in `0x800`-sized uniform blocks. Pushes `dist` to MRU `recentDistance[0..11]` (when `dist > 1 || repeatRun > 1`).
  - `2`: Repeat most recent distance `recentDistance[0]`.
  - `3`: Recent-distance list match (`recentDistance[1..11]` via binary tree `alzShortDistanceNext` and `mSlotShort[64]`), moved to front.
  - `4`: Literal byte (with `bmPredB = lastMatchTail` excluded if the preceding match had `count != 255`).
- **Match length (`mLengthDecode`):** 8 groups (`0..4` by distance log-tier `<256`, `<4K`, `<64K`, `<1M`, `>=1M` for token `1`; `5` for token `2`/`3`; `6`/`7` during `repeatRun`). Binary tree `alzLengthNext` (start `10`) using `mLength[8192]` (`shift = 5`), conditioned on two previous length predictions stored in `mLenPred[0x40000]` keyed by the first two match bytes. Length `255` increments `repeatRun`.
- **Literal Fenwick coder & SSE entropy mixer:** `0x420` (1056) 256-symbol contexts (`bmTree`/`bmFreq`), tracking running 256-symbol bit-cost (`bmAcc80` using `alzSseMap[i] = 65520 - ceil(4680 * log2(i))`):
  - `bmAcc80 < 0x6D4250` or `>= 0xFEFF01`: decode from primary `(ctx, ctx2)`.
  - `0x6D4250 <= bmAcc80 < 0x91ADC0`: dynamically selects between primary `(ctx, ctx2)` and secondary context `(0x300, 0x402)` based on EMA trackers `bmAcc90 < bmAcc8c`, cross-updating both.
  - `0x91ADC0 <= bmAcc80 < 0xFEFF01`: decode uniform raw byte (`256` equiprobable symbols) while still updating `(ctx, ctx2)`.

### 5.6 v0.2 LZW (`method = 2..7`)

- **Bitstream:** LSB-first (`bitbuf |= uint64(in[ip]) << bitcnt`).
- **Parameters:** `maxBits = method + 8` (`10..15`), `b = 1 << maxBits`, `maxCode = b - 1`. Initial `bits = 9`, `nextFree = 0x102`, `var2 = 0x102`, `prev = 0x100`.
- **Phased-binary code read (`nextCode`):** Reads `v = readBits(bits - 1)`; if `v + 1 >= (1 << bits) - var2`, reads 1 bit and if `1`, sets `v = ((1 << bits) - 1) - v`.
- **Special codes:**
  - `0x100`: Reset width to 9 bits, `nextFree = var2 = 0x102`, read and emit next literal immediately.
  - `0x101`: RLE run. Reads three 8-bit values `hi, lo, val` (`rlen = (hi << 8) | lo`). On the first `0x101` before a regular code (`!pending`), reads an additional 8-bit `extra` literal byte, emits it immediately, and sets `pending = true`; the next non-special dictionary string drops its root byte (`slen - 2 .. 0`) and clears `pending`.

### 5.7 v0.2 ALZ / Core 3 (`method = 8..43`)

- **Bitstream & 16-bit bitwise range coder:** MSB-first bits (`bitMask = 0x80..0x01`). `rangeV` starts at `0x10000`, `code` initialized with 16 bits. `rget(total) = ((code + 1) * total - 1) / rangeV`; `rupd` computes `lo = (rlow * rangeV) / rtotal`, `hi = (rhi * rangeV) / rtotal`, `span = hi - lo`, and shifts in 1 bit while `span <= 0x8000`.
- **Dictionary & MRU list:** `dictSize = 1 << (((method - 8) % 12) + 10)` (`1 KiB..2 MiB`, `dictWrap = dictSize - 255`, initial `ringFill = 31`). Group `1` (`8..19`): `listMax = 5`; group `2` (`20..31`): `listMax = 8`; group `3` (`32..43`): `listMax = 16`.
- **Tokens (`state[8][5]`, initial `stateIdx = 7`):**
  - `0` (**Control**): Uniform `0..11`:
    - `0..5`: Set multimedia predictor `mode = d`, channel stride mask `db = (d - 1) & 3`; if `outTotal != 0`, reset all 256×256 literal Fenwick models to uniform `1`.
    - `6..9`: Set adaptation rate `order = d - 6` (`inc` in `{2, 8, 32, 128}`); if `outTotal != 0`, halve all literal models by `d3Excl[4*prevOrder + order]` shifts.
    - `10`: Toggle `rawLit` (uniform 256-symbol literals).
    - `11`: Toggle `excLit` (literals restricted to `0x80..0xFF` via `decTree2`).
  - `1` (**Run**): Decodes length class `0..2` (`lenclass[4]`), reading 1, 2, or 3 uniform bytes added to base `0x100`, plus byte `b`. Writes 255 copies to `dict`, runs 5 full `putTrans`+`modelUpdate` steps, fills remaining `rlen - 5` output bytes, and repeats `modelUpdate` `rlen - 5` times.
  - `2` (**Match**): Activates distance slots lazily as `ringFill` crosses `d3FillThr[36..0]`. Decodes `dmodel[45]` (`0..39` full distances via `d3DistBase`/`d3DistSpan` in `0x1000`-sized uniform chunks, `40` distance 1, `41` `distlist[3..listMax-1]` via `d2`, `42` `distlist[1..2]` via `smallm`, `43` `distlist[0]`). Decodes match length (`2..255`) from `lenA` (full distance) or `lenB` (recent distance) using `d3LenBase`/`d3LenBits`, copies bytes while updating `hash`, multimedia sign-toggle state (`flag7`), and literal Fenwick models.
  - `3` (**Literal**): Decodes `sym` from 256-context Fenwick tree (`tree`/`freq`, 256 entries per context, halving at `0x4000`), updates context per `mode`, and transforms via `^sym` (plus signed-toggle delta against `hash >> (8 * (db & 3))` when `mode != 0`).

---

## 6. Post-Filters

### 6.1 UHARC v0.6b Post-Filters (`family` byte)

Applied per member file after solid decompression and before member CRC-32 verification when `family != 0`:

1. **Fax Bit-Transposition (`family & 0x80` and `size == 513216`):**
   Mutually exclusive with EXE/Multimedia filters. Reconstructs a `1728 × 2376` 1-bit bitmap (`216 × 2376 = 513,216` bytes) by transposing `8`-row vertical bit strips back into horizontal MSB-first scanline bytes.
2. **Executable Filter (`family & 0x01` and `size >= 1024`):**
   Triggered on files matching:
   - `MZ` (`0x5A4D`), `ZM` (`0x4D5A`), or `MQ` (`0x514D`): if `0x10 <= u16(buf[6:8]) <= 0x2000` and `relocOfs = u16(buf[0x18:0x1A]) >= 0x1C` with `relocOfs + 4*relocCount < size` (mode `1`), de-interleaves the 4 byte planes of the DOS relocation table and integrates 16-bit LE deltas (`word[i] += word[i-4]`), starting the E8/E9 scan at `relocOfs + 4*relocCount`; otherwise starts at `0x1A` (or `8` if `relocCount` out of range).
   - x86 ELF (`7F 45 4C 46` with `e_machine == 3` at `0x12..0x13`): starts at `0x14`.
   - `FBOV` (`46 42 4F 56`): starts at `0`.

   **E8/E9 restoration (`uhaApplyExeFilter`):** Scans `i = start .. len-16` for `0xE8` or `0xE9`:
   - Reads `eax = LE32(buf[i+1:i+5])`; if `0`, advances `i += 4`.
   - If `order` is PPM (`24..39`), swaps bytes 0 and 2 of `eax` when either the original or swapped signed 32-bit value falls in `[-i, len)` (advancing by `5` on fallback).
   - If `0 < int32(eax) < len`: replaces with `(eax == i ? 0 : eax) - i` and advances `i += 5`.
   - Else if `-i <= int32(eax) < 0`: replaces with `eax + len` and advances `i += 5`.
   - Else (16-bit near call/jump MTF table `tbl[0..127]`, initialized to `0..127`): skips if high 16-bit word `hi` is `0`, `u16((len-1)>>16)`, or `u16((-i)>>16)`. If low word `lo` is in `0x8000..0x807F`, looks up `tv = tbl[lo - 0x8000]`, writes `u16(sext16(tv) - i)`, and moves `tv` to `tbl[0]`. Otherwise computes `key = u16(lo + i)` and iterates up to 256 steps replacing matching table entries with `0x8000 | found` or pushing `key` to `tbl[0]` if `sext16(key) >= -32640` (`0x8080`).
3. **Multimedia Delta Filter (`family & 0x02`, `size >= 1024`, and EXE filter did not match):**
   Matches the first 36 bytes against wildcard templates (`0x3F` = wildcard):
   - 24-bit uncompressed BMP (`"BM"`, planes=1, bpp=24, compression=0): `stride = 3`.
   - PCM RIFF/WAVE (`"RIFF....WAVEfmt "`, format=1, channels `1` or `2`, bits `8` or `16`): `stride = channels * (bits / 8)` (`1..4`).
   - Creative Voice File (`"Creative Voice File\x1A\x1A\x00\x0A\x01\x29\x11\x01"`): `stride = 1`.

   Starting at byte `36`, maintains per-channel sign-flip flags `dir[0..3]` and 32-bit `history`: for each byte `raw = buf[i]`, `delta = dir[i%stride] ? -raw : raw`; if `raw >= 0x80`, flip `dir[i%stride]`; `buf[i] = delta + byte(history >> (8*(stride-1)))`; shift `buf[i]` into `history`.

### 6.2 UHARC v0.2 Post-Filter (`uha02Unfilter`)

Automatically applied whenever `method != 0` to every member with `size >= 1024` starting with `"MZ"` or `"ZM"`. Scans `i = 0 .. size - 16` for `0xE8`/`0xE9` with signed `v7 = int32(LE32(b[i+1:i+5]))`:
- `0 < v7 <= size - 1`: writes `((v7 == i) ? 0 : v7) - i`, advances `i += 5`.
- `-i <= v7 < 0`: writes `size + v7`, advances `i += 5`.
- Otherwise advances `i += 4`.

---

## 7. Checksums, Quirks & Unsupported Variants

- **Member integrity:** Every extracted file in both v0.2 and v0.6b is verified against its stored `CRC-32/IEEE` (polynomial `0xEDB88320` reflected, init/xorout `0xFFFFFFFF`).
- **Unsupported variants:**
  - **UHARC v0.6b PPM (`order = 24..39`, `-mx`)** is detected during probing/listing but rejected on extraction.
  - **UHARC v0.6b encrypted archives** (`flags & 0x06 != 0`) are detected heuristically and rejected.
  - **Intermediate versions v0.3 and v0.4** (`"UHA\x03"`, `"UHA\x04"`) are recognized heuristically by `Probe` but not parsed.
- **Safety limits in reference implementation:** Maximum `200,000` members (`uhaMaxMembers`) and `256 MiB` decoded solid stream (`uhaMaxDecoded`).
