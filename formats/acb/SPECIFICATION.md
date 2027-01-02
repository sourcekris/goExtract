# ACB v2.00c (`.acb`) Format Specification

> **Status:** Complete archive container, catalog, and Associative Coder of Buyanovsky (ACB v2.00c) decode engine specification covering FAST (`0`), NORMAL (`1`), and MAX (`2`) modes, based on the Go port of the public-domain ACB v2.00c reconstruction. Context-dependent Taught-Channel archives (`hdr[1] & 0x80 == 0`) and format codes `> 2` are documented as unsupported.  
> **Reference implementation:** [acb.go](acb.go), [engine.go](engine.go)

---

## 1. Archive Layout

ACB v2.00c has **no ASCII magic signature** and **no per-file or archive checksums**. Every standalone archive begins with a compact 3-byte header followed immediately by a single solid ACB-compressed bitstream containing the concatenated file catalog and all member payloads.

```text
+--------------------------------------------------+  offset 0
| 3-Byte Archive Header                            |
|   hdr[0]: catLen bits 0..7                       |
|   hdr[1]: bit 7 = standalone (1), bits 0..6 =    |
|           catLen bits 8..14                      |
|   hdr[2]: bits 3..7 = fmtCode (0..2),            |
|           bits 0..2 = catLen bits 15..17         |
+--------------------------------------------------+  offset 3
| Solid ACB Compressed Bitstream                   |
|   Decodes to:                                    |
|     [0 .. catLen):         File Catalog          |
|     [catLen .. dataSize):  File 1 || .. || File N|
+--------------------------------------------------+  EOF
```

### 1.1 Archive Header Bit Packing (3 bytes)

| Field | Bit Extraction | Valid Values |
|---|---|---|
| `standalone` | `(hdr[1] >> 7) & 1` | `1` = standalone archive; `0` = external Taught-Channel context *(unsupported)* |
| `fmtCode` | `hdr[2] >> 3` | `0` = 2.00c FAST, `1` = 2.00c NORMAL, `2` = 2.00c MAX (`> 2` unsupported) |
| `catLen` | `((hdr[2] & 7) << 15) \| ((hdr[1] & 0x7F) << 8) \| hdr[0]` | `10 .. 262,143` (`0x3FFFF`) bytes |

### 1.2 Two-Pass Decoding Requirement
Because ACB's internal sliding-window boundary (`aWend`) and bit limit (`aBitLim`) depend on the total uncompressed stream length (`fileSize`), and that total size is only known after decoding the catalog, extraction performs **two full passes** over the compressed payload starting at byte offset `3`:
1. **Pass 1 (Catalog pass, `firstPass = true`):** Decodes with `fileSize = catLen`. When `catLen <= 1,671,168`, `firstPass` adds a **+256-byte window margin** (`aBitLim = (catLen + 256) << 3`, `aWend = catLen + 92144`). The first `catLen` decoded bytes are parsed as the catalog to obtain `sumSizes`.
2. **Pass 2 (Data pass, `firstPass = false`):** Decodes the entire archive from byte offset `3` with `dataSize = catLen + sumSizes` (up to `0x7FFFFFFF`), using exact bounds (`aBitLim = dataSize << 3`, `aWend = dataSize + 91888` when `dataSize <= 1,671,168`). Member payloads are sliced sequentially starting at byte offset `catLen`.

---

## 2. File Catalog Format (`[0 .. catLen)`)

The decoded catalog consists of back-to-back variable-length records filling `[0 .. catLen)` exactly. All multi-byte integers are **little-endian**.

```text
+--------------------+----------------------+-----------------------+
| subdir (NUL-term)  | filename (NUL-term)  | meta (7 bytes)        |
+--------------------+----------------------+-----------------------+
```

- **`subdir`:** Printable ASCII (`0x20..0x7E`) directory path terminated by `0x00` (empty string for root; `\` normalized to `/`).
- **`filename`:** Non-empty printable ASCII (`0x20..0x7E`) filename terminated by `0x00`.
- **`meta` (7 bytes):**
  - `meta[0..2]`: Low 24 bits of file size (LE).
  - `meta[3..6]`: `stamp` (`u32 LE`), packed bitfield:

| `stamp` Bits | Width | Field | Mapping |
|---:|---:|---|---|
| `0..3` | 4 | *(unused)* | — |
| `4..9` | 6 | Year offset | DOS date bits `9..14` (`1980 + val`) |
| `10..13` | 4 | Month | DOS date bits `5..8` (`1..12`) |
| `14..18` | 5 | Day | DOS date bits `0..4` (`1..31`) |
| `19..23` | 5 | Hour | DOS time bits `11..15` (`0..23`) |
| `24..29` | 6 | Minute | DOS time bits `5..10` (`0..59`; seconds always `0`) |
| `30..31` | 2 | Size high bits | `fsize = meta[0] \| (meta[1]<<8) \| (meta[2]<<16) \| ((stamp>>30)<<24)` (26-bit max `64 MiB - 1`) |

*(Note: ACB stores no file attributes, directory-only records, or CRC checksums. `Probe` validates an archive heuristically by running Pass 1 when `catLen <= 65535` and requiring strictly printable ASCII names, valid DOS timestamps, exact catalog consumption `pos == catLen`, and `sumSizes > 0`.)*

---

## 3. Compression Modes & Workspace Geometry

| `fmtCode` | Variant | Funnel `depth` (`aDepth`) | `depth >> 5` | Shift (`seed200Shifts`) |
|---:|---|---:|---:|---:|
| `0` | 2.00c FAST | `31` (`0x1F`) | `0` | `10` |
| `1` | 2.00c NORMAL | `55` (`0x37`) | `1` | `6` |
| `2` | 2.00c MAX | `95` (`0x5F`) | `2` | `4` |

The engine operates inside a `16 MiB` flat workspace (`memSize = 16 MiB`) matching ACB v2.00c's memory layout:
- **Bitstream buffer (`aBitBuf = 41,232`):** Initial read of `min(aBitLim >> 2, 8208)` bytes. Whenever the bit cursor `acc >= 65,536` (`8192` bytes), the trailing `16` bytes (`aCoderSeed = aBitBuf + 8192`) are copied back to `aBitBuf`, `8192` new bytes are read into `aWindowBuf = aBitBuf + 16`, and `acc` decreases by `65,536`.
- **Sliding text window (`aWalkPos = 91,888` .. `aTrieStart = 1,763,056`):** Holds **`1,671,168` bytes** (`1,632 KiB` = `4 × 417,792`). When `fileSize > 1,671,168`, decoding runs in `417,792`-byte (`408 KiB`) slide cycles: flush `417,792` bytes, shift the remaining `1,253,376` bytes (`313,344` dwords) to `aWalkPos`, shift the `1,671,168`-bit trie-insertion bitmap at `aArena = 15,132,400` (`39,168` dwords copied, `13,056` zeroed), reset the binary context trie, set `aOutPos = 10,027,008` (`1,253,376 × 8` bits), and rebuild the trie from all set bits in the bitmap (`trieRebuildFromBitmap`).

---

## 4. Associative Context Trie & Two-Stage Coder

### 4.1 Backward Bitwise Context Trie
- Rooted at `aTrieStart = 1,763,056` (nodes allocated linearly from `aTrieBody = 1,763,064`, 8 bytes per internal node: `+0` = child for bit `1`, `+4` = child for bit `0`).
- **Descent (`descend` / `walk`):** Starting at byte `(bitpos >> 3) + aWalkPos - 1` and walking backwards toward byte `0`, extracts bits **MSB-to-LSB** (`(winb >> 7) & 1`) from each preceding byte until reaching a leaf slot (`int32(val) <= 0`, encoding `-bitPos` of a prior occurrence) or exhausting `bitpos`.
- **Adaptive insertion (`trieInsertRange` / literal insert):** Let `reach = pos - scanleft` and `lim = log2Floor(trieCnt + 32) << 6`. If `reach <= lim`, allocates a new internal node initialized with `(-pos, -pos)` and increments `trieCnt`; else overwrites the leaf slot with `-pos` if `pos + val >= 2048` (`256` bytes apart). Every inserted position toggles its bit in `aArena` via `btc32`. After a match of `runLen` bytes, inserts `min(runLen, log2Floor(runLen + runLen/2 + 1) + 1)` consecutive positions.

### 4.2 Associative Funnel Collection (`walk`)
At each position `textBitpos`, `walk` descends the trie, computes adaptive base depth `aWalkBase = (log2Floor(aTailIdx + 4) * 276) >> 9` and `aDerivedLimit = ((aWStk - aWalkBase) << 4) / log2Floor(7*aTailIdx + aTrieCnt)`, and unwinds the ancestor stack collecting up to `aDepth` leaf entries `(weight, -bitPos)` into `aFunnel` (`54,616`). On a post-match retry where a mismatch byte `sym0` is known (`decSide = true`), leaves predicting `sym0` are excluded during traversal (`walkFilter`). Among tied maximum-weight funnel entries, the lowest signed `-bitPos` (most recent text occurrence) is swapped into `aFunnel[0]` (`headp`).

### 4.3 Stage 1: Associative Match-Length Decoding (`ctxDecode`)
- If the funnel is empty (`aTotal == 0`), immediately falls through to Stage 2 literal decoding.
- Otherwise compares the text starting at `headp` against each secondary funnel candidate (`1 .. nch-1`) up to `limit = min(255, cur - headp, aWend - cur)` bytes, accumulating evidence weights for each observed match length `0..limit` into a temporary boost applied on top of the persistent 256-entry length model `aSlot` (initialized with `1` per slot plus `seed200Config[0..22]` pushed into the 4096-entry sliding ring `aArena2` with `+5 / -5` frequency updates; length `0` is dynamically scaled by `5 / den` and adjusted by `aCtxByte` age and `aLane2`/`aLane3` match counts).
- Decodes `matchLen` via `rangeStepDecode(weight, aSlot)`.
  - If `matchLen > 0`: copies `matchLen` bytes from `headp`, records the following byte `mem[headp + matchLen]` into `sym0` (or `0xFFFFFFFF` if `matchLen == limit`) for exclusion on the next cycle, updates `aFlagA` EMA (`(63*aFlagA + (matchLen << 7)) >> 6`), updates the 1-byte and 2-byte last-byte caches `aLane2`/`aLane3`, and advances `textBitpos += matchLen << 3`.

### 4.4 Stage 2: Associative Literal Decoding (`processSymbol`)
Invoked whenever `matchLen == 0`:
- Maintains a 256-symbol frequency table `aModelCell` (initially `8` per byte, total `2048`), updated with `+16/-16` over a 363-entry sliding ring `aArena1` and periodically re-sorted via `siftDown`/`siftUp` (countdown `aClock`), plus a dynamic base floor (`aModelOrder`) driven by the `ladder()` thresholds on `aThresholdD` (`748, 895, 1161, 1391, 1599, 1807, 1884`).
- Temporarily zeroes excluded symbols (`sym0` and `aNodeHd`), blends funnel candidate symbol weights scaled by `aDerivedLimit`, `aM2`, `seed200Shifts[depth >> 5]`, `aLane2`/`aLane3` boosts (`7/4` and `3/2`), and 2-byte context counts (`aCtxByte`, tracked in 1024-entry ring `aArena3`), then decodes the byte via `rangeStepDecode(aM3, aModelCell)`.
- Updates four EMA bit-cost trackers `aThresholdD..A` (shifts `8, 9, 10, 11`) from the consumed bit delta `*codepos - oldVal`, restores temporary weights, writes the decoded byte, and inserts the position into the trie.

### 4.5 32-Bit Bit-Toggling Range Coder (`rangeStepDecode` & `rangeRenormalize`)
- State: `[aRangeLow, aRangeHigh]` (init `[0, 0xFFFFFFFF]`), `aRenormCount` (init `0`), `aAcc`.
- Bits are read **LSB-first** within each byte of `aBitBuf` (`(mem[aBitBuf + (bitnum >> 3)] >> (bitnum & 7)) & 1`).
- Before each step, if `(modelTotal << 1) > (high - low)`, calls `rangeRenormalize`: shifts `low` and `high` left counting leading 1s of `low` and leading 0s of `high`, toggles bits in `aBitBuf` in-place when `cLow <= cHigh` (carry resolution), and resets `[low, high] = [0, 0xFFFFFFFF]`.
- Shifts `32 - aRenormCount` bits into `aAcc`, computes the 64-bit scaled quotient `q`, scans the 256-entry `(weight, symbol)` table (`probeDec`), narrows `[low, high]` using `rangeQ(rng, cum, total)`, and renormalizes while the MSB of `low ^ high` is `0` — toggling `aBitBuf` at `bitpos` whenever `low` shifts out a `1`.

---

## 5. Unsupported Variants & Quirks

- **Unsupported:** External context-dependent archives (`hdr[1] & 0x80 == 0`, ACB Taught-Channel mode) and format codes `fmtCode > 2` (versions other than v2.00c FAST/NORMAL/MAX).
- **No integrity checks:** Corrupt bitstreams are detected only through out-of-bounds memory/bitstream guards (`errCorruptStream`) or Pass 1 catalog structural validation.
- **File size limits:** Individual catalog entries are capped at 26 bits (`67,108,863` bytes); combined catalog + payloads capped at `0x7FFFFFFF` bytes.
