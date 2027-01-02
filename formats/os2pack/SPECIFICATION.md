# IBM OS/2 PACK / PACK2 / FTCOMP (`.pak`, `.pk2`, `.os2`, `.@`) Format Specification

> **Status:** Complete specification for IBM OS/2 PACK (signatures `0x1400`, `0x0A14`, `0xFFFF`, `0xFFFE`) and PACK2 / FTCOMP (`0xFFFD`) archive containers, IBM's 12-bit LRU-evicted LZW codec, and the three-stage FTCOMP (`fT19` / `fT21`) Huffman + 64 KiB preset-dictionary LZ + frequency-ranked RLE codec. OS/2 Extended Attribute (`EA`) payloads are parsed for boundary skipping but not emitted.  
> **Reference implementation:** [os2pack.go](os2pack.go), [ftcomp.go](ftcomp.go), [ftcomp_data.go](ftcomp_data.go)

---

## 1. Archive Layouts & Format Variants

All multi-byte integer fields in headers and FTCOMP sub-structures are **little-endian**. Every member begins with a 4-byte signature `A5 96 <lo> <hi>`, where `<lo> <hi>` read as `uint16 LE` is the archive's `fmtCode`.

| Signature Bytes | BE `sig` | LE `fmtCode` | Container Style | Compression Codec |
|---|---|---|---|---|
| `A5 96 00 14` | `0xA5960014` | `0x1400` | Single-member, fixed 13-byte name | IBM 12-bit LRU-LZW |
| `A5 96 14 0A` | `0xA596140A` | `0x0A14` | Single-member, fixed 13-byte name | IBM 12-bit LRU-LZW |
| `A5 96 FF FF` | `0xA596FFFF` | `0xFFFF` | Single-member, NUL-terminated name | IBM 12-bit LRU-LZW |
| `A5 96 FE FF` | `0xA596FEFF` | `0xFFFE` | Multi-member linked list + optional EA | IBM 12-bit LRU-LZW |
| `A5 96 FD FF` | `0xA596FDFF` | `0xFFFD` | Multi-member linked list + FTCOMP header + EA | FTCOMP (`fT19` / `fT21`) |

### Multi-Member Container Layout (`0xFFFE`, `0xFFFD`)

```text
+--------------------------------------------------+  offset 0 (pos)
| Member 1 Header (starts with A5 96 xx xx)        |
|   Includes eaPos, origLen, nextPos, [FTCOMP],    |
|   fnLen, filename                                |
+--------------------------------------------------+  cmprPos
| Member 1 Compressed Payload                      |  cmprLen = cmprEnd - cmprPos
+--------------------------------------------------+  eaPos (if eaPos != 0)
| [Optional OS/2 Extended Attributes (skipped)]    |
+--------------------------------------------------+  nextPos (if nextPos != 0)
| Member 2 ...                                     |
| ...                                              |
| Member N (nextPos == 0)                          |
+--------------------------------------------------+  EOF
```

Single-member variants (`0x1400`, `0x0A14`, `0xFFFF`) contain a single header at offset `0` with `nextPos = 0` and `eaPos = 0`, whose compressed payload spans to EOF.

---

## 2. Member Header Layouts

All variants share a 9-byte common prefix at `pos`:

| Offset | Size | Type | Field | Description |
|---:|---:|---|---|---|
| `0` | 4 | `u8[4]` | `sig` | Valid 4-byte PACK signature (`A5 96 xx xx`) |
| `4` | 2 | `u16 LE` | `dosDate` | MS-DOS modification date |
| `6` | 2 | `u16 LE` | `dosTime` | MS-DOS modification time |
| `8` | 1 | `u8` | `attrs` | DOS/OS2 attribute byte |

### 2.1 Format `0x1400` / `0x0A14` (23 bytes total)

| Offset | Size | Type | Field | Description |
|---:|---:|---|---|---|
| `9` | 1 | `u8` | *(pad)* | Skipped byte |
| `10` | 13 | ASCII | `filename` | Fixed 13-byte filename field (`origLen` unknown) |

### 2.2 Format `0xFFFF` (variable length)

| Offset | Size | Type | Field | Description |
|---:|---:|---|---|---|
| `9` | 6 | `u8[6]` | *(reserved)* | 6 skipped bytes |
| `15` | var | NUL-str | `filename` | NUL-terminated filename (scanned up to 260 bytes; `origLen` unknown) |

### 2.3 Format `0xFFFE` (PACK Multi-File, IBM-LZW)

| Offset | Size | Type | Field | Description |
|---:|---:|---|---|---|
| `9` | 3 | `u8[3]` | *(reserved)* | 3 skipped bytes |
| `12` | 4 | `u32 LE` | `eaPos` | Absolute offset of Extended Attributes (`0` = none) |
| `16` | 4 | `u32 LE` | `origLen` | Uncompressed size (**quirk:** `1` means length unknown, treated as unknown/`0`) |
| `20` | 4 | `u32 LE` | `nextPos` | Absolute offset of next member (`0` = final member) |
| `24` | 2 | `u16 LE` | `fnLen` | Filename length (`1..512`) |
| `26` | `fnLen` | ASCII | `filename` | Filename bytes |

### 2.4 Format `0xFFFD` (PACK2 / FTCOMP)

| Offset | Size | Type | Field | Description |
|---:|---:|---|---|---|
| `9` | 3 | `u8[3]` | *(reserved)* | 3 skipped bytes |
| `12` | 4 | `u32 LE` | `eaPos` | Absolute offset of Extended Attributes (`0` = none) |
| `16` | 4 | `u32 LE` | `origLen` | Uncompressed size (always exact, even when `1`) |
| `20` | 4 | `u32 LE` | `nextPos` | Absolute offset of next member (`0` = final member) |
| `24` | 7 | ASCII | `ftSig` | `"FTCOMP\x00"` (bytes `24..29` verified as `"FTCOMP"`) |
| `31` | 2 | `u16 LE` | `unk2` | Uninspected metadata word |
| `33` | 2 | `u16 LE` | `unk3` | Uninspected metadata word |
| `35` | 4 | `u32 LE` | `eaOrigLen` | Uncompressed Extended Attributes length |
| `39` | 2 | `u16 LE` | `fnLen` | Filename length (`1..512`) |
| `41` | `fnLen` | ASCII | `filename` | Filename bytes |

For `0xFFFE` and `0xFFFD`, `memberEnd = (nextPos != 0) ? nextPos : fileSize`, and `cmprEnd = (eaPos != 0) ? eaPos : memberEnd`.

---

## 3. Codec 1: IBM 12-Bit LRU-Evicted LZW (`0x1400`, `0x0A14`, `0xFFFF`, `0xFFFE`)

### 3.1 12-Bit Code Packing
Codes are fixed-width **12-bit big-endian (MSB-first)** integers packed 2 codes per 3 bytes:
- **1st code (`odd == true`):** `(src[pos] << 4) | (src[pos+1] >> 4)` (consumes 2 bytes, saves `hold = src[pos+1]`)
- **2nd code (`odd == false`):** `((hold & 0x0F) << 8) | src[pos]` (consumes 1 byte)

Code `0` (or end of input) terminates the stream.

### 3.2 Dictionary & Leaf-Only LRU Eviction (`lzwMaxTable = 4096`)
- **Codes `1..256`:** Pinned single-byte literals (`valFirst[c] = value[c] = byte(c - 1)`, `strSize[c] = 1`, `usecount[c] = 1`, `charlink[c] = 0`). Never enter the LRU list.
- **Codes `257..4095`:** Initially linked into a doubly-linked LRU list (`oldest = 257`, `newest = 4095`, `usecount = 0`). Only **leaf** entries (`usecount == 0`, having no dictionary children) reside in the LRU list.
- **Step loop** (maintaining `oldCode`, initially `0`):
  1. Read `newCode`. Stop if EOF or `newCode == 0`.
  2. If `oldCode > 0`:
     - **`getLRU()`:** Pop `lru = oldest` from the LRU list. If `xcode = charlink[lru]` is non-zero, decrement `usecount[xcode]`; if `usecount[xcode]` becomes `0`, append `xcode` to the MRU tail (`newest`).
     - Set `tcode = (newCode == lru) ? oldCode : newCode` (handles KwKwK self-reference).
     - Install entry `lru`: `valFirst[lru] = valFirst[oldCode]`, `value[lru] = valFirst[tcode]`, `strSize[lru] = strSize[oldCode] + 1`, `charlink[lru] = oldCode`.
     - **`reserveEntry(oldCode)`:** If `usecount[oldCode] > 0`, increment it; else unlink `oldCode` from the LRU list and set `usecount[oldCode] = 1` (pinning it while it has children).
     - Set `usecount[lru] = 0` and append `lru` to the MRU tail.
  3. Reconstruct `newCode`'s string of length `strSize[newCode]` by walking `charlink` backwards and emit it to output.
  4. Set `oldCode = newCode`.

---

## 4. Codec 2: IBM PACK2 FTCOMP (`0xFFFD`, `fT19` / `fT21`)

### 4.1 Static Bootstrap Tables (`7,842` bytes, [ftcomp_data.go](ftcomp_data.go))
Stored zlib-compressed inside the extractor and unpacked once into five contiguous arrays:
1. `descriptorWeights[433]` (`u16 LE`, 866 B): Weights for the static `decDescriptor` Huffman tree.
2. `digitChainWeights[433]` (`u16 LE`, 866 B): Base weights for `decDigitChain` (in `fT21` mode, overridden at `[252]=4, [253]=4, [254]=0, [255]=0, [257]=0x78`).
3. `typeTable[433]` (`u16 LE`, 866 B): Selects next Stage-1 Huffman table (`0` = `decA`, `1` = `decB`); `typeTable[320]` is `1` in `fT21`, `0` in `fT19`.
4. `extraStepTable[129]` (`u16 LE`, 258 B): Maps Stage-1 length-class offsets `0..128` to `chainState`; `extraStepTable[64]` is `2` in `fT21`, `0` in `fT19`.
5. `presetDict[4986]` (4,986 B): Pre-loaded into bytes `0..4985` of the `64 KiB` Stage-2 LZ ring buffer (`ringPos = 4986`, `streamPos = 4986`).

### 4.2 Stream Framing & Block Loop
- Bytes `0..3` of the compressed payload are skipped (`pos = 4`).
- While `pos + 4 <= len(src)` and `src[pos:pos+4]` is `"fT19"` (`mode = 1`) or `"fT21"` (`mode = 2`):
  1. Advance `pos += 4` and ensure `decDigitChain` / `typeTable` / `extraStepTable` match `mode`.
  2. Run **Stage 1** (`decodeStage1`) starting at `pos` → produces `stage1` bytes and byte-aligned `newPos`.
  3. Run **Stage 2** (`decodeStage2`) on `stage1` → expands into `hb.out` (updating persistent `64 KiB` ring and `streamPos += len(hb.out)`).
  4. If `mode == 2` (`fT21`), run **Stage 3** (`ftcRLE21`) on `hb.out` into final output; else append `hb.out` directly.
  5. Set `pos = newPos`.
- **Uncompressed fallback:** If zero `fT19`/`fT21` tags are present and `len(src) - 4 == origLen`, copy `src[4:]` verbatim.

### 4.3 Deterministic Weight-Based Huffman Tree (`buildTree`)
FTCOMP constructs Huffman trees directly from `uint16` weights (`0..432`) without canonical length sorting:
- Separates weight-1 leaves at the front of `sortScratch`, sorts remaining non-zero leaves ascending using a specific iterative quicksort + insertion-sort (`sortRange`, partition cutoff `<= 16`, preserving exact tie ordering). If only 1 non-zero leaf exists, injects a weight-1 dummy leaf at `lastNonUnit`.
- Iteratively merges the two lowest-weight nodes into `nextInternal` (`child0` gets bit `1` via flag `0x8000`, `child1` gets bit `0`) and reinserts via binary search. Code bits are emitted root-to-leaf **MSB-first** (up to 64 bits deep).

### 4.4 Stage 1: Dual-Table Huffman + MTF/MRU Decoder (`decodeStage1`)
At `blockStart`:
- `lenField = u16 LE(src[blockStart : blockStart+2])`. If `lenField == 0xFFFF`, read `rawLen = u16 LE(src[blockStart+2 : blockStart+4])`, copy `rawLen` raw bytes from `blockStart + 4`, and return `blockStart + 4 + rawLen`.
- Otherwise read 4 multiplier bytes `m0, m1, m2, m3` at `blockStart + 2..5`, and open an **MSB-first bitstream** (`ftcBitReader`, `0`-padded past EOF) at `blockStart + 6`:
  1. Decode `433` raw weights using `decDescriptor` (`0x100` emits `16` zeros; `0x00..0xFF` stores literal weight).
  2. Build `decA` using `raw * (typeTable[i] == 0 ? m0 : m1)`, normalized by `scale = 0xFFFF / maxW` (`(w * scale) >> 8`, floor `1` for non-zero weights) whenever `maxW >= 0x100`. If `(m2 != m1 || m0 != m3) && (m2 != 0 || m3 != 0)`, build distinct `decB` with `(m3, m2)`; else `decB = decA`.
  3. Initialize six MRU unrankers (`mtfSingle`, `mtfForm0..2`, `mtfChain`, `mtfAlt`, each initialized `mru = 0, mru2 = 1`), two 32-entry MRU rings (`ringMatchDist`, `ringLenPos`), `tableSel = 0`, `chainState = 0`, and `streamPosEst = (mode >= 2) ? streamPos : 0x40000000`.
  4. Decode until `len(stage1) >= lenField`:
     - **`chainState == 0` (`readFresh`):** Decode `sym` (`0..432`) from `decA` (`tableSel == 0`) or `decB`, then set `tableSel = typeTable[sym]`:
       - `0x000..0x0FF`: Literal byte (`sym == 0x9E` also emits `0xFF` in `fT21`).
       - `0x100..0x180`: Emit `0x9E, byte(lenOff = sym - 0x100)`. Set `chainState = extraStepTable[lenOff]`. If `chainState != 0`, push `posBefore + 1` to `ringLenPos` and set `chainAltFlag = (lenOff == 0x40 && mode >= 2)`.
       - `0x181..0x190`: Copy 16-bit LE word from `stage1[posBefore + 383 - sym]` and push to `ringMatchDist`.
       - `0x191..0x1A0`: Peek entry `sym - 0x191` from `ringMatchDist`, emit 2 bytes, promote to front.
       - `0x1A1..0x1B0`: Peek `srcPos` at `sym - 0x1A1` in `ringLenPos`, emit `0x9E` + 2..4 bytes of the prior LZ token (`+2` extra if `src0 == 0x80`, `+1` if `src0 & 0x40 != 0`), promote `posBefore + 1` to front.
     - **`chainState != 0` (`readChainCont`):**
       - `chainState == 1` (`ftcCSSingle`): decode `decDigitChain`, unrank via `mtfSingle` (`0x100` → `mru`; in `fT21` also `0x101` → `mru2` with rank shifting), emit 1 byte; reset `chainState = 0`.
       - `chainState == 2` (`ftcCSCombine`): peek 9 bits and consume `2..9` immediate bits (`imm`) selecting `formSel` based on `chainAltFlag` and `streamPosEst` thresholds (`20,736` and `37,120`):
         - `chainAltFlag`: 2 bits, `shift = 2, base = 0x40` (`mtfAlt`)
         - Top bit `0`: 5 bits (`4` imm), `shift = 4, base = 0x10` (`mtfForm0`)
         - `streamPosEst < 20736`: 7 bits (`6` imm), `shift = 6, base = 0x44` (`mtfForm1`)
         - Next bit `0`: 8 bits (`6` imm), `shift = 6, base = 0x44` (`mtfForm1`)
         - Next bit `1`, `streamPosEst < 37120`: 8 bits (`6` imm), `shift = 6, base = 0x144` (`mtfForm2`)
         - Next bit `1`, `streamPosEst >= 37120`: 9 bits (`7` imm), `shift = 7, base = 0xA2` (`mtfForm2`)
         Decode `decDigitChain`, unrank, emit 16-bit LE `(((unranked + base) << shift) + imm) & 0xFFFF`; reset `chainState = 0`.
       - `chainState == 3..5` (3-byte continuation for `0x80` long match): decode 3 bytes from `decDigitChain`, applying `mtfChain.unrank` on the 3rd byte (`chainState == 6` → `0`) and bias adjustment on the first two (`+2` / `-0x100` in `fT21`; `+1` / `0x100->0` in `fT19`).
  5. Return `stage1` and byte-aligned offset `blockStart + 6 + ((bitPos + 7) >> 3)`.

### 4.5 Stage 2: 64 KiB Preset-Dictionary LZ77 Expansion (`decodeStage2`)
Parses `stage1` as sequential chunks `[chunkLen: u16 LE][chunkType: u8][body: chunkLen - 1]` into a persistent `64 KiB` ring buffer (`hb.ring`, pre-initialized with `presetDict[0..4985]`):
- `chunkType == 0`: Emit `body` bytes verbatim into ring and output.
- `chunkType != 0` (`expandLZ`, escape byte `0x9E`, `litEsc = (mode >= 2) ? 0xFF : 0x40`):
  - Non-`0x9E` byte: Emit literal.
  - `0x9E, litEsc` (2 bytes): Emit literal `0x9E`.
  - `0x9E, 0x80, lenByte, distLo, distHi` (5 bytes): Copy `lenByte + 0x43` (`67..322`) bytes from `(ringPos - 1 - dist) & 0xFFFF`.
  - `0x9E, flag` (`flag & 0x40 == 0`), `distByte` (3 bytes): Copy `flag + 3` (`3..66`) bytes from 8-bit `distByte`.
  - `0x9E, flag` (`flag & 0x40 != 0`), `distLo, distHi` (4 bytes): Copy `(flag & 0x3F) + 3` (`3..66`) bytes from 16-bit `dist`.

### 4.6 Stage 3: Frequency-Ranked RLE Expansion (`ftcRLE21`, `fT21` only)
- Read `marker = input[0]`. If `marker == 0xFF`, emit `input[1:]` verbatim.
- Else read `cnt = u16 LE(input[1:3])`, setting `tailStart = (len(input) - cnt) & 0xFFFF`.
- Count occurrences of all `256` byte values in `input[0..tailStart)`, sort them ascending via `sortRange(0xFF, 0)` (matching exact tie-breaking), and assign `rank[b] = 255 - sortedPos`.
- Scan `input[3..tailStart)`: copy non-`marker` spans verbatim; on each `marker`, read `ctrl = input[tailPos++]`:
  - `rank[ctrl] == 0xFF`: Emit literal `marker`.
  - Otherwise: Read `rep = input[srcPos + 1]` and emit `rank[ctrl] + 4` copies of `rep` (advancing past both `marker` and `rep`).

---

## 5. Checksums, Quirks & Limitations

- **No CRCs:** Neither PACK (`IBM-LZW`) nor PACK2 (`FTCOMP`) stores member or header checksums. Integrity is verified through signature/offset bounds, LZW chain length invariants, and exact `origLen` matching in `FTCOMP`.
- **Extended Attributes (`EA`):** Present when `eaPos != 0` in `0xFFFE`/`0xFFFD`; cleanly demarcated and skipped during file extraction.
- **Safety limits:** Maximum `65,535` members (`maxMembers`); `fnLen <= 512`.
