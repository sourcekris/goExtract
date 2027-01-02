# Melting Pot Archiver (`MAr0` / `.mar`) Format Specification

> **Status:** Complete specification for the Melting Pot Archiver (`MAr0`) container and all four supported codecs — Store (`0`), LZH (`1`), BWT (`2`), and adaptive order-N PPM (`3`) — plus optional byte-wise Delta-N post-filtering and Adler-32 verification.  
> **Reference implementation:** [mar.go](mar.go), [bitio.go](bitio.go), [huffman.go](huffman.go), [lz77.go](lz77.go), [bwt.go](bwt.go), [ppm.go](ppm.go)

---

## 1. Archive Layout

All multi-byte integers in member headers are **big-endian**. All compressed bitstreams are **MSB-first**.

```text
+--------------------------------------------------+  offset 0x00
| Global Magic "MAr0" (4 bytes: 4D 41 72 30)       |
+--------------------------------------------------+
| Member 1 Header (22 + fileNameSize bytes)        |
| Member 1 Compressed Payload (arcSize bytes)      |
+--------------------------------------------------+
| Member 2 Header (22 + fileNameSize bytes)        |
| Member 2 Compressed Payload (arcSize bytes)      |
+--------------------------------------------------+
| ... (repeats until EOF)                          |
+--------------------------------------------------+
```

---

## 2. Member Header (`22 + fileNameSize` bytes)

| Offset | Size | Type | Field | Description |
|-------:|-----:|------|-------|-------------|
| `0x00` | 2 | `uint16 BE` | `headerSize` | Total member header length in bytes |
| `0x02` | 4 | `uint32 BE` | `arcSize` | Compressed payload size in bytes |
| `0x06` | 2 | `uint16 BE` | `fileNameSize` | Filename length in bytes (must be `> 0`) |
| `0x08` | `fileNameSize` | bytes | `fileName` | Raw filename string (not NUL-terminated) |
| `0x08 + N` | 4 | `uint32 BE` | `fileSize` | Uncompressed file size in bytes |
| `0x0C + N` | 1 | `uint8` | `algorithm` | Compression algorithm ID: `0` = Store, `1` = LZH, `2` = BWT, `3` = PPM |
| `0x0D + N` | 1 | `uint8` | `delta` | Byte-wise delta post-filter stride (`0` = disabled; `1..255` = stride for algorithms `1..3`) |
| `0x0E + N` | 4 | `uint32 BE` | `fileCRC` | **Adler-32** checksum of the final uncompressed file bytes |
| `0x12 + N` | 4 | `uint32 BE` | `headerCRC` | 32-bit header checksum field |

*(Here `N = fileNameSize`.)* The compressed payload immediately follows at `headerEnd` for `arcSize` bytes.

---

## 3. Bitstream & Canonical Huffman Engine

### 3.1 MSB-First Bitstream (`bitio.go`)
Bits are read MSB-first from each input byte (`getBit()` reads 1 bit; `getBits(n)` reads `1 <= n <= 25` bits as an unsigned big-endian integer).

### 3.2 Reverse-Assigned Canonical Huffman (`huffman.go`)
Tables support up to `symbolMax = 1024` symbols and `lenMax = 25` bits. Unlike Deflate's shortest-first assignment, MAr assigns canonical codes **longest-first** starting at `0`:
1. Count active symbols `hufSymNb[l]` for each length `l` in `1..maxL`.
2. Compute `codeMin[l]` from `l = maxL` down to `1` (starting with `codeMin = 0`):
   ```text
   codeLen[l].codeMin = codeMin
   codeMin += codeLen[l].hufSymNb
   require (codeMin & 1) == 0        // tree completeness check
   codeMin >>= 1
   ```
3. Assign consecutive codes starting at `codeLen[l].codeMin` to symbols of length `l` in ascending symbol order.
4. **Decoding:** Shift 1 MSB-first bit at a time into `code` while incrementing `length` (`<= lenMax`). Stop at the first `length` where `code >= codeLen[length].codeMin` and return the mapped symbol.

### 3.3 Code-Length Table Formats (`getLens`)
Every table begins with `last` read in `floor(log2(n - 1)) + 1` bits (`0 <= last < n`; symbols `> last` have length `0`), followed by `last + 1` lengths encoded in one of three formats:

- **`formatStore (0)`:** Each length read directly in `floor(log2(lenMax)) + 1` bits.
- **`formatDelta (1)`** *(used by BWT)*: Read `syms[0].len = currLen` in `floor(log2(lenMax)) + 1` (`5`) bits. For `i = 1..last`:
  - `1` → `len = 0` (`currLen` unchanged)
  - `01` → `len = currLen`
  - `000` → decrement `currLen` at least once, repeating while next bit is `1` (stops on `0`), assign `currLen`
  - `001` → increment `currLen` at least once, repeating while next bit is `1` (stops on `0`), assign `currLen`
- **`formatHuffman (2)`** *(used by LZH)*: Read a 29-symbol (`lenMax + 4`, max length `15`) auxiliary Huffman table using `formatStore`, then decode symbols until `i > last`:
  - `0`: zero run of `getBits(3) + 3` (`3..10`)
  - `1`: zero run of `getBits(7) + 11` (`11..138`)
  - `2`: repeat `currLen` for `getBits(2) + 3` (`3..6`)
  - `3..28`: literal length `currLen = code - 3` (`0..25`)

---

## 4. Compression Algorithms

### 4.1 Algorithm 0: Store (`algStore`)
Raw uncompressed bytes (`arcSize == fileSize`). The `delta` post-filter is **not** applied to stored entries.

### 4.2 Algorithm 1: LZH (`algLZH` / `lz77.go`)
Block-based LZ77 over a 64 KiB sliding window using a single `800`-symbol (`0x320`) canonical Huffman table (`lenMax = 25`, `formatHuffman`) and a persistent `lastDist = 1` register across blocks.

- **Block Loop:** Read `1` continuation bit (`0` or EOF terminates stream). For each block:
  1. Read `symbolNb = getBits(16) + 1` (`1..65,536` symbols).
  2. Read code lengths (`formatHuffman`) and build the decode table.
  3. Decode `symbolNb` symbols:
     - **`0x000..0x0FF`:** Literal byte `byte(code)`.
     - **`0x100..0x31F` (`code' = code - 0x100`):** Combined length + distance match:
       - `lenCode = code' >> 5` (`0..16`), `distCode = code' & 0x1F` (`0..31`).
       - Shared 32-entry `(start, extraBits)` table `lz77Info`:
         - Slots `0..3`: bases `0, 1, 2, 3`, `0` extra bits.
         - Slots `4..31`: pairs sharing `1..14` extra bits: `(4,1), (6,1), (8,2), (12,2), (16,3), (24,3), ..., (0x8000,14), (0xC000,14)`.
       - **Length:** If `lenCode < 16`, `length = lz77Info[lenCode].start + 3 + getBits(lz77Info[lenCode].len)` (`3..258`); if `lenCode == 16`, `length = 259` (`0` extra bits).
       - **Distance:** `dist = lz77Info[distCode].start + getBits(lz77Info[distCode].len)` (`0..65,535`). Extra length bits are read **before** extra distance bits.
       - **Repeat distance:** If `dist == 0`, reuse `dist = lastDist`; otherwise update `lastDist = dist`.
       - Copy `length` bytes forward from `out[i - dist]` (`1 <= dist <= i`, supporting overlapping self-copy).

### 4.3 Algorithm 2: BWT (`algBWT` / `bwt.go`)
Whole-file single-block Burrows-Wheeler Transform (`n = fileSize`; empty files decode to empty without reading bits):

1. **Stream Header:**
   - `index` (`25` bits): BWT primary index (`0 <= index < n`).
   - `hufBlockSize` (`25` bits, `+1`): total RLE symbols.
   - `blockSize` (`16` bits, `+1`): symbols per Huffman group.
   - `tableBit` (`3` bits, `+1`, `1..8`): bit width of `tableNb`.
   - `tableNb` (`tableBit` bits, `+1`): number of Huffman tables.
2. **Huffman Decoding (`257` symbols, `lenMax = 25`, `formatDelta`):**
   - **Per-block dynamic mode (`tableBit == 2 && tableNb == 1`):** Repeat until continuation bit == `0`: read `currBlockSize = getBits(16) + 1`, read one `formatDelta` table, decode `currBlockSize` symbols.
   - **Multi-table selector mode (all other `(tableBit, tableNb)`):** Let `blockNb = ceil(hufBlockSize / blockSize)`. Read `tableNb` tables (`formatDelta`). Read `blockNb` unary-coded (`1`-run terminated by `0`) selectors into `tableNo[]`, apply 256-byte MTF (`decodeMTF(tableNo)`), then decode each group of up to `blockSize` symbols (stopping at `hufBlockSize`) with `tables[tableNo[i]]`.
3. **Bijective Zero-Run RLE (`decodeRLE`):** Initialize `length = 0`, `inc = 1`:
   - `code == 0` (`RUNA`): `length += inc; inc <<= 1`
   - `code == 1` (`RUNB`): `inc <<= 1; length += inc`
   - `code >= 2`: flush `length` zero bytes, reset `length = 0; inc = 1`, emit `byte(code - 1)`.
   - Flush trailing `length` zeros; total output must equal `n`.
4. **Move-To-Front (`decodeMTF`):** Standard 256-entry list initialized `0..255`.
5. **Inverse BWT (`inverseBWT`):** Standard cyclic LF-mapping (`p[i] = c[l[i]]++`, prefix sums `c[]`); walk `j = n - 1` down to `0` from `curr = index`: `s[j] = l[curr]; curr = c[l[curr]] + p[curr]`.

### 4.4 Algorithm 3: Adaptive Order-N PPM (`algPPM` / `ppm.go`)
1. Read `order` (`4` bits, `0..15`).
2. **16-Bit Arithmetic Decoder (`ariDecoder`):**
   - `one = 0x10000`, `half = 0x8000`, `quarter = 0x4000`, `threeQuarters = 0xC000`.
   - Initial state: `low = 0`, `high = 0x10000`, `code = getBits(16)`.
   - `getAriRange(symTot) = ((code - low + 1) * symTot - 1) / (high - low)`.
   - `skipAriRange(symLow, symHigh, symTot)`: `rng = high - low`; `high = low + symHigh*rng/symTot`; `low = low + symLow*rng/symTot`; renormalize on `high <= half`, `low >= half`, or `low >= quarter && high <= threeQuarters`, shifting in 1 MSB-first bit (`code = 2*code + bit; low *= 2; high *= 2`).
   - **Stream terminator (`getEnd`):** After the final byte, consume `1` bit if `low != 0` and `1` bit if `high != 0x10000`.
3. **PPM Context Trie (Method C Escape + Full Exclusion):**
   - Contexts `contexts[0..order]` (`contexts[0] = root`), each storing an MTF singly-linked list of child symbol nodes `(char, freq)` plus cached scaling counters `(symTot, symEsc)`.
   - For each output byte `i = 0..n-1`:
     - Walk `o = min(order, i)` down to `0`: skip empty contexts. Over all children with `freq != 0`, sum `symTot` over **non-excluded** symbols while counting `symEsc` over **all** active children (including previously excluded ones). Decode `symCode` in `[0, symTot + symEsc)`:
       - `symCode >= symTot`: escape — mark all active children excluded, advance range `[symTot, symTot + symEsc)`, fall back to `o - 1`.
       - `symCode < symTot`: select matching non-excluded child in linked-list order, advance range, emit `char`, break.
     - Order `-1` fallback: uniform distribution over all non-excluded bytes `0..255` (weight `1` each).
   - **Model Update (full update over all `o = min(order, i)` down to `0`):**
     - Find or insert `finalChar` at the head of `ctx.son` (MTF). On new node insertion, `ctx.symTot` increments by `2` (once for the new escape/symbol and once for `freq++`) and `ctx.symEsc++`; on existing node, `ctx.symTot++` and `charNode.freq++`.
     - If `ctx.symTot >= 4096`, halve every child's `freq >>= 1` and recompute `ctx.symTot = sum(freq)` and `ctx.symEsc = count(freq != 0)`.
     - If `o < order`, set `contexts[o + 1] = charNode`.

---

## 5. Delta Post-Filter & Checksums

- **Delta-N Post-Filter:** Applied after decoding algorithms `1` (`LZH`), `2` (`BWT`), and `3` (`PPM`) whenever `delta != 0`:
  ```c
  for (size_t i = delta; i < fileSize; i++)
      data[i] += data[i - delta];
  ```
- **Integrity Verification:** `adler32.Checksum(data)` over the final post-delta uncompressed bytes must equal `fileCRC`. (`headerCRC` is stored in the member header as a 32-bit big-endian integer.)
- **Unsupported:** Any `algorithm > 3`.
