# Hyper Archive v2.5/v2.6 (`.hyp`) Format Specification

> **Status:** Complete specification for Peter Sawatzki & Klaus Peter Nischke's Hyper MS-DOS archiver (`.hyp`), covering the sequential member container, Hyper 2.6 rolling payload checksum, grammar-pair expansion, dictionary compaction, adaptive Huffman `"HP"`/`"NM"` codecs, and legacy `"MC"`/`"QC"`/`"ST"` methods.  
> **Reference implementation:** [hyp.go](hyp.go), [codec.go](codec.go)

---

## 1. Archive Layout

Hyper has no global archive header or central directory; an archive is a flat sequence of self-contained member records until EOF. All multi-byte header integers are **little-endian**. All compressed bitstreams are **LSB-first**.

```text
+--------------------------------------------------+  offset 0x00
| Member 1 Fixed Header (22 bytes, starts 0x1A)    |
| Member 1 Filename (nameLen bytes)                |
| Member 1 Payload (compSize bytes)                |
+--------------------------------------------------+
| Member 2 Fixed Header (22 bytes, starts 0x1A)    |
| Member 2 Filename (nameLen bytes)                |
| Member 2 Payload (compSize bytes)                |
+--------------------------------------------------+
| ... (repeats until EOF)                          |
+--------------------------------------------------+
```

---

## 2. Member Header (`22 + nameLen` bytes)

| Offset | Size | Type | Field | Description |
|-------:|-----:|------|-------|-------------|
| `0x00` | 1 | `uint8` | `magic` | Member marker `0x1A` (`^Z`) |
| `0x01` | 2 | ASCII | `methodTag` | Compression method: `"MC"` (`0`), `"QC"` (`1`), `"ST"` (`2`), `"NM"` (`3`), `"HP"` (`4`) |
| `0x03` | 1 | `uint8` | `version` | Packed version (`ver >> 4` major, `ver & 0x0F` minor; e.g. `0x25` = Hyper 2.5, `0x26` = Hyper 2.6) |
| `0x04` | 4 | `uint32 LE` | `compSize` | Compressed payload size in bytes (must equal `origSize` for `"ST"`) |
| `0x08` | 4 | `uint32 LE` | `origSize` | Uncompressed file size in bytes |
| `0x0C` | 2 | `uint16 LE` | `dosTime` | MS-DOS packed modification time |
| `0x0E` | 2 | `uint16 LE` | `dosDate` | MS-DOS packed modification date |
| `0x10` | 4 | `uint32 LE` | `checksum` | Hyper 2.6 32-bit rolling checksum over **compressed payload bytes** (§6) |
| `0x14` | 1 | `uint8` | `attr` | MS-DOS file attributes |
| `0x15` | 1 | `uint8` | `nameLen` | Filename length in bytes (`1..255`) |
| `0x16` | `nameLen` | ASCII | `name` | Printable DOS path (`\` normalized to `/`; control bytes `< 0x20` or `0x7F` rejected) |

Compressed payload begins immediately at `pos + 22 + nameLen` for `compSize` bytes.

---

## 3. Bitstream Primitives (`hypBitReader`)

Bits are read **LSB-first** from each byte (`bit = cur & 1; cur >>= 1`), padding with `0` bits past EOF:
- **`readBit()` (`UNHYP @ 0x4429`):** Returns one LSB-first bit (`0` or `1`).
- **`readVarInt(maxVal)` (`UNHYP @ 0x43E1`, used by `"HP"`/`"NM"`):** Prefix-free truncated binary code in `0..maxVal`:
  ```text
  cx = 1; ax = 1
  loop:
      if readBit() == 0: ax ^= cx
      cx <<= 1
      ax |= cx
      if ax > maxVal: return ax ^ cx
  ```
- **`readFixedMask(maxMask)` (`UNHYP @ 0x4468`, used by `"MC"`/`"QC"`):** Reads `bitlen(maxMask)` bits (1 bit when `maxMask == 0`) LSB-first into an unsigned `uint16`.

---

## 4. Grammar-Pair Block Architecture & Expansion

All compressed Hyper methods (`MC`, `QC`, `NM`, `HP`) are **block-based digram/grammar compressors** operating over two 64 KiB 16-bit-addressed memory segments (`DS` and `ES`, mirroring 16-bit real-mode `UNHYP.EXE`, with 16-bit little-endian wraparound word access).

### 4.1 Grammar Dictionary Layout (`DS`)
- Non-terminal grammar entries are stored as 16-bit little-endian words in `DS` at even byte offsets starting at `dictBase` (initially `0x01FE`, corresponding to symbol index `0x00FF`) up to `(numSyms << 1) - 2` (max `numSyms = 0x1FFF`).
- Each block runs:
  1. Decode block grammar definitions into `DS[dictBase .. numSyms*2 - 2]`.
  2. Expand `DS[dictBase .. numSyms*2 - 2]` into output bytes (`expandBlock`).
  3. Terminate the block loop when `numSyms == 0x00FF` (end-of-stream terminator block). Final output length must equal `origSize`.

### 4.2 Recursive Grammar Expansion (`expandBlock`, `UNHYP @ 0x4D87`)
For each word `ax = DS[si]` (`si = dictBase, dictBase + 2, ..., numSyms*2 - 2`):
- If `(ax >> 8) == 0` (`ax < 0x100`): emit literal byte `byte(ax)` and pop the next pending symbol from the expansion stack (or advance `si` if empty).
- Else (`ax >= 0x100`, an even byte address in `DS`):
  - `left = DS[ax - 2]`
  - `right = DS[ax]`; **self-reference doubling rule:** if `right == ax`, set `right = left` (`DS[ax - 2]`).
  - Push `right` onto the stack and continue expanding `ax = left`.

### 4.3 Dictionary Compaction Between Full Blocks (`compactDict`, `"HP"` / `"NM"` Only)
Before decoding each `"HP"` or `"NM"` block:
- If the previous block did **not** fill the dictionary (`numSyms != 0x1FFF`), reset `dictBase = 0x01FE`.
- If `numSyms == 0x1FFF`, walk backwards from `di = 0x3FFE` down to `0x0200` recursively marking reachable grammar entries (`mark(si - 2)` and `mark(si)` if `si >= 0x200` and `di != si`), stopping once `count >= p4694` (`0x546` = `1,350` for `"HP"`, `0x7C1` = `1,985` for `"NM"`). Compact all marked entries sequentially into `DS[0x01FE .. dictBase - 2]` with remapped pointers and set `dictBase = (count + 0xFF) << 1`.

---

## 5. Compression Methods

### 5.1 Method 2: `"ST"` (Store)
Raw uncompressed bytes (`compSize == origSize`).

### 5.2 Methods 4 (`"HP"`, Hyper) & 3 (`"NM"`, Normal)
Each block begins with `numSyms = readVarInt(0x1FFF)` and computes method-dependent thresholds (`initParams`, `UNHYP @ 0x4696`):

| Parameter | `"NM"` (Method `3`) | `"HP"` (Method `4`) |
|-----------|---------------------|---------------------|
| `p4686` | `0xFFF8` (`-8`) | `0xFFFC` (`-4`) |
| `p4688` | `8` | `8` |
| `p468A` | `0x96` (`150`) | `((int16(int32(0x9C) * int32(int16(numSyms - 0xFF)) / 0x1F00)) &^ 1) + 4` |
| `p4694` | `0x7C1` (`1,985`) | `0x546` (`1,350`) |

Derived boundaries: `p468C = p468A + 0x1FE`, `p468E = 4 + p4688 - p4686`, `p4690 = p468E + p468A + 2`, `p4692 = p4690 + 6`.

#### Adaptive Huffman Tree & 3-Tier Bucket Model (`initHPModel`, `decodeTreeSym`, `promoteBucket`)
- Initializes a dynamic FGK-style binary Huffman tree (node weights incremented by `2`, frozen at weight `0x2000`) with `p4692 / 2` leaves (`0, 2, ..., p4692 - 2`) and 3 promotion buckets covering all remaining symbols (`0x0000..0x3FFE`).
- Initializes `lastSym = 0x200` and bucket-0 upper bound `ES[0xC320] = p4692 + 0x1FE` (advancing to `di + p4692 - p468A` once `di > p468C`).
- For each output word slot `di = dictBase, dictBase + 2, ..., (numSyms << 1) - 2`, decode even tree symbol `bx` (`decodeTreeSym`):
  1. **`bx == 0` (Sequential `+4` Run):** Write `lastSym + 4`, then write `lastSym + 8, lastSym + 12, ...` while `readBit() == 1`, updating `lastSym` to the final value.
  2. **`0 < bx < p468E` (Delta from `lastSym`):** `val = lastSym + (bx - 2) + p4686`; store `val`, set `lastSym = val`.
  3. **`p468E <= bx < p4690` (Recent Offset from `di`):** `val = di - (bx - p468E)`; store `val`, set `lastSym = val`.
  4. **`p4690 <= bx < p4692` (3-Tier Bucketed Symbol):** Bucket `sub = bx - p4690` (`0, 2, 4`); read uniform `readVarInt(span)` within bucket `sub` to obtain symbol `ax`, then promote it (`promoteBucket`) into the next tier — or allocate a new dedicated Huffman leaf (`addTreeNode`, `bx >= p4692`) once promoted out of tier `2` (`bkt == 4`).
  5. **`bx >= p4692` (Promoted Leaf):** Direct lookup `ax = ES[bx + 0x4000]`.
- In cases 4 and 5: if `ax < 0x200`, store literal byte `ax >> 1` (leaving `lastSym` unchanged); otherwise store grammar pointer `ax` and set `lastSym = ax`.

### 5.3 Method 0: `"MC"` (Legacy Adaptive Huffman, `UNHYP @ 0x4531`)
- Initializes a dynamic adaptive Huffman tree in `ES` (6-byte nodes, weights incremented by `2`, capped at `0x2000`), pre-adding `255` symbols (`0..254`).
- Reads `numSyms = readFixedMask(0x1FFF)`. If `numSyms <= 0xFF`, returns (end of stream).
- For `si = 0x01FE` to `(numSyms << 1) - 2`:
  - While `si < 0x1FFE`: decode `val = mcDecode()` and grow the tree (`mcAdd()`).
  - Once `si >= 0x1FFE`: read `1` bit (`readFixedMask(1)`): `1` → `val = mcDecode()`, `0` → `val = readFixedMask((si - 0x1FFE) >> 1) + 0x1000`.
  - Store `val << 1` if `val >= 0x100`, else literal `val`.

### 5.4 Method 1: `"QC"` (Legacy Quick 4-Level Buckets, `UNHYP @ 0x45D4`)
- Maintains 4 frequency-promotion buckets (`0..3`, boundaries at `ES[0xC000..0xC008]`), initially holding all 256 literal bytes in bucket 0.
- Reads `numSyms = readFixedMask(0x1FFF)`.
- For `outOff = 0x01FE` to `(numSyms << 1) - 2`:
  - Read 2-bit bucket `bkt = readFixedMask(3)` and uniform index `readFixedMask(span)` within that bucket to retrieve `val`.
  - If the symbol's level `lvl < 3`, swap it to the boundary of `lvl` and increment its level. Expand bucket 0 by one new grammar entry (`ES[0xC000] += 4`).
  - Store `val << 1` if `val >= 0x100`, else literal `val`.

---

## 6. Checksum & Version Notes

### Hyper 2.6 Rolling Payload Checksum (`hyperChecksum`, `HYPER.EXE @ 0x288C..0x289B`)
Verified **only when `version == 0x26`** (Hyper 2.6). Crucially, it is computed over the **on-disk compressed (or stored) payload bytes**, not the decompressed plaintext:

```c
uint32_t sum = 0;
for (size_t i = 0; i < compSize; i++) {
    sum += (uint32_t)cdata[i];
    sum = rotl32(sum, 1);
}
```

- **Hyper 2.5 (`version == 0x25`):** Does not verify `checksum`.
- **Unsupported:** Method tags other than `"MC"`, `"QC"`, `"ST"`, `"NM"`, and `"HP"`.
