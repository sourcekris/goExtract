# PhysTechSoft BSA & BSN (`.bsa`, `.bsn`) Format Specification

> **Status:** Complete specification for PhysTechSoft's legacy BSA (`.bsa`) and newer BSN (`.bsn`) archive containers, checksums, persistent sliding-window LZSS/LZ77 Huffman codecs (methods `0`, `2`, `3`, `5`, `6`, `7`), and order-0..5 PPM arithmetic coder (method `9`). BSN method `10` (`eflags & 0x8000`) is documented as unsupported.  
> **Reference implementation:** [bsa.go](bsa.go), [m23.go](m23.go), [lz.go](lz.go), [ppm.go](ppm.go)

---

## 1. Archive Layouts

Two container formats share the same underlying codecs: **BSA** uses **little-endian** headers with a 16-bit byte-sum checksum, while **BSN** uses **big-endian** headers with IEEE CRC-32 checksums.

### 1.1 BSN Container Layout (`.bsn`, Big-Endian)

```text
+--------------------------------------------------+  offset 0
| Global Header (6 bytes)                          |
|   Magic "\xFFBSG" (4 bytes)                      |
|   gflags (u16 BE)                                |
+--------------------------------------------------+
| [Optional NUL-terminated Archive Comment]        |  if gflags & 0x0100 (<= 4096 B)
+--------------------------------------------------+
| Entry 1:                                         |
|   Entry Magic "\xFFBSA" (4 bytes)                |
|   blkLen (u16 BE)                                |
|   Header L-Block (blkLen bytes, BE fields)       |
|   Header CRC-32 (u32 BE)                         |  CRC32_IEEE(blk) or ^CRC32_IEEE(blk)
|   Compressed Payload (packedSize bytes)          |
| ...                                              |
| Entry N                                          |
+--------------------------------------------------+
| [Optional trailing epilogue without "\xFFBSA"]   |
+--------------------------------------------------+  EOF
```

### 1.2 BSA Container Layout (`.bsa`, Little-Endian)

```text
+--------------------------------------------------+  offset 0
| Entry 1:                                         |
|   hlen (u8, >= 23), 0x00 (u8)                    |
|   Entry Header (hlen bytes, starts with 0xAE)    |
|   Compressed Payload (packedSize bytes)          |
| ...                                              |
| Entry N                                          |
+--------------------------------------------------+
| Archive Terminator: 0x00 0x00                    |  (or lone 0x00 in BSA16/BSA200)
+--------------------------------------------------+  EOF
```

---

## 2. Member Headers, Flags & Checksums

### 2.1 BSN Entry L-Block (`blk[0..blkLen)`, Big-Endian, `blkLen >= 21`)

| Offset | Size | Type | Field | Description |
|---:|---:|---|---|---|
| `0` | 2 | `u16 BE` | `eflags` | Member flags & method selector (see table below) |
| `2` | 2 | `u16 BE` | *(format)* | Format/method word (normally `0`) |
| `4` | 4 | `u32 BE` | `dosDT` | Packed DOS timestamp (date in high 16 bits, time in low 16 bits) |
| `8` | var | NUL-str | `name` | NUL-terminated filename (`\` normalized to `/`) |
| `p` *(opt)* | 4 | `u32 BE` | *(extra)* | Present only when `eflags & 0x0008 != 0` (`p = 8 + len(name) + 1`) |
| `q` | 4 | `u32 BE` | `origSize` | Uncompressed size (`q = p + 4` if extra present, else `p`) |
| `q + 4` | 4 | `u32 BE` | `packedSize` | Compressed payload size |
| `q + 8` | 4 | `u32 BE` | `fileCRC` | Standard `CRC-32/IEEE` of uncompressed payload |

**BSN `eflags` Bitmask & Method Resolution:**
- `0x0001`: `textMode` — for PPM (method `9`), expands `0x0A` (`LF`) to `0x0D 0x0A` (`CRLF`) on output.
- `0x0008`: 4-byte extra field follows the filename NUL terminator.
- `(eflags & 0x0A00) == 0x0A00` with `packedSize == 0 && origSize == 0`: Directory entry.
- Method dispatch:
  1. `isDir || packedSize == origSize` → Method `0` (Store)
  2. `eflags & 0x8000 != 0` → Method `10` *(unsupported)*
  3. `eflags & 0x4000 != 0` → Method `9` (PPM)
  4. Otherwise → Method `7` (LZ77+Huffman)

**BSN Checksums:**
- **Header CRC-32** (4 bytes BE immediately after `blk`): Matches either `CRC32_IEEE(blk)` or `^CRC32_IEEE(blk)`.
- **Payload CRC-32** (`fileCRC`): Standard `CRC-32/IEEE` over uncompressed output (verified when `origSize > 0`).

### 2.2 BSA Entry Header (`hdr[0..hlen)`, Little-Endian, `hlen >= 23`)

Preceded by 2 lead bytes: `lead[0] = hlen`, `lead[1] = 0x00`.

| `hdr` Offset | Size | Type | Field | Description |
|---:|---:|---|---|---|
| `0` | 1 | `u8` | `marker` | Must be `0xAE` |
| `1` | 1 | `u8` | `method` | `0` Store; `2, 3, 5, 6` LZSS-Huffman; `7` LZ77-Huffman **or** PPM-9 (see §2.3) |
| `2` | 4 | `u32 LE` | `packedSize` | Compressed payload size |
| `6` | 4 | `u32 LE` | `origSize` | Uncompressed size (if `packedSize == origSize`, treated as Store `0`) |
| `10` | 4 | `u32 LE` | `dosDT` | Packed DOS timestamp |
| `14` | 2 | `u16 LE` | `bsaSum16` | Simple 16-bit unsigned byte sum (`sum(data) & 0xFFFF`, **not** a CRC) |
| `16` | 4 | `u8[4]` | *(reserved)* | Unused by reference extractor |
| `20` | 1 | `u8` | `nameLen` | Printable filename length (`nameLen > 0`, `22 + nameLen == hlen`) |
| `21` | `nameLen` | ASCII | `name` | Printable ASCII (`0x20..0x7E`, `\` normalized to `/`) |
| `21 + nameLen` | 1 | `u8` | `nul` | Must be `0x00` |

### 2.3 BSA Method 7 / PPM Ambiguity & Persistent State Quirks
- **BSA PPM-9 mislabeling:** Legacy BSA archivers write `method = 7` even for PPM-compressed members. During extraction of a BSA `method == 7` entry, the decoder runs Method `7` LZ77 on a **copy** of the persistent LZ ring state; if decoding fails, yields the wrong length, or fails `bsaSum16`, it retries with Method `9` PPM (`textMode = false`) and commits the ring copy only if LZ77 succeeded.
- **Persistent sliding windows:** Both `m23RingState` (`64 KiB`, methods `2, 3, 5, 6`) and `lzRingState` (`128 KiB`, method `7`) persist across consecutive members within an archive, matching the static buffers of the original BSA/BSN utilities so cross-entry back-references resolve accurately.
- **Trailing over-read buffer:** Methods `2, 3, 5, 6` and `9` may read beyond `packedSize` due to bit/word prefetching in the original decoders; up to `64 KiB` of subsequent archive bytes (`trail`) are supplied as lookahead padding.

---

## 3. Compression Methods & Codecs

### 3.1 Method 0: Store
Raw uncompressed bytes (`packedSize == origSize`).

### 3.2 Methods 2, 3, 5, 6: LZSS + Dynamic Canonical Huffman (`m23.go`)
- **Bitstream:** MSB-first (`(data[byi] >> (7 - (bitpos & 7))) & 1`); reading past `packed || trail` sets `eof = true` and fails.
- **Ring buffer:** Persistent `64 KiB` (`65,536` bytes, zero-initialized at archive start).
- **Block framing:** Each block starts with `blkCount` (`16` bits) followed by three canonical Huffman tables (`maxLen = 16`, exact Kraft sum `65,536`; a count of `0` encodes a single constant symbol of `kbit` bits):
  1. `pre`: `19` symbols, `5`-bit count, gap at index `3` (reads 2-bit zero-skip count). Length values use 3-bit prefix (`0..6` literal, `7` + unary `1`s terminated by `0`).
  2. `lit`: `510` symbols, `9`-bit count, decoded through `pre`: `0` → 1 zero, `1` + 4b → `3..18` zeros, `2` + 9b → `20..531` zeros, `c > 2` → length `c - 2`.
  3. `dist`: `14` symbols, `4`-bit count, no gap, using the same 3-bit + unary length encoding.
- **Symbol decoding:**
  - `s < 0x100`: Emit literal byte `s` into ring and output.
  - `s >= 0x100`: Decode distance code `c` from `dist`: `base = 0` if `c == 0`, else `(1 << (c - 1)) | read(c - 1)`. Then apply method-specific distance banking and extended-length escape (decrementing `blkCount` and reloading block headers if needed on `decodeExt()`):

| Method | Distance Bank Remapping | Extended Length Escape | Effective Window |
|---:|---|---|---:|
| `2` | `sym >= 0x180`: `base += 0x2000`, `sym -= 0x80` | None | 16 KiB |
| `5` | `sym >= 0x180`: `base += 0x2000`, `sym -= 0x80` | `sym == 0x17D`: `sym += decodeExt()` | 16 KiB |
| `3`, `6` | `>= 0x1C0`: `+0x6000 / -0xC0`; `>= 0x180`: `+0x4000 / -0x80`; `>= 0x140`: `+0x2000 / -0x40` | `sym == 0x13D`: `sym += decodeExt()` | 32 KiB |

  - Match length `length = sym - 0xFD` (`>= 3`); copy from `(wpos - 1 - base) & 0xFFFF`.

### 3.3 Method 7: LZ77 + Dynamic Canonical Huffman (`lz.go`)
- **Bitstream:** MSB-first (`0`-bit padding past end of `packed`).
- **Ring buffer:** Persistent `128 KiB` (`131,072` bytes).
- **Block framing:** `n` (`16` bits) followed by:
  1. `meta`: `19` symbols, `5`-bit count, gap at index `3` (`maxLen = 20`).
  2. `lit`: `510` symbols, `9`-bit count, RLE-decoded via `meta` (`0` → 1 zero, `1` + 4b → `3..18` zeros, `2` + 9b → `20..531` zeros, `v > 2` → length `v - 2`).
  3. `distTree`: `17` symbols, `5`-bit count, no gap.
- **Symbol decoding:**
  - `s < 256`: Emit literal byte `s`.
  - `s >= 256`: `length = s - 253` (`3..256`). Decode `d` from `distTree`: if `d <= 1`, `dist = d + 1`; else `dist = (1 << (d - 1)) + read(d - 1) + 1` (`1..131,072`). Copy from `(wpos - dist) & 0x1FFFF`.

### 3.4 Method 9: Order-0..5 Hash-Chained PPM (`ppm.go`)
- **Stream header & 16-bit arithmetic coder:** Skips `1` leading version byte, refills `rcCode` with big-endian 16-bit words (`0xFFFF` on EOF mid-word, `0xFFFFFFFF` at EOF), initializes `rcLo = 0`, `rcHi = 0xFFFF`, and shifts `16` initial bits into `rcVal`. Standard 16-bit WNC renormalization with `0x4000` underflow bit flip.
- **Context pool & eviction:**
  - `ppmNCtx = 11,264` context root slots (`0..11263`) linked in a doubly-linked MTF list (`mtfHead` = LRU victim, `mtfTail` = MRU).
  - `ppmNPool = 22,528` total nodes (`11264..22527` form the child-node free list). When the free list empties during `modelUpdate`, a clock hand (`clockHand`) sweeps `0..11263` skipping contexts in the active escape stack, finds `maxFreq` in the victim context, divides frequencies by `maxFreq + 1`, and frees zeroed child nodes.
  - `65,536`-bucket hash table `hHead` with order hash `oh[0] = 0`, `oh[k] = hist[k-1] ^ (4 * oh[k-1])` for `k = 1..5`.
  - **Dynamic order drop:** Starts with `maxOrd = 5` and `ord5cnt = 2816` (`ppmNCtx >> 2`). Every time an order-5 context is evicted from `mtfHead`, `ord5cnt` decrements; when it hits `0`, `maxOrd` permanently drops to `4`.
- **Escape estimation & decoding:**
  - Searches longest matching context from order `5` down to `0`, tracking excluded bytes in `xFlag`/`xList`.
  - Computes escape count `v4` from count of non-excluded symbols with `freq < 4` (adjusted when `2 * v2 >= tot` and `v2 != 256`). When consecutive hit counter `escAcc >= 4`, non-escape frequencies are shifted left by `2` (`v3 <= 6`) or `1` (`v3 > 6`). Rescales all frequencies in the context (`>> 1`, floor `1`) whenever non-excluded sum `v3 > 0x1000`.
  - Escaping past order `0` decodes uniformly from `257 - xCount` symbols (`0..255` literals, `256` = EOF terminator).
  - On hit, promotes the hit context to `mtfTail`, increments matched nodes along the stack (`modelUpdate`), and allocates missing higher-order contexts up to `maxOrd` (`nodeCreate`).
  - **Text mode (`BSN eflags & 1`):** Output passes through a `1024`-byte staging buffer that inserts `0x0D` before every `0x0A`.

---

## 4. Unsupported Variants

- **BSN Method 10** (`eflags & 0x8000`): Recognized during archive parsing but rejected on extraction.
- **BSA unknown methods** (outside `{0, 2, 3, 5, 6, 7}`): Rejected during archive parsing.
