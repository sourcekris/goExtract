# ReDuq (`.rdq`) Format Specification

> **Status:** Complete specification reverse-engineered statically from Jacco Mintjes / Xanntia Software's ReDuq v1.1/v1.2 (`REDUQ.EXE`) and v2.0/v2.1 (`REDUQ21.EXE`) DOS compressors.  
> **Reference implementation:** [reduq.go](reduq.go)

---

## 1. Archive Layout

ReDuq is a single-file static Huffman compressor written in Borland/Turbo C (storing its version and uncompressed length as IEEE-754 floating-point values!). All multi-byte fields are **little-endian**.

### Version 1.x (`ver < 2.0`, 28-byte header)
| Offset | Size | Type | Description |
|-------:|-----:|------|-------------|
| `0` | 4 | `char[4]` | Magic `"rdqx"` |
| `4` | 4 | `float32 LE` | Format version (IEEE-754 single, e.g. `1.1`, `1.2`) |
| `8` | 12 | `char[12]` | Original filename (space/NUL-padded DOS 8.3) |
| `20` | 8 | `float64 LE` | `origSize`: exact integer uncompressed size stored as IEEE-754 double |
| `28` | 256 | `uint8[256]` | Scaled 8-bit frequency table (`freqs[0..255]`, `0` = absent symbol) |
| `284` | var | bitstream | LSB-first Huffman-coded payload |

### Version 2.x (`ver >= 2.0`, 144-byte header)
Identical layout except the filename field expands from `12` bytes to `128` bytes:
- Offset `0..4`: `"rdqx"`
- Offset `4..8`: `float32 LE` version (e.g. `2.0`, `2.1`)
- Offset `8..136`: `char[128]` filename (NUL/space-padded)
- Offset `136..144`: `float64 LE` `origSize`
- Offset `144..400`: `uint8[256]` scaled frequency table
- Offset `400..EOF`: LSB-first Huffman bitstream

---

## 2. Static Huffman Tree Construction

ReDuq's tree builder (`REDUQ.EXE` / `REDUQ21.EXE`) relies on deterministic tie-breaking over a 1-indexed node array (`nodes[1..511]`):

1. **Leaf creation:** Scan `sym = 0..255` in ascending order. For every `sym` with `freqs[sym] != 0`, append an active leaf node `{sym, weight: freqs[sym], active: true}`.
2. **Single-symbol shortcut:** If only `1` active leaf exists, emit `origSize` copies of that byte without reading any bitstream bits.
3. **Greedy merge (`while activeCount > 1`):**
   - Scan `i = 1..nNodes` in ascending index order for the **strictly smallest** active weight (`nodes[i].weight < bestW`, preserving earliest index on ties) → `a`; mark `nodes[a].active = false`.
   - Scan `i = 1..nNodes` again with the same strict `<` rule → `b`; mark `nodes[b].active = false`.
   - Append a new active internal node at `++nNodes` with `left = a`, `right = b`, `weight = nodes[a].weight + nodes[b].weight`.
4. **Root:** The final created node `nodes[nNodes]` is the tree root.

---

## 3. Bitstream Decoding

- Bits are read **LSB-first** within each byte (`bit = (stream[pos] >> bitIdx) & 1`, advancing `bitIdx = 0..7`).
- Starting from `root`, descend until reaching a leaf (`left == 0 && right == 0`):
  - **Bit `1` -> `node.left`** (first minimum)
  - **Bit `0` -> `node.right`** (second minimum)
- Emit `node.sym` and repeat until exactly `origSize` bytes are produced.
