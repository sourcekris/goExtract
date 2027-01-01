# SEMONE v0.6 (`.one`) Format Specification

> **Status:** Complete specification reverse-engineered statically from Vladimir V. Semenyuk's DIET-packed `SEMONE.EXE` v0.6b02 DOS single-file archiver, covering all 8 compression methods (`-ms`, `-mf`, `-mb`, `-mm1..-mm4`, `-mn`).  
> **Reference implementation:** [semone.go](semone.go)

---

## 1. Archive Header (43 bytes)

SEMONE stores a single file per `.one` archive. All multi-byte integers are **little-endian**.

| Offset | Size | Type | Description |
|-------:|-----:|------|-------------|
| `0` | 3 | `char[3]` | Magic `"SEM"` |
| `3` | 2 | `uint16 LE` | `version`: `10000 + minor*100 + build` (e.g. `10602` = v0.6 build 02; must satisfy `10000 <= ver <= 19999`) |
| `5` | 1 | `uint8` | `checksum`: 8-bit XOR-fold over the remaining header fields (see below) |
| `6` | 4 | `uint32 LE` | `internalCRC`: un-finalized IEEE CRC-32 (`^crc32.ChecksumIEEE`) of uncompressed data |
| `10` | 4 | `uint32 LE` | `externalCRC`: un-finalized IEEE CRC-32 (`^crc32.ChecksumIEEE`) of compressed payload |
| `14` | 2 | `uint16 LE` | `method`: `1`..`8` (see §3) |
| `16` | 2 | `uint16 LE` | `flags` |
| `18` | 4 | `uint32 LE` | `compSize`: compressed payload size in bytes |
| `22` | 4 | `uint32 LE` | `origSize`: uncompressed file size in bytes |
| `26` | 4 | `uint32 LE` | `dosDateTime`: `(dosDate << 16) | dosTime` |
| `30` | 1 | `uint8` | `dosAttr`: MS-DOS file attributes |
| `31` | 12 | `char[12]` | Space-padded DOS 8.3 filename |

### Header Checksum (`hdr[5]`)
Compute the 32-bit XOR accumulator:
```text
x = internalCRC ^ externalCRC ^ uint32(method) ^ uint32(flags)
  ^ compSize ^ origSize ^ dosDateTime ^ uint32(dosAttr)
  ^ XOR_{i=31..42}(uint32(hdr[i]))
checksum = byte(x) ^ byte(x>>8) ^ byte(x>>16) ^ byte(x>>24)
```

### CRC-32 Variant
Both `internalCRC` and `externalCRC` initialize the reflected IEEE 802.3 CRC-32 register to `0xFFFFFFFF` and **omit** the final bitwise NOT (`semCRC32(data) == ^crc32.ChecksumIEEE(data)`).

---

## 2. Bitstream & Huffman Tree Builder

All bit-oriented methods (`2..8`) read bits **MSB-first** within each byte (bit 7 down to bit 0).

### Hoare-Quicksort Bottom-Up Tree Builder (Methods 2..7)
Unlike canonical Huffman, SEMONE builds binary trees directly from transmitted symbol **frequencies** (weights), sorting active nodes in **descending** weight order with an exact in-place Hoare quicksort (`pivot = w[(lo+hi)/2]`, swapping both weight and symbol/node ID arrays), then repeatedly merging the two smallest entries at the tail (`n-1` and `n-2`) into a new internal node (`left` = bit `0`, `right` = bit `1`) and insertion-sorting the merged parent back into descending order. Matching the exact Hoare-partition tie-breaking is essential because equal-weight symbols can otherwise receive swapped codes!

---

## 3. Compression Methods

### Method 1 (`-ms`): Store
Raw uncompressed payload (`compSize == origSize`).

### Method 2 (`-mf`): Static Huffman
A single-block frequency-coded static Huffman stream over 256 byte symbols:
- Read a 1-bit preset flag:
  - `1`: select one of 26 built-in preset frequency tables (`5`-bit index `0..25`), or differential-coded delta against a preset.
  - `0`: read sparse frequency table (`bitWidth` + symbol/frequency entries), build the Hoare-sorted Huffman tree, and decode `origSize` bytes.

### Methods 3..7 (`-mb`, `-mm1..-mm4`): LZBAH + Optional Multimedia Channel Delta
- **Sliding window:** `64,050` bytes (`0xFA32`), **pre-initialized to `0xFF`** (not `0x00`!).
- **Three Huffman trees per block:**
  1. `mainTree` (`297` symbols):
     - `0..255`: literal bytes
     - `256..285`: 30 distance slots (using dynamic `distSplit` extra-bit boundary)
     - `286..289`: 4 recent absolute match positions (`posHist[0..3]`)
     - `290..293`: 4 recent match distances (`distHist[0..3]`)
     - `294`: repeat last match
     - `295`: RLE byte run (length from `lenTree`, byte from `rleTree`)
     - `296`: control symbol (reload trees, switch `distSplit`, or switch active multimedia channel count `mmMode` mid-stream!)
  2. `lenTree` (`18` symbols): match / RLE lengths with extra bits.
  3. `rleTree` (`256` symbols): byte values for RLE runs.
- **Multimedia Unfiltering (Methods 4..7, or switched via symbol `296`):**
  Methods `4..7` initialize `mmChannels = 1..4` (interleaved byte channels) and maintain per-channel running delta predictors undone on output bytes as they are emitted.

### Method 8 (`-mn`): Order-0 16-bit Adaptive Arithmetic Coding
Classic Witten–Neal–Cleary (WNC) 16-bit range arithmetic coder (`low = 0x0000`, `high = 0xFFFF`, `Q1 = 0x4000`, `Q2 = 0x8000`, `Q3 = 0xC000`):
- **Alphabet:** `297` symbols (`0..255` literals, `256` = EOF).
- **Initialization:** All `297` symbol frequencies start at `1`; symbols are kept in a move-to-front frequency-sorted order.
- **Adaptive update:** Increment decoded symbol's frequency by `1`, bubble it left past strictly smaller frequencies, and when `total > 8192`, halve all frequencies (`(freq[i] + 1) >> 1`).
- **Termination:** Stops on symbol `256` (EOF) or once `origSize` bytes are written.
