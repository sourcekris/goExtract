# Disk Express (`.dxp` & DOS MZ/DIET SFX) Format Specification

> **Status:** Complete specification covering Albert J. Shan's Disk Express v1.01/v1.04 and v2.00/v2.30 compressed floppy disk images (`.dxp`) and MS-DOS self-extracting executables (including DIET-compressed SFX stubs), track-level Store / uniform-fill / LH1 / LH5 coding, and the non-standard seeded JAMCRC-32 integrity check.  
> **Reference implementation:** [dskexp.go](dskexp.go) (with SFX coordination in [diet.go](../diet/diet.go), [dosexec.go](../../pkg/codec/dosexec/dosexec.go), and [lzhuf](../../pkg/codec/lzhuf/lzhuf.go))

---

## 1. Archive Layout (Raw `.dxp` & MZ/DIET SFX)

All multi-byte integers are **little-endian**. Output is a raw floppy disk image (`.ima`, `512` bytes per sector).

```text
Raw .dxp File:                               Self-Extracting DOS Executable (SFX):
+------------------------------------+       +------------------------------------+
| 512-byte "AS" Header (offset 0)    |       | MS-DOS MZ Executable Stub          |
+------------------------------------+       |   (often DIET-compressed DOS EXE)  |
| Track 0 .. Track N-1 Payload       |       |   size = endDOS bytes              |
|   (uncompressed stream if meth=0,  |       +------------------------------------+
|    or u16le-framed tracks if 1/2)  |       | 4-byte Overlay Prefix / Gap        |  endDOS .. endDOS+3
+------------------------------------+       +------------------------------------+
                                             | 512-byte "AS" Header               |  asPos = endDOS + 4
                                             +------------------------------------+
                                             | Track 0 .. Track N-1 Payload       |  dataPos = asPos + 512
                                             +------------------------------------+
```

### Self-Extracting (SFX) Overlay Location & DIET Stub Disambiguation
When the file starts with `"MZ"` or `"ZM"` instead of `"AS"`:
1. Parse the 28-byte MS-DOS MZ header (`LastPageBytes` at `0x02`, `Pages` at `0x04`; require `Pages > 0` and `LastPageBytes <= 512`).
2. Compute the unmasked DOS image end offset:
   ```text
   endDOS = Pages * 512
   if 1 <= LastPageBytes <= 511:
       endDOS = endDOS - 512 + LastPageBytes
   ```
3. Require `endDOS >= 64` and `endDOS + 4 + 512 + 2 <= fileSize`. The embedded 512-byte `"AS"` header starts at **`asPos = endDOS + 4`** (4 bytes past the MZ code end).

> **Empirical Quirk — DIET-Compressed SFX Stubs:** Real-world Disk Express SFX executables typically wrap their DOS extraction stub with Teddy Matsumoto's **DIET** executable packer. Consequently, the file's entry point matches a genuine DIET-packed MZ EXE stub, even though the payload is a Disk Express floppy image appended at `endDOS + 4`.
> - Extractors do **not** need to unpack the DIET stub to extract the floppy image — simply skip directly to `endDOS + 4`.
> - Multi-format probers **must** check for the `"AS"` overlay at `endDOS + 4` before claiming an MZ executable as a standalone DIET-packed `.exe` (see [diet.go](../diet/diet.go#L114-L131)).

---

## 2. `"AS"` Header (`512` bytes, padded to 1 sector)

| Offset | Size | Type | Field | Description |
|-------:|-----:|------|-------|-------------|
| `0x00` | 2 | `char[2]` | `magic` | `"AS"` (`41 53`, Albert Shan) |
| `0x02` | 1 | `uint8` | `majorVer` | Major version: `1` or `2` |
| `0x03` | 1 | `uint8` | `minorVer` | Minor version: `1` or `4` (for v1.01 / v1.04); `0` or `30` (for v2.00 / v2.30) |
| `0x04` | 1 | `char` | `release` | Release tag: `' '` (`0x20`), `'A'` (`0x41`), or `'a'` (`0x61`) |
| `0x05` | 1 | `uint8` | `diskType` | Floppy disk geometry enum (`3..7`, see table below) |
| `0x06` | 4 | `uint32 LE` | `dataCRC` | Non-standard seeded JAMCRC-32 checksum (§4) |
| `0x0A` | 1 | `uint8` | `cmprMeth` | `0` = Store, `1` = LH1 (v1 only), `2` = LH5 (v2 only); must be `0` or `majorVer` |
| `0x0B` | 1 | `uint8` | `lastCyl` | 0-based index of last stored cylinder |
| `0x0C` | 1 | `uint8` | `lastHead` | 0-based index of last stored head (clamped to `tracksPerCyl - 1`) |
| `0x0D` | 1 | `uint8` | `reserved` | Unused |
| `0x0E` | 1 | `uint8` | `flags` | Bit 0 (`0x01`) allowed; bit 1 (`0x02`) = encrypted (unsupported); other bits must be `0` |
| `0x0F` | 497 | `uint8[497]` | `commentPad` | Disk label / comment / padding to 512 bytes |

### Floppy Geometry Table (`diskType`)

| `diskType` | Format | Heads (`tracksPerCyl`) | Sectors/Track | Cylinders (`numCyl`) | Track Size | Total Image Size |
|-----------:|--------|-----------------------:|--------------:|---------------------:|-----------:|-----------------:|
| `3` | 360 KiB | `2` | `9` | `40` | `4,608` B | `368,640` B |
| `4` | 720 KiB | `2` | `9` | `80` | `4,608` B | `737,280` B |
| `5` | 1.2 MiB | `2` | `15` | `80` | `7,680` B | `1,228,800` B |
| `6` | 1.44 MiB | `2` | `18` | `80` | `9,216` B | `1,474,560` B |
| `7` | 2.88 MiB | `2` | `36` | `80` | `18,432` B | `2,949,120` B |

### Stored Track Count & Trailing Zero Fill
Disk Express omits trailing unused tracks from the archive:
```text
lastHeadAdj     = min(lastHead, tracksPerCyl - 1)
numTracksStored = lastCyl * tracksPerCyl + (lastHeadAdj + 1)   // valid: 1..200
storedBytes     = min(numTracksStored * trackSize, totalImageSize)
```
Tracks `numTracksStored .. (numCyl * tracksPerCyl - 1)` remain zero-filled (`0x00`) in the reconstructed `.ima` disk image.

---

## 3. Track Framing & Compression Methods (`cmprMeth`)

Payload begins at `dataPos = asPos + 512`.

### Method `0`: Stored (Uncompressed)
Raw sequential track bytes read directly from `dataPos` up to `min(fileSize - dataPos, storedBytes)`.

### Methods `1` (LH1) & `2` (LH5): Framed Per-Track Streams
Consists of `numTracksStored` consecutive track records. Each track record is prefixed by a 2-byte length:

| Offset | Size | Type | Field | Description |
|-------:|-----:|------|-------|-------------|
| `0x00` | 2 | `uint16 LE` | `trkCompSize` | Byte length of following track payload (`> 0`) |
| `0x02` | `trkCompSize` | `uint8[]` | `raw` | Encoded track payload |

Each track decodes to exactly `trackSize` bytes according to `trkCompSize`:
1. **`trkCompSize == 1` (Uniform Fill Track):** Repeat `raw[0]` across all `trackSize` bytes of the track.
2. **`trkCompSize == trackSize` (Incompressible Fallback Track):** Copy `raw` verbatim into the track.
3. **Otherwise (Compressed Track):**
   - **`cmprMeth == 1` (v1):** Standard **LH1** (Okumura/Yoshizaki adaptive Huffman + 4 KiB LZSS window initialized to `0x20` spaces, MSB-first bitstream).
   - **`cmprMeth == 2` (v2):** **LH5** (8 KiB LZSS window initialized to `0x20` spaces, MSB-first bitstream, 16-bit block code counts with **stop-on-zero-block** semantics, 3 canonical Huffman trees per block: 5-bit/20-symbol meta tree with 2-bit skip after index 3, 9-bit/510-symbol literal/length tree, 4-bit/14-symbol offset tree).

---

## 4. Seeded JAMCRC-32 Verification

Disk Express computes a **reflected IEEE 802.3 CRC-32** (polynomial `0xEDB88320`) with **no final bitwise inversion** (the JAMCRC update recurrence):

```c
uint32_t jamCRCUpdate(uint32_t crc, const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; i++) {
        crc = (crc >> 8) ^ ieeeCRC32Table[(crc ^ data[i]) & 0xFF];
    }
    return crc;
}
```

> **Empirical Quirk — Non-Standard Initial Seeds (`0x0000059D` / `0x0000031E`):** Instead of initializing the CRC register to `0xFFFFFFFF` or `0x00000000`, Disk Express seeds the uninverted IEEE CRC-32 register with **`0x0000059D`** (or **`0x0000031E`** on alternate Disk Express builds). Valid decoders verify `dataCRC` against both seeds.
>
> **Empirical Quirk — Version-Dependent CRC Scope:**
> - **v1 compressed (`majorVer <= 1 && cmprMeth != 0`):** The CRC is accumulated over the **concatenated compressed `raw` track payloads** of all `numTracksStored` tracks, **excluding** the 2-byte `trkCompSize` length headers.
> - **v2 (`majorVer >= 2`) or uncompressed (`cmprMeth == 0`):** The CRC is accumulated over the **uncompressed stored track bytes** `disk[0 .. storedBytes - 1]` (excluding any unstored trailing zero-filled tracks).
