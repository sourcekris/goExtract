# The Compression Workshop (`.cwf` / `.pck`) Format Specification

> **Status:** Complete container & LZW codec specification based on Crescent Software's *The Compression Workshop* (`FSJr`, Fred Sexton Jr., 1992) and its `FDCPMAIN.ASM` / `DCMPMACS.INC` assembly routines, plus `SELFEXT.EXE` self-extracting archives.  
> **Reference implementation:** [cwf.go](cwf.go)

---

## 1. Archive Layout

All multi-byte integers are **little-endian**. Members form a singly-linked list via absolute file offsets.

```text
+------------------------------------------+
| Magic "FSJr" (4 bytes)                   |
| commentLen   (uint16 LE)                 |
| Archive Comment (commentLen bytes)       |
+------------------------------------------+
| Member 1 Header + Payload                |
| Member 2 Header + Payload                |
| ...                                      |
| Member N Header (nxtHdr == 0) + Payload  |
+------------------------------------------+
```

> **Note:** Crescent Software's `CWPackArray` blobs also begin with `"FSJr"` followed by raw array data rather than valid linked member headers; parsers should validate the full member chain (valid printable DOS filenames, method in `{0, 13}`, monotonically increasing `nxtHdr`, and `origSize == compSize` for non-final stored members) to reject non-archive blobs.

### Self-Extracting Archives (`SELFEXT.EXE`)
DOS MZ stubs created by `SELFEXT.EXE` append a standard `"FSJr"` archive directly after the executable stub. Scanning for `"FSJr"` and verifying the full member chain cleanly locates the embedded archive payload.

---

## 2. Member Header

Each member begins at offset `off` (first member at `6 + commentLen`):

| Offset | Size | Type | Description |
|-------:|-----:|------|-------------|
| `0` | 4 | `uint32 LE` | `nxtHdr`: absolute file offset of the next member header (`0` for the final member) |
| `4` | 2 | `uint16 LE` | `dosTime`: MS-DOS packed modification time |
| `6` | 2 | `uint16 LE` | `dosDate`: MS-DOS packed modification date |
| `8` | 4 | `uint32 LE` | `origSize`: uncompressed file size in bytes |
| `12` | 2..13 | `char[]` | NUL-terminated DOS filename (`1..12` printable ASCII bytes + `0x00`) |
| `12+len+1` | 1 | `uint8` | `method`: compression indicator (`0` = Stored, `13` = Block-Shuffled LZW) |

Payload starts immediately after the method byte (`dataOff = off + 12 + len(name) + 2`) and ends at `nxtHdr` (or EOF when `nxtHdr == 0`).

---

## 3. Compression Methods

### Method 0: Stored
Raw uncompressed bytes (`origSize` bytes starting at `dataOff`). No checksum is stored.

### Method 13: 256-Code Block-Shuffled LZW (`9..13` bits)
Unlike standard byte-streaming LZW, Compression Workshop packs codes in fixed batches of **256 codes per block** (`unshfl9`..`unshfl13` in `DCMPMACS.INC`):

1. **Dictionary:**
   - `8192` entries (`0..8191`): `0..255` are single-byte literals; dynamic codes begin at `tLoc = 256`.
   - No explicit Clear or EOI code exists; decompression stops once `origSize` bytes have been emitted.
2. **Block Width Selection (per 256-code block):**
   Before unpacking each block of 256 codes, the code width `bits` (and compressed block byte count `nbytes = 256 * bits / 8`) is chosen from the current `tLoc`:
   - `tLoc < 512`: `9` bits (`288` bytes)
   - `512 <= tLoc < 1024`: `10` bits (`320` bytes)
   - `1024 <= tLoc < 2048`: `11` bits (`352` bytes)
   - `2048 <= tLoc < 4096`: `12` bits (`384` bytes)
   - `tLoc >= 4096`: `13` bits (`416` bytes)
   - The final block may be truncated at the end of the member payload; missing trailing bytes are zero-padded before unpacking.
3. **Unpacking (`unshuffleBlock`):**
   Extract 256 consecutive `bits`-wide unsigned integers **LSB-first** starting at bit offset `0` of the block slice.
4. **Decoding Loop (for each of the 256 codes while `outPos < origSize`):**
   - Each `code` must satisfy `code < 256 || code < tLoc` (no KwKwK self-reference is needed because the encoder writes `prefix[tLoc] = code` first and back-fills `suffix[tLoc-1]` with the first byte of the decoded string!).
   - Specifically:
     - Store `prefix[tLoc] = code`.
     - If `code < 256`: if `tLoc > 256`, set `suffix[tLoc-1] = byte(code)`; emit `byte(code)`.
     - Else (`code >= 256`): walk `c = code` via `prefix[c]` pushing codes onto a stack until `c < 256`; if `tLoc > 256`, set `suffix[tLoc-1] = byte(c)`; push `c` and pop stack emitting `suffix[stack[sp]]` bytes.
     - Increment `tLoc`; when `tLoc == 8192`, wrap `tLoc = 256` (implicit dictionary reset).
