package bsa

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	bsnGlobalMagic = "\xffBSG"
	bsnEntryMagic  = "\xffBSA"
)

func init() {
	format.Register(&Format{})
}

// Format implements PhysTechSoft BSA (.bsa) and BSN (.bsn) archive extraction,
// supporting Store (0), LZSS+Huffman (2/3/5/6), LZ77+Huffman (7), and PPM (9).
type Format struct{}

func (f *Format) ID() string           { return "bsa" }
func (f *Format) Name() string         { return "PhysTechSoft BSA / BSN" }
func (f *Format) Extensions() []string { return []string{"bsa", "bsn"} }
func (f *Format) Headerless() bool     { return false }

type bsaEntry struct {
	name       string
	method     byte // 0=store, 2/3/5/6=m23, 7=lz77, 9=ppm, 10=unsupported
	origSize   int64
	packedSize int64
	dataOffset int64
	modTime    time.Time
	isDir      bool
	textMode   bool // BSN eflags & 1 (PPM LF->CRLF expansion)
	bsaSum16   uint16
	bsnCRC32   uint32
	isBSN      bool
}

type parsedArchive struct {
	isBSN   bool
	entries []bsaEntry
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	arc, err := parseArchive(r, size)
	if err != nil || len(arc.entries) == 0 {
		return format.ProbeResult{}
	}
	variant := "BSA"
	if arc.isBSN {
		variant = "BSN"
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact, Variant: variant}
}

func parseArchive(r io.ReaderAt, size int64) (*parsedArchive, error) {
	if size < 6 {
		return nil, fmt.Errorf("bsa: archive too small (%d bytes)", size)
	}
	var head [4]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return nil, err
	}
	if string(head[:]) == bsnGlobalMagic {
		return parseBSN(r, size)
	}
	if head[1] == 0x00 && head[2] == 0xae {
		return parseBSA(r, size)
	}
	return nil, fmt.Errorf("bsa: unrecognized header %x", head[:])
}

func parseBSN(r io.ReaderAt, size int64) (*parsedArchive, error) {
	var ghdr [6]byte
	if _, err := r.ReadAt(ghdr[:], 0); err != nil {
		return nil, err
	}
	if string(ghdr[0:4]) != bsnGlobalMagic {
		return nil, fmt.Errorf("bsa: invalid BSN magic")
	}
	gflags := binary.BigEndian.Uint16(ghdr[4:6])
	pos := int64(6)

	if (gflags & 0x0100) != 0 {
		// Skip NUL-terminated archive comment.
		maxScan := size - pos
		if maxScan > 4096 {
			maxScan = 4096
		}
		cbuf := make([]byte, maxScan)
		if _, err := r.ReadAt(cbuf, pos); err != nil {
			return nil, err
		}
		nul := bytes.IndexByte(cbuf, 0)
		if nul < 0 {
			return nil, fmt.Errorf("bsa: unterminated BSN global comment")
		}
		pos += int64(nul + 1)
	}

	var entries []bsaEntry
	for pos+4 <= size {
		var emagic [4]byte
		if _, err := r.ReadAt(emagic[:], pos); err != nil {
			break
		}
		if string(emagic[:]) != bsnEntryMagic {
			// Trailing epilogue data ends BSN archive cleanly if we already have entries.
			if len(entries) == 0 {
				return nil, fmt.Errorf("bsa: missing BSN entry magic at offset %d", pos)
			}
			break
		}
		if pos+6 > size {
			return nil, fmt.Errorf("bsa: truncated BSN entry length at offset %d", pos)
		}
		var lbuf [2]byte
		if _, err := r.ReadAt(lbuf[:], pos+4); err != nil {
			return nil, err
		}
		blkLen := int64(binary.BigEndian.Uint16(lbuf[:]))
		if blkLen == 0 || pos+6+blkLen+4 > size {
			return nil, fmt.Errorf("bsa: invalid BSN L-block length %d at offset %d", blkLen, pos)
		}

		blk := make([]byte, blkLen)
		if _, err := r.ReadAt(blk, pos+6); err != nil {
			return nil, err
		}
		var crcBuf [4]byte
		if _, err := r.ReadAt(crcBuf[:], pos+6+blkLen); err != nil {
			return nil, err
		}
		storedCRC := binary.BigEndian.Uint32(crcBuf[:])
		calcCRC := crc32.ChecksumIEEE(blk)
		if storedCRC != calcCRC && storedCRC != ^calcCRC {
			return nil, fmt.Errorf("bsa: BSN header CRC-32 mismatch at offset %d (stored %08X, calc %08X)", pos, storedCRC, calcCRC)
		}

		if len(blk) < 21 {
			return nil, fmt.Errorf("bsa: BSN L-block too short (%d bytes)", len(blk))
		}
		eflags := binary.BigEndian.Uint16(blk[0:2])
		// blk[2:4] is format/method byte (usually 0)
		dosDT := binary.BigEndian.Uint32(blk[4:8])

		nulIdx := bytes.IndexByte(blk[8:], 0)
		if nulIdx < 0 {
			return nil, fmt.Errorf("bsa: unterminated BSN filename at offset %d", pos)
		}
		name := strings.ReplaceAll(string(blk[8:8+nulIdx]), "\\", "/")
		p := 8 + nulIdx + 1

		if (eflags & 0x0008) != 0 {
			if p+4 > len(blk) {
				return nil, fmt.Errorf("bsa: truncated BSN extra field")
			}
			p += 4
		}
		if p+12 > len(blk) {
			return nil, fmt.Errorf("bsa: truncated BSN size/CRC fields")
		}
		origSize := int64(binary.BigEndian.Uint32(blk[p : p+4]))
		packedSize := int64(binary.BigEndian.Uint32(blk[p+4 : p+8]))
		fileCRC := binary.BigEndian.Uint32(blk[p+8 : p+12])

		dataOff := pos + 6 + blkLen + 4
		if dataOff+packedSize > size {
			return nil, fmt.Errorf("bsa: BSN member %q data exceeds archive bounds", name)
		}

		isDir := packedSize == 0 && origSize == 0 && (eflags&0x0a00) == 0x0a00
		var method byte
		switch {
		case isDir || packedSize == origSize:
			method = 0
		case (eflags & 0x8000) != 0:
			method = 10
		case (eflags & 0x4000) != 0:
			method = 9
		default:
			method = 7
		}

		entries = append(entries, bsaEntry{
			name:       name,
			method:     method,
			origSize:   origSize,
			packedSize: packedSize,
			dataOffset: dataOff,
			modTime:    archtime.FromDOS(dosDT),
			isDir:      isDir,
			textMode:   (eflags & 1) != 0,
			bsnCRC32:   fileCRC,
			isBSN:      true,
		})
		pos = dataOff + packedSize
	}

	if len(entries) == 0 {
		return nil, fmt.Errorf("bsa: no BSN entries found")
	}
	return &parsedArchive{isBSN: true, entries: entries}, nil
}

func parseBSA(r io.ReaderAt, size int64) (*parsedArchive, error) {
	var entries []bsaEntry
	var pos int64

	for pos < size {
		var lead [2]byte
		if _, err := r.ReadAt(lead[:1], pos); err != nil {
			break
		}
		if pos+1 == size {
			if lead[0] == 0 {
				// Lone 0x00 terminator in old BSA16/BSA200 files.
				break
			}
			return nil, fmt.Errorf("bsa: truncated BSA trailer at offset %d", pos)
		}
		if _, err := r.ReadAt(lead[:], pos); err != nil {
			return nil, err
		}
		if lead[0] == 0 && lead[1] == 0 {
			// Standard BSA 0x00 0x00 terminator.
			break
		}
		if lead[1] != 0x00 {
			return nil, fmt.Errorf("bsa: invalid BSA header high byte 0x%02x at offset %d", lead[1], pos)
		}

		hlen := int64(lead[0])
		if hlen < 23 || pos+2+hlen > size {
			return nil, fmt.Errorf("bsa: invalid BSA header length %d at offset %d", hlen, pos)
		}

		hdr := make([]byte, hlen)
		if _, err := r.ReadAt(hdr, pos+2); err != nil {
			return nil, err
		}
		if hdr[0] != 0xae {
			return nil, fmt.Errorf("bsa: invalid BSA entry marker 0x%02x at offset %d", hdr[0], pos)
		}

		method := hdr[1]
		switch method {
		case 0, 2, 3, 5, 6, 7:
		default:
			return nil, fmt.Errorf("bsa: unsupported BSA method %d at offset %d", method, pos)
		}

		packedSize := int64(binary.LittleEndian.Uint32(hdr[2:6]))
		origSize := int64(binary.LittleEndian.Uint32(hdr[6:10]))
		dosDT := binary.LittleEndian.Uint32(hdr[10:14])
		w1 := binary.LittleEndian.Uint16(hdr[14:16])
		nameLen := int(hdr[20])

		if nameLen == 0 || int64(22+nameLen) != hlen {
			return nil, fmt.Errorf("bsa: header/filename length mismatch (hlen=%d, nameLen=%d)", hlen, nameLen)
		}
		if hdr[21+nameLen] != 0 {
			return nil, fmt.Errorf("bsa: missing NUL terminator after BSA filename")
		}
		fnBytes := hdr[21 : 21+nameLen]
		for _, c := range fnBytes {
			if c < 0x20 || c > 0x7e {
				return nil, fmt.Errorf("bsa: non-printable BSA filename byte 0x%02x", c)
			}
		}
		name := strings.ReplaceAll(string(fnBytes), "\\", "/")

		dataOff := pos + 2 + hlen
		if dataOff+packedSize > size {
			return nil, fmt.Errorf("bsa: member %q data exceeds archive bounds", name)
		}

		if packedSize == origSize {
			method = 0
		}

		entries = append(entries, bsaEntry{
			name:       name,
			method:     method,
			origSize:   origSize,
			packedSize: packedSize,
			dataOffset: dataOff,
			modTime:    archtime.FromDOS(dosDT),
			bsaSum16:   w1,
			isBSN:      false,
		})
		pos = dataOff + packedSize
	}

	if len(entries) == 0 {
		return nil, fmt.Errorf("bsa: no BSA entries found")
	}
	return &parsedArchive{isBSN: false, entries: entries}, nil
}

func methodName(e bsaEntry) string {
	if e.isDir {
		return "Dir"
	}
	switch e.method {
	case 0:
		return "Store"
	case 2:
		return "LZSS-M2"
	case 3:
		return "LZSS-M3"
	case 5:
		return "LZSS-M5"
	case 6:
		return "LZSS-M6"
	case 7:
		return "LZ77-M7"
	case 9:
		return "PPM-M9"
	default:
		return fmt.Sprintf("Method %d", e.method)
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	arc, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(arc.entries))
	for i, e := range arc.entries {
		var crcVal uint32
		if e.isBSN {
			crcVal = e.bsnCRC32
		} else {
			crcVal = uint32(e.bsaSum16)
		}
		out[i] = format.Entry{
			Name:           e.name,
			Size:           e.origSize,
			CompressedSize: e.packedSize,
			ModTime:        e.modTime,
			IsDir:          e.isDir,
			Method:         methodName(e),
			CRC:            crcVal,
			HasCRC:         !e.isDir,
		}
	}
	return out, nil
}

func readTail(r io.ReaderAt, size, afterOff int64) []byte {
	rem := size - afterOff
	if rem <= 0 {
		return nil
	}
	if rem > 65536 {
		rem = 65536
	}
	buf := make([]byte, rem)
	n, _ := r.ReadAt(buf, afterOff)
	return buf[:n]
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	arc, err := parseArchive(r, size)
	if err != nil {
		return err
	}

	// Persistent per-archive sliding windows (matching BSA/BSN static buffers,
	// so cross-entry back-references decode identically to original tools).
	var lzState lzRingState
	var m23State m23RingState

	for _, e := range arc.entries {
		if e.isDir {
			entry := format.Entry{
				Name:    e.name,
				ModTime: e.modTime,
				IsDir:   true,
				Method:  "Dir",
			}
			if err := sink.WriteEntry(entry, bytes.NewReader(nil)); err != nil {
				return err
			}
			continue
		}

		var raw []byte
		usedMethod := e.method

		if e.origSize > 0 {
			packed := make([]byte, e.packedSize)
			if e.packedSize > 0 {
				if _, err := r.ReadAt(packed, e.dataOffset); err != nil {
					return fmt.Errorf("bsa: read %q: %w", e.name, err)
				}
			}

			switch e.method {
			case 0:
				raw = packed
			case 2, 3, 5, 6:
				trail := readTail(r, size, e.dataOffset+e.packedSize)
				raw, err = m23State.decode(packed, trail, int(e.origSize), int(e.method))
				if err != nil {
					return fmt.Errorf("bsa: m%d decode %q: %w", e.method, e.name, err)
				}
			case 7:
				if !e.isBSN {
					// Run on a copy so a PPM-9 fallback doesn't pollute the persistent LZ ring.
					tmpLZ := lzState
					raw, err = tmpLZ.decode(packed, int(e.origSize))
					if err != nil || int64(len(raw)) != e.origSize || crc16.Sum16(raw) != e.bsaSum16 {
						// BSA writers hardcode method=7 for PPM streams too; try PPM-9 fallback.
						trail := readTail(r, size, e.dataOffset+e.packedSize)
						ppmRaw, ppmErr := decodePPM(packed, trail, int(e.origSize), false)
						if ppmErr == nil && int64(len(ppmRaw)) == e.origSize && crc16.Sum16(ppmRaw) == e.bsaSum16 {
							raw = ppmRaw
							err = nil
							usedMethod = 9
						}
					} else {
						lzState = tmpLZ
					}
				} else {
					raw, err = lzState.decode(packed, int(e.origSize))
				}
				if err != nil {
					return fmt.Errorf("bsa: m7 decode %q: %w", e.name, err)
				}
			case 9:
				trail := readTail(r, size, e.dataOffset+e.packedSize)
				raw, err = decodePPM(packed, trail, int(e.origSize), e.textMode)
				if err != nil {
					return fmt.Errorf("bsa: ppm decode %q: %w", e.name, err)
				}
			default:
				return fmt.Errorf("bsa: unsupported compression method %d for %q", e.method, e.name)
			}
		}

		if int64(len(raw)) != e.origSize {
			return fmt.Errorf("bsa: size mismatch for %q (got %d, want %d)", e.name, len(raw), e.origSize)
		}

		var crcVal uint32
		if e.isBSN {
			crcVal = e.bsnCRC32
			if e.origSize > 0 {
				if got := crc32.ChecksumIEEE(raw); got != e.bsnCRC32 {
					return fmt.Errorf("bsa: BSN CRC-32 mismatch for %q (expected %08X, got %08X)", e.name, e.bsnCRC32, got)
				}
			}
		} else {
			crcVal = uint32(e.bsaSum16)
			if e.origSize > 0 {
				if got := crc16.Sum16(raw); got != e.bsaSum16 {
					return fmt.Errorf("bsa: BSA checksum mismatch for %q (expected %04X, got %04X)", e.name, e.bsaSum16, got)
				}
			}
		}

		eCopy := e
		eCopy.method = usedMethod
		entry := format.Entry{
			Name:           e.name,
			Size:           int64(len(raw)),
			CompressedSize: e.packedSize,
			ModTime:        e.modTime,
			Method:         methodName(eCopy),
			CRC:            crcVal,
			HasCRC:         true,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(raw)); err != nil {
			return err
		}
	}

	return nil
}
