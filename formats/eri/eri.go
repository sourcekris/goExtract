package eri

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	eriFixedHdrSize = 28

	eriAttrDir       byte = 0x10
	eriAttrEncrypted byte = 0x40
	eriAttrHasPath   byte = 0x80
)

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for Alexander Ratushnyak / RAO Inc.'s
// ERI 5.1 (.eri) archives, supporting Stored and general BWT+WFC+Wavelet-Range
// compressed members (including delta and 16/32-bit x86 E8/E9 post-filters).
type Format struct{}

func (f *Format) ID() string           { return "eri" }
func (f *Format) Name() string         { return "ERI Archive (RAO Inc.)" }
func (f *Format) Extensions() []string { return []string{"eri"} }
func (f *Format) Headerless() bool     { return false }

type eriEntry struct {
	name      string
	attr      byte
	dosTime   uint16
	dosDate   uint16
	modTime   time.Time
	origSize  uint32
	compSize  uint32
	dataOff   int64
	checksum  [4]byte
	encrypted bool
	isDir     bool
	method    string
}

func isValidDOSNameByte(b byte) bool {
	if b < 0x20 || b == 0x7F {
		return false
	}
	switch b {
	case '/', '\\', ':', '*', '?', '"', '<', '>', '|':
		return false
	}
	return true
}

func parseSpacePaddedField(raw []byte, allowEmpty bool) (string, bool) {
	// Reject non-space characters appearing after trailing space padding begins.
	seenSpace := false
	end := len(raw)
	for i, b := range raw {
		if b == ' ' {
			if !seenSpace {
				end = i
				seenSpace = true
			}
			continue
		}
		if seenSpace {
			return "", false
		}
		if !isValidDOSNameByte(b) {
			return "", false
		}
	}
	s := string(raw[:end])
	if !allowEmpty && s == "" {
		return "", false
	}
	return s, true
}

func isValidDOSTimeDate(dosTime, dosDate uint16) bool {
	sec := (dosTime & 0x1F) * 2
	min := (dosTime >> 5) & 0x3F
	hour := (dosTime >> 11) & 0x1F
	day := dosDate & 0x1F
	month := (dosDate >> 5) & 0x0F
	if sec > 58 || min > 59 || hour > 23 {
		return false
	}
	if day < 1 || day > 31 || month < 1 || month > 12 {
		return false
	}
	return true
}

func parseArchive(r io.ReaderAt, size int64) ([]eriEntry, bool, error) {
	if size < eriFixedHdrSize {
		return nil, false, fmt.Errorf("eri: archive too small (%d bytes)", size)
	}

	var entries []eriEntry
	var currentDir string
	verifiedStrong := false

	pos := int64(0)
	var peek [96]byte

	for pos < size {
		// Scan optional drive prefix ("X:") and '\'-terminated path segments.
		dirStart := pos
		segCount := 0

		// Check optional 2-byte drive letter prefix ("A:".."Z:").
		if pos+2 <= size {
			var drv [2]byte
			if _, err := r.ReadAt(drv[:], pos); err != nil {
				return nil, false, err
			}
			if drv[0] >= 'A' && drv[0] <= 'Z' && drv[1] == ':' {
				pos += 2
				currentDir = ""
			}
		}

		pathStart := pos
		for {
			avail := int64(13)
			if pos+avail > size {
				avail = size - pos
			}
			if avail <= 0 {
				break
			}
			if _, err := r.ReadAt(peek[:avail], pos); err != nil {
				return nil, false, err
			}
			idx := bytes.IndexByte(peek[:avail], '\\')
			if idx < 0 {
				break
			}
			// Matches ERI 0x26C5B..0x26C69: a 13th-byte '\' is only valid if byte 8 is '.'.
			if idx == 12 && peek[8] != '.' {
				break
			}
			// Validate segment characters (may be empty only for a leading '\').
			for j := 0; j < idx; j++ {
				if !isValidDOSNameByte(peek[j]) || peek[j] == ' ' {
					return nil, false, fmt.Errorf("eri: invalid character 0x%02X in directory path at offset %d", peek[j], pos+int64(j))
				}
			}
			pos += int64(idx + 1)
			segCount++
			if segCount > 32 || pos-dirStart > 260 {
				return nil, false, fmt.Errorf("eri: directory path too long at offset %d", dirStart)
			}
		}

		if pos > pathStart {
			dirRaw := make([]byte, pos-pathStart)
			if _, err := r.ReadAt(dirRaw, pathStart); err != nil {
				return nil, false, err
			}
			currentDir = strings.ReplaceAll(string(dirRaw), "\\", "/")
			currentDir = strings.TrimLeft(currentDir, "/")
		}

		hdrOff := pos
		if hdrOff+eriFixedHdrSize > size {
			return nil, false, fmt.Errorf("eri: truncated member header at offset %d", hdrOff)
		}
		var hdr [eriFixedHdrSize]byte
		if _, err := r.ReadAt(hdr[:], hdrOff); err != nil {
			return nil, false, err
		}

		stem, ok := parseSpacePaddedField(hdr[0:8], false)
		if !ok {
			return nil, false, fmt.Errorf("eri: invalid filename stem at offset %d", hdrOff)
		}
		ext, ok := parseSpacePaddedField(hdr[8:11], true)
		if !ok {
			return nil, false, fmt.Errorf("eri: invalid filename extension at offset %d", hdrOff)
		}
		attr := hdr[11]
		dosTime := binary.LittleEndian.Uint16(hdr[12:14])
		dosDate := binary.LittleEndian.Uint16(hdr[14:16])
		if !isValidDOSTimeDate(dosTime, dosDate) {
			return nil, false, fmt.Errorf("eri: invalid DOS timestamp at offset %d", hdrOff)
		}

		origSize := binary.LittleEndian.Uint32(hdr[16:20])
		memberSize := binary.LittleEndian.Uint32(hdr[20:24])
		if memberSize < eriFixedHdrSize {
			return nil, false, fmt.Errorf("eri: invalid member size %d at offset %d", memberSize, hdrOff)
		}
		nextPos := hdrOff + int64(memberSize)
		if nextPos > size {
			return nil, false, fmt.Errorf("eri: member payload exceeds archive bounds at offset %d", hdrOff)
		}
		compSize := memberSize - eriFixedHdrSize

		var cksum [4]byte
		copy(cksum[:], hdr[24:28])

		fname := stem
		if ext != "" {
			fname += "." + ext
		}
		if (attr & eriAttrHasPath) != 0 {
			if currentDir == "" {
				return nil, false, fmt.Errorf("eri: path flag set with empty current directory at offset %d", hdrOff)
			}
			fname = currentDir + fname
		}

		encrypted := (attr & eriAttrEncrypted) != 0
		isDir := (attr&eriAttrDir) != 0 && origSize == 0 && compSize == 0

		method := "Store"
		dataOff := hdrOff + eriFixedHdrSize
		if encrypted {
			method = "Encrypted"
		} else if compSize != origSize {
			if compSize < 4 {
				return nil, false, fmt.Errorf("eri: compressed member too small (%d bytes) at offset %d", compSize, hdrOff)
			}
			var chdr [4]byte
			if _, err := r.ReadAt(chdr[:], dataOff); err != nil {
				return nil, false, err
			}
			bh := chdr[1]
			if bh >= 0xF8 {
				method = "ERI-BWT"
				if !verifiedStrong {
					if verifyStage1Header(r, dataOff, int64(compSize), bh) {
						verifiedStrong = true
					} else {
						return nil, false, fmt.Errorf("eri: invalid stage1 wavelet header at offset %d", dataOff)
					}
				}
			} else {
				method = fmt.Sprintf("ERI-IMG-0x%02X", bh)
			}
		} else if !verifiedStrong {
			// Stream-verify the custom 4-byte ERI checksum on the first stored
			// member to eliminate false positives on arbitrary files.
			if verifyStoredChecksum(r, dataOff, int64(origSize), cksum) {
				verifiedStrong = true
			}
		}

		entries = append(entries, eriEntry{
			name:      fname,
			attr:      attr,
			dosTime:   dosTime,
			dosDate:   dosDate,
			modTime:   archtime.FromDOSParts(dosDate, dosTime),
			origSize:  origSize,
			compSize:  compSize,
			dataOff:   dataOff,
			checksum:  cksum,
			encrypted: encrypted,
			isDir:     isDir,
			method:    method,
		})
		pos = nextPos
	}

	if len(entries) == 0 {
		return nil, false, fmt.Errorf("eri: empty archive")
	}
	return entries, verifiedStrong, nil
}

func verifyStoredChecksum(r io.ReaderAt, dataOff, length int64, want [4]byte) bool {
	sum := [4]byte{0x9F, 0xAD, 0xAA, 0xA0}
	idx := 0
	var buf [32768]byte
	rem := length
	off := dataOff
	for rem > 0 {
		chunk := int64(len(buf))
		if chunk > rem {
			chunk = rem
		}
		if _, err := r.ReadAt(buf[:chunk], off); err != nil {
			return false
		}
		for _, b := range buf[:chunk] {
			sum[idx] += b
			idx = (idx + 1) & 3
			sum[idx] ^= b + 1
		}
		off += chunk
		rem -= chunk
	}
	return sum == want
}

func verifyStage1Header(r io.ReaderAt, dataOff, compSize int64, bh byte) bool {
	p := int64(4)
	if (bh & 0x02) == 0 {
		p++
	}
	if (bh & 0x04) == 0 {
		if p+2 > compSize {
			return false
		}
		var eb [2]byte
		if _, err := r.ReadAt(eb[:], dataOff+p); err != nil {
			return false
		}
		excCnt := int64(binary.LittleEndian.Uint16(eb[:]))
		p += 2 + excCnt*3
	}
	if p+36 > compSize {
		return false
	}
	var s1 [36]byte
	if _, err := r.ReadAt(s1[:], dataOff+p); err != nil {
		return false
	}
	blockLen := binary.LittleEndian.Uint32(s1[0:4])
	if blockLen == 0 {
		return false
	}
	for k := 1; k <= 8; k++ {
		if binary.LittleEndian.Uint32(s1[k*4:k*4+4]) > blockLen {
			return false
		}
	}
	return true
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	entries, verifiedStrong, err := parseArchive(r, size)
	if err != nil || len(entries) == 0 {
		return format.ProbeResult{Confidence: format.ConfidenceNone}
	}
	if verifiedStrong {
		return format.ProbeResult{
			Confidence: format.ConfidenceExact,
			Variant:    "ERI 5.1",
		}
	}
	// If all members are encrypted or >1MiB stored, require strict ASCII + encrypted flag.
	for _, e := range entries {
		if e.encrypted {
			return format.ProbeResult{
				Confidence: format.ConfidenceExact,
				Variant:    "ERI 5.1 (encrypted)",
			}
		}
	}
	return format.ProbeResult{Confidence: format.ConfidenceNone}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	items, _, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, 0, len(items))
	for _, it := range items {
		out = append(out, format.Entry{
			Name:           it.name,
			Size:           int64(it.origSize),
			CompressedSize: int64(it.compSize),
			ModTime:        it.modTime,
			Method:         it.method,
			CRC:            binary.LittleEndian.Uint32(it.checksum[:]),
			HasCRC:         true,
			IsDir:          it.isDir,
		})
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	items, _, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, it := range items {
		entry := format.Entry{
			Name:           it.name,
			Size:           int64(it.origSize),
			CompressedSize: int64(it.compSize),
			ModTime:        it.modTime,
			Method:         it.method,
			CRC:            binary.LittleEndian.Uint32(it.checksum[:]),
			HasCRC:         true,
			IsDir:          it.isDir,
		}
		if it.isDir {
			if err := sink.WriteEntry(entry, nil); err != nil {
				return err
			}
			continue
		}
		if it.encrypted {
			return fmt.Errorf("eri: entry %q is password-encrypted (not supported)", it.name)
		}
		cdata := make([]byte, it.compSize)
		if it.compSize > 0 {
			if _, err := r.ReadAt(cdata, it.dataOff); err != nil {
				return fmt.Errorf("eri: read %q: %w", it.name, err)
			}
		}
		plain, err := decodePayload(cdata, it.origSize)
		if err != nil {
			return fmt.Errorf("eri: decode %q: %w", it.name, err)
		}
		if uint32(len(plain)) != it.origSize {
			return fmt.Errorf("eri: size mismatch for %q: got %d, want %d", it.name, len(plain), it.origSize)
		}
		if got := eriChecksum(plain); got != it.checksum {
			return fmt.Errorf("eri: checksum mismatch for %q: got %X, want %X", it.name, got, it.checksum)
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(plain)); err != nil {
			return err
		}
	}
	return nil
}
