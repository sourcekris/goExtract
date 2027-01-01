// Package pakleo implements native extraction for Leonardus Leonardi / ThunderSoft's
// PAKLEO (.pll / "LEOLZW") DOS archiver (v1.05/v1.06), supporting Store (-ll0-)
// and MSB-first explicit-width LZW (-ll1-) with CRC-32/PL verification and
// PLL2EXE self-extracting archives.
package pakleo

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	preamblePrefix = "LEOLZW"
	preambleLen    = 37 // "LEOLZW - (c) Leonardus Leonardi 1993\x1a"
	fixedHdrLen    = 26 // 2 + 5(method) + 4(csize) + 4(usize) + 4(dosdt) + 2(attr) + 4(crc32) + 1(nlen)

	methodStore = "-ll0-"
	methodLZW   = "-ll1-"

	lzwMinBits    = 9
	lzwMaxBits    = 14
	lzwMaxCodes   = 1 << lzwMaxBits // 16384
	lzwCodeStop   = 256
	lzwCodeInc    = 257
	lzwCodeClear  = 258
	lzwFirstDyn   = 259
	maxMembers    = 100000
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for PAKLEO (.pll) archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "pakleo" }
func (f *Format) Name() string         { return "PAKLEO Archive" }
func (f *Format) Extensions() []string { return []string{"pll"} }
func (f *Format) Headerless() bool     { return false }

type member struct {
	name     string
	method   string
	compSize int64
	origSize int64
	modTime  time.Time
	crc32    uint32
	dataOff  int64
}

// crc32PL computes PAKLEO's CRC-32 variant: IEEE 802.3 polynomial (0xEDB88320)
// with initial value 0 and no final bitwise inversion.
func crc32PL(data []byte) uint32 {
	// crc32.Update inverts its input and output around the raw IEEE shift register,
	// so passing ^0 sets the initial register to 0 and inverting the result cancels
	// the final XOR.
	return ^crc32.Update(^uint32(0), crc32.IEEETable, data)
}

func dosDateTime(dosDate, dosTime uint16) time.Time {
	if dosDate == 0 && dosTime == 0 {
		return time.Time{}
	}
	year := int((dosDate>>9)&0x7F) + 1980
	month := time.Month((dosDate >> 5) & 0x0F)
	day := int(dosDate & 0x1F)
	hour := int((dosTime >> 11) & 0x1F)
	minute := int((dosTime >> 5) & 0x3F)
	second := int(dosTime&0x1F) * 2
	if month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 59 {
		return time.Time{}
	}
	return time.Date(year, month, day, hour, minute, second, 0, time.UTC)
}

func isValidMethod(m []byte) bool {
	return len(m) == 5 && (string(m) == methodStore || string(m) == methodLZW)
}

func parseArchive(r io.ReaderAt, size int64) ([]member, error) {
	if size < preambleLen+fixedHdrLen+1 {
		return nil, fmt.Errorf("pakleo: file too short (%d bytes)", size)
	}
	var pre [preambleLen]byte
	if _, err := r.ReadAt(pre[:], 0); err != nil {
		return nil, err
	}
	if string(pre[:len(preamblePrefix)]) != preamblePrefix {
		return nil, fmt.Errorf("pakleo: missing LEOLZW preamble")
	}

	pos := int64(preambleLen)
	var members []member
	var hdr [fixedHdrLen]byte

	for pos < size && len(members) < maxMembers {
		// Check for optional trailing 0x00 end-of-archive marker.
		var lead [1]byte
		if _, err := r.ReadAt(lead[:], pos); err != nil {
			return nil, err
		}
		if lead[0] == 0 && len(members) > 0 {
			break
		}

		if pos+fixedHdrLen > size {
			return nil, fmt.Errorf("pakleo: truncated member header at %d", pos)
		}
		if _, err := r.ReadAt(hdr[:], pos); err != nil {
			return nil, err
		}

		if !isValidMethod(hdr[2:7]) {
			if len(members) > 0 && size-pos <= 4 {
				break
			}
			return nil, fmt.Errorf("pakleo: unsupported method %q at %d", string(hdr[2:7]), pos)
		}
		method := string(hdr[2:7])
		compSize := int64(binary.LittleEndian.Uint32(hdr[7:11]))
		origSize := int64(binary.LittleEndian.Uint32(hdr[11:15]))
		dosTime := binary.LittleEndian.Uint16(hdr[15:17])
		dosDate := binary.LittleEndian.Uint16(hdr[17:19])
		crcVal := binary.LittleEndian.Uint32(hdr[21:25])
		nameLen := int(hdr[25])
		if nameLen == 0 {
			return nil, fmt.Errorf("pakleo: empty filename at %d", pos)
		}
		if _, err := archiveutil.CheckOutputSize(origSize, 0); err != nil {
			return nil, fmt.Errorf("pakleo: invalid origSize at %d: %w", pos, err)
		}

		nameOff := pos + fixedHdrLen
		if nameOff+int64(nameLen) > size {
			return nil, fmt.Errorf("pakleo: truncated filename at %d", pos)
		}
		rawName, err := archiveutil.ReadSlice(r, size, nameOff, int64(nameLen))
		if err != nil {
			return nil, err
		}
		cleanName, err := archiveutil.CleanName(rawName)
		if err != nil {
			return nil, fmt.Errorf("pakleo: invalid filename at %d: %w", pos, err)
		}

		dataOff := nameOff + int64(nameLen)
		if compSize < 0 || dataOff+compSize > size {
			return nil, fmt.Errorf("pakleo: member %q payload exceeds archive bounds", cleanName)
		}
		if method == methodStore && compSize != origSize {
			return nil, fmt.Errorf("pakleo: stored member %q size mismatch (%d != %d)", cleanName, compSize, origSize)
		}

		members = append(members, member{
			name:     cleanName,
			method:   method,
			compSize: compSize,
			origSize: origSize,
			modTime:  dosDateTime(dosDate, dosTime),
			crc32:    crcVal,
			dataOff:  dataOff,
		})
		pos = dataOff + compSize
	}

	if len(members) == 0 {
		return nil, fmt.Errorf("pakleo: archive contains no members")
	}
	return members, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	members, err := parseArchive(r, size)
	if err != nil || len(members) == 0 {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    "LEOLZW",
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	members, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	entries := make([]format.Entry, 0, len(members))
	for _, m := range members {
		entries = append(entries, format.Entry{
			Name:           m.name,
			Size:           m.origSize,
			CompressedSize: m.compSize,
			ModTime:        m.modTime,
			Method:         m.method,
			CRC:            m.crc32,
			HasCRC:         true,
		})
	}
	return entries, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	members, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, m := range members {
		if m.origSize > 0 {
			if _, err := archiveutil.CheckOutputSize(m.origSize, 0); err != nil {
				return fmt.Errorf("pakleo: %s: %w", m.name, err)
			}
		}

		raw, err := archiveutil.ReadSlice(r, size, m.dataOff, m.compSize)
		if err != nil {
			return fmt.Errorf("pakleo: %s: %w", m.name, err)
		}

		var out []byte
		switch m.method {
		case methodStore:
			out = raw
		case methodLZW:
			out, err = decompressPAKLEOLZW(raw, int(m.origSize))
			if err != nil {
				return fmt.Errorf("pakleo: %s: %w", m.name, err)
			}
		default:
			return fmt.Errorf("pakleo: %s: unsupported method %q", m.name, m.method)
		}

		if int64(len(out)) != m.origSize {
			return fmt.Errorf("pakleo: %s: decoded size %d != expected %d", m.name, len(out), m.origSize)
		}
		if gotCRC := crc32PL(out); gotCRC != m.crc32 {
			return fmt.Errorf("pakleo: %s: CRC-32 mismatch (got 0x%08x, want 0x%08x)", m.name, gotCRC, m.crc32)
		}

		entry := format.Entry{
			Name:           m.name,
			Size:           int64(len(out)),
			CompressedSize: m.compSize,
			ModTime:        m.modTime,
			Method:         m.method,
			CRC:            m.crc32,
			HasCRC:         true,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(out)); err != nil {
			return err
		}
	}
	return nil
}

// decompressPAKLEOLZW decodes PAKLEO's -ll1- MSB-first variable-width LZW stream
// (9..14 bits, explicit width increase via 257, dictionary clear via 258, stop via 256).
func decompressPAKLEOLZW(src []byte, origSize int) ([]byte, error) {
	if origSize == 0 {
		return nil, nil
	}
	out, err := archiveutil.AllocOutput(int64(origSize))
	if err != nil {
		return nil, err
	}

	var prefix [lzwMaxCodes]uint16
	var suffix [lzwMaxCodes]byte
	var stack [lzwMaxCodes]byte
	for i := 0; i < 256; i++ {
		suffix[i] = byte(i)
	}

	codeBits := lzwMinBits
	nextCode := lzwFirstDyn
	haveOld := false
	var oldCode uint16
	var firstChar byte

	var bitBuf uint32
	nBits := 0
	srcPos := 0
	outPos := 0

	readCode := func() (uint16, bool) {
		for nBits < codeBits {
			if srcPos >= len(src) {
				return 0, false
			}
			bitBuf = (bitBuf << 8) | uint32(src[srcPos])
			srcPos++
			nBits += 8
		}
		nBits -= codeBits
		code := uint16((bitBuf >> uint(nBits)) & ((uint32(1) << uint(codeBits)) - 1))
		return code, true
	}

	for outPos < origSize {
		code, ok := readCode()
		if !ok {
			return nil, fmt.Errorf("unexpected EOF in -ll1- LZW stream at %d/%d", outPos, origSize)
		}

		switch code {
		case lzwCodeStop:
			if outPos != origSize {
				return nil, fmt.Errorf("premature stop code at %d/%d", outPos, origSize)
			}
			return out, nil
		case lzwCodeInc:
			if codeBits >= lzwMaxBits {
				return nil, fmt.Errorf("LZW code size overflow (>%d bits)", lzwMaxBits)
			}
			codeBits++
			continue
		case lzwCodeClear:
			codeBits = lzwMinBits
			nextCode = lzwFirstDyn
			haveOld = false
			continue
		}

		if int(code) >= lzwMaxCodes {
			return nil, fmt.Errorf("LZW code %d out of range", code)
		}

		if !haveOld {
			if code >= 256 {
				return nil, fmt.Errorf("first LZW code %d is not a literal", code)
			}
			out[outPos] = byte(code)
			outPos++
			oldCode = code
			firstChar = byte(code)
			haveOld = true
			continue
		}

		sp := 0
		cur := code
		if int(cur) == nextCode {
			stack[sp] = firstChar
			sp++
			cur = oldCode
		} else if int(cur) > nextCode {
			return nil, fmt.Errorf("invalid LZW code %d (nextCode=%d)", code, nextCode)
		}

		for cur >= 256 {
			if sp >= lzwMaxCodes-1 {
				return nil, fmt.Errorf("LZW dictionary cycle at code %d", code)
			}
			stack[sp] = suffix[cur]
			sp++
			cur = prefix[cur]
		}
		firstChar = byte(cur)
		stack[sp] = firstChar
		sp++

		if outPos+sp > origSize {
			return nil, fmt.Errorf("LZW output exceeds declared size (%d > %d)", outPos+sp, origSize)
		}
		for sp > 0 {
			sp--
			out[outPos] = stack[sp]
			outPos++
		}

		if nextCode < lzwMaxCodes {
			prefix[nextCode] = oldCode
			suffix[nextCode] = firstChar
			nextCode++
		}
		oldCode = code
	}
	return out, nil
}
