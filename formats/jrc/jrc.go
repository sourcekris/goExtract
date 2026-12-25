package jrc

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/codec/bitreader"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	jrcHeaderSize = 14 // "JRchive10" (9B) + uint32 archiveSize + 1B mode ('R' or 'C')

	jrcModeRegular      byte = 'R'
	jrcModeConcatenated byte = 'C'

	jrcMethodStored        byte = 'N'
	jrcMethodLZW           byte = 'L'
	jrcMethodDisplayStored byte = 'd'
	jrcMethodDisplayLZW    byte = 'D'

	jrcCodeClear = 0x100
	jrcCodeEOF   = 0x102
	jrcCodeFirst = 0x103
	jrcCodeMax   = 0xFFE
	jrcMaxStack  = 4096
)

var jrcMagicPrefix = []byte("JRchive1")

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for JAYAR Systems' JRchive v1.10 (.jrc)
// archives, supporting Regular ('R') and Concatenated/solid ('C') archives
// with Stored ('N'/'d') and 9..12-bit MSB-first LZW ('L'/'D') compression.
type Format struct{}

func (f *Format) ID() string           { return "jrc" }
func (f *Format) Name() string         { return "JRchive Archive (JRC)" }
func (f *Format) Extensions() []string { return []string{"jrc"} }
func (f *Format) Headerless() bool     { return false }

type jrcMember struct {
	name    string
	modTime time.Time
	method  byte
	dataOff int64
	dataLen int64
}

func isValidMethod(m byte) bool {
	switch m {
	case jrcMethodStored, jrcMethodLZW, jrcMethodDisplayStored, jrcMethodDisplayLZW:
		return true
	}
	return false
}

func methodName(m byte) string {
	switch m {
	case jrcMethodStored:
		return "Store"
	case jrcMethodLZW:
		return "LZW"
	case jrcMethodDisplayStored:
		return "Display/Store"
	case jrcMethodDisplayLZW:
		return "Display/LZW"
	default:
		return fmt.Sprintf("Unknown(0x%02X)", m)
	}
}

func parseHeader(r io.ReaderAt, size int64) (mode byte, arcSize int64, ver byte, err error) {
	if size < jrcHeaderSize {
		return 0, 0, 0, fmt.Errorf("jrc: archive too small (%d bytes)", size)
	}
	var hdr [jrcHeaderSize]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return 0, 0, 0, err
	}
	if !bytes.Equal(hdr[:8], jrcMagicPrefix) || hdr[8] < '0' || hdr[8] > '9' {
		return 0, 0, 0, fmt.Errorf("jrc: invalid magic")
	}
	arcSize = int64(binary.LittleEndian.Uint32(hdr[9:13]))
	mode = hdr[13]
	if mode != jrcModeRegular && mode != jrcModeConcatenated {
		return 0, 0, 0, fmt.Errorf("jrc: invalid archive mode 0x%02X", mode)
	}
	if arcSize < jrcHeaderSize || arcSize > size {
		return 0, 0, 0, fmt.Errorf("jrc: invalid archive size %d (file size %d)", arcSize, size)
	}
	return mode, arcSize, hdr[8], nil
}

func parseMembers(r io.ReaderAt, arcSize int64) ([]jrcMember, error) {
	pos := int64(jrcHeaderSize)
	var members []jrcMember
	var meta [8]byte
	var nameBuf [260]byte

	for pos < arcSize {
		if pos+8 > arcSize {
			return nil, fmt.Errorf("jrc: truncated member header at offset %d", pos)
		}
		if _, err := r.ReadAt(meta[:], pos); err != nil {
			return nil, err
		}
		ts := binary.LittleEndian.Uint32(meta[0:4])
		dataLen := int64(binary.LittleEndian.Uint32(meta[4:8]))
		pos += 8

		// Read '\n'-terminated filename.
		avail := int64(len(nameBuf))
		if pos+avail > arcSize {
			avail = arcSize - pos
		}
		if avail <= 0 {
			return nil, fmt.Errorf("jrc: truncated member filename at offset %d", pos)
		}
		if _, err := r.ReadAt(nameBuf[:avail], pos); err != nil {
			return nil, err
		}
		nl := bytes.IndexByte(nameBuf[:avail], '\n')
		if nl <= 0 {
			return nil, fmt.Errorf("jrc: invalid or unterminated filename at offset %d", pos)
		}
		name := strings.TrimRight(string(nameBuf[:nl]), "\r")
		pos += int64(nl + 1)

		if pos >= arcSize {
			return nil, fmt.Errorf("jrc: missing method byte for %q", name)
		}
		var mbyte [1]byte
		if _, err := r.ReadAt(mbyte[:], pos); err != nil {
			return nil, err
		}
		method := mbyte[0]
		if !isValidMethod(method) {
			return nil, fmt.Errorf("jrc: invalid method byte 0x%02X for %q", method, name)
		}
		pos++

		if dataLen < 0 || pos+dataLen > arcSize {
			return nil, fmt.Errorf("jrc: payload for %q exceeds archive bounds (%d+%d > %d)", name, pos, dataLen, arcSize)
		}

		var modTime time.Time
		if ts != 0 {
			modTime = time.Unix(int64(ts), 0).UTC()
		}

		members = append(members, jrcMember{
			name:    name,
			modTime: modTime,
			method:  method,
			dataOff: pos,
			dataLen: dataLen,
		})
		pos += dataLen
	}
	return members, nil
}

// decodeLZW decodes JRchive's 9..12-bit MSB-first LZW stream (JRCE.EXE @ 0x0B7F..0x0D6A).
func decodeLZW(src []byte) ([]byte, error) {
	if len(src) == 0 {
		return nil, nil
	}
	br := bitreader.NewMSB(bytes.NewReader(src))

	var prefix [jrcCodeMax + 2]uint16
	var suffix [jrcCodeMax + 2]byte
	var stack [jrcMaxStack + 1]byte

	codeBits := 9
	nextCode := uint16(jrcCodeFirst)

	readCode := func() (uint16, error) {
		v, err := br.ReadBits(codeBits)
		if err != nil {
			return 0, fmt.Errorf("jrc: premature end of LZW stream: %w", err)
		}
		return uint16(v), nil
	}

	first, err := readCode()
	if err != nil {
		return nil, err
	}
	if first == jrcCodeEOF {
		return nil, nil
	}
	if first > 0xFF {
		return nil, fmt.Errorf("jrc: invalid initial LZW code %d", first)
	}

	oldCode := first
	firstChar := byte(first)
	out := make([]byte, 0, len(src)*2)
	out = append(out, firstChar)

	for {
		code, err := readCode()
		if err != nil {
			return nil, err
		}
		if code == jrcCodeEOF {
			break
		}
		if code == jrcCodeClear {
			codeBits = 9
			nextCode = jrcCodeFirst
			c, err := readCode()
			if err != nil {
				return nil, err
			}
			if c == jrcCodeEOF {
				break
			}
			if c > 0xFF {
				return nil, fmt.Errorf("jrc: invalid post-clear LZW code %d", c)
			}
			oldCode = c
			firstChar = byte(c)
			out = append(out, firstChar)
			continue
		}

		sp := 0
		cur := code
		if cur >= nextCode {
			if cur > nextCode {
				return nil, fmt.Errorf("jrc: invalid LZW code %d (nextCode=%d)", cur, nextCode)
			}
			stack[sp] = firstChar
			sp++
			cur = oldCode
		}
		for cur > 0xFF {
			if sp >= jrcMaxStack {
				return nil, fmt.Errorf("jrc: LZW stack overflow")
			}
			stack[sp] = suffix[cur]
			sp++
			cur = prefix[cur]
		}
		stack[sp] = byte(cur)
		firstChar = byte(cur)
		for i := sp; i >= 0; i-- {
			out = append(out, stack[i])
		}

		if nextCode <= jrcCodeMax {
			prefix[nextCode] = oldCode
			suffix[nextCode] = firstChar
			nextCode++
			switch {
			case nextCode >= 0x800:
				codeBits = 12
			case nextCode >= 0x400:
				codeBits = 11
			case nextCode >= 0x200:
				codeBits = 10
			}
		}
		oldCode = code
	}

	return out, nil
}

func resolveArchive(r io.ReaderAt, size int64) (io.ReaderAt, []jrcMember, bool, error) {
	mode, arcSize, _, err := parseHeader(r, size)
	if err != nil {
		return nil, nil, false, err
	}
	members, err := parseMembers(r, arcSize)
	if err != nil {
		return nil, nil, false, err
	}
	if mode == jrcModeRegular {
		return r, members, false, nil
	}

	// Concatenated ('C') archive: decompress the single inner container stream
	// (typically "JRchive.cat") and parse the embedded Regular ('R') archive.
	if len(members) != 1 {
		return nil, nil, true, fmt.Errorf("jrc: concatenated archive expected 1 container member, got %d", len(members))
	}
	m := members[0]
	raw := make([]byte, m.dataLen)
	if m.dataLen > 0 {
		if _, err := r.ReadAt(raw, m.dataOff); err != nil {
			return nil, nil, true, err
		}
	}
	var inner []byte
	switch m.method {
	case jrcMethodStored, jrcMethodDisplayStored:
		inner = raw
	case jrcMethodLZW, jrcMethodDisplayLZW:
		inner, err = decodeLZW(raw)
		if err != nil {
			return nil, nil, true, fmt.Errorf("jrc: decode concatenated stream: %w", err)
		}
	}

	ir := bytes.NewReader(inner)
	innerMode, innerSize, _, err := parseHeader(ir, int64(len(inner)))
	if err != nil {
		return nil, nil, true, fmt.Errorf("jrc: parse inner concatenated archive: %w", err)
	}
	if innerMode != jrcModeRegular {
		return nil, nil, true, fmt.Errorf("jrc: unexpected nested mode 0x%02X inside concatenated archive", innerMode)
	}
	innerMembers, err := parseMembers(ir, innerSize)
	if err != nil {
		return nil, nil, true, fmt.Errorf("jrc: parse inner members: %w", err)
	}
	return ir, innerMembers, true, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	mode, arcSize, ver, err := parseHeader(r, size)
	if err != nil {
		return format.ProbeResult{Confidence: format.ConfidenceNone}
	}
	members, err := parseMembers(r, arcSize)
	if err != nil || len(members) == 0 {
		return format.ProbeResult{Confidence: format.ConfidenceNone}
	}
	variant := fmt.Sprintf("JRchive 1.%c", ver)
	if mode == jrcModeConcatenated {
		variant += " (concatenated)"
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    variant,
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	_, members, isConcat, err := resolveArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, 0, len(members))
	for _, m := range members {
		origSize := int64(-1)
		compSize := m.dataLen
		mtd := methodName(m.method)
		if m.method == jrcMethodStored || m.method == jrcMethodDisplayStored {
			origSize = m.dataLen
		}
		if isConcat {
			compSize = -1
			mtd = "Concat/" + mtd
		}
		out = append(out, format.Entry{
			Name:           m.name,
			Size:           origSize,
			CompressedSize: compSize,
			ModTime:        m.modTime,
			Method:         mtd,
		})
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	srcR, members, isConcat, err := resolveArchive(r, size)
	if err != nil {
		return err
	}
	for _, m := range members {
		raw := make([]byte, m.dataLen)
		if m.dataLen > 0 {
			if _, err := srcR.ReadAt(raw, m.dataOff); err != nil {
				return fmt.Errorf("jrc: read %q: %w", m.name, err)
			}
		}
		var plain []byte
		switch m.method {
		case jrcMethodStored, jrcMethodDisplayStored:
			plain = raw
		case jrcMethodLZW, jrcMethodDisplayLZW:
			plain, err = decodeLZW(raw)
			if err != nil {
				return fmt.Errorf("jrc: decode %q: %w", m.name, err)
			}
		default:
			return fmt.Errorf("jrc: unsupported method 0x%02X for %q", m.method, m.name)
		}

		compSize := m.dataLen
		mtd := methodName(m.method)
		if isConcat {
			compSize = -1
			mtd = "Concat/" + mtd
		}
		entry := format.Entry{
			Name:           m.name,
			Size:           int64(len(plain)),
			CompressedSize: compSize,
			ModTime:        m.modTime,
			Method:         mtd,
		}
		if err := sink.WriteEntry(entry, bytes.NewReader(plain)); err != nil {
			return err
		}
	}
	return nil
}
