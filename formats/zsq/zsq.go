// Package zsq implements extraction for ZSQ (ZSQUSQ, 1985) single-file
// 12-bit mid-square hashed LZW archives ("WACK" signature).
package zsq

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	tabSize = 4096
	noPred  = 0xFFFF
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for ZSQ ("WACK") compressed files.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "zsq" }
func (f *Format) Name() string         { return "ZSQ (ZSQUSQ)" }
func (f *Format) Extensions() []string { return []string{"tzt"} }
func (f *Format) Headerless() bool     { return false }

type zsqHeader struct {
	checksum uint16
	hdrEnd   int64
	modTime  time.Time
	name     string
}

func parseHeader(r io.ReaderAt, size int64) (*zsqHeader, error) {
	if size < 14 {
		return nil, fmt.Errorf("zsq: file too short")
	}
	var lead [8]byte
	if _, err := r.ReadAt(lead[:], 0); err != nil {
		return nil, err
	}
	if string(lead[0:4]) != "WACK" {
		return nil, fmt.Errorf("zsq: invalid signature")
	}
	checksum := binary.LittleEndian.Uint16(lead[4:6])
	hdrLen := int64(binary.LittleEndian.Uint16(lead[6:8]))
	hdrEnd := 8 + hdrLen
	if hdrLen < 5 || hdrLen > 260 || hdrEnd > size {
		return nil, fmt.Errorf("zsq: invalid header length %d", hdrLen)
	}

	hbuf := make([]byte, hdrLen)
	if _, err := r.ReadAt(hbuf, 8); err != nil {
		return nil, err
	}
	// ZSQ stores DOS date (u16le) followed by DOS time (u16le).
	dosDate := binary.LittleEndian.Uint16(hbuf[0:2])
	dosTime := binary.LittleEndian.Uint16(hbuf[2:4])
	modTime := archtime.FromDOS((uint32(dosDate) << 16) | uint32(dosTime))

	nameRaw := hbuf[4:]
	if idx := bytes.IndexByte(nameRaw, 0); idx >= 0 {
		nameRaw = nameRaw[:idx]
	}
	name := strings.TrimSpace(string(nameRaw))
	if name == "" {
		return nil, fmt.Errorf("zsq: empty filename")
	}
	for _, b := range []byte(name) {
		if b < 0x20 || b == 0x7F {
			return nil, fmt.Errorf("zsq: invalid filename byte 0x%02x", b)
		}
	}

	return &zsqHeader{
		checksum: checksum,
		hdrEnd:   hdrEnd,
		modTime:  modTime,
		name:     name,
	}, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if _, err := parseHeader(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    "ZSQ",
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	h, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	return []format.Entry{{
		Name:           h.name,
		Size:           -1,
		CompressedSize: size - h.hdrEnd,
		ModTime:        h.modTime,
		Method:         "ARC5-LZW",
		CRC:            uint32(h.checksum),
		HasCRC:         true,
	}}, nil
}

type hashEntry struct {
	used   bool
	next   uint16
	parent uint16
	value  byte
}

func midSquareHash(pred uint16, foll byte) uint16 {
	local := uint64(uint16(pred+uint16(foll)) | 0x0800)
	return uint16(((local * local) >> 6) & 0x0FFF)
}

func decodeARC5LZW(src []byte) ([]byte, error) {
	var tab [tabSize]hashEntry
	var stack [tabSize]byte
	codeCount := 0

	insert := func(pred uint16, foll byte) (uint16, error) {
		idx := midSquareHash(pred, foll)
		if !tab[idx].used {
			tab[idx] = hashEntry{used: true, parent: pred, value: foll}
			codeCount++
			return idx, nil
		}
		for steps := 0; tab[idx].next != 0; steps++ {
			if steps >= tabSize {
				return 0, errors.New("zsq: hash collision chain cycle")
			}
			idx = tab[idx].next
		}
		probe := (idx + 101) & 0x0FFF
		for steps := 0; tab[probe].used; steps++ {
			if steps >= tabSize {
				return 0, errors.New("zsq: dictionary full")
			}
			probe = (probe + 1) & 0x0FFF
		}
		tab[idx].next = probe
		tab[probe] = hashEntry{used: true, parent: pred, value: foll}
		codeCount++
		return probe, nil
	}

	for i := 0; i < 256; i++ {
		if _, err := insert(noPred, byte(i)); err != nil {
			return nil, err
		}
	}

	pos := 0
	hasNib := false
	var nib byte
	readCode := func() (uint16, bool) {
		if !hasNib {
			if pos+2 > len(src) {
				return 0, false
			}
			b0, b1 := src[pos], src[pos+1]
			pos += 2
			nib = b1 & 0x0F
			hasNib = true
			return (uint16(b0) << 4) | (uint16(b1) >> 4), true
		}
		if pos >= len(src) {
			return 0, false
		}
		b2 := src[pos]
		pos++
		hasNib = false
		return (uint16(nib) << 8) | uint16(b2), true
	}

	first, ok := readCode()
	if !ok {
		return nil, nil
	}
	if int(first) >= tabSize || !tab[first].used || tab[first].parent != noPred {
		return nil, fmt.Errorf("zsq: invalid initial code 0x%03x", first)
	}

	var out bytes.Buffer
	oldCode := first
	finChar := tab[first].value
	out.WriteByte(finChar)

	for {
		inCode, ok := readCode()
		if !ok {
			break
		}
		code := inCode
		unknown := false
		var lastChar byte
		if !tab[code].used {
			lastChar = finChar
			code = oldCode
			unknown = true
		}

		sp := 0
		for tab[code].parent != noPred {
			if sp >= tabSize {
				return nil, errors.New("zsq: corrupt LZW chain")
			}
			stack[sp] = tab[code].value
			sp++
			code = tab[code].parent
			if int(code) >= tabSize || !tab[code].used {
				return nil, fmt.Errorf("zsq: corrupt predecessor 0x%03x", code)
			}
		}

		finChar = tab[code].value
		out.WriteByte(finChar)
		for sp > 0 {
			sp--
			out.WriteByte(stack[sp])
		}
		if unknown {
			finChar = lastChar
			out.WriteByte(finChar)
		}
		if _, err := archiveutil.CheckOutputSize(int64(out.Len()), 0); err != nil {
			return nil, fmt.Errorf("zsq: %w", err)
		}

		if codeCount < tabSize {
			if _, err := insert(oldCode, finChar); err != nil {
				return nil, err
			}
		}
		oldCode = inCode
	}

	return out.Bytes(), nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	h, err := parseHeader(r, size)
	if err != nil {
		return err
	}
	raw, err := archiveutil.ReadSlice(r, size, h.hdrEnd, size-h.hdrEnd)
	if err != nil {
		return err
	}
	out, err := decodeARC5LZW(raw)
	if err != nil {
		return err
	}
	if got := crc16.Sum16(out); got != h.checksum {
		return fmt.Errorf("zsq: checksum mismatch (got 0x%04x, want 0x%04x)", got, h.checksum)
	}
	return sink.WriteEntry(format.Entry{
		Name:           h.name,
		Size:           int64(len(out)),
		CompressedSize: int64(len(raw)),
		ModTime:        h.modTime,
		Method:         "ARC5-LZW",
		CRC:            uint32(h.checksum),
		HasCRC:         true,
	}, bytes.NewReader(out))
}
