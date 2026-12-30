// Package cork implements extraction for Omega Logic CORK ("CORK\x01\x00")
// installer archives (ARC method #8: 1-byte maxBits + Unix-compress LZW + RLE90
// + CRC-16/ARC verification).
package cork

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/codec/lzwstd"
	"github.com/sourcekris/goExtract/pkg/codec/rle90"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	magic     = "CORK\x01\x00"
	headerLen = 33
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Omega Logic CORK compressed files.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "cork" }
func (f *Format) Name() string         { return "Omega Logic CORK" }
func (f *Format) Extensions() []string { return []string{"crk", "cork"} }
func (f *Format) Headerless() bool     { return false }

type header struct {
	name    string
	crc16   uint16
	modTime time.Time
	origLen int64
	cmprLen int64
}

func guessTimestamp(v uint32) time.Time {
	// Unix timestamps seen in the wild: 1991-1993.
	couldUnix := v >= 631152000 && v < 852076800 // 1990-01-01 .. 1997-01-01
	// DOS timestamps seen in the wild: 1993-1995 (date in low 16 bits, time in high 16 bits).
	var dosTime time.Time
	couldDOS := false
	yr := 1980 + int((v&0xfe00)>>9)
	if yr >= 1990 && yr <= 1999 {
		if t := archtime.FromDOSParts(uint16(v&0xffff), uint16(v>>16)); !t.IsZero() {
			dosTime = t
			couldDOS = true
		}
	}
	if couldUnix && !couldDOS {
		return time.Unix(int64(v), 0).UTC()
	}
	if couldDOS && !couldUnix {
		return dosTime
	}
	return time.Time{}
}

func parseHeader(r io.ReaderAt, size int64) (*header, error) {
	if size < headerLen {
		return nil, fmt.Errorf("cork: file too short")
	}
	var raw [headerLen]byte
	if _, err := r.ReadAt(raw[:], 0); err != nil {
		return nil, err
	}
	if string(raw[0:6]) != magic {
		return nil, fmt.Errorf("cork: invalid magic")
	}
	rawName := raw[6:18]
	if nul := bytes.IndexByte(rawName, 0); nul >= 0 {
		rawName = rawName[:nul]
	}
	name, err := archiveutil.CleanName(rawName)
	if err != nil || name == "" {
		return nil, fmt.Errorf("cork: invalid filename")
	}
	crcVal := binary.LittleEndian.Uint16(raw[19:21])
	tsRaw := binary.LittleEndian.Uint32(raw[21:25])
	origLen := int64(binary.LittleEndian.Uint32(raw[25:29]))
	cmprLen := int64(binary.LittleEndian.Uint32(raw[29:33]))
	if cmprLen < 0 || headerLen+cmprLen > size {
		return nil, fmt.Errorf("cork: payload exceeds file bounds")
	}
	return &header{
		name:    name,
		crc16:   crcVal,
		modTime: guessTimestamp(tsRaw),
		origLen: origLen,
		cmprLen: cmprLen,
	}, nil
}

func decompressPayload(comp []byte, origLen int64) ([]byte, error) {
	if origLen == 0 {
		return nil, nil
	}
	if len(comp) < 1 {
		return nil, fmt.Errorf("cork: truncated compressed payload")
	}
	maxBits := int(comp[0] & 0x1f)
	if maxBits < 9 || maxBits > 16 {
		return nil, fmt.Errorf("cork: invalid LZW maxBits %d", maxBits)
	}
	var lzwOut bytes.Buffer
	cfg := lzwstd.UnixCompressConfig(maxBits, -1)
	if err := lzwstd.Decode(bytes.NewReader(comp[1:]), &lzwOut, cfg); err != nil {
		return nil, fmt.Errorf("cork: lzw decode: %w", err)
	}
	out, err := io.ReadAll(io.LimitReader(rle90.NewReader(bytes.NewReader(lzwOut.Bytes())), origLen+1))
	if err != nil {
		return nil, fmt.Errorf("cork: rle90 decode: %w", err)
	}
	return out, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	h, err := parseHeader(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	if h.cmprLen > 0 {
		var b [1]byte
		if _, err := r.ReadAt(b[:], headerLen); err != nil {
			return format.ProbeResult{}
		}
		mb := b[0] & 0x1f
		if mb < 9 || mb > 16 {
			return format.ProbeResult{}
		}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	h, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	return []format.Entry{{
		Name:           h.name,
		Size:           h.origLen,
		CompressedSize: h.cmprLen,
		ModTime:        h.modTime,
		Method:         "ARC-Crunched",
		CRC:            uint32(h.crc16),
		HasCRC:         true,
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	h, err := parseHeader(r, size)
	if err != nil {
		return err
	}
	if _, err := archiveutil.CheckOutputSize(h.origLen, 0); err != nil {
		return fmt.Errorf("cork: %s: %w", h.name, err)
	}
	comp, err := archiveutil.ReadSlice(r, size, headerLen, h.cmprLen)
	if err != nil {
		return fmt.Errorf("cork: %s: %w", h.name, err)
	}
	raw, err := decompressPayload(comp, h.origLen)
	if err != nil {
		return fmt.Errorf("cork: %s: %w", h.name, err)
	}
	if int64(len(raw)) != h.origLen {
		return fmt.Errorf("cork: %s: size mismatch (got %d, want %d)", h.name, len(raw), h.origLen)
	}
	if gotCRC := crc16.ChecksumARC(raw); gotCRC != h.crc16 {
		return fmt.Errorf("cork: %s: CRC-16 mismatch (got 0x%04x, want 0x%04x)", h.name, gotCRC, h.crc16)
	}
	return sink.WriteEntry(format.Entry{
		Name:           h.name,
		Size:           h.origLen,
		CompressedSize: h.cmprLen,
		ModTime:        h.modTime,
		Method:         "ARC-Crunched",
		CRC:            uint32(h.crc16),
		HasCRC:         true,
	}, bytes.NewReader(raw))
}
