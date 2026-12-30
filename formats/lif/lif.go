// Package lif implements extraction for Knowledge Dynamics Corp. LIF
// (old ASCII-hex header) installer archives using Store (method 1) and
// 13-bit LZD/LZW (method 2) with CRC-16/IBM-3740 verification.
package lif

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/codec/lzwstd"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	headerLen  = 54
	maxMembers = 50000
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Knowledge Dynamics LIF archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "lif" }
func (f *Format) Name() string         { return "Knowledge Dynamics LIF Archive" }
func (f *Format) Extensions() []string { return []string{"lif"} }
func (f *Format) Headerless() bool     { return false }

type member struct {
	name    string
	method  byte
	cmprPos int64
	cmprLen int64
	origLen int64
	crcCmpr uint16
	crcOrig uint16
	modTime time.Time
}

func parseArchive(r io.ReaderAt, size int64, verifyFirstCRC bool) ([]member, error) {
	if size < headerLen {
		return nil, fmt.Errorf("lif: archive too short")
	}
	var members []member
	seenNames := make(map[string]int)
	var pos int64

	for pos < size {
		if pos+headerLen > size {
			return nil, fmt.Errorf("lif: truncated header at %d", pos)
		}
		var raw [headerLen]byte
		if _, err := r.ReadAt(raw[:], pos); err != nil {
			return nil, err
		}
		// Bytes 0..34 must be valid ASCII hex digits (17 decoded bytes).
		var dec [17]byte
		if _, err := hex.Decode(dec[:], raw[0:34]); err != nil {
			return nil, fmt.Errorf("lif: invalid hex header at %d", pos)
		}
		// Filename field at 34..54: printable start, NUL-padded end.
		if raw[34] < 0x20 || raw[34] > 0x7e || raw[53] != 0 {
			return nil, fmt.Errorf("lif: invalid filename field at %d", pos)
		}

		dosDate := binary.BigEndian.Uint16(dec[0:2])
		dosTime := binary.BigEndian.Uint16(dec[2:4])
		cmprLen := int64(binary.BigEndian.Uint32(dec[4:8]))
		origLen := int64(binary.BigEndian.Uint32(dec[8:12]))
		crcCmpr := binary.BigEndian.Uint16(dec[12:14])
		crcOrig := binary.BigEndian.Uint16(dec[14:16])
		method := dec[16]
		if method != 1 && method != 2 && method != 9 {
			return nil, fmt.Errorf("lif: unsupported method %d at %d", method, pos)
		}

		rawName := raw[34:54]
		if nul := bytes.IndexByte(rawName, 0); nul >= 0 {
			rawName = rawName[:nul]
		}
		name, err := archiveutil.CleanName(rawName)
		if err != nil || name == "" {
			return nil, fmt.Errorf("lif: invalid filename at %d", pos)
		}
		if n := seenNames[name]; n > 0 {
			name = fmt.Sprintf("%s_%d", name, n)
		}
		seenNames[name]++

		dataPos := pos + headerLen
		if cmprLen < 0 || dataPos+cmprLen > size {
			return nil, fmt.Errorf("lif: member %q exceeds archive bounds", name)
		}
		if verifyFirstCRC && len(members) == 0 && cmprLen <= 16<<20 {
			comp, err := archiveutil.ReadSlice(r, size, dataPos, cmprLen)
			if err != nil {
				return nil, err
			}
			if got := crc16.ChecksumIBM3740(comp); got != crcCmpr {
				return nil, fmt.Errorf("lif: compressed CRC mismatch (got 0x%04x, want 0x%04x)", got, crcCmpr)
			}
		}

		members = append(members, member{
			name:    name,
			method:  method,
			cmprPos: dataPos,
			cmprLen: cmprLen,
			origLen: origLen,
			crcCmpr: crcCmpr,
			crcOrig: crcOrig,
			modTime: archtime.FromDOSParts(dosDate, dosTime),
		})
		if len(members) > maxMembers {
			return nil, fmt.Errorf("lif: too many members")
		}
		pos = dataPos + cmprLen
	}
	if len(members) == 0 {
		return nil, fmt.Errorf("lif: empty archive")
	}
	return members, nil
}

func methodName(m byte) string {
	switch m {
	case 1:
		return "Store"
	case 2:
		return "LIF-LZW"
	case 9:
		return "LIF-LZW (deleted)"
	default:
		return fmt.Sprintf("Method-%d", m)
	}
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if _, err := parseArchive(r, size, true); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	members, err := parseArchive(r, size, false)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(members))
	for i, m := range members {
		out[i] = format.Entry{
			Name:           m.name,
			Size:           m.origLen,
			CompressedSize: m.cmprLen,
			ModTime:        m.modTime,
			Method:         methodName(m.method),
			CRC:            uint32(m.crcOrig),
			HasCRC:         true,
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	members, err := parseArchive(r, size, false)
	if err != nil {
		return err
	}
	for _, m := range members {
		if _, err := archiveutil.CheckOutputSize(m.origLen, 0); err != nil {
			return fmt.Errorf("lif: %s: %w", m.name, err)
		}
		comp, err := archiveutil.ReadSlice(r, size, m.cmprPos, m.cmprLen)
		if err != nil {
			return fmt.Errorf("lif: %s: %w", m.name, err)
		}
		if gotCmpr := crc16.ChecksumIBM3740(comp); gotCmpr != m.crcCmpr {
			return fmt.Errorf("lif: %s: compressed CRC mismatch (got 0x%04x, want 0x%04x)", m.name, gotCmpr, m.crcCmpr)
		}
		var raw []byte
		switch m.method {
		case 1:
			raw = comp
		case 2, 9:
			var buf bytes.Buffer
			if m.origLen > 0 {
				buf.Grow(int(m.origLen))
			}
			if err := lzwstd.Decode(bytes.NewReader(comp), &buf, lzwstd.ZooLZDConfig(m.origLen)); err != nil {
				return fmt.Errorf("lif: %s: lzw decode: %w", m.name, err)
			}
			raw = buf.Bytes()
		default:
			return fmt.Errorf("lif: %s: unsupported method %d", m.name, m.method)
		}
		if int64(len(raw)) != m.origLen {
			return fmt.Errorf("lif: %s: size mismatch (got %d, want %d)", m.name, len(raw), m.origLen)
		}
		if gotOrig := crc16.ChecksumIBM3740(raw); gotOrig != m.crcOrig {
			return fmt.Errorf("lif: %s: CRC-16 mismatch (got 0x%04x, want 0x%04x)", m.name, gotOrig, m.crcOrig)
		}
		if err := sink.WriteEntry(format.Entry{
			Name:           m.name,
			Size:           m.origLen,
			CompressedSize: m.cmprLen,
			ModTime:        m.modTime,
			Method:         methodName(m.method),
			CRC:            uint32(m.crcOrig),
			HasCRC:         true,
		}, bytes.NewReader(raw)); err != nil {
			return err
		}
	}
	return nil
}
