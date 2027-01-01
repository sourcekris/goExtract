// Package eaarch implements extraction for Electronic Arts .EA/.PEA installer
// archives (Store and TIFF-old LSB 9..12-bit LZW).
package eaarch

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/codec/lzwstd"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	minHeaderLen = 30
	stdHeaderLen = 48
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Electronic Arts .EA/.PEA archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "eaarch" }
func (f *Format) Name() string         { return "Electronic Arts EA/PEA Archive" }
func (f *Format) Extensions() []string { return []string{"ea", "pea"} }
func (f *Format) Headerless() bool     { return false }

type member struct {
	name    string
	method  byte
	modTime time.Time
	origLen int64
	cmprLen int64
	cmprPos int64
}

func parseArchive(r io.ReaderAt, size int64) ([]member, error) {
	if size < stdHeaderLen {
		return nil, fmt.Errorf("eaarch: file too short")
	}
	var members []member
	pos := int64(0)
	for pos+minHeaderLen < size {
		if pos+stdHeaderLen > size {
			return nil, fmt.Errorf("eaarch: truncated member header at %d", pos)
		}
		var hdr [stdHeaderLen]byte
		if _, err := r.ReadAt(hdr[:], pos); err != nil {
			return nil, err
		}
		if hdr[0] != 0x1A || hdr[1] != 'E' || hdr[2] != 'A' {
			return nil, fmt.Errorf("eaarch: invalid signature at %d", pos)
		}
		if hdr[15] != 0 {
			return nil, fmt.Errorf("eaarch: unterminated filename at %d", pos)
		}
		method := hdr[20]
		if method > 1 {
			return nil, fmt.Errorf("eaarch: unsupported method %d at %d", method, pos)
		}
		hdrSize := int64(hdr[29])
		unk1 := hdr[30]
		if hdrSize != stdHeaderLen || unk1 != 1 {
			return nil, fmt.Errorf("eaarch: unsupported header size %d / flag %d at %d", hdrSize, unk1, pos)
		}

		rawName := hdr[3:15]
		if idx := bytes.IndexByte(rawName, 0); idx >= 0 {
			rawName = rawName[:idx]
		}
		name := string(rawName)
		if name == "" {
			name = fmt.Sprintf("member_%03d.bin", len(members))
		}
		dosDate := binary.LittleEndian.Uint16(hdr[16:18])
		dosTime := binary.LittleEndian.Uint16(hdr[18:20])
		origLen := int64(binary.LittleEndian.Uint32(hdr[21:25]))
		cmprLen := int64(binary.LittleEndian.Uint32(hdr[25:29]))
		cmprPos := pos + hdrSize
		if cmprPos+cmprLen > size {
			return nil, fmt.Errorf("eaarch: member %q exceeds archive bounds", name)
		}
		if _, err := archiveutil.CheckOutputSize(origLen, 0); err != nil {
			return nil, fmt.Errorf("eaarch: %w", err)
		}
		members = append(members, member{
			name:    name,
			method:  method,
			modTime: archtime.FromDOSParts(dosDate, dosTime),
			origLen: origLen,
			cmprLen: cmprLen,
			cmprPos: cmprPos,
		})
		pos = cmprPos + cmprLen
	}
	if len(members) == 0 {
		return nil, fmt.Errorf("eaarch: no members found")
	}
	return members, nil
}

func methodName(m byte) string {
	if m == 0 {
		return "Store"
	}
	return "LZW-12"
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if _, err := parseArchive(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	members, err := parseArchive(r, size)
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
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	members, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, m := range members {
		var out []byte
		switch m.method {
		case 0:
			if m.cmprLen != m.origLen {
				return fmt.Errorf("eaarch: %q: stored length mismatch", m.name)
			}
			out, err = archiveutil.ReadSlice(r, size, m.cmprPos, m.cmprLen)
			if err != nil {
				return err
			}
		case 1:
			var buf bytes.Buffer
			if m.origLen > 0 {
				src := io.NewSectionReader(r, m.cmprPos, m.cmprLen)
				cfg := lzwstd.Config{
					LSB:          true,
					MinBits:      9,
					MaxBits:      12,
					ClearCode:    256,
					StopCode:     257,
					FirstDynCode: 258,
					EarlyChange:  false,
					ExpectedLen:  m.origLen,
				}
				if err := lzwstd.Decode(src, &buf, cfg); err != nil {
					return fmt.Errorf("eaarch: %q: %w", m.name, err)
				}
			}
			out = buf.Bytes()
			if int64(len(out)) != m.origLen {
				return fmt.Errorf("eaarch: %q: decoded %d bytes, want %d", m.name, len(out), m.origLen)
			}
		default:
			return fmt.Errorf("eaarch: %q: unsupported method %d", m.name, m.method)
		}
		if err := sink.WriteEntry(format.Entry{
			Name:           m.name,
			Size:           int64(len(out)),
			CompressedSize: m.cmprLen,
			ModTime:        m.modTime,
			Method:         methodName(m.method),
		}, bytes.NewReader(out)); err != nil {
			return err
		}
	}
	return nil
}
