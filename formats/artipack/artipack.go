// Package artipack implements extraction for Artisoft ARTIPACK installer
// archives (INSTALL.PAK).
package artipack

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/codec/lzhuf"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	headerLen = 16
	mhdrLen   = 34
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Artisoft ARTIPACK archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "artipack" }
func (f *Format) Name() string         { return "Artisoft ARTIPACK Archive" }
func (f *Format) Extensions() []string { return []string{"pak"} }
func (f *Format) Headerless() bool     { return false }

type member struct {
	name    string
	cmprPos int64
	cmprLen int64
	origLen int64
	modTime time.Time
}

func trimNul(b []byte) string {
	if idx := bytes.IndexByte(b, 0); idx >= 0 {
		b = b[:idx]
	}
	return string(b)
}

func parseArchive(r io.ReaderAt, size int64) ([]member, error) {
	if size < headerLen {
		return nil, fmt.Errorf("artipack: file too short")
	}
	var hdr [headerLen]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if string(hdr[0:8]) != "ARTIPACK" || binary.LittleEndian.Uint16(hdr[8:10]) != 0x0100 {
		return nil, fmt.Errorf("artipack: invalid signature")
	}
	numMembers := int(binary.LittleEndian.Uint16(hdr[10:12]))
	dirPos := int64(binary.LittleEndian.Uint32(hdr[12:16]))
	if numMembers <= 0 || dirPos < headerLen || dirPos+int64(numMembers)*mhdrLen > size {
		return nil, fmt.Errorf("artipack: invalid directory (%d members at %d)", numMembers, dirPos)
	}

	dirBuf, err := archiveutil.ReadSlice(r, size, dirPos, int64(numMembers)*mhdrLen)
	if err != nil {
		return nil, err
	}

	// Heuristic timestamp format detection across all members (matching deark):
	// Artisoft archives use either DOS datetime (1988..1999) or Unix seconds (1988..1995).
	couldDOS := true
	couldUnix := true
	for i := 0; i < numMembers; i++ {
		v := binary.LittleEndian.Uint32(dirBuf[i*mhdrLen+26 : i*mhdrLen+30])
		if v < 567993600 || v >= 820454400 {
			couldUnix = false
		}
		yr := 1980 + ((v & 0xFE00) >> 9)
		if yr < 1988 || yr > 1999 || archtime.FromDOSParts(uint16(v&0xFFFF), uint16(v>>16)).IsZero() {
			couldDOS = false
		}
	}
	useUnix := couldUnix && !couldDOS

	members := make([]member, 0, numMembers)
	for i := 0; i < numMembers; i++ {
		rec := dirBuf[i*mhdrLen : (i+1)*mhdrLen]
		name := trimNul(rec[0:13])
		if name == "" {
			name = fmt.Sprintf("member_%03d.bin", i)
		}
		cmprPos := int64(binary.LittleEndian.Uint32(rec[14:18]))
		origLen := int64(binary.LittleEndian.Uint32(rec[18:22]))
		cmprLen := int64(binary.LittleEndian.Uint32(rec[22:26]))
		rawTS := binary.LittleEndian.Uint32(rec[26:30])

		if cmprLen < 4 || cmprPos < headerLen || cmprPos+cmprLen > size {
			return nil, fmt.Errorf("artipack: member %d data range [%d..%d] invalid", i, cmprPos, cmprPos+cmprLen)
		}
		if _, err := archiveutil.CheckOutputSize(origLen, 0); err != nil {
			return nil, fmt.Errorf("artipack: %w", err)
		}

		var ts time.Time
		if useUnix {
			ts = time.Unix(int64(rawTS), 0).UTC()
		} else {
			ts = archtime.FromDOSParts(uint16(rawTS&0xFFFF), uint16(rawTS>>16))
		}
		members = append(members, member{
			name:    name,
			cmprPos: cmprPos,
			cmprLen: cmprLen,
			origLen: origLen,
			modTime: ts,
		})
	}
	return members, nil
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
			Method:         "LH1",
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
		// Skip the 4-byte redundant original size prefix inside the compressed stream.
		src := io.NewSectionReader(r, m.cmprPos+4, m.cmprLen-4)
		var out bytes.Buffer
		if m.origLen > 0 {
			if err := lzhuf.DecodeLH1(src, &out, m.origLen); err != nil {
				return fmt.Errorf("artipack: %q: %w", m.name, err)
			}
			if int64(out.Len()) != m.origLen {
				return fmt.Errorf("artipack: %q: decoded %d bytes, want %d", m.name, out.Len(), m.origLen)
			}
		}
		if err := sink.WriteEntry(format.Entry{
			Name:           m.name,
			Size:           int64(out.Len()),
			CompressedSize: m.cmprLen,
			ModTime:        m.modTime,
			Method:         "LH1",
		}, bytes.NewReader(out.Bytes())); err != nil {
			return err
		}
	}
	return nil
}
