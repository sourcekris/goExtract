// Package qip implements extraction for Quarterdeck QIP archives (v1 "QD" and v2 "QP").
package qip

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/codec/dcl"
	"github.com/sourcekris/goExtract/pkg/format"
)

const maxQIPMembers = 65535

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Quarterdeck QIP archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "qip" }
func (f *Format) Name() string         { return "Quarterdeck QIP" }
func (f *Format) Extensions() []string { return []string{"qip"} }
func (f *Format) Headerless() bool     { return false }

type member struct {
	name    string
	cmprPos int64
	cmprLen int64
	origLen int64
	modTime time.Time
	crc     uint32
	hasCRC  bool
}

func isValidDCLHeader(r io.ReaderAt, size, pos int64) bool {
	if pos+2 > size {
		return false
	}
	var b [2]byte
	if _, err := r.ReadAt(b[:], pos); err != nil {
		return false
	}
	return b[0] <= 1 && b[1] >= 4 && b[1] <= 6
}

func parseMember(r io.ReaderAt, size, pos int64, ver int) (member, error) {
	hdrLen := int64(32)
	if ver >= 2 {
		hdrLen = 36
	}
	if pos < 0 || pos+hdrLen > size {
		return member{}, fmt.Errorf("qip: truncated member header at %d", pos)
	}
	var h [36]byte
	if _, err := r.ReadAt(h[:hdrLen], pos); err != nil {
		return member{}, err
	}
	if h[0] != 'Q' || h[1] != 'D' {
		return member{}, fmt.Errorf("qip: missing 'QD' member signature at %d", pos)
	}
	cmprLen := int64(binary.LittleEndian.Uint32(h[4:8]))
	off := 10
	var crc uint32
	hasCRC := false
	if ver >= 2 {
		crc = binary.LittleEndian.Uint32(h[off : off+4])
		hasCRC = true
		off += 4
	}
	off++ // 1-byte DOS attributes
	dosTime := binary.LittleEndian.Uint16(h[off : off+2])
	dosDate := binary.LittleEndian.Uint16(h[off+2 : off+4])
	off += 4
	origLen := int64(binary.LittleEndian.Uint32(h[off : off+4]))
	off += 4
	name, err := archiveutil.CleanName(h[off : off+12])
	if err != nil {
		return member{}, fmt.Errorf("qip: %w", err)
	}
	cmprPos := pos + hdrLen
	if cmprLen < 0 || cmprPos+cmprLen > size {
		return member{}, fmt.Errorf("qip: member %q compressed data out of bounds", name)
	}
	return member{
		name:    name,
		cmprPos: cmprPos,
		cmprLen: cmprLen,
		origLen: origLen,
		modTime: archtime.FromDOSParts(dosDate, dosTime),
		crc:     crc,
		hasCRC:  hasCRC,
	}, nil
}

func parseArchive(r io.ReaderAt, size int64) (int, []member, error) {
	if size < 16 {
		return 0, nil, fmt.Errorf("qip: file too short")
	}
	var head [20]byte
	n := int64(len(head))
	if size < n {
		n = size
	}
	if _, err := r.ReadAt(head[:n], 0); err != nil {
		return 0, nil, err
	}
	if head[0] != 'Q' {
		return 0, nil, fmt.Errorf("qip: invalid signature")
	}

	if head[1] == 'P' {
		if head[8] != 0x02 {
			return 0, nil, fmt.Errorf("qip: unsupported v2 header byte 0x%02x", head[8])
		}
		numMembers := int(binary.LittleEndian.Uint16(head[2:4]))
		indexLen := int64(binary.LittleEndian.Uint32(head[4:8]))
		if numMembers < 1 || numMembers > maxQIPMembers {
			return 0, nil, fmt.Errorf("qip: invalid member count %d", numMembers)
		}
		indexEnd := int64(16) + indexLen
		if indexLen < int64(numMembers)*16 || indexEnd > size {
			return 0, nil, fmt.Errorf("qip: invalid index size %d", indexLen)
		}
		idxBuf, err := archiveutil.ReadSlice(r, size, 16, int64(numMembers)*16)
		if err != nil {
			return 0, nil, err
		}
		members := make([]member, 0, numMembers)
		for i := 0; i < numMembers; i++ {
			mPos := int64(binary.LittleEndian.Uint32(idxBuf[i*16 : i*16+4]))
			m, err := parseMember(r, size, mPos, 2)
			if err != nil {
				return 0, nil, err
			}
			members = append(members, m)
		}
		return 2, members, nil
	}

	if head[1] == 'D' {
		if binary.LittleEndian.Uint16(head[2:4]) != 0 || binary.LittleEndian.Uint16(head[8:10]) != 1 {
			return 0, nil, fmt.Errorf("qip: invalid v1 header")
		}
		var members []member
		var pos int64
		for pos+32 < size {
			m, err := parseMember(r, size, pos, 1)
			if err != nil {
				return 0, nil, err
			}
			if m.cmprLen > 0 && !isValidDCLHeader(r, size, m.cmprPos) {
				return 0, nil, fmt.Errorf("qip: member %q invalid DCL stream", m.name)
			}
			members = append(members, m)
			next := m.cmprPos + m.cmprLen
			if next <= pos {
				return 0, nil, fmt.Errorf("qip: non-advancing member")
			}
			pos = next
			if len(members) > maxQIPMembers {
				return 0, nil, fmt.Errorf("qip: too many members")
			}
		}
		if len(members) == 0 {
			return 0, nil, fmt.Errorf("qip: empty archive")
		}
		return 1, members, nil
	}

	return 0, nil, fmt.Errorf("qip: invalid signature")
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	ver, _, err := parseArchive(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	conf := format.ConfidenceExact
	if ver == 1 {
		conf = format.ConfidenceHeuristic
	}
	return format.ProbeResult{Confidence: conf, Variant: fmt.Sprintf("v%d", ver)}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	_, members, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	entries := make([]format.Entry, len(members))
	for i, m := range members {
		entries[i] = format.Entry{
			Name:           m.name,
			Size:           m.origLen,
			CompressedSize: m.cmprLen,
			ModTime:        m.modTime,
			Method:         "DCL-Implode",
			CRC:            m.crc,
			HasCRC:         m.hasCRC,
		}
	}
	return entries, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	_, members, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, m := range members {
		if _, err := archiveutil.CheckOutputSize(m.origLen, 0); err != nil {
			return fmt.Errorf("qip: %s: %w", m.name, err)
		}
		var out []byte
		if m.origLen > 0 {
			sr := io.NewSectionReader(r, m.cmprPos, m.cmprLen)
			dec, err := dcl.NewReader(sr)
			if err != nil {
				return fmt.Errorf("qip: %s: dcl init: %w", m.name, err)
			}
			out, err = io.ReadAll(io.LimitReader(dec, m.origLen+1))
			_ = dec.Close()
			if err != nil {
				return fmt.Errorf("qip: %s: dcl decode: %w", m.name, err)
			}
			if int64(len(out)) != m.origLen {
				return fmt.Errorf("qip: %s: size mismatch (got %d, want %d)", m.name, len(out), m.origLen)
			}
		}
		if m.hasCRC {
			if got := crc32.ChecksumIEEE(out); got != m.crc {
				return fmt.Errorf("qip: %s: CRC mismatch (got 0x%08x, want 0x%08x)", m.name, got, m.crc)
			}
		}
		if err := sink.WriteEntry(format.Entry{
			Name:           m.name,
			Size:           m.origLen,
			CompressedSize: m.cmprLen,
			ModTime:        m.modTime,
			Method:         "DCL-Implode",
			CRC:            m.crc,
			HasCRC:         m.hasCRC,
		}, bytes.NewReader(out)); err != nil {
			return err
		}
	}
	return nil
}
