// Package foxsqz implements extraction for Master Creative Software FOXSQZ
// archives ("FOXSQZ COMPRESSED FILE\x00\x1a") using Store and PKWARE DCL Implode.
package foxsqz

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/codec/dcl"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	magic      = "FOXSQZ COMPRESSED FILE\x00\x1a"
	archHdrLen = 46 // 24B magic + 22B archive metadata
	maxMembers = 65535
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for FOXSQZ archives (.sqz).
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "foxsqz" }
func (f *Format) Name() string         { return "FoxPro FOXSQZ Archive" }
func (f *Format) Extensions() []string { return []string{"sqz"} }
func (f *Format) Headerless() bool     { return false }

type member struct {
	name    string
	method  byte
	origLen int64
	cmprLen int64
	dataPos int64
	modTime time.Time
}

func parseArchive(r io.ReaderAt, size int64) ([]member, error) {
	if size < archHdrLen+1 {
		return nil, fmt.Errorf("foxsqz: archive too short")
	}
	var hdr [archHdrLen]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if string(hdr[:len(magic)]) != magic {
		return nil, fmt.Errorf("foxsqz: invalid magic")
	}

	var members []member
	pos := int64(archHdrLen)
	for pos < size {
		var tag [1]byte
		if _, err := r.ReadAt(tag[:], pos); err != nil {
			return nil, err
		}
		if tag[0] == 0xfe || tag[0] == 0x00 {
			break
		}
		if tag[0] != 0xeb {
			return nil, fmt.Errorf("foxsqz: unexpected member marker 0x%02x at %d", tag[0], pos)
		}
		// Member header: marker(1) + method(1) + attr(1) + origLen(4) + cmprLen(4)
		// + dosTime(2) + dosDate(2) + crc32(4) + reserved(2) + nameLen(2) = 23 bytes.
		if pos+23 > size {
			return nil, fmt.Errorf("foxsqz: truncated member header at %d", pos)
		}
		var mh [23]byte
		if _, err := r.ReadAt(mh[:], pos); err != nil {
			return nil, err
		}
		method := mh[1]
		origLen := int64(binary.LittleEndian.Uint32(mh[3:7]))
		cmprLen := int64(binary.LittleEndian.Uint32(mh[7:11]))
		dosTime := binary.LittleEndian.Uint16(mh[11:13])
		dosDate := binary.LittleEndian.Uint16(mh[13:15])
		nameLen := int64(binary.LittleEndian.Uint16(mh[21:23]))
		if nameLen <= 0 || nameLen > 512 || pos+23+nameLen+cmprLen > size {
			return nil, fmt.Errorf("foxsqz: invalid member geometry at %d", pos)
		}
		nameBuf, err := archiveutil.ReadSlice(r, size, pos+23, nameLen)
		if err != nil {
			return nil, err
		}
		name, err := archiveutil.CleanName(nameBuf)
		if err != nil || name == "" {
			return nil, fmt.Errorf("foxsqz: invalid member name")
		}
		dataPos := pos + 23 + nameLen
		members = append(members, member{
			name:    name,
			method:  method,
			origLen: origLen,
			cmprLen: cmprLen,
			dataPos: dataPos,
			modTime: archtime.FromDOSParts(dosDate, dosTime),
		})
		if len(members) > maxMembers {
			return nil, fmt.Errorf("foxsqz: too many members")
		}
		pos = dataPos + cmprLen
	}
	if len(members) == 0 {
		return nil, fmt.Errorf("foxsqz: no members found")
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
		meth := "Store"
		if m.method != 0 {
			meth = "DCL-Implode"
		}
		out[i] = format.Entry{
			Name:           m.name,
			Size:           m.origLen,
			CompressedSize: m.cmprLen,
			ModTime:        m.modTime,
			Method:         meth,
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
		if _, err := archiveutil.CheckOutputSize(m.origLen, 0); err != nil {
			return fmt.Errorf("foxsqz: %s: %w", m.name, err)
		}
		sr := io.NewSectionReader(r, m.dataPos, m.cmprLen)
		var raw []byte
		meth := "Store"
		if m.method == 0 {
			raw, err = archiveutil.ReadSlice(r, size, m.dataPos, m.cmprLen)
			if err != nil {
				return fmt.Errorf("foxsqz: %s: %w", m.name, err)
			}
		} else {
			meth = "DCL-Implode"
			dr, err := dcl.NewReader(sr)
			if err != nil {
				return fmt.Errorf("foxsqz: %s: %w", m.name, err)
			}
			raw, err = io.ReadAll(io.LimitReader(dr, m.origLen+1))
			_ = dr.Close()
			if err != nil {
				return fmt.Errorf("foxsqz: %s: %w", m.name, err)
			}
		}
		if int64(len(raw)) != m.origLen {
			return fmt.Errorf("foxsqz: %s: size mismatch (got %d, want %d)", m.name, len(raw), m.origLen)
		}
		if err := sink.WriteEntry(format.Entry{
			Name:           m.name,
			Size:           m.origLen,
			CompressedSize: m.cmprLen,
			ModTime:        m.modTime,
			Method:         meth,
		}, bytes.NewReader(raw)); err != nil {
			return err
		}
	}
	return nil
}
