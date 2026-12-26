// Package zpk2 implements extraction for ZSoft zpk2 archives.
package zpk2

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
	hdrSize = 6
	recSize = 33
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for ZSoft zpk2 archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "zpk2" }
func (f *Format) Name() string         { return "ZSoft zpk2 Archive" }
func (f *Format) Extensions() []string { return []string{"zpk", "zpk2"} }
func (f *Format) Headerless() bool     { return false }

type member struct {
	name    string
	cmprPos int64
	cmprLen int64
	origLen int64
	modTime time.Time
}

func parseArchive(r io.ReaderAt, size int64) ([]member, error) {
	if size < hdrSize+recSize {
		return nil, fmt.Errorf("zpk2: file too short")
	}
	var hdr [hdrSize]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if string(hdr[0:4]) != "zpk2" {
		return nil, fmt.Errorf("zpk2: invalid magic")
	}
	numMembers := int(binary.LittleEndian.Uint16(hdr[4:6]))
	if numMembers < 1 {
		return nil, fmt.Errorf("zpk2: empty archive")
	}
	dirEnd := int64(hdrSize) + int64(numMembers)*recSize
	if dirEnd > size {
		return nil, fmt.Errorf("zpk2: directory exceeds archive size")
	}
	dirBuf, err := archiveutil.ReadSlice(r, size, hdrSize, int64(numMembers)*recSize)
	if err != nil {
		return nil, err
	}
	members := make([]member, 0, numMembers)
	for i := 0; i < numMembers; i++ {
		rec := dirBuf[i*recSize : (i+1)*recSize]
		name, err := archiveutil.CleanName(rec[0:13])
		if err != nil {
			return nil, fmt.Errorf("zpk2: member %d: %w", i, err)
		}
		cmprPos := int64(binary.LittleEndian.Uint32(rec[13:17]))
		cmprLen := int64(binary.LittleEndian.Uint32(rec[17:21]))
		dosDate := binary.LittleEndian.Uint16(rec[21:23])
		dosTime := binary.LittleEndian.Uint16(rec[23:25])
		origLen := int64(binary.LittleEndian.Uint32(rec[29:33]))
		if cmprPos < dirEnd || cmprPos > size || cmprLen < 0 || cmprLen > size-cmprPos {
			return nil, fmt.Errorf("zpk2: member %q data [%d..%d) out of bounds", name, cmprPos, cmprPos+cmprLen)
		}
		members = append(members, member{
			name:    name,
			cmprPos: cmprPos,
			cmprLen: cmprLen,
			origLen: origLen,
			modTime: archtime.FromDOSParts(dosDate, dosTime),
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
			Method:         "DCL-Implode",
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
		entry := format.Entry{
			Name:           m.name,
			Size:           m.origLen,
			CompressedSize: m.cmprLen,
			ModTime:        m.modTime,
			Method:         "DCL-Implode",
		}
		if m.origLen == 0 {
			if err := sink.WriteEntry(entry, bytes.NewReader(nil)); err != nil {
				return err
			}
			continue
		}
		if err := dcl.ExtractEntry(r, m.cmprPos, m.cmprLen, entry, sink); err != nil {
			return fmt.Errorf("zpk2: %w", err)
		}
	}
	return nil
}
