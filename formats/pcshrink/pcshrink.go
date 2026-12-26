// Package pcshrink implements extraction for PC-Install PC-Shrink (.shr) archives (v1 & v2).
package pcshrink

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

const maxMembers = 65535

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for PC-Install PC-Shrink (.shr) archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "pcshrink" }
func (f *Format) Name() string         { return "PC-Install PC-Shrink (.shr)" }
func (f *Format) Extensions() []string { return []string{"shr"} }
func (f *Format) Headerless() bool     { return false }

type member struct {
	name    string
	cmprPos int64
	cmprLen int64
	modTime time.Time
}

func validDCLAt(r io.ReaderAt, size, pos int64) bool {
	if pos+2 > size {
		return false
	}
	var b [2]byte
	if _, err := r.ReadAt(b[:], pos); err != nil {
		return false
	}
	return b[0] <= 1 && b[1] >= 4 && b[1] <= 6
}

func parseArchive(r io.ReaderAt, size int64) (int, []member, error) {
	if size < 104 {
		return 0, nil, fmt.Errorf("pcshrink: file too short")
	}
	var head [60]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return 0, nil, err
	}

	ver := 0
	var numMembers int
	var pos int64

	if head[13] == 0x74 && head[0] == 0 && head[16] == 0x74 && head[56] != 0 {
		ver = 1
		numMembers = int(binary.LittleEndian.Uint16(head[14:16]))
		pos = 56
	} else if head[13] == 0 && head[0] == 0 &&
		binary.LittleEndian.Uint16(head[14:16]) == 0x74 &&
		binary.LittleEndian.Uint16(head[18:20]) == 0x74 &&
		head[58] != 0 {
		ver = 2
		numMembers = int(binary.LittleEndian.Uint16(head[16:18]))
		pos = 58
	} else {
		return 0, nil, fmt.Errorf("pcshrink: unrecognized header")
	}

	if numMembers < 1 || numMembers > maxMembers {
		return 0, nil, fmt.Errorf("pcshrink: invalid member count %d", numMembers)
	}

	hdrLen := int64(48)
	fnLen := 14
	if ver == 2 {
		hdrLen = 168
		fnLen = 128
	}

	members := make([]member, 0, numMembers)
	for i := 0; i < numMembers; i++ {
		if pos+hdrLen > size {
			return 0, nil, fmt.Errorf("pcshrink: truncated member %d header", i)
		}
		hb, err := archiveutil.ReadSlice(r, size, pos, hdrLen)
		if err != nil {
			return 0, nil, err
		}
		name, err := archiveutil.CleanName(hb[:fnLen])
		if err != nil {
			return 0, nil, fmt.Errorf("pcshrink: member %d: %w", i, err)
		}
		var cmprLen int64
		var modTime time.Time
		if ver == 2 {
			cmprLen = int64(binary.LittleEndian.Uint32(hb[136:140]))
			dosDate := binary.LittleEndian.Uint16(hb[140:142])
			dosTime := binary.LittleEndian.Uint16(hb[144:146])
			modTime = archtime.FromDOSParts(dosDate, dosTime)
		} else {
			cmprLen = int64(binary.LittleEndian.Uint32(hb[20:24]))
			dosDate := binary.LittleEndian.Uint16(hb[24:26])
			dosTime := binary.LittleEndian.Uint16(hb[26:28])
			modTime = archtime.FromDOSParts(dosDate, dosTime)
		}
		cmprPos := pos + hdrLen
		if cmprLen < 0 || cmprPos+cmprLen > size {
			return 0, nil, fmt.Errorf("pcshrink: member %q data out of bounds", name)
		}
		if cmprLen > 0 && !validDCLAt(r, size, cmprPos) {
			return 0, nil, fmt.Errorf("pcshrink: member %q invalid DCL stream", name)
		}
		members = append(members, member{
			name:    name,
			cmprPos: cmprPos,
			cmprLen: cmprLen,
			modTime: modTime,
		})
		pos = cmprPos + cmprLen
	}
	return ver, members, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	ver, _, err := parseArchive(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	conf := format.ConfidenceHeuristic
	if ver == 2 {
		conf = format.ConfidenceExact
	}
	return format.ProbeResult{Confidence: conf, Variant: fmt.Sprintf("v%d", ver)}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	_, members, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(members))
	for i, m := range members {
		out[i] = format.Entry{
			Name:           m.name,
			Size:           -1,
			CompressedSize: m.cmprLen,
			ModTime:        m.modTime,
			Method:         "DCL-Implode",
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	_, members, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, m := range members {
		entry := format.Entry{
			Name:           m.name,
			Size:           -1,
			CompressedSize: m.cmprLen,
			ModTime:        m.modTime,
			Method:         "DCL-Implode",
		}
		if m.cmprLen == 0 {
			entry.Size = 0
			if err := sink.WriteEntry(entry, bytes.NewReader(nil)); err != nil {
				return err
			}
			continue
		}
		if err := dcl.ExtractEntry(r, m.cmprPos, m.cmprLen, entry, sink); err != nil {
			return fmt.Errorf("pcshrink: %w", err)
		}
	}
	return nil
}
