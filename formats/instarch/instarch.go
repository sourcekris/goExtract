// Package instarch implements extraction for InstallShield Installer Archives
// (_inst32i.ex_ / _inst16.ex_), which bundle PKWARE DCL Implode members.
package instarch

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/dcl"
	"github.com/sourcekris/goExtract/pkg/format"
)

var magic = []byte{0x2A, 0xAB, 0x79, 0xD8, 0x00, 0x01}

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for InstallShield Installer Archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "instarch" }
func (f *Format) Name() string         { return "InstallShield Installer Archive" }
func (f *Format) Extensions() []string { return []string{} }
func (f *Format) Headerless() bool     { return false }

type member struct {
	name     string
	cmprPos  int64
	cmprSize int64
	origSize int64
}

func parseArchive(r io.ReaderAt, size int64) ([]member, error) {
	if size < 82 {
		return nil, fmt.Errorf("instarch: file too short")
	}
	var hdr [82]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if !bytes.Equal(hdr[0:6], magic) {
		return nil, fmt.Errorf("instarch: invalid signature")
	}
	numMembers := int(binary.LittleEndian.Uint16(hdr[78:80]))
	if numMembers == 0 || numMembers > 10000 {
		return nil, fmt.Errorf("instarch: invalid member count %d", numMembers)
	}

	pos := int64(82)
	members := make([]member, 0, numMembers)
	for i := 0; i < numMembers; i++ {
		if pos+22 > size {
			return nil, fmt.Errorf("instarch: truncated member header %d", i)
		}
		var fixed [22]byte
		if _, err := r.ReadAt(fixed[:], pos); err != nil {
			return nil, err
		}
		cmprPos := int64(binary.LittleEndian.Uint32(fixed[0:4]))
		cmprLen := int64(binary.LittleEndian.Uint32(fixed[4:8]))
		origLen := int64(binary.LittleEndian.Uint32(fixed[8:12]))
		// fixed[12:20] unused/unknown
		nlen1 := int64(binary.LittleEndian.Uint16(fixed[20:22]))
		pos += 22

		if nlen1 <= 0 || nlen1 > 4096 || pos+nlen1+2 > size {
			return nil, fmt.Errorf("instarch: invalid name1 length %d at member %d", nlen1, i)
		}
		name1Buf := make([]byte, nlen1)
		if _, err := r.ReadAt(name1Buf, pos); err != nil {
			return nil, err
		}
		pos += nlen1

		var nlen2Buf [2]byte
		if _, err := r.ReadAt(nlen2Buf[:], pos); err != nil {
			return nil, err
		}
		nlen2 := int64(binary.LittleEndian.Uint16(nlen2Buf[:]))
		pos += 2
		if nlen2 < 0 || nlen2 > 4096 || pos+nlen2 > size {
			return nil, fmt.Errorf("instarch: invalid name2 length %d at member %d", nlen2, i)
		}
		pos += nlen2

		if cmprPos < 82 || cmprLen < 0 || cmprPos+cmprLen > size {
			return nil, fmt.Errorf("instarch: member %d payload out of bounds", i)
		}
		if _, err := archiveutil.CheckOutputSize(origLen, 0); err != nil {
			return nil, fmt.Errorf("instarch: member %d: %w", i, err)
		}

		name := strings.ReplaceAll(strings.TrimRight(string(name1Buf), "\x00"), `\`, "/")
		if name == "" {
			name = fmt.Sprintf("member_%03d.bin", i)
		}
		members = append(members, member{
			name:     name,
			cmprPos:  cmprPos,
			cmprSize: cmprLen,
			origSize: origLen,
		})
	}

	return members, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if _, err := parseArchive(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    "InstallShield Installer Archive",
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	members, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	entries := make([]format.Entry, len(members))
	for i, m := range members {
		entries[i] = format.Entry{
			Name:           m.name,
			Size:           m.origSize,
			CompressedSize: m.cmprSize,
			Method:         "DCL-Implode",
		}
	}
	return entries, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	members, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	for _, m := range members {
		entry := format.Entry{
			Name:           m.name,
			Size:           m.origSize,
			CompressedSize: m.cmprSize,
			Method:         "DCL-Implode",
		}
		if err := dcl.ExtractEntry(r, m.cmprPos, m.cmprSize, entry, sink); err != nil {
			return err
		}
	}
	return nil
}
