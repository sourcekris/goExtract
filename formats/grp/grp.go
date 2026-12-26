package grp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

var grpMagic = []byte("KenSilverman")

const (
	grpHeaderSize = 16
	grpEntrySize  = 16
	maxGrpFiles   = 100000
)

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for Build Engine GRP (.grp) archives
// (Duke Nukem 3D, Blood, Shadow Warrior, Redneck Rampage).
type Format struct{}

func (f *Format) ID() string           { return "grp" }
func (f *Format) Name() string         { return "Build Engine GRP" }
func (f *Format) Extensions() []string { return []string{"grp"} }
func (f *Format) Headerless() bool     { return false }

type grpMember struct {
	name   string
	offset int64
	size   int64
}

func parseGRP(r io.ReaderAt, size int64) ([]grpMember, error) {
	if size < grpHeaderSize {
		return nil, errors.New("grp: file too small")
	}
	var hdr [grpHeaderSize]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if !bytes.Equal(hdr[0:12], grpMagic) {
		return nil, errors.New("grp: invalid magic")
	}
	numFiles := int64(binary.LittleEndian.Uint32(hdr[12:16]))
	if numFiles < 1 || numFiles > maxGrpFiles {
		return nil, fmt.Errorf("grp: invalid file count %d", numFiles)
	}
	dirLen := numFiles * grpEntrySize
	if grpHeaderSize+dirLen > size {
		return nil, errors.New("grp: directory exceeds file size")
	}
	dirBuf, err := archiveutil.ReadSlice(r, size, grpHeaderSize, dirLen)
	if err != nil {
		return nil, err
	}

	dataOff := grpHeaderSize + dirLen
	members := make([]grpMember, 0, int(numFiles))
	for i := int64(0); i < numFiles; i++ {
		rec := dirBuf[i*grpEntrySize : (i+1)*grpEntrySize]
		rawName := rec[0:12]
		if nul := bytes.IndexByte(rawName, 0); nul >= 0 {
			rawName = rawName[:nul]
		}
		name := strings.TrimSpace(string(rawName))
		if name == "" {
			name = fmt.Sprintf("file_%04d", i)
		}
		fSize := int64(binary.LittleEndian.Uint32(rec[12:16]))
		if fSize < 0 || fSize > size-dataOff {
			return nil, fmt.Errorf("grp: entry %q exceeds archive size", name)
		}
		members = append(members, grpMember{name: name, offset: dataOff, size: fSize})
		dataOff += fSize
	}
	return members, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if _, err := parseGRP(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact, Variant: "Build GRP"}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	members, err := parseGRP(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(members))
	for i, m := range members {
		out[i] = format.Entry{
			Name:           m.name,
			Size:           m.size,
			CompressedSize: m.size,
			Method:         "Store",
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	members, err := parseGRP(r, size)
	if err != nil {
		return err
	}
	for _, m := range members {
		if _, err := archiveutil.CheckOutputSize(m.size, 0); err != nil {
			return fmt.Errorf("grp: %w", err)
		}
		entry := format.Entry{
			Name:           m.name,
			Size:           m.size,
			CompressedSize: m.size,
			Method:         "Store",
		}
		if err := sink.WriteEntry(entry, io.NewSectionReader(r, m.offset, m.size)); err != nil {
			return err
		}
	}
	return nil
}
