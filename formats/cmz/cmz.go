package cmz

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/sourcekris/goExtract/pkg/codec/dcl"
	"github.com/sourcekris/goExtract/pkg/format"
)

const magic = "Clay"

func init() {
	format.Register(&Format{})
}

// Format implements Lotus CMZ (.cmz) archive extraction.
type Format struct{}

func (f *Format) ID() string           { return "cmz" }
func (f *Format) Name() string         { return "Lotus CMZ" }
func (f *Format) Extensions() []string { return []string{"cmz"} }
func (f *Format) Headerless() bool     { return false }

type cmzEntry struct {
	name       string
	cSize      int64
	uSize      int64
	dataOffset int64
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 21 {
		return format.ProbeResult{}
	}
	var hdr [4]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return format.ProbeResult{}
	}
	if !bytes.Equal(hdr[:], []byte(magic)) {
		return format.ProbeResult{}
	}
	if _, err := parseEntries(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact}
}

func parseEntries(r io.ReaderAt, size int64) ([]cmzEntry, error) {
	if size < 21 {
		return nil, fmt.Errorf("cmz: archive too small (%d bytes)", size)
	}
	var entries []cmzEntry
	var off int64

	for off < size {
		if off+20 > size {
			return nil, fmt.Errorf("cmz: truncated member header at offset %d", off)
		}
		var hdr [20]byte
		if _, err := r.ReadAt(hdr[:], off); err != nil {
			return nil, fmt.Errorf("cmz: read header at %d: %w", off, err)
		}
		if !bytes.Equal(hdr[:4], []byte(magic)) {
			return nil, fmt.Errorf("cmz: invalid signature %q at offset %d", hdr[:4], off)
		}

		cSize := int64(binary.LittleEndian.Uint32(hdr[4:8]))
		uSize := int64(binary.LittleEndian.Uint32(hdr[8:12]))
		fnSize := int(hdr[16])
		if fnSize == 0 {
			return nil, fmt.Errorf("cmz: zero filename length at offset %d", off)
		}
		off += 20

		if off+int64(fnSize) > size {
			return nil, fmt.Errorf("cmz: truncated filename at offset %d", off)
		}
		fnBuf := make([]byte, fnSize)
		if _, err := r.ReadAt(fnBuf, off); err != nil {
			return nil, fmt.Errorf("cmz: read filename: %w", err)
		}
		off += int64(fnSize)

		if off+cSize > size {
			return nil, fmt.Errorf("cmz: entry %q compressed data exceeds archive size", string(fnBuf))
		}
		entries = append(entries, cmzEntry{
			name:       string(fnBuf),
			cSize:      cSize,
			uSize:      uSize,
			dataOffset: off,
		})
		off += cSize
	}

	if len(entries) == 0 {
		return nil, fmt.Errorf("cmz: no entries found")
	}
	return entries, nil
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	items, err := parseEntries(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(items))
	for i, it := range items {
		out[i] = format.Entry{
			Name:           it.name,
			Size:           it.uSize,
			CompressedSize: it.cSize,
			Method:         "DCL Implode",
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	items, err := parseEntries(r, size)
	if err != nil {
		return err
	}
	for _, it := range items {
		entry := format.Entry{
			Name:           it.name,
			Size:           it.uSize,
			CompressedSize: it.cSize,
			Method:         "DCL Implode",
		}
		if err := dcl.ExtractEntry(r, it.dataOffset, it.cSize, entry, sink); err != nil {
			return fmt.Errorf("cmz: %w", err)
		}
	}
	return nil
}
