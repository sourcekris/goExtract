package tsc

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/sourcekris/goExtract/pkg/codec/dcl"
	"github.com/sourcekris/goExtract/pkg/format"
)

const fileHeaderLen = 13

var magic = []byte{0x65, 0x5d, 0x13, 0x8c, 0x08, 0x01}

func init() {
	format.Register(&Format{})
}

// Format implements TSComp (.tsc) archive extraction.
type Format struct{}

func (f *Format) ID() string           { return "tsc" }
func (f *Format) Name() string         { return "TSComp (TSC)" }
func (f *Format) Extensions() []string { return []string{"tsc"} }
func (f *Format) Headerless() bool     { return false }

type tscEntry struct {
	name       string
	cSize      int64
	dataOffset int64
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < fileHeaderLen+18 {
		return format.ProbeResult{}
	}
	var hdr [6]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return format.ProbeResult{}
	}
	if !bytes.Equal(hdr[:], magic) {
		return format.ProbeResult{}
	}
	if _, err := parseEntries(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact}
}

func parseEntries(r io.ReaderAt, size int64) ([]tscEntry, error) {
	if size < fileHeaderLen+18 {
		return nil, fmt.Errorf("tsc: archive too small (%d bytes)", size)
	}
	var hdr [6]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, fmt.Errorf("tsc: read signature: %w", err)
	}
	if !bytes.Equal(hdr[:], magic) {
		return nil, fmt.Errorf("tsc: invalid signature")
	}

	var entries []tscEntry
	off := int64(fileHeaderLen)

	for off < size {
		if off+16 > size {
			return nil, fmt.Errorf("tsc: truncated entry metadata at offset %d", off)
		}
		var meta [16]byte
		if _, err := r.ReadAt(meta[:], off); err != nil {
			return nil, fmt.Errorf("tsc: read metadata: %w", err)
		}
		cSize := int64(binary.LittleEndian.Uint32(meta[1:5]))
		fnSize := int(meta[15])
		if fnSize == 0 {
			return nil, fmt.Errorf("tsc: zero filename length at offset %d", off)
		}
		off += 16

		if off+int64(fnSize)+1 > size {
			return nil, fmt.Errorf("tsc: truncated filename at offset %d", off)
		}
		fnBuf := make([]byte, fnSize)
		if _, err := r.ReadAt(fnBuf, off); err != nil {
			return nil, fmt.Errorf("tsc: read filename: %w", err)
		}
		off += int64(fnSize) + 1 // skip null terminator

		if off+cSize > size {
			return nil, fmt.Errorf("tsc: entry %q compressed data exceeds archive size", string(fnBuf))
		}
		entries = append(entries, tscEntry{
			name:       string(fnBuf),
			cSize:      cSize,
			dataOffset: off,
		})
		off += cSize
	}

	if len(entries) == 0 {
		return nil, fmt.Errorf("tsc: no entries found")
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
			Size:           -1,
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
			Size:           -1,
			CompressedSize: it.cSize,
			Method:         "DCL Implode",
		}
		if err := dcl.ExtractEntry(r, it.dataOffset, it.cSize, entry, sink); err != nil {
			return fmt.Errorf("tsc: %w", err)
		}
	}
	return nil
}
