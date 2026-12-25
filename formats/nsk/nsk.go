package nsk

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/sourcekris/goExtract/pkg/codec/dcl"
	"github.com/sourcekris/goExtract/pkg/format"
)

const magic = "NSK"

func init() {
	format.Register(&Format{})
}

// Format implements NaShrinK (.nsk) archive extraction.
type Format struct{}

func (f *Format) ID() string           { return "nsk" }
func (f *Format) Name() string         { return "NaShrinK (NSK)" }
func (f *Format) Extensions() []string { return []string{"nsk"} }
func (f *Format) Headerless() bool     { return false }

type nskEntry struct {
	name       string
	cSize      int64
	uSize      int64
	dataOffset int64
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 18 {
		return format.ProbeResult{}
	}
	var hdr [3]byte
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

func parseEntries(r io.ReaderAt, size int64) ([]nskEntry, error) {
	if size < 18 {
		return nil, fmt.Errorf("nsk: archive too small (%d bytes)", size)
	}
	var entries []nskEntry
	var off int64

	for off < size {
		if off+17 > size {
			return nil, fmt.Errorf("nsk: truncated member header at offset %d", off)
		}
		var hdr [17]byte
		if _, err := r.ReadAt(hdr[:], off); err != nil {
			return nil, fmt.Errorf("nsk: read header at %d: %w", off, err)
		}
		if !bytes.Equal(hdr[:3], []byte(magic)) {
			return nil, fmt.Errorf("nsk: invalid signature %q at offset %d", hdr[:3], off)
		}

		meta := hdr[3:]
		cSize := int64(binary.LittleEndian.Uint32(meta[:4]))
		uSize := int64(binary.LittleEndian.Uint32(meta[9:13]))
		fnSize := int(meta[13])
		if fnSize == 0 {
			return nil, fmt.Errorf("nsk: zero filename length at offset %d", off)
		}
		off += 17

		if off+int64(fnSize) > size {
			return nil, fmt.Errorf("nsk: truncated filename at offset %d", off)
		}
		fnBuf := make([]byte, fnSize)
		if _, err := r.ReadAt(fnBuf, off); err != nil {
			return nil, fmt.Errorf("nsk: read filename: %w", err)
		}
		off += int64(fnSize)

		if off+cSize > size {
			return nil, fmt.Errorf("nsk: entry %q compressed data exceeds archive size", string(fnBuf))
		}
		entries = append(entries, nskEntry{
			name:       string(fnBuf),
			cSize:      cSize,
			uSize:      uSize,
			dataOffset: off,
		})
		off += cSize
	}

	if len(entries) == 0 {
		return nil, fmt.Errorf("nsk: no entries found")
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
			return fmt.Errorf("nsk: %w", err)
		}
	}
	return nil
}
