package pak

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	headerSize    = 12
	entrySize     = 64
	maxNameLength = 56
	magic         = "PACK"
)

func init() {
	format.Register(&Format{})
}

// Format implements Quake / idTech PAK (.pak) archive extraction.
type Format struct{}

func (f *Format) ID() string           { return "pak" }
func (f *Format) Name() string         { return "Quake PAK" }
func (f *Format) Extensions() []string { return []string{"pak"} }
func (f *Format) Headerless() bool     { return false }

type pakEntry struct {
	name   string
	offset int64
	size   int64
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < headerSize {
		return format.ProbeResult{}
	}
	var hdr [headerSize]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return format.ProbeResult{}
	}
	if !bytes.Equal(hdr[:4], []byte(magic)) {
		return format.ProbeResult{}
	}
	tableOff := int64(binary.LittleEndian.Uint32(hdr[4:8]))
	tableSize := int64(binary.LittleEndian.Uint32(hdr[8:12]))
	if tableSize%entrySize != 0 || tableOff < headerSize || tableOff+tableSize > size {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact}
}

func parseTable(r io.ReaderAt, size int64) ([]pakEntry, error) {
	if size < headerSize {
		return nil, fmt.Errorf("pak: archive too small (%d bytes)", size)
	}
	var hdr [headerSize]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, fmt.Errorf("pak: read header: %w", err)
	}
	if !bytes.Equal(hdr[:4], []byte(magic)) {
		return nil, fmt.Errorf("pak: invalid magic %q", hdr[:4])
	}

	tableOff := int64(binary.LittleEndian.Uint32(hdr[4:8]))
	tableSize := int64(binary.LittleEndian.Uint32(hdr[8:12]))
	if tableSize%entrySize != 0 {
		return nil, fmt.Errorf("pak: directory table size %d not divisible by %d", tableSize, entrySize)
	}
	if tableOff < headerSize || tableOff+tableSize > size {
		return nil, fmt.Errorf("pak: directory table [%d..%d] out of bounds (file size %d)", tableOff, tableOff+tableSize, size)
	}

	count := int(tableSize / entrySize)
	entries := make([]pakEntry, 0, count)
	var raw [entrySize]byte

	for i := 0; i < count; i++ {
		if _, err := r.ReadAt(raw[:], tableOff+int64(i)*entrySize); err != nil {
			return nil, fmt.Errorf("pak: read directory entry %d: %w", i, err)
		}
		nameBytes := raw[:maxNameLength]
		if idx := bytes.IndexByte(nameBytes, 0); idx != -1 {
			nameBytes = nameBytes[:idx]
		}
		eOff := int64(binary.LittleEndian.Uint32(raw[56:60]))
		eSize := int64(binary.LittleEndian.Uint32(raw[60:64]))
		if eOff < 0 || eOff+eSize > size {
			return nil, fmt.Errorf("pak: entry %q data [%d..%d] out of bounds", string(nameBytes), eOff, eOff+eSize)
		}
		entries = append(entries, pakEntry{
			name:   string(nameBytes),
			offset: eOff,
			size:   eSize,
		})
	}
	return entries, nil
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	items, err := parseTable(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(items))
	for i, it := range items {
		out[i] = format.Entry{
			Name:           it.name,
			Size:           it.size,
			CompressedSize: it.size,
			Method:         "Store",
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	items, err := parseTable(r, size)
	if err != nil {
		return err
	}
	for _, it := range items {
		sr := io.NewSectionReader(r, it.offset, it.size)
		entry := format.Entry{
			Name:           it.name,
			Size:           it.size,
			CompressedSize: it.size,
			Method:         "Store",
		}
		if err := sink.WriteEntry(entry, sr); err != nil {
			return err
		}
	}
	return nil
}
