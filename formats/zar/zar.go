package zar

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/sourcekris/goExtract/pkg/codec/dcl"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	footerMagic = "PT&"
	footerLen   = 7 // 4 unknown bytes + "PT&"
	maxNameLen  = 12
)

func init() {
	format.Register(&Format{})
}

// Format implements Zip-Archiv (.zar) archive extraction.
type Format struct{}

func (f *Format) ID() string           { return "zar" }
func (f *Format) Name() string         { return "Zip-Archiv (ZAR)" }
func (f *Format) Extensions() []string { return []string{"zar"} }
func (f *Format) Headerless() bool     { return false }

type zarEntry struct {
	name       string
	cSize      int64
	dataOffset int64
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < footerLen+6 {
		return format.ProbeResult{}
	}
	var magic [3]byte
	if _, err := r.ReadAt(magic[:], size-3); err != nil {
		return format.ProbeResult{}
	}
	if !bytes.Equal(magic[:], []byte(footerMagic)) {
		return format.ProbeResult{}
	}
	if _, err := parseDirectory(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact}
}

func parseDirectory(r io.ReaderAt, size int64) ([]zarEntry, error) {
	if size < footerLen+6 {
		return nil, fmt.Errorf("zar: archive too small (%d bytes)", size)
	}

	var magic [3]byte
	if _, err := r.ReadAt(magic[:], size-3); err != nil {
		return nil, fmt.Errorf("zar: read footer: %w", err)
	}
	if !bytes.Equal(magic[:], []byte(footerMagic)) {
		return nil, fmt.Errorf("zar: invalid footer signature %q", magic)
	}

	cursor := size - footerLen
	accounted := int64(footerLen)
	var revEntries []zarEntry

	for accounted < size {
		if cursor < 4 {
			return nil, fmt.Errorf("zar: truncated entry size at offset %d", cursor)
		}
		var sizeBuf [4]byte
		if _, err := r.ReadAt(sizeBuf[:], cursor-4); err != nil {
			return nil, fmt.Errorf("zar: read entry size: %w", err)
		}
		rawSize := int32(binary.LittleEndian.Uint32(sizeBuf[:]))
		cSize := int64(rawSize)
		if cSize < 0 {
			// Zip-Archiv (ZIP.EXE v2.6) negates the 32-bit compressed size for
			// binary / 4 KiB DCL dictionary members.
			cSize = -cSize
		}
		cursor -= 4
		accounted += 4

		// Scan backwards 1..12 bytes to locate the filename length tag (0x80 + fnLen).
		found := false
		var fnLen int
		var fnStart int64
		for cand := 1; cand <= maxNameLen; cand++ {
			tagPos := cursor - 1 - int64(cand)
			if tagPos < 0 {
				break
			}
			var tagBuf [1]byte
			if _, err := r.ReadAt(tagBuf[:], tagPos); err != nil {
				return nil, fmt.Errorf("zar: read filename tag: %w", err)
			}
			if int(tagBuf[0])-0x80 == cand {
				fnLen = cand
				fnStart = tagPos + 1
				cursor = tagPos
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("zar: filename length marker not found before offset %d", cursor)
		}

		fnBuf := make([]byte, fnLen)
		if _, err := r.ReadAt(fnBuf, fnStart); err != nil {
			return nil, fmt.Errorf("zar: read filename: %w", err)
		}
		for _, b := range fnBuf {
			if b < 0x20 || b > 0x7e {
				return nil, fmt.Errorf("zar: invalid filename byte 0x%02x", b)
			}
		}

		accounted += int64(fnLen) + 1 + cSize
		if accounted > size {
			return nil, fmt.Errorf("zar: entry %q exceeds archive bounds", string(fnBuf))
		}

		revEntries = append(revEntries, zarEntry{
			name:  string(fnBuf),
			cSize: cSize,
		})
	}

	if accounted != size || len(revEntries) == 0 {
		return nil, fmt.Errorf("zar: directory table does not match archive size")
	}

	// Reverse entries into stream order and assign data offsets starting at 0.
	entries := make([]zarEntry, len(revEntries))
	var dataOff int64
	for i := range revEntries {
		e := revEntries[len(revEntries)-1-i]
		e.dataOffset = dataOff
		dataOff += e.cSize
		entries[i] = e
	}
	if dataOff > cursor {
		return nil, fmt.Errorf("zar: compressed data overlaps directory table")
	}
	return entries, nil
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	items, err := parseDirectory(r, size)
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
	items, err := parseDirectory(r, size)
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
			return fmt.Errorf("zar: %w", err)
		}
	}
	return nil
}
