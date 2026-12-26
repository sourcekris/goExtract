package mozmar

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	marHeaderSize  = 8
	maxMarIndex    = 32 << 20
	maxMarEntries  = 100000
)

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for Mozilla ARchive (MAR1, .mar) update
// packages (Firefox, Thunderbird, SeaMonkey), distinct from Melting Pot Archiver
// ("mar") and Micrognosis ("micrognosis").
type Format struct{}

func (f *Format) ID() string           { return "mozmar" }
func (f *Format) Name() string         { return "Mozilla MAR" }
func (f *Format) Extensions() []string { return []string{"mar"} }
func (f *Format) Headerless() bool     { return false }

type marEntry struct {
	name   string
	offset int64
	size   int64
	flags  uint32
}

func parseMAR(r io.ReaderAt, size int64) ([]marEntry, error) {
	if size < marHeaderSize+4 {
		return nil, errors.New("mozmar: file too small")
	}
	var hdr [marHeaderSize]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if string(hdr[0:4]) != "MAR1" {
		return nil, errors.New("mozmar: invalid magic")
	}
	idxOff := int64(binary.BigEndian.Uint32(hdr[4:8]))
	if idxOff < marHeaderSize || idxOff+4 > size {
		return nil, fmt.Errorf("mozmar: index offset %d out of bounds", idxOff)
	}

	var idxSzBuf [4]byte
	if _, err := r.ReadAt(idxSzBuf[:], idxOff); err != nil {
		return nil, err
	}
	idxSize := int64(binary.BigEndian.Uint32(idxSzBuf[:]))
	if idxSize <= 0 || idxSize > maxMarIndex || idxOff+4+idxSize > size {
		return nil, fmt.Errorf("mozmar: invalid index size %d", idxSize)
	}

	idxBuf, err := archiveutil.ReadSlice(r, size, idxOff+4, idxSize)
	if err != nil {
		return nil, err
	}

	var entries []marEntry
	pos := 0
	for pos < len(idxBuf) && len(entries) < maxMarEntries {
		if pos+13 > len(idxBuf) {
			return nil, errors.New("mozmar: truncated index entry")
		}
		cOff := int64(binary.BigEndian.Uint32(idxBuf[pos : pos+4]))
		cSize := int64(binary.BigEndian.Uint32(idxBuf[pos+4 : pos+8]))
		flags := binary.BigEndian.Uint32(idxBuf[pos+8 : pos+12])
		pos += 12
		nul := bytes.IndexByte(idxBuf[pos:], 0)
		if nul < 0 {
			return nil, errors.New("mozmar: unterminated entry filename")
		}
		name, err := archiveutil.CleanName(idxBuf[pos : pos+nul])
		if err != nil {
			return nil, fmt.Errorf("mozmar: %w", err)
		}
		pos += nul + 1

		if cOff < marHeaderSize || cSize < 0 || cOff > size || cSize > size-cOff {
			return nil, fmt.Errorf("mozmar: entry %q payload out of bounds", name)
		}
		entries = append(entries, marEntry{name: name, offset: cOff, size: cSize, flags: flags})
	}
	if len(entries) == 0 {
		return nil, errors.New("mozmar: empty index")
	}
	return entries, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if _, err := parseMAR(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact, Variant: "MAR1"}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	ents, err := parseMAR(r, size)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(ents))
	for i, e := range ents {
		out[i] = format.Entry{
			Name:           e.name,
			Size:           e.size,
			CompressedSize: e.size,
			Method:         "Store",
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	ents, err := parseMAR(r, size)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if _, err := archiveutil.CheckOutputSize(e.size, 0); err != nil {
			return fmt.Errorf("mozmar: %w", err)
		}
		entry := format.Entry{
			Name:           e.name,
			Size:           e.size,
			CompressedSize: e.size,
			Method:         "Store",
		}
		if err := sink.WriteEntry(entry, io.NewSectionReader(r, e.offset, e.size)); err != nil {
			return err
		}
	}
	return nil
}
