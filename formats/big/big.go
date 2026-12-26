package big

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
	bigHeaderSize = 16
	maxBigFiles   = 100000
)

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for Electronic Arts BIG / VIV (.big, .viv)
// archives (Command & Conquer, Need for Speed, Battle for Middle-Earth: BIGF/BIG4/BIG2).
type Format struct{}

func (f *Format) ID() string           { return "big" }
func (f *Format) Name() string         { return "EA BIG / VIV" }
func (f *Format) Extensions() []string { return []string{"big", "viv"} }
func (f *Format) Headerless() bool     { return false }

type bigEntry struct {
	name   string
	offset int64
	size   int64
}

func parseBIG(r io.ReaderAt, size int64) (variant string, entries []bigEntry, err error) {
	if size < bigHeaderSize {
		return "", nil, errors.New("big: file too small")
	}
	var hdr [bigHeaderSize]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return "", nil, err
	}
	sig := string(hdr[0:4])
	if sig != "BIGF" && sig != "BIG4" && sig != "BIG2" {
		return "", nil, errors.New("big: invalid magic")
	}
	// Archive size is little-endian in C&C BIGF/BIG4 and big-endian in NFS VIV BIGF.
	archSizeLE := int64(binary.LittleEndian.Uint32(hdr[4:8]))
	archSizeBE := int64(binary.BigEndian.Uint32(hdr[4:8]))
	if archSizeLE != size && archSizeBE != size && (archSizeLE < bigHeaderSize || archSizeLE > size) && (archSizeBE < bigHeaderSize || archSizeBE > size) {
		return "", nil, errors.New("big: archive size header mismatch")
	}

	numFiles := int64(binary.BigEndian.Uint32(hdr[8:12]))
	firstOff := int64(binary.BigEndian.Uint32(hdr[12:16]))
	if numFiles < 1 || numFiles > maxBigFiles {
		return "", nil, fmt.Errorf("big: invalid file count %d", numFiles)
	}
	if firstOff < bigHeaderSize || firstOff > size {
		return "", nil, fmt.Errorf("big: index end offset %d out of bounds", firstOff)
	}

	indexBuf, err := archiveutil.ReadSlice(r, size, bigHeaderSize, firstOff-bigHeaderSize)
	if err != nil {
		return "", nil, err
	}

	entries = make([]bigEntry, 0, int(numFiles))
	pos := 0
	for i := int64(0); i < numFiles; i++ {
		if pos+9 > len(indexBuf) {
			return "", nil, fmt.Errorf("big: truncated index entry %d", i)
		}
		fOff := int64(binary.BigEndian.Uint32(indexBuf[pos : pos+4]))
		fSize := int64(binary.BigEndian.Uint32(indexBuf[pos+4 : pos+8]))
		pos += 8
		nul := bytes.IndexByte(indexBuf[pos:], 0)
		if nul < 0 {
			return "", nil, fmt.Errorf("big: unterminated filename in entry %d", i)
		}
		name, err := archiveutil.CleanName(indexBuf[pos : pos+nul])
		if err != nil {
			return "", nil, fmt.Errorf("big: entry %d: %w", i, err)
		}
		pos += nul + 1
		if fOff < 0 || fSize < 0 || fOff > size || fSize > size-fOff {
			return "", nil, fmt.Errorf("big: entry %q payload out of bounds", name)
		}
		entries = append(entries, bigEntry{name: name, offset: fOff, size: fSize})
	}
	return sig, entries, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	sig, _, err := parseBIG(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact, Variant: sig}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	_, ents, err := parseBIG(r, size)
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
	_, ents, err := parseBIG(r, size)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if _, err := archiveutil.CheckOutputSize(e.size, 0); err != nil {
			return fmt.Errorf("big: %w", err)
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
