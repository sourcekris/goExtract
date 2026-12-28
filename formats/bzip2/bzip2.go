package bzip2

import (
	"bytes"
	"compress/bzip2"
	"fmt"
	"io"
	"strings"

	tarfmt "github.com/sourcekris/goExtract/formats/tar"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements native BZip2 (.bz2) and compound .tar.bz2 / .tbz2 extraction
// using Go's compress/bzip2 and archive/tar.
type Format struct{}

func (f *Format) ID() string           { return "bzip2" }
func (f *Format) Name() string         { return "BZip2 Compressed File" }
func (f *Format) Extensions() []string { return []string{"bz2", "tbz2", "tbz"} }
func (f *Format) Headerless() bool     { return false }

var (
	bz2BlockMagic = []byte{0x31, 0x41, 0x59, 0x26, 0x53, 0x59} // pi digits "1AY&SY"
	bz2EmptyMagic = []byte{0x17, 0x72, 0x45, 0x38, 0x50, 0x90} // sqrt(pi) end-of-stream
)

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 14 {
		return format.ProbeResult{}
	}
	var hdr [10]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return format.ProbeResult{}
	}
	if hdr[0] != 'B' || hdr[1] != 'Z' || hdr[2] != 'h' || hdr[3] < '1' || hdr[3] > '9' {
		return format.ProbeResult{}
	}
	if !bytes.Equal(hdr[4:10], bz2BlockMagic) && !bytes.Equal(hdr[4:10], bz2EmptyMagic) {
		return format.ProbeResult{}
	}

	bz := bzip2.NewReader(io.NewSectionReader(r, 0, size))
	var peek [512]byte
	n, err := io.ReadFull(bz, peek[:])
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return format.ProbeResult{}
	}
	variant := "bzip2"
	if n == 512 {
		if _, ok := tarfmt.IsTarHeader(peek[:]); ok {
			variant = "tar.bz2"
		}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    variant,
	}
}

func derivedOutputName(origName string) string {
	if origName != "" {
		low := strings.ToLower(origName)
		if strings.HasSuffix(low, ".bz2") && len(origName) > 4 {
			return origName[:len(origName)-4]
		}
		return origName + ".out"
	}
	return "output"
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	bz := bzip2.NewReader(io.NewSectionReader(r, 0, size))
	var peek [512]byte
	n, err := io.ReadFull(bz, peek[:])
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return nil, fmt.Errorf("bzip2: decompress: %w", err)
	}
	if n == 512 {
		if _, ok := tarfmt.IsTarHeader(peek[:]); ok {
			return tarfmt.ListStream(io.MultiReader(bytes.NewReader(peek[:n]), bz))
		}
	}
	return []format.Entry{{
		Name:           derivedOutputName(opts.OriginalName),
		Size:           -1,
		CompressedSize: size,
		Method:         "BZip2",
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	bz := bzip2.NewReader(io.NewSectionReader(r, 0, size))
	var peek [512]byte
	n, err := io.ReadFull(bz, peek[:])
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return fmt.Errorf("bzip2: decompress: %w", err)
	}
	stream := io.MultiReader(bytes.NewReader(peek[:n]), bz)
	if n == 512 {
		if _, ok := tarfmt.IsTarHeader(peek[:]); ok {
			return tarfmt.ExtractStream(stream, sink)
		}
	}
	entry := format.Entry{
		Name:           derivedOutputName(opts.OriginalName),
		Size:           -1,
		CompressedSize: size,
		Method:         "BZip2",
	}
	return sink.WriteEntry(entry, stream)
}
