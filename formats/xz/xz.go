package xz

import (
	"bytes"
	"fmt"
	"io"
	"strings"

	tarfmt "github.com/sourcekris/goExtract/formats/tar"
	"github.com/sourcekris/goExtract/pkg/codec/lzma"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements native XZ (.xz) and compound .tar.xz / .txz extraction
// using pure-Go pkg/codec/lzma and archive/tar.
type Format struct{}

func (f *Format) ID() string           { return "xz" }
func (f *Format) Name() string         { return "XZ Compressed File" }
func (f *Format) Extensions() []string { return []string{"xz", "txz"} }
func (f *Format) Headerless() bool     { return false }

var xzMagic = []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 12 {
		return format.ProbeResult{}
	}
	var magic [6]byte
	if _, err := r.ReadAt(magic[:], 0); err != nil {
		return format.ProbeResult{}
	}
	if !bytes.Equal(magic[:], xzMagic) {
		return format.ProbeResult{}
	}
	xr, err := lzma.NewXZReader(io.NewSectionReader(r, 0, size))
	if err != nil {
		return format.ProbeResult{}
	}
	var peek [512]byte
	n, err := io.ReadFull(xr, peek[:])
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return format.ProbeResult{}
	}
	variant := "xz"
	if n == 512 {
		if _, ok := tarfmt.IsTarHeader(peek[:]); ok {
			variant = "tar.xz"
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
		if strings.HasSuffix(low, ".xz") && len(origName) > 3 {
			return origName[:len(origName)-3]
		}
		return origName + ".out"
	}
	return "output"
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	xr, err := lzma.NewXZReader(io.NewSectionReader(r, 0, size))
	if err != nil {
		return nil, fmt.Errorf("xz: open: %w", err)
	}
	var peek [512]byte
	n, err := io.ReadFull(xr, peek[:])
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return nil, fmt.Errorf("xz: decompress: %w", err)
	}
	if n == 512 {
		if _, ok := tarfmt.IsTarHeader(peek[:]); ok {
			return tarfmt.ListStream(io.MultiReader(bytes.NewReader(peek[:n]), xr))
		}
	}
	return []format.Entry{{
		Name:           derivedOutputName(opts.OriginalName),
		Size:           -1,
		CompressedSize: size,
		Method:         "LZMA2 (XZ)",
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	xr, err := lzma.NewXZReader(io.NewSectionReader(r, 0, size))
	if err != nil {
		return fmt.Errorf("xz: open: %w", err)
	}
	var peek [512]byte
	n, err := io.ReadFull(xr, peek[:])
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return fmt.Errorf("xz: decompress: %w", err)
	}
	stream := io.MultiReader(bytes.NewReader(peek[:n]), xr)
	if n == 512 {
		if _, ok := tarfmt.IsTarHeader(peek[:]); ok {
			return tarfmt.ExtractStream(stream, sink)
		}
	}
	entry := format.Entry{
		Name:           derivedOutputName(opts.OriginalName),
		Size:           -1,
		CompressedSize: size,
		Method:         "LZMA2 (XZ)",
	}
	return sink.WriteEntry(entry, stream)
}
