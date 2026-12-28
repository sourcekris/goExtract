package gzip

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	tarfmt "github.com/sourcekris/goExtract/formats/tar"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements native GZIP (.gz) and compound .tar.gz / .tgz extraction
// using Go's compress/gzip and archive/tar.
type Format struct{}

func (f *Format) ID() string           { return "gzip" }
func (f *Format) Name() string         { return "GZIP Compressed File" }
func (f *Format) Extensions() []string { return []string{"gz", "tgz"} }
func (f *Format) Headerless() bool     { return false }

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 18 {
		return format.ProbeResult{}
	}
	var magic [3]byte
	if _, err := r.ReadAt(magic[:], 0); err != nil {
		return format.ProbeResult{}
	}
	if magic[0] != 0x1f || magic[1] != 0x8b || magic[2] != 0x08 {
		return format.ProbeResult{}
	}
	gz, err := gzip.NewReader(io.NewSectionReader(r, 0, size))
	if err != nil {
		return format.ProbeResult{}
	}
	defer gz.Close()

	var peek [512]byte
	n, _ := io.ReadFull(gz, peek[:])
	variant := "gzip"
	if n == 512 {
		if _, ok := tarfmt.IsTarHeader(peek[:]); ok {
			variant = "tar.gz"
		}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    variant,
	}
}

func derivedOutputName(headerName, origName string) string {
	if headerName != "" {
		base := filepath.Base(strings.ReplaceAll(headerName, "\\", "/"))
		if base != "" && base != "." && base != "/" {
			return base
		}
	}
	if origName != "" {
		low := strings.ToLower(origName)
		if strings.HasSuffix(low, ".gz") && len(origName) > 3 {
			return origName[:len(origName)-3]
		}
		return origName + ".out"
	}
	return "output"
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	gz, err := gzip.NewReader(io.NewSectionReader(r, 0, size))
	if err != nil {
		return nil, fmt.Errorf("gzip: open: %w", err)
	}
	defer gz.Close()

	var peek [512]byte
	n, _ := io.ReadFull(gz, peek[:])
	if n == 512 {
		if _, ok := tarfmt.IsTarHeader(peek[:]); ok {
			return tarfmt.ListStream(io.MultiReader(bytes.NewReader(peek[:n]), gz))
		}
	}

	var isize int64 = -1
	if size >= 18 {
		var tr [8]byte
		if _, err := r.ReadAt(tr[:], size-8); err == nil {
			isize = int64(binary.LittleEndian.Uint32(tr[4:8]))
		}
	}
	return []format.Entry{{
		Name:           derivedOutputName(gz.Header.Name, opts.OriginalName),
		Size:           isize,
		CompressedSize: size,
		ModTime:        gz.Header.ModTime,
		Method:         "Deflate (GZIP)",
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	gz, err := gzip.NewReader(io.NewSectionReader(r, 0, size))
	if err != nil {
		return fmt.Errorf("gzip: open: %w", err)
	}
	defer gz.Close()

	var peek [512]byte
	n, rerr := io.ReadFull(gz, peek[:])
	if rerr != nil && rerr != io.EOF && rerr != io.ErrUnexpectedEOF {
		return fmt.Errorf("gzip: decompress: %w", rerr)
	}
	stream := io.MultiReader(bytes.NewReader(peek[:n]), gz)
	if n == 512 {
		if _, ok := tarfmt.IsTarHeader(peek[:]); ok {
			return tarfmt.ExtractStream(stream, sink)
		}
	}

	var isize int64 = -1
	if size >= 18 {
		var tr [8]byte
		if _, err := r.ReadAt(tr[:], size-8); err == nil {
			isize = int64(binary.LittleEndian.Uint32(tr[4:8]))
		}
	}
	entry := format.Entry{
		Name:           derivedOutputName(gz.Header.Name, opts.OriginalName),
		Size:           isize,
		CompressedSize: size,
		ModTime:        gz.Header.ModTime,
		Method:         "Deflate (GZIP)",
	}
	return sink.WriteEntry(entry, stream)
}
