// Package npack implements extraction for Symantec/Stac NPack ("MSTSM")
// single-block LZStac installer compressed files.
package npack

import (
	"bytes"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/lzstac"
	"github.com/sourcekris/goExtract/pkg/format"
)

const magic = "MSTSM"

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Symantec/Stac NPack compressed files.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "npack" }
func (f *Format) Name() string         { return "Symantec NPack" }
func (f *Format) Extensions() []string { return []string{"npk", "lzs"} }
func (f *Format) Headerless() bool     { return false }

func outputName(origName string) string {
	base := filepath.Base(origName)
	if base == "" || base == "." || base == "/" || base == `\` {
		return "output.bin"
	}
	low := strings.ToLower(base)
	for _, suf := range []string{".npk", ".lzs"} {
		if strings.HasSuffix(low, suf) && len(base) > len(suf) {
			return base[:len(base)-len(suf)]
		}
	}
	return base + ".out"
}

func decodeAll(r io.ReaderAt, size int64) ([]byte, error) {
	if size < 5 {
		return nil, fmt.Errorf("npack: file too short")
	}
	var head [5]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return nil, err
	}
	if string(head[:]) != magic {
		return nil, fmt.Errorf("npack: invalid magic")
	}
	src, err := archiveutil.ReadSlice(r, size, 5, size-5)
	if err != nil {
		return nil, err
	}
	out, _, err := lzstac.Decode(src, lzstac.Options{SingleBlock: true})
	if err != nil {
		return nil, fmt.Errorf("npack: %w", err)
	}
	return out, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 7 {
		return format.ProbeResult{}
	}
	var head [5]byte
	if _, err := r.ReadAt(head[:], 0); err != nil || string(head[:]) != magic {
		return format.ProbeResult{}
	}
	if size <= 8<<20 {
		src, err := archiveutil.ReadSlice(r, size, 5, size-5)
		if err != nil {
			return format.ProbeResult{}
		}
		if _, _, err := lzstac.Decode(src, lzstac.Options{SingleBlock: true, DisallowZeroBlocks: true}); err != nil {
			return format.ProbeResult{}
		}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	out, err := decodeAll(r, size)
	if err != nil {
		return nil, err
	}
	return []format.Entry{{
		Name:           outputName(opts.OriginalName),
		Size:           int64(len(out)),
		CompressedSize: size - 5,
		Method:         "LZStac",
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	out, err := decodeAll(r, size)
	if err != nil {
		return err
	}
	return sink.WriteEntry(format.Entry{
		Name:           outputName(opts.OriginalName),
		Size:           int64(len(out)),
		CompressedSize: size - 5,
		Method:         "LZStac",
	}, bytes.NewReader(out))
}
