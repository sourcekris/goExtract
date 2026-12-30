// Package lzs221 implements extraction for Stac Electronics LZS221 ("sTaC")
// multi-block LZStac single-file compressed archives.
package lzs221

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

const magic = "sTaC"

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Stac LZS221 compressed files.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "lzs221" }
func (f *Format) Name() string         { return "Stac LZS221" }
func (f *Format) Extensions() []string { return []string{"lzs", "221"} }
func (f *Format) Headerless() bool     { return false }

func outputName(origName string) string {
	base := filepath.Base(origName)
	if base == "" || base == "." || base == "/" || base == `\` {
		return "output.bin"
	}
	low := strings.ToLower(base)
	for _, suf := range []string{".lzs", ".221"} {
		if strings.HasSuffix(low, suf) && len(base) > len(suf) {
			return base[:len(base)-len(suf)]
		}
	}
	return base + ".out"
}

func decodeAll(r io.ReaderAt, size int64) ([]byte, error) {
	if size < 4 {
		return nil, fmt.Errorf("lzs221: file too short")
	}
	var head [4]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return nil, err
	}
	if string(head[:]) != magic {
		return nil, fmt.Errorf("lzs221: invalid magic")
	}
	src, err := archiveutil.ReadSlice(r, size, 4, size-4)
	if err != nil {
		return nil, err
	}
	out, _, err := lzstac.Decode(src, lzstac.Options{SingleBlock: false})
	if err != nil {
		return nil, fmt.Errorf("lzs221: %w", err)
	}
	return out, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 6 {
		return format.ProbeResult{}
	}
	var head [4]byte
	if _, err := r.ReadAt(head[:], 0); err != nil || string(head[:]) != magic {
		return format.ProbeResult{}
	}
	// Verify at least the first block (or full stream for modest files) decodes cleanly.
	if size <= 4<<20 {
		src, err := archiveutil.ReadSlice(r, size, 4, size-4)
		if err != nil {
			return format.ProbeResult{}
		}
		if _, _, err := lzstac.Decode(src, lzstac.Options{SingleBlock: false, DisallowZeroBlocks: true}); err != nil {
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
		CompressedSize: size - 4,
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
		CompressedSize: size - 4,
		Method:         "LZStac",
	}, bytes.NewReader(out))
}
