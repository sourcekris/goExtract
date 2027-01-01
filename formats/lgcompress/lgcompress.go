// Package lgcompress implements extraction for Logitech Compress (LGEXPAND v2)
// single-file PKWARE DCL Implode archives.
package lgcompress

import (
	"encoding/binary"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/dcl"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Logitech Compress files.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "lgcompress" }
func (f *Format) Name() string         { return "Logitech Compress" }
func (f *Format) Extensions() []string { return []string{} }
func (f *Format) Headerless() bool     { return false }

type lgHeader struct {
	missingChar byte
	flags       byte
	origSize    int64
}

func parseHeader(r io.ReaderAt, size int64) (*lgHeader, error) {
	if size < 12 {
		return nil, fmt.Errorf("lgcompress: file too short")
	}
	var hdr [10]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if hdr[0] != 0xDA || hdr[1] != 0xFA {
		return nil, fmt.Errorf("lgcompress: invalid signature")
	}
	// Logitech Compress v2 embeds a PKWARE DCL Implode stream starting at offset 8
	// with binary literal mode (0x00) and 4 KiB dictionary (0x06).
	if hdr[8] != 0x00 || hdr[9] != 0x06 {
		return nil, fmt.Errorf("lgcompress: invalid DCL stream header")
	}
	origSize := int64(binary.LittleEndian.Uint32(hdr[4:8]))
	if _, err := archiveutil.CheckOutputSize(origSize, 0); err != nil {
		return nil, fmt.Errorf("lgcompress: %w", err)
	}
	return &lgHeader{
		missingChar: hdr[2],
		flags:       hdr[3],
		origSize:    origSize,
	}, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if _, err := parseHeader(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    "Logitech Compress",
	}
}

func outputName(h *lgHeader, origName string) string {
	base := filepath.Base(origName)
	if base == "" || base == "." || base == "/" || base == `\` {
		return "unpacked.bin"
	}
	if h.missingChar >= 0x21 && h.missingChar <= 0x7E {
		runes := []rune(base)
		if len(runes) > 1 {
			last := runes[len(runes)-1]
			if last == '_' || last == '$' || last == '\u203e' || last == '~' {
				return string(runes[:len(runes)-1]) + string(h.missingChar)
			}
		}
	}
	if strings.HasSuffix(base, "_") && len(base) > 1 {
		return base[:len(base)-1]
	}
	return base + ".out"
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	h, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	return []format.Entry{{
		Name:           outputName(h, opts.OriginalName),
		Size:           h.origSize,
		CompressedSize: size - 8,
		Method:         "DCL-Implode",
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	h, err := parseHeader(r, size)
	if err != nil {
		return err
	}
	entry := format.Entry{
		Name:           outputName(h, opts.OriginalName),
		Size:           h.origSize,
		CompressedSize: size - 8,
		Method:         "DCL-Implode",
	}
	return dcl.ExtractEntry(r, 8, size-8, entry, sink)
}
