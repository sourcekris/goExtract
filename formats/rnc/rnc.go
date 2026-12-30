// Package rnc implements extraction for Rob Northen Compression (Pro-Pack)
// single-file compressed streams (RNC\x01 old/new and RNC\x02 old/new).
package rnc

import (
	"bytes"
	"io"
	"path/filepath"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	rncdec "github.com/sourcekris/goExtract/pkg/codec/rnc"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for standalone Rob Northen RNC files.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "rnc" }
func (f *Format) Name() string         { return "Rob Northen Compression (RNC)" }
func (f *Format) Extensions() []string { return []string{"rnc"} }
func (f *Format) Headerless() bool     { return false }

func outputName(origName string) string {
	base := filepath.Base(origName)
	if base == "" || base == "." || base == "/" || base == `\` {
		return "output.bin"
	}
	low := strings.ToLower(base)
	for _, suf := range []string{".rnc1", ".rnc2", ".rnc"} {
		if strings.HasSuffix(low, suf) && len(base) > len(suf) {
			return base[:len(base)-len(suf)]
		}
	}
	return base + ".out"
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 12 || size > archiveutil.DefaultMaxMemberBytes {
		return format.ProbeResult{}
	}
	var sig [4]byte
	if _, err := r.ReadAt(sig[:], 0); err != nil {
		return format.ProbeResult{}
	}
	s := string(sig[:])
	if s != "RNC\x01" && s != "RNC\x02" && s != "...\x01" {
		return format.ProbeResult{}
	}
	data, err := archiveutil.ReadSlice(r, size, 0, size)
	if err != nil {
		return format.ProbeResult{}
	}
	hdr, err := rncdec.ParseHeader(data, false)
	if err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    hdr.Version.String(),
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	data, err := archiveutil.ReadSlice(r, size, 0, size)
	if err != nil {
		return nil, err
	}
	hdr, err := rncdec.ParseHeader(data, false)
	if err != nil {
		return nil, err
	}
	return []format.Entry{{
		Name:           outputName(opts.OriginalName),
		Size:           int64(hdr.RawSize),
		CompressedSize: int64(hdr.PackedSize),
		Method:         hdr.Version.String(),
		CRC:            uint32(hdr.RawCRC),
		HasCRC:         hdr.HasCRC,
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	data, err := archiveutil.ReadSlice(r, size, 0, size)
	if err != nil {
		return err
	}
	raw, hdr, err := rncdec.Decode(data, false)
	if err != nil {
		return err
	}
	return sink.WriteEntry(format.Entry{
		Name:           outputName(opts.OriginalName),
		Size:           int64(len(raw)),
		CompressedSize: int64(hdr.PackedSize),
		Method:         hdr.Version.String(),
		CRC:            uint32(hdr.RawCRC),
		HasCRC:         hdr.HasCRC,
	}, bytes.NewReader(raw))
}
