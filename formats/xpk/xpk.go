// Package xpk implements extraction for Amiga XPK ("XPKF") chunked compressed
// files across 45+ sub-codecs (SQSH, NUKE, DUKE, MASH, SHRI, SHR3, LHLB,
// PPMQ, SASC, SHSC, ARTM, LZCB, ELZX, SLZX, CRM2, CRMS, IMPL, PWPK, GZIP,
// BZP2, BLZW, ZENO, HFMN, HUFF, SDHC, SMPL, and more).
package xpk

import (
	"bytes"
	"io"
	"path/filepath"
	"strings"

	"github.com/sourcekris/goExtract/formats/crm"
	"github.com/sourcekris/goExtract/formats/imploder"
	"github.com/sourcekris/goExtract/formats/packdev"
	"github.com/sourcekris/goExtract/formats/powerpacker"
	"github.com/sourcekris/goExtract/pkg/archiveutil"
	codec "github.com/sourcekris/goExtract/pkg/codec/xpk"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	codec.RegisterSubCodec("CRM2", func(_ string, chunk, dst, _ []byte, _ *any, _ int) error {
		return crm.DecodeXPKChunk(chunk, dst)
	})
	codec.RegisterSubCodec("CRMS", func(_ string, chunk, dst, _ []byte, _ *any, _ int) error {
		return crm.DecodeXPKChunk(chunk, dst)
	})
	codec.RegisterSubCodec("IMPL", func(_ string, chunk, dst, _ []byte, _ *any, _ int) error {
		return imploder.DecodeXPKChunk(chunk, dst)
	})
	codec.RegisterSubCodec("PWPK", func(_ string, chunk, dst, _ []byte, state *any, _ int) error {
		return powerpacker.DecodeXPKChunk(chunk, dst, state)
	})

	packdev.XPKDecoder = codec.DecodeWithSize
	format.Register(&Format{})
}

// Format implements format.Format for Amiga XPKF files.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "xpk" }
func (f *Format) Name() string         { return "Amiga XPK" }
func (f *Format) Extensions() []string { return []string{"xpk", "xpkf"} }
func (f *Format) Headerless() bool     { return false }

func outputName(origName string) string {
	base := filepath.Base(origName)
	if base == "" || base == "." || base == "/" || base == `\` {
		return "output.bin"
	}
	low := strings.ToLower(base)
	for _, suf := range []string{".xpkf", ".xpk"} {
		if strings.HasSuffix(low, suf) && len(base) > len(suf) {
			return base[:len(base)-len(suf)]
		}
	}
	return base + ".out"
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	h, err := codec.ParseHeaderReader(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    h.Type,
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	h, err := codec.ParseHeaderReader(r, size)
	if err != nil {
		return nil, err
	}
	method := "XPK-" + h.Type
	if h.Encrypted {
		method += " (encrypted)"
	}
	return []format.Entry{{
		Name:           outputName(opts.OriginalName),
		Size:           int64(h.RawSize),
		CompressedSize: int64(h.PackedSize) + 8,
		Method:         method,
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	h, err := codec.ParseHeaderReader(r, size)
	if err != nil {
		return err
	}
	data, err := archiveutil.ReadSlice(r, size, 0, int64(h.PackedSize)+8)
	if err != nil {
		return err
	}
	raw, hdr, _, err := codec.Decode(data)
	if err != nil {
		return err
	}
	return sink.WriteEntry(format.Entry{
		Name:           outputName(opts.OriginalName),
		Size:           int64(len(raw)),
		CompressedSize: int64(hdr.PackedSize) + 8,
		Method:         "XPK-" + hdr.Type,
	}, bytes.NewReader(raw))
}
