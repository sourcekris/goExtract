package uue

import (
	"io"

	"github.com/sourcekris/goExtract/pkg/codec/lineenc"
	"github.com/sourcekris/goExtract/pkg/format"
)

var uuSpec = lineenc.Spec{
	ID:                "uue",
	Method:            "UUencode",
	DecodeChar:        uuVal,
	IsZeroLine:        func(line string) bool { return line == "" || line == "`" || line == "``" || line == " " || line == "  " },
	RejectMetaFX:      true,
	AllowLineChecksum: true,
}

func uuVal(b byte) (byte, bool) {
	if b < 0x20 || b > 0x60 {
		return 0, false
	}
	return (b - 0x20) & 0x3f, true
}

func init() {
	format.Register(&Format{})
}

// Format implements Unix UUencode (.uue / .uu) extraction.
type Format struct{}

func (f *Format) ID() string           { return "uue" }
func (f *Format) Name() string         { return "UUencode (UUE)" }
func (f *Format) Extensions() []string { return []string{"uue", "uu"} }
func (f *Format) Headerless() bool     { return false }

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if !uuSpec.Probe(r, size) {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	return uuSpec.List(r, size)
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	return uuSpec.Extract(r, size, sink)
}
