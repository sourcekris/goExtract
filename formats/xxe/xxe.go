package xxe

import (
	"io"

	"github.com/sourcekris/goExtract/pkg/codec/lineenc"
	"github.com/sourcekris/goExtract/pkg/format"
)

const xxAlphabet = "+-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

var xxDecodeTab [256]int8

var xxSpec = lineenc.Spec{
	ID:     "xxe",
	Method: "XXencode",
	DecodeChar: func(b byte) (byte, bool) {
		v := xxDecodeTab[b]
		if v < 0 {
			return 0, false
		}
		return byte(v), true
	},
	IsZeroLine: func(line string) bool { return line == "" || line == "+" },
}

func init() {
	for i := range xxDecodeTab {
		xxDecodeTab[i] = -1
	}
	for i := 0; i < len(xxAlphabet); i++ {
		xxDecodeTab[xxAlphabet[i]] = int8(i)
	}
	format.Register(&Format{})
}

// Format implements XXencode (.xxe / .xx) extraction.
type Format struct{}

func (f *Format) ID() string           { return "xxe" }
func (f *Format) Name() string         { return "XXencode (XXE)" }
func (f *Format) Extensions() []string { return []string{"xxe", "xxenc", "xx"} }
func (f *Format) Headerless() bool     { return false }

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if !xxSpec.Probe(r, size) {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	return xxSpec.List(r, size)
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	return xxSpec.Extract(r, size, sink)
}
