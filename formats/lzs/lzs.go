package lzs

import (
	"io"

	"github.com/sourcekris/goExtract/pkg/codec/lzhuf"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements Kazuhiko Miki's LArc (.lzs) archive extraction (-lzs-, -lz4-, -lz5-).
type Format struct{}

func (f *Format) ID() string           { return "lzs" }
func (f *Format) Name() string         { return "LArc (LZS)" }
func (f *Format) Extensions() []string { return []string{"lzs"} }
func (f *Format) Headerless() bool     { return false }

func acceptMethod(m string) bool {
	return m == "-lzs-" || m == "-lz4-" || m == "-lz5-"
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	return lzhuf.ProbeArchive(r, size, acceptMethod)
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	return lzhuf.ListArchive(r, size, acceptMethod)
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	return lzhuf.ExtractArchive(r, size, sink, acceptMethod)
}
