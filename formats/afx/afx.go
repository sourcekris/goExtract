// Package afx implements extraction for Atari ST AFX ("-afx-") LHA-wrapped
// Okumura 4 KiB LZSS compressed files.
package afx

import (
	"io"

	"github.com/sourcekris/goExtract/pkg/codec/lzhuf"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Atari ST AFX ("-afx-") archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "afx" }
func (f *Format) Name() string         { return "Atari ST AFX" }
func (f *Format) Extensions() []string { return []string{"afx"} }
func (f *Format) Headerless() bool     { return false }

func acceptMethod(m string) bool {
	return m == "-afx-"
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
