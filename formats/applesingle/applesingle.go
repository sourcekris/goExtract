package applesingle

import (
	"fmt"
	"io"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/applesd"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements RFC 1740 AppleSingle (.as) extraction.
type Format struct{}

func (f *Format) ID() string           { return "applesingle" }
func (f *Format) Name() string         { return "AppleSingle" }
func (f *Format) Extensions() []string { return []string{"as"} }
func (f *Format) Headerless() bool     { return false }

func parseArchive(r io.ReaderAt, size int64) (*applesd.Container, error) {
	c, err := applesd.Parse(r, size, applesd.MagicSingleBE, applesd.MagicSingleLE, "applesingle")
	if err != nil {
		return nil, err
	}
	if c.DataFork == nil {
		return nil, fmt.Errorf("applesingle: no data fork entry found")
	}
	return c, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	c, err := parseArchive(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact, Variant: c.Version}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	c, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	name := c.Name
	if name == "" {
		name = format.DeriveSingleFileName(opts.OriginalName, f.Extensions())
	}
	return []format.Entry{{
		Name:           name,
		Size:           c.DataFork.Length,
		CompressedSize: c.DataFork.Length,
		ModTime:        c.ModTime,
		Method:         "Store",
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	c, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	if _, err := archiveutil.CheckOutputSize(c.DataFork.Length, 0); err != nil {
		return fmt.Errorf("applesingle: %w", err)
	}
	name := c.Name
	if name == "" {
		name = format.DeriveSingleFileName(opts.OriginalName, f.Extensions())
	}
	entry := format.Entry{
		Name:           name,
		Size:           c.DataFork.Length,
		CompressedSize: c.DataFork.Length,
		ModTime:        c.ModTime,
		Method:         "Store",
	}
	return sink.WriteEntry(entry, io.NewSectionReader(r, c.DataFork.Offset, c.DataFork.Length))
}
