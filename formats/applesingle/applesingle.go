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
	if c.DataFork == nil && c.RsrcFork == nil {
		return nil, fmt.Errorf("applesingle: no data or resource fork entry found")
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

func (f *Format) primaryFork(c *applesd.Container, opts format.ExtractOptions) (name string, fork *applesd.Fork, method string) {
	base := c.Name
	if base == "" {
		base = format.DeriveSingleFileName(opts.OriginalName, f.Extensions())
	}
	if c.DataFork != nil {
		return base, c.DataFork, "Store"
	}
	return base + ".rsrc", c.RsrcFork, "Resource Fork"
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	c, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	name, fork, method := f.primaryFork(c, opts)
	return []format.Entry{{
		Name:           name,
		Size:           fork.Length,
		CompressedSize: fork.Length,
		ModTime:        c.ModTime,
		Method:         method,
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	c, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	name, fork, method := f.primaryFork(c, opts)
	if _, err := archiveutil.CheckOutputSize(fork.Length, 0); err != nil {
		return fmt.Errorf("applesingle: %w", err)
	}
	entry := format.Entry{
		Name:           name,
		Size:           fork.Length,
		CompressedSize: fork.Length,
		ModTime:        c.ModTime,
		Method:         method,
	}
	return sink.WriteEntry(entry, io.NewSectionReader(r, fork.Offset, fork.Length))
}
