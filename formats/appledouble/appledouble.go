package appledouble

import (
	"fmt"
	"io"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/applesd"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements RFC 1740 AppleDouble (._* / .adf) companion header extraction,
// extracting embedded resource forks, comments, and Finder metadata.
type Format struct{}

func (f *Format) ID() string           { return "appledouble" }
func (f *Format) Name() string         { return "AppleDouble" }
func (f *Format) Extensions() []string { return []string{"adf"} }
func (f *Format) Headerless() bool     { return false }

type adFork struct {
	suffix string
	method string
	offset int64
	length int64
}

type parsedAppleDouble struct {
	*applesd.Container
	forks []adFork
}

func parseArchive(r io.ReaderAt, size int64) (*parsedAppleDouble, error) {
	c, err := applesd.Parse(r, size, applesd.MagicDoubleBE, applesd.MagicDoubleLE, "appledouble")
	if err != nil {
		return nil, err
	}
	var forks []adFork
	if c.DataFork != nil && c.DataFork.Length > 0 {
		forks = append(forks, adFork{
			suffix: "",
			method: "Store (data)",
			offset: c.DataFork.Offset,
			length: c.DataFork.Length,
		})
	}
	if c.RsrcFork != nil && c.RsrcFork.Length > 0 {
		forks = append(forks, adFork{
			suffix: ".rsrc",
			method: "Store (rsrc)",
			offset: c.RsrcFork.Offset,
			length: c.RsrcFork.Length,
		})
	}
	if c.Comment != nil && c.Comment.Length > 0 {
		forks = append(forks, adFork{
			suffix: ".comment",
			method: "Store (comment)",
			offset: c.Comment.Offset,
			length: c.Comment.Length,
		})
	}
	if len(forks) == 0 && c.FinderInfo != nil && c.FinderInfo.Length > 0 {
		forks = append(forks, adFork{
			suffix: ".finderinfo",
			method: "Store (FinderInfo)",
			offset: c.FinderInfo.Offset,
			length: c.FinderInfo.Length,
		})
	}
	if len(forks) == 0 {
		return nil, fmt.Errorf("appledouble: no extractable forks found")
	}
	return &parsedAppleDouble{Container: c, forks: forks}, nil
}

func baseName(p *parsedAppleDouble, origName string, exts []string) string {
	if p.Name != "" {
		return p.Name
	}
	if strings.HasPrefix(origName, "._") && len(origName) > 2 {
		return origName[2:]
	}
	return format.DeriveSingleFileName(origName, exts)
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	p, err := parseArchive(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    p.Version,
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	p, err := parseArchive(r, size)
	if err != nil {
		return nil, err
	}
	base := baseName(p, opts.OriginalName, f.Extensions())
	out := make([]format.Entry, len(p.forks))
	for i, fk := range p.forks {
		out[i] = format.Entry{
			Name:           base + fk.suffix,
			Size:           fk.length,
			CompressedSize: fk.length,
			ModTime:        p.ModTime,
			Method:         fk.method,
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	p, err := parseArchive(r, size)
	if err != nil {
		return err
	}
	base := baseName(p, opts.OriginalName, f.Extensions())
	for _, fk := range p.forks {
		if _, err := archiveutil.CheckOutputSize(fk.length, 0); err != nil {
			return fmt.Errorf("appledouble: %w", err)
		}
		entry := format.Entry{
			Name:           base + fk.suffix,
			Size:           fk.length,
			CompressedSize: fk.length,
			ModTime:        p.ModTime,
			Method:         fk.method,
		}
		if err := sink.WriteEntry(entry, io.NewSectionReader(r, fk.offset, fk.length)); err != nil {
			return err
		}
	}
	return nil
}
