package lzs

import (
	"io"
	"strings"

	"github.com/sourcekris/goExtract/pkg/codec/lzhuf"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements Kazuhiko Miki's LArc (.lzs) archive extraction (-lz4-, -lz5-).
type Format struct{}

func (f *Format) ID() string           { return "lzs" }
func (f *Format) Name() string         { return "LArc (LZS)" }
func (f *Format) Extensions() []string { return []string{"lzs"} }
func (f *Format) Headerless() bool     { return false }

func acceptMethod(m string) bool {
	return m == "-lz4-" || m == "-lz5-"
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 22 {
		return format.ProbeResult{}
	}
	if _, err := lzhuf.ParseLHAMembers(r, size, acceptMethod); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	members, err := lzhuf.ParseLHAMembers(r, size, acceptMethod)
	if err != nil {
		return nil, err
	}
	out := make([]format.Entry, len(members))
	for i, m := range members {
		out[i] = format.Entry{
			Name:           m.Name,
			Size:           m.OrigSize,
			CompressedSize: m.PackedSize,
			ModTime:        m.ModTime,
			Method:         strings.TrimSpace(m.Method),
			CRC:            uint32(m.CRC16),
			HasCRC:         m.HasCRC,
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	members, err := lzhuf.ParseLHAMembers(r, size, acceptMethod)
	if err != nil {
		return err
	}
	for _, m := range members {
		if err := lzhuf.ExtractMember(r, m, sink); err != nil {
			return err
		}
	}
	return nil
}
