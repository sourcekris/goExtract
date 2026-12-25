package sar

import (
	"io"
	"strings"

	"github.com/sourcekris/goExtract/pkg/codec/lzhuf"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements SAR (.sar) LHA-variant archive extraction (" LH0 ", " LH5 ").
type Format struct{}

func (f *Format) ID() string           { return "sar" }
func (f *Format) Name() string         { return "SAR Archive" }
func (f *Format) Extensions() []string { return []string{"sar"} }
func (f *Format) Headerless() bool     { return false }

func acceptMethod(m string) bool {
	return m == " LH0 " || m == " LH5 "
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
