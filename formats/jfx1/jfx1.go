// Package jfx1 implements extraction for GMM Entertainment JFX1 compressed
// files (LH1 adaptive Huffman compression).
package jfx1

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/lzhuf"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	headerSize = 12
	maxOrigLen = 50_000_000
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for JFX1 compressed files.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "jfx1" }
func (f *Format) Name() string         { return "JFX1 Compressed File (GMM Entertainment)" }
func (f *Format) Extensions() []string { return []string{"jfx"} }
func (f *Format) Headerless() bool     { return false }

type header struct {
	origLen int64
	cmprLen int64
	exact   bool
}

func parseHeader(r io.ReaderAt, size int64) (*header, error) {
	if size < headerSize {
		return nil, fmt.Errorf("jfx1: file too short")
	}
	var hdr [headerSize]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if string(hdr[0:4]) != "JFX1" {
		return nil, fmt.Errorf("jfx1: invalid magic")
	}
	origLen := int64(binary.LittleEndian.Uint32(hdr[4:8]))
	cmprLen := int64(binary.LittleEndian.Uint32(hdr[8:12]))
	if origLen > maxOrigLen {
		return nil, fmt.Errorf("jfx1: original length %d exceeds limit", origLen)
	}
	if _, err := archiveutil.CheckOutputSize(origLen, 0); err != nil {
		return nil, fmt.Errorf("jfx1: %w", err)
	}
	endPos := int64(headerSize) + cmprLen
	if endPos > size {
		return nil, fmt.Errorf("jfx1: truncated payload (%d > %d)", endPos, size)
	}
	// Do not misidentify a .JPK aggregate that begins with a JFX1 item and ends with "JPK1".
	if endPos <= size-64 {
		var tr [4]byte
		if _, err := r.ReadAt(tr[:], size-12); err == nil && string(tr[:]) == "JPK1" {
			return nil, fmt.Errorf("jfx1: aggregate JPK1 file")
		}
	}
	return &header{
		origLen: origLen,
		cmprLen: cmprLen,
		exact:   endPos == size,
	}, nil
}

func outputName(origName string) string {
	base := filepath.Base(origName)
	if base == "" || base == "." || base == "/" || base == `\` {
		return "output.bin"
	}
	low := strings.ToLower(base)
	if strings.HasSuffix(low, ".jfx") && len(base) > 4 {
		return base[:len(base)-4]
	}
	return base + ".out"
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	h, err := parseHeader(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	conf := format.ConfidenceHeuristic
	if h.exact {
		conf = format.ConfidenceExact
	}
	return format.ProbeResult{Confidence: conf}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	h, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	return []format.Entry{{
		Name:           outputName(opts.OriginalName),
		Size:           h.origLen,
		CompressedSize: h.cmprLen,
		Method:         "LH1",
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	h, err := parseHeader(r, size)
	if err != nil {
		return err
	}
	var out bytes.Buffer
	if h.origLen > 0 {
		src := io.NewSectionReader(r, headerSize, h.cmprLen)
		if err := lzhuf.DecodeLH1(src, &out, h.origLen); err != nil {
			return fmt.Errorf("jfx1: %w", err)
		}
		if int64(out.Len()) != h.origLen {
			return fmt.Errorf("jfx1: decoded %d bytes, want %d", out.Len(), h.origLen)
		}
	}
	return sink.WriteEntry(format.Entry{
		Name:           outputName(opts.OriginalName),
		Size:           int64(out.Len()),
		CompressedSize: h.cmprLen,
		Method:         "LH1",
	}, bytes.NewReader(out.Bytes()))
}
