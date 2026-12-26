// Package edipack implements extraction for EDI Install packed files
// (EDILZSS1, EDILZSS2, and EDI LZSSLib).
package edipack

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/lzss1"
	"github.com/sourcekris/goExtract/pkg/format"
)

var magicPrefix = []byte("EDILZSS")

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for EDI Install packed files.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "edipack" }
func (f *Format) Name() string         { return "EDI Install Pack (EDILZSS)" }
func (f *Format) Extensions() []string { return []string{"edi", "lz1", "lz2"} }
func (f *Format) Headerless() bool     { return false }

type ediHeader struct {
	version      int // 1 = EDILZSS1, 2 = EDILZSS2, 10 = EDILZSS1 (LZSSLib, no filename)
	name         string
	origLen      int64
	origLenKnown bool
	dataOff      int64
}

func isDOSFilename(buf []byte) bool {
	if len(buf) < 13 {
		return false
	}
	foundNul := false
	foundDot := false
	baseLen := 0
	extLen := 0
	for i := 0; i < 13; i++ {
		b := buf[i]
		if b == 0 {
			foundNul = true
			break
		}
		if b == '.' {
			if foundDot {
				return false
			}
			foundDot = true
			continue
		}
		if b < 33 || b == '"' || b == '*' || b == '+' || b == ',' || b == '/' ||
			b == ':' || b == ';' || b == '<' || b == '=' || b == '>' || b == '?' ||
			b == '[' || b == '\\' || b == ']' || b == '|' || b == 127 {
			return false
		}
		if foundDot {
			extLen++
		} else {
			baseLen++
		}
	}
	return foundNul && baseLen >= 1 && baseLen <= 8 && extLen <= 3
}

func parseHeader(r io.ReaderAt, size int64) (*ediHeader, error) {
	if size < 9 {
		return nil, fmt.Errorf("edipack: file too short")
	}
	var head [25]byte
	n := int64(len(head))
	if size < n {
		n = size
	}
	if _, err := r.ReadAt(head[:n], 0); err != nil {
		return nil, err
	}
	if !bytes.Equal(head[:7], magicPrefix) {
		return nil, fmt.Errorf("edipack: invalid signature")
	}

	switch head[7] {
	case '1':
		if n >= 21 && isDOSFilename(head[8:21]) {
			name, err := archiveutil.CleanName(head[8:20])
			if err != nil {
				return nil, fmt.Errorf("edipack: %w", err)
			}
			return &ediHeader{
				version: 1,
				name:    name,
				dataOff: 21,
			}, nil
		}
		return &ediHeader{
			version: 10,
			dataOff: 8,
		}, nil

	case '2':
		if size < 25 {
			return nil, fmt.Errorf("edipack: truncated EDILZSS2 header")
		}
		name, err := archiveutil.CleanName(head[8:20])
		if err != nil {
			return nil, fmt.Errorf("edipack: %w", err)
		}
		origLen := int64(binary.LittleEndian.Uint32(head[21:25]))
		return &ediHeader{
			version:      2,
			name:         name,
			origLen:      origLen,
			origLenKnown: true,
			dataOff:      25,
		}, nil

	default:
		return nil, fmt.Errorf("edipack: unsupported version byte 0x%02x", head[7])
	}
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	hdr, err := parseHeader(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	variant := "EDILZSS1"
	switch hdr.version {
	case 2:
		variant = "EDILZSS2"
	case 10:
		variant = "LZSSLib"
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact, Variant: variant}
}

func resolveName(hdr *ediHeader, origName string) string {
	if hdr.name != "" {
		return hdr.name
	}
	base := filepath.Base(origName)
	if base == "" || base == "." || base == "/" || base == `\` {
		return "unpacked.bin"
	}
	ext := filepath.Ext(base)
	if strings.EqualFold(ext, ".edi") && len(base) > len(ext) {
		return base[:len(base)-len(ext)]
	}
	return base + ".out"
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	hdr, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	sz := hdr.origLen
	if !hdr.origLenKnown {
		sz = -1
	}
	return []format.Entry{{
		Name:           resolveName(hdr, opts.OriginalName),
		Size:           sz,
		CompressedSize: size - hdr.dataOff,
		Method:         "EDILZSS",
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	hdr, err := parseHeader(r, size)
	if err != nil {
		return err
	}
	if hdr.origLenKnown {
		if _, err := archiveutil.CheckOutputSize(hdr.origLen, 0); err != nil {
			return fmt.Errorf("edipack: %w", err)
		}
	}
	comp, err := archiveutil.ReadSlice(r, size, hdr.dataOff, size-hdr.dataOff)
	if err != nil {
		return fmt.Errorf("edipack: read payload: %w", err)
	}
	out, err := lzss1.Decompress(comp, 18, ' ', hdr.origLen, hdr.origLenKnown)
	if err != nil {
		return fmt.Errorf("edipack: %w", err)
	}
	return sink.WriteEntry(format.Entry{
		Name:           resolveName(hdr, opts.OriginalName),
		Size:           int64(len(out)),
		CompressedSize: int64(len(comp)),
		Method:         "EDILZSS",
	}, bytes.NewReader(out))
}
