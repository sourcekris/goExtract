// Package pc64 implements extraction for Commodore 64 PC64 emulator wrapper
// files (.P00, .S00, .U00, .R00) with 26-byte "C64File\x00" headers.
package pc64

import (
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	magic      = "C64File\x00"
	headerSize = 26
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Commodore 64 PC64 files.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "pc64" }
func (f *Format) Name() string         { return "Commodore 64 PC64" }
func (f *Format) Extensions() []string { return []string{"p00", "s00", "u00", "r00"} }
func (f *Format) Headerless() bool     { return false }

type header struct {
	rawName   string
	relRecLen uint8
	dataSize  int64
}

func parseHeader(r io.ReaderAt, size int64) (*header, error) {
	if size <= headerSize {
		return nil, fmt.Errorf("pc64: file too short")
	}
	var head [headerSize]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return nil, err
	}
	if string(head[0:8]) != magic {
		return nil, fmt.Errorf("pc64: invalid magic")
	}
	if head[24] != 0 {
		return nil, fmt.Errorf("pc64: missing filename NUL terminator")
	}
	rawName := cleanPETSCII(head[8:24])
	return &header{
		rawName:   rawName,
		relRecLen: head[25],
		dataSize:  size - headerSize,
	}, nil
}

func cleanPETSCII(b []byte) string {
	// Trim trailing NULs and 0xA0 shifted spaces.
	end := len(b)
	for end > 0 && (b[end-1] == 0x00 || b[end-1] == 0xa0) {
		end--
	}
	var sb strings.Builder
	for _, c := range b[:end] {
		switch {
		case c == 0x00:
			continue
		case c == 0xa0:
			sb.WriteByte(' ')
		case c >= 0xc1 && c <= 0xda:
			sb.WriteByte(c - 0xc1 + 'A')
		case c >= 0x20 && c <= 0x7e:
			if c == '/' || c == '\\' || c == ':' || c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|' {
				sb.WriteByte('_')
			} else {
				sb.WriteByte(c)
			}
		default:
			sb.WriteByte('_')
		}
	}
	return strings.TrimSpace(sb.String())
}

func inferTypeExt(origName string, relRecLen uint8) string {
	if relRecLen > 0 {
		return ".rel"
	}
	ext := strings.ToLower(filepath.Ext(origName))
	if len(ext) == 4 && ext[0] == '.' && ext[2] >= '0' && ext[2] <= '9' && ext[3] >= '0' && ext[3] <= '9' {
		switch ext[1] {
		case 'p':
			return ".prg"
		case 's':
			return ".seq"
		case 'u':
			return ".usr"
		case 'r':
			return ".rel"
		}
	}
	return ".prg"
}

func outputName(h *header, origName string) string {
	ext := inferTypeExt(origName, h.relRecLen)
	name := h.rawName
	if cleaned, err := archiveutil.CleanName([]byte(name)); err == nil && cleaned != "" {
		name = cleaned
	} else {
		name = "c64file"
	}
	if strings.ToLower(filepath.Ext(name)) != ext {
		name += ext
	}
	return name
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	h, err := parseHeader(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	variant := "P00"
	if h.relRecLen > 0 {
		variant = "R00"
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    variant,
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	h, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	return []format.Entry{{
		Name:           outputName(h, opts.OriginalName),
		Size:           h.dataSize,
		CompressedSize: size,
		Method:         "Store",
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	h, err := parseHeader(r, size)
	if err != nil {
		return err
	}
	sr := io.NewSectionReader(r, headerSize, h.dataSize)
	return sink.WriteEntry(format.Entry{
		Name:           outputName(h, opts.OriginalName),
		Size:           h.dataSize,
		CompressedSize: size,
		Method:         "Store",
	}, sr)
}
