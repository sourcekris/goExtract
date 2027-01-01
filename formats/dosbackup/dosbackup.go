// Package dosbackup implements native extraction for MS-DOS 2.0–3.2 BACKUP
// single-file backup archives (128-byte header + raw file payload).
package dosbackup

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const headerSize = 128

func init() {
	format.Register(&Format{})
}

type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "dosbackup" }
func (f *Format) Name() string         { return "MS-DOS 2.0-3.2 BACKUP File" }
func (f *Format) Extensions() []string { return []string{"bak"} }
func (f *Format) Headerless() bool     { return false }

type header struct {
	name       string
	seqNum     uint16
	lastMarker byte
	dataSize   int64
}

func parseHeader(r io.ReaderAt, size int64) (header, error) {
	if size < headerSize {
		return header{}, errors.New("dosbackup: file too short")
	}
	hdr, err := archiveutil.ReadSlice(r, size, 0, headerSize)
	if err != nil {
		return header{}, err
	}
	b0 := hdr[0]
	if b0 != 0xFF && b0 != 0x00 {
		return header{}, errors.New("dosbackup: invalid fragment marker")
	}
	seq := binary.LittleEndian.Uint16(hdr[1:3])
	if seq == 0 || seq > 255 {
		return header{}, errors.New("dosbackup: invalid sequence number")
	}
	if binary.LittleEndian.Uint16(hdr[3:5]) != 0 {
		return header{}, errors.New("dosbackup: non-zero reserved field")
	}
	if hdr[5] != '\\' && hdr[5] != '/' {
		return header{}, errors.New("dosbackup: path does not start with separator")
	}
	fnLen := int(hdr[83])
	if fnLen < 3 || fnLen > 78 {
		return header{}, errors.New("dosbackup: invalid filename length")
	}
	nulPos := 5 + fnLen - 1
	if hdr[nulPos-1] < 33 || hdr[nulPos] != 0 {
		return header{}, errors.New("dosbackup: malformed filename terminator")
	}
	for i := 5; i < nulPos; i++ {
		if hdr[i] < 0x20 || hdr[i] > 0x7E {
			return header{}, errors.New("dosbackup: non-printable path character")
		}
	}
	// Bytes [nulPos..82] and [84..127] must all be zero.
	for i := nulPos; i < 83; i++ {
		if hdr[i] != 0 {
			return header{}, errors.New("dosbackup: non-zero padding before fnlen")
		}
	}
	for i := 84; i < headerSize; i++ {
		if hdr[i] != 0 {
			return header{}, errors.New("dosbackup: non-zero header tail padding")
		}
	}

	clean, err := archiveutil.CleanName(hdr[5:nulPos])
	if err != nil {
		return header{}, fmt.Errorf("dosbackup: invalid path: %w", err)
	}
	return header{
		name:       clean,
		seqNum:     seq,
		lastMarker: b0,
		dataSize:   size - headerSize,
	}, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	h, err := parseHeader(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	// Single-file complete backups have lastMarker=0xFF and seqNum=1.
	if h.lastMarker == 0xFF && h.seqNum == 1 {
		return format.ProbeResult{
			Confidence: format.ConfidenceExact,
			Variant:    "DOS 2.0-3.2",
		}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceHeuristic,
		Variant:    fmt.Sprintf("DOS 2.0-3.2 fragment #%d", h.seqNum),
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	h, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	return []format.Entry{{
		Name:           h.name,
		Size:           h.dataSize,
		CompressedSize: h.dataSize,
		Method:         "Store",
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	h, err := parseHeader(r, size)
	if err != nil {
		return err
	}
	if h.dataSize > 0 {
		if _, err := archiveutil.CheckOutputSize(h.dataSize, 0); err != nil {
			return fmt.Errorf("dosbackup: %s: %w", h.name, err)
		}
	}
	data, err := archiveutil.ReadSlice(r, size, headerSize, h.dataSize)
	if err != nil {
		return fmt.Errorf("dosbackup: %s: %w", h.name, err)
	}
	entry := format.Entry{
		Name:           h.name,
		Size:           h.dataSize,
		CompressedSize: h.dataSize,
		Method:         "Store",
	}
	return sink.WriteEntry(entry, bytes.NewReader(data))
}
