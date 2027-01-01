// Package zooz implements extraction for Zoo Z single-member archives
// (\xFE\x07\x01), supporting Store (0), LZD (1), and LH5 (2) with CRC-16/ARC.
package zooz

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/codec/lzhuf"
	"github.com/sourcekris/goExtract/pkg/codec/lzwstd"
	"github.com/sourcekris/goExtract/pkg/format"
)

const headerSize = 36

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Zoo Z single-member archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "zooz" }
func (f *Format) Name() string         { return "Zoo Z Single-Member Archive" }
func (f *Format) Extensions() []string { return []string{"z", "zoo"} }
func (f *Format) Headerless() bool     { return false }

type header struct {
	method     byte
	modTime    time.Time
	crc16      uint16
	origLen    int64
	cmprLen    int64
	commentLen int64
	name       string
	cmprPos    int64
}

func parseHeader(r io.ReaderAt, size int64) (*header, error) {
	if size < headerSize {
		return nil, fmt.Errorf("zooz: file too short")
	}
	var hdr [headerSize]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if hdr[0] != 0xFE || hdr[1] != 0x07 || hdr[2] != 0x01 {
		return nil, fmt.Errorf("zooz: invalid magic")
	}
	method := hdr[3]
	if method > 2 {
		return nil, fmt.Errorf("zooz: unsupported method %d", method)
	}
	dosDate := binary.LittleEndian.Uint16(hdr[4:6])
	dosTime := binary.LittleEndian.Uint16(hdr[6:8])
	crcVal := binary.LittleEndian.Uint16(hdr[8:10])
	origLen := int64(binary.LittleEndian.Uint32(hdr[10:14]))
	cmprLen := int64(binary.LittleEndian.Uint32(hdr[14:18]))
	commentLen := int64(binary.LittleEndian.Uint16(hdr[20:22]))

	cmprPos := int64(headerSize) + commentLen
	// Exact length check prevents false positives on the 3-byte magic.
	if cmprPos+cmprLen != size {
		return nil, fmt.Errorf("zooz: payload bounds [%d..%d] != file size %d", cmprPos, cmprPos+cmprLen, size)
	}
	if _, err := archiveutil.CheckOutputSize(origLen, 0); err != nil {
		return nil, fmt.Errorf("zooz: %w", err)
	}

	rawName := hdr[22:35]
	if idx := bytes.IndexByte(rawName, 0); idx >= 0 {
		rawName = rawName[:idx]
	}
	if len(rawName) == 0 {
		return nil, fmt.Errorf("zooz: empty filename")
	}
	for _, b := range rawName {
		if b < 0x20 || b > 0x7E {
			return nil, fmt.Errorf("zooz: invalid filename byte 0x%02x", b)
		}
	}

	return &header{
		method:     method,
		modTime:    archtime.FromDOSParts(dosDate, dosTime),
		crc16:      crcVal,
		origLen:    origLen,
		cmprLen:    cmprLen,
		commentLen: commentLen,
		name:       string(rawName),
		cmprPos:    cmprPos,
	}, nil
}

func methodName(m byte) string {
	switch m {
	case 0:
		return "Store"
	case 1:
		return "LZD"
	case 2:
		return "LH5"
	default:
		return fmt.Sprintf("Method %d", m)
	}
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if _, err := parseHeader(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	h, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	return []format.Entry{{
		Name:           h.name,
		Size:           h.origLen,
		CompressedSize: h.cmprLen,
		ModTime:        h.modTime,
		Method:         methodName(h.method),
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	h, err := parseHeader(r, size)
	if err != nil {
		return err
	}
	src := io.NewSectionReader(r, h.cmprPos, h.cmprLen)
	var out []byte
	switch h.method {
	case 0:
		if h.cmprLen != h.origLen {
			return fmt.Errorf("zooz: stored length mismatch (%d != %d)", h.cmprLen, h.origLen)
		}
		out, err = archiveutil.ReadSlice(r, size, h.cmprPos, h.cmprLen)
		if err != nil {
			return err
		}
	case 1:
		var buf bytes.Buffer
		if err := lzwstd.Decode(src, &buf, lzwstd.ZooLZDConfig(h.origLen)); err != nil {
			return fmt.Errorf("zooz: LZD decode: %w", err)
		}
		out = buf.Bytes()
	case 2:
		var buf bytes.Buffer
		if h.origLen > 0 {
			if err := lzhuf.DecodeLH5x(src, &buf, h.origLen, lzhuf.VariantLH5, 0, true); err != nil {
				return fmt.Errorf("zooz: LH5 decode: %w", err)
			}
		}
		out = buf.Bytes()
	default:
		return fmt.Errorf("zooz: unsupported method %d", h.method)
	}
	if int64(len(out)) != h.origLen {
		return fmt.Errorf("zooz: decoded %d bytes, want %d", len(out), h.origLen)
	}
	if got := crc16.ChecksumARC(out); got != h.crc16 {
		return fmt.Errorf("zooz: CRC mismatch (got 0x%04x, want 0x%04x)", got, h.crc16)
	}
	return sink.WriteEntry(format.Entry{
		Name:           h.name,
		Size:           int64(len(out)),
		CompressedSize: h.cmprLen,
		ModTime:        h.modTime,
		Method:         methodName(h.method),
	}, bytes.NewReader(out))
}
