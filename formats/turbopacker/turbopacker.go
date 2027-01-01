// Package turbopacker implements extraction for Amiga Turbo Packer ("TPWM")
// compressed files.
package turbopacker

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Amiga Turbo Packer ("TPWM") files.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "turbopacker" }
func (f *Format) Name() string         { return "Turbo Packer (TPWM)" }
func (f *Format) Extensions() []string { return []string{"tpwm"} }
func (f *Format) Headerless() bool     { return false }

func parseHeader(r io.ReaderAt, size int64) (int64, error) {
	if size < 12 {
		return 0, fmt.Errorf("turbopacker: file too short")
	}
	var hdr [8]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return 0, err
	}
	if string(hdr[0:4]) != "TPWM" {
		return 0, fmt.Errorf("turbopacker: invalid magic")
	}
	rawSize := int64(binary.BigEndian.Uint32(hdr[4:8]))
	if rawSize == 0 {
		return 0, fmt.Errorf("turbopacker: zero raw size")
	}
	if _, err := archiveutil.CheckOutputSize(rawSize, 0); err != nil {
		return 0, fmt.Errorf("turbopacker: %w", err)
	}
	return rawSize, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if _, err := parseHeader(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    "TPWM",
	}
}

func outputName(origName string) string {
	base := filepath.Base(origName)
	if base == "" || base == "." || base == "/" || base == `\` {
		return "unpacked.bin"
	}
	if strings.HasSuffix(strings.ToLower(base), ".tpwm") && len(base) > 5 {
		return base[:len(base)-5]
	}
	return base + ".out"
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	rawSize, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	return []format.Entry{{
		Name:           outputName(opts.OriginalName),
		Size:           rawSize,
		CompressedSize: size - 8,
		Method:         "TPWM",
	}}, nil
}

func decompressTPWM(src []byte, rawSize int) ([]byte, error) {
	out := make([]byte, 0, rawSize)
	pos := 0
	var bitBuf byte
	bitsLeft := 0

	readByte := func() (byte, error) {
		if pos >= len(src) {
			return 0, io.ErrUnexpectedEOF
		}
		b := src[pos]
		pos++
		return b, nil
	}
	readBit := func() (byte, error) {
		if bitsLeft == 0 {
			b, err := readByte()
			if err != nil {
				return 0, err
			}
			bitBuf = b
			bitsLeft = 8
		}
		bit := (bitBuf >> 7) & 1
		bitBuf <<= 1
		bitsLeft--
		return bit, nil
	}

	for len(out) < rawSize {
		bit, err := readBit()
		if err != nil {
			return nil, fmt.Errorf("turbopacker: %w", err)
		}
		if bit != 0 {
			b1, err := readByte()
			if err != nil {
				return nil, fmt.Errorf("turbopacker: %w", err)
			}
			b2, err := readByte()
			if err != nil {
				return nil, fmt.Errorf("turbopacker: %w", err)
			}
			dist := (int(b1&0xF0) << 4) | int(b2)
			count := int(b1&0x0F) + 3
			if dist == 0 || dist > len(out) {
				return nil, fmt.Errorf("turbopacker: invalid match distance %d at %d", dist, len(out))
			}
			if rem := rawSize - len(out); count > rem {
				count = rem
			}
			for i := 0; i < count; i++ {
				out = append(out, out[len(out)-dist])
			}
		} else {
			b, err := readByte()
			if err != nil {
				return nil, fmt.Errorf("turbopacker: %w", err)
			}
			out = append(out, b)
		}
	}
	return out, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	rawSize, err := parseHeader(r, size)
	if err != nil {
		return err
	}
	src, err := archiveutil.ReadSlice(r, size, 8, size-8)
	if err != nil {
		return err
	}
	out, err := decompressTPWM(src, int(rawSize))
	if err != nil {
		return err
	}
	return sink.WriteEntry(format.Entry{
		Name:           outputName(opts.OriginalName),
		Size:           int64(len(out)),
		CompressedSize: int64(len(src)),
		Method:         "TPWM",
	}, bytes.NewReader(out))
}
