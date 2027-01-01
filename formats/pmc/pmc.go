// Package pmc implements extraction for PowerPlayer Music Compressor (PMC 1.x
// "SFHD" and PMC 2.x "SFCD") lh.library + delta compressed music modules.
package pmc

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/cruncher"
	"github.com/sourcekris/goExtract/pkg/format"
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for PowerPlayer Music Compressor files.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "pmc" }
func (f *Format) Name() string         { return "PowerPlayer Music Compressor" }
func (f *Format) Extensions() []string { return []string{"pmc"} }
func (f *Format) Headerless() bool     { return false }

type pmcHeader struct {
	ver        int // 0 = SFHD (1.x), 1 = SFCD (2.x + delta)
	rawSize    int64
	packedSize int64 // includes 12-byte header
}

func parseHeader(r io.ReaderAt, size int64) (*pmcHeader, error) {
	if size < 16 {
		return nil, fmt.Errorf("pmc: file too short")
	}
	var hdr [12]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	var ver int
	switch string(hdr[0:4]) {
	case "SFHD":
		ver = 0
	case "SFCD":
		ver = 1
	default:
		return nil, fmt.Errorf("pmc: invalid magic")
	}
	rawSize := int64(binary.BigEndian.Uint32(hdr[4:8]))
	payloadSize := int64(binary.BigEndian.Uint32(hdr[8:12]))
	packedSize := payloadSize + 12
	if rawSize == 0 || payloadSize == 0 || packedSize > size {
		return nil, fmt.Errorf("pmc: invalid sizes (raw=%d packed=%d file=%d)", rawSize, packedSize, size)
	}
	if _, err := archiveutil.CheckOutputSize(rawSize, 0); err != nil {
		return nil, fmt.Errorf("pmc: %w", err)
	}
	return &pmcHeader{
		ver:        ver,
		rawSize:    rawSize,
		packedSize: packedSize,
	}, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	h, err := parseHeader(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	v := "PMC 1.x (SFHD)"
	if h.ver == 1 {
		v = "PMC 2.x (SFCD)"
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    v,
	}
}

func outputName(origName string) string {
	base := filepath.Base(origName)
	if base == "" || base == "." || base == "/" || base == `\` {
		return "unpacked.mod"
	}
	if strings.HasSuffix(strings.ToLower(base), ".pmc") && len(base) > 4 {
		return base[:len(base)-4]
	}
	return base + ".out"
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	h, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	m := "PMC-1.x"
	if h.ver == 1 {
		m = "PMC-2.x"
	}
	return []format.Entry{{
		Name:           outputName(opts.OriginalName),
		Size:           h.rawSize,
		CompressedSize: h.packedSize - 12,
		Method:         m,
	}}, nil
}

func decompressLhLib(packed []byte, rawSize int) ([]byte, int, error) {
	raw := make([]byte, rawSize)
	in, err := cruncher.NewForwardInput(packed, 0, len(packed), 0)
	if err != nil {
		return nil, 0, err
	}
	br := cruncher.NewMSBBitReader(in)
	readBit := func() (uint32, error) { return br.ReadBitsBE16(1) }
	readBits := func(n uint32) (uint32, error) { return br.ReadBitsBE16(n) }

	out, err := cruncher.NewForwardOutput(raw, 0, rawSize)
	if err != nil {
		return nil, 0, err
	}
	dec, err := cruncher.NewDynamicHuffman(317, 317)
	if err != nil {
		return nil, 0, err
	}
	vlc := cruncher.NewVLC(5, 5, 6, 6, 6, 7, 7, 7, 7, 8, 8, 8, 9, 9, 9, 10)

	for !out.EOF() {
		code, err := dec.Decode(readBit)
		if err != nil {
			return nil, 0, err
		}
		if code == 316 {
			break
		}
		if dec.MaxFrequency() < 0x8000 {
			if err := dec.Update(code); err != nil {
				return nil, 0, err
			}
		}
		if code < 256 {
			if err := out.WriteByte(byte(code)); err != nil {
				return nil, 0, err
			}
		} else {
			base, err := readBits(4)
			if err != nil {
				return nil, 0, err
			}
			dist, err := vlc.Decode(readBits, base)
			if err != nil {
				return nil, 0, err
			}
			count := int(code - 255)
			if dist != 0 {
				if err := out.Copy(int(dist), count); err != nil {
					return nil, 0, err
				}
			} else {
				for i := 0; i < count; i++ {
					if err := out.WriteByte(0); err != nil {
						return nil, 0, err
					}
				}
			}
		}
	}
	return raw, out.Offset(), nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	h, err := parseHeader(r, size)
	if err != nil {
		return err
	}
	packed, err := archiveutil.ReadSlice(r, size, 12, h.packedSize-12)
	if err != nil {
		return err
	}
	raw, length, err := decompressLhLib(packed, int(h.rawSize))
	if err != nil {
		return fmt.Errorf("pmc: decompress: %w", err)
	}
	if length == 0 {
		return fmt.Errorf("pmc: empty decompressed output")
	}
	if h.ver == 1 {
		var ctr byte
		for i := range raw {
			ctr += raw[i]
			raw[i] = ctr
		}
		if length < len(raw) {
			fill := raw[length-1]
			for i := length; i < len(raw); i++ {
				raw[i] = fill
			}
		}
	} else {
		for i := length; i < len(raw); i++ {
			raw[i] = 0
		}
	}

	m := "PMC-1.x"
	if h.ver == 1 {
		m = "PMC-2.x"
	}
	return sink.WriteEntry(format.Entry{
		Name:           outputName(opts.OriginalName),
		Size:           int64(len(raw)),
		CompressedSize: h.packedSize - 12,
		Method:         m,
	}, bytes.NewReader(raw))
}
