// Package jampacker implements extraction for Atari ST JAMPacker archives
// ("LSD!" v2, "LZH!" v3/v4, and "LZW!" v4).
package jampacker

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

// Format implements format.Format for Atari ST JAMPacker files.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "jampacker" }
func (f *Format) Name() string         { return "JAMPacker" }
func (f *Format) Extensions() []string { return []string{"jam"} }
func (f *Format) Headerless() bool     { return false }

type jamVariant int

const (
	varV2 jamVariant = iota
	varLZH
	varLZW
)

type jamHeader struct {
	variant    jamVariant
	rawSize    int64
	packedSize int64 // total packed extent from offset 0
}

func parseHeader(r io.ReaderAt, size int64) (*jamHeader, error) {
	if size < 14 {
		return nil, fmt.Errorf("jampacker: file too short")
	}
	var hdr [12]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	rawSize := int64(binary.BigEndian.Uint32(hdr[4:8]))
	pField := int64(binary.BigEndian.Uint32(hdr[8:12]))

	var v jamVariant
	var packedSize int64
	switch string(hdr[0:4]) {
	case "LSD!":
		v = varV2
		packedSize = pField + 4
	case "LZH!":
		v = varLZH
		packedSize = pField + 12
	case "LZW!":
		v = varLZW
		packedSize = pField
	default:
		return nil, fmt.Errorf("jampacker: invalid magic")
	}

	if rawSize == 0 || packedSize < 14 || packedSize > size {
		return nil, fmt.Errorf("jampacker: invalid sizes (raw=%d packed=%d file=%d)", rawSize, packedSize, size)
	}
	if _, err := archiveutil.CheckOutputSize(rawSize, 0); err != nil {
		return nil, fmt.Errorf("jampacker: %w", err)
	}
	return &jamHeader{
		variant:    v,
		rawSize:    rawSize,
		packedSize: packedSize,
	}, nil
}

func (v jamVariant) name() string {
	switch v {
	case varV2:
		return "JAM-V2 (LSD!)"
	case varLZH:
		return "JAM-LZH (LZH!)"
	case varLZW:
		return "JAM-LZW (LZW!)"
	default:
		return "JAMPacker"
	}
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	h, err := parseHeader(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    h.variant.name(),
	}
}

func outputName(origName string) string {
	base := filepath.Base(origName)
	if base == "" || base == "." || base == "/" || base == `\` {
		return "unpacked.bin"
	}
	if strings.HasSuffix(strings.ToLower(base), ".jam") && len(base) > 4 {
		return base[:len(base)-4]
	}
	return base + ".out"
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	h, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	return []format.Entry{{
		Name:           outputName(opts.OriginalName),
		Size:           h.rawSize,
		CompressedSize: h.packedSize - 12,
		Method:         h.variant.name(),
	}}, nil
}

func decompressV2(packed []byte, rawSize int) ([]byte, error) {
	in, err := cruncher.NewBackwardInput(packed, 12, len(packed))
	if err != nil {
		return nil, err
	}
	br := cruncher.NewMSBBitReader(in)
	readBits := func(n uint32) (uint32, error) { return br.ReadBits8(n) }

	// Anchor-bit handling
	w, err := in.ReadBE16()
	if err != nil {
		return nil, err
	}
	if w&0x8000 != 0 {
		if _, err := in.ReadByte(); err != nil {
			return nil, err
		}
	}
	tmp, err := in.ReadByte()
	if err != nil {
		return nil, err
	}
	for i, j := uint32(1), uint8(7); i < 0x80; i, j = i<<1, j-1 {
		if uint32(tmp)&i != 0 {
			br.Reset(uint32(tmp)>>(8-j), j)
			break
		}
	}

	raw := make([]byte, rawSize)
	out, err := cruncher.NewBackwardOutput(raw, 0, rawSize)
	if err != nil {
		return nil, err
	}

	litVLC := cruncher.NewVLC(1, 2, 2, 3, 10)
	cntBaseVLC := cruncher.NewVLC(1, 1, 1, 1)
	cntVLC := cruncher.NewVLC(0, 0, 1, 2, 10)
	distBaseVLC := cruncher.NewVLC(1, 1)
	distVLC := cruncher.NewVLC(5, 8, 12)

	for {
		flag, err := readBits(1)
		if err != nil {
			return nil, err
		}
		if flag != 0 {
			litLen, err := litVLC.DecodeCascade(readBits)
			if err != nil {
				return nil, err
			}
			litLen++
			for i := uint32(0); i < litLen; i++ {
				b, err := in.ReadByte()
				if err != nil {
					return nil, err
				}
				if err := out.WriteByte(b); err != nil {
					return nil, err
				}
			}
		}
		if out.EOF() {
			break
		}

		cntBase, err := cntBaseVLC.DecodeCascade(readBits)
		if err != nil {
			return nil, err
		}
		count, err := cntVLC.Decode(readBits, cntBase)
		if err != nil {
			return nil, err
		}
		count += 2

		var distance uint32
		if count == 2 {
			f2, err := readBits(1)
			if err != nil {
				return nil, err
			}
			if f2 != 0 {
				d, err := readBits(9)
				if err != nil {
					return nil, err
				}
				distance = d + 0x40
			} else {
				d, err := readBits(6)
				if err != nil {
					return nil, err
				}
				distance = d
			}
		} else {
			db, err := distBaseVLC.DecodeCascade(readBits)
			if err != nil {
				return nil, err
			}
			if db < 2 {
				db ^= 1
			}
			d, err := distVLC.Decode(readBits, db)
			if err != nil {
				return nil, err
			}
			distance = d
		}
		distance += count
		if err := out.Copy(int(distance), int(count)); err != nil {
			return nil, err
		}
	}
	if !in.EOF() {
		return nil, fmt.Errorf("jampacker: trailing input bytes in V2 stream")
	}
	return raw, nil
}

func decompressLZH(packed []byte, rawSize int) ([]byte, error) {
	in, err := cruncher.NewBackwardInput(packed, 12, len(packed))
	if err != nil {
		return nil, err
	}
	br := cruncher.NewMSBBitReader(in)
	readBit := func() (uint32, error) { return br.ReadBits8(1) }
	readBits := func(n uint32) (uint32, error) { return br.ReadBits8(n) }

	raw := make([]byte, rawSize)
	out, err := cruncher.NewBackwardOutput(raw, 0, rawSize)
	if err != nil {
		return nil, err
	}

	dec, err := cruncher.NewDynamicHuffman(314, 314)
	if err != nil {
		return nil, err
	}
	vlc := cruncher.NewVLC(5, 5, 6, 6, 6, 7, 7, 7, 7, 8, 8, 8, 9, 9, 9, 10)

	for !out.EOF() {
		sym, err := dec.Decode(readBit)
		if err != nil {
			return nil, err
		}
		if dec.MaxFrequency() == 0x8000 {
			dec.Halve()
		}
		if err := dec.Update(sym); err != nil {
			return nil, err
		}
		if sym < 256 {
			if err := out.WriteByte(byte(sym)); err != nil {
				return nil, err
			}
		} else {
			base, err := readBits(4)
			if err != nil {
				return nil, err
			}
			dist, err := vlc.Decode(readBits, base)
			if err != nil {
				return nil, err
			}
			dist++
			count := int(sym - 253)
			if err := out.CopyDefault(int(dist), count, 0x20); err != nil {
				return nil, err
			}
		}
	}
	if !in.EOF() {
		return nil, fmt.Errorf("jampacker: trailing input bytes in LZH stream")
	}
	return raw, nil
}

func decompressLZW(packed []byte, rawSize int) ([]byte, error) {
	in, err := cruncher.NewBackwardInput(packed, 12, len(packed))
	if err != nil {
		return nil, err
	}
	br := cruncher.NewLSBBitReader(in)

	raw := make([]byte, rawSize)
	out, err := cruncher.NewBackwardOutput(raw, 0, rawSize)
	if err != nil {
		return nil, err
	}

	for !out.EOF() {
		bit, err := br.ReadBits8(1)
		if err != nil {
			return nil, err
		}
		if bit != 0 {
			b, err := in.ReadByte()
			if err != nil {
				return nil, err
			}
			if err := out.WriteByte(b); err != nil {
				return nil, err
			}
		} else {
			b1, err := in.ReadByte()
			if err != nil {
				return nil, err
			}
			b2, err := in.ReadByte()
			if err != nil {
				return nil, err
			}
			code := uint32(b1) | (uint32(b2&0xF0) << 4)
			count := int(b2&0x0F) + 3
			distance := ((0xFED + uint32(rawSize) - uint32(out.Offset()) - code) & 0xFFF) + 1
			if int(distance)+out.Offset() >= rawSize {
				for i := 0; i < count; i++ {
					if err := out.WriteByte(0x20); err != nil {
						return nil, err
					}
				}
			} else {
				if err := out.Copy(int(distance), count); err != nil {
					return nil, err
				}
			}
		}
	}
	if !in.EOF() {
		return nil, fmt.Errorf("jampacker: trailing input bytes in LZW stream")
	}
	return raw, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	h, err := parseHeader(r, size)
	if err != nil {
		return err
	}
	packed, err := archiveutil.ReadSlice(r, size, 0, h.packedSize)
	if err != nil {
		return err
	}

	var out []byte
	switch h.variant {
	case varV2:
		out, err = decompressV2(packed, int(h.rawSize))
	case varLZH:
		out, err = decompressLZH(packed, int(h.rawSize))
	case varLZW:
		out, err = decompressLZW(packed, int(h.rawSize))
	}
	if err != nil {
		return fmt.Errorf("jampacker: %w", err)
	}

	return sink.WriteEntry(format.Entry{
		Name:           outputName(opts.OriginalName),
		Size:           int64(len(out)),
		CompressedSize: h.packedSize - 12,
		Method:         h.variant.name(),
	}, bytes.NewReader(out))
}
