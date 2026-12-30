// Package packice implements extraction for Atari ST / Amiga Pack-Ice archives:
// v1.1–v1.14 ("Ice!" footer), v2.0–v2.20 ("Ice!"/"TMM!"/"TSM!"/"SHE!" header),
// and v2.31+ ("ICE!" header), including Atari ST picture-mode C2P unshuffling.
package packice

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

// Format implements format.Format for Pack-Ice compressed files.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "packice" }
func (f *Format) Name() string         { return "Pack-Ice" }
func (f *Format) Extensions() []string { return []string{"ice", "pck"} }
func (f *Format) Headerless() bool     { return false }

type header struct {
	ver        int // 0 = v1.1-1.14 (footer "Ice!"), 1 = v2.0-2.20, 2 = v2.31+ ("ICE!")
	packedSize int64
	rawSize    int64
	variant    string
}

func parseHeader(r io.ReaderAt, size int64) (*header, error) {
	if size < 12 {
		return nil, fmt.Errorf("packice: file too short")
	}
	var head [12]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return nil, err
	}
	var foot [8]byte
	if _, err := r.ReadAt(foot[:], size-8); err != nil {
		return nil, err
	}

	hdrSig := string(head[0:4])
	footSig := string(foot[4:8])

	if footSig == "Ice!" {
		rawSize := int64(binary.BigEndian.Uint32(foot[0:4]))
		if rawSize <= 0 {
			return nil, fmt.Errorf("packice: invalid v1 raw size")
		}
		if _, err := archiveutil.CheckOutputSize(rawSize, 0); err != nil {
			return nil, err
		}
		return &header{
			ver:        0,
			packedSize: size,
			rawSize:    rawSize,
			variant:    "v1.x",
		}, nil
	}

	ver := -1
	variant := ""
	switch hdrSig {
	case "ICE!":
		ver = 2
		variant = "v2.31+"
	case "Ice!", "TMM!", "TSM!", "SHE!":
		ver = 1
		variant = "v2.0"
	default:
		return nil, fmt.Errorf("packice: invalid magic")
	}

	packedSize := int64(binary.BigEndian.Uint32(head[4:8]))
	rawSize := int64(binary.BigEndian.Uint32(head[8:12]))
	if packedSize < 13 || packedSize > size || rawSize <= 0 {
		return nil, fmt.Errorf("packice: invalid header sizes (packed=%d, raw=%d, file=%d)", packedSize, rawSize, size)
	}
	if _, err := archiveutil.CheckOutputSize(rawSize, 0); err != nil {
		return nil, err
	}
	return &header{
		ver:        ver,
		packedSize: packedSize,
		rawSize:    rawSize,
		variant:    variant,
	}, nil
}

func decompressInternal(data []byte, h *header, useBytes bool) ([]byte, error) {
	startOff := 0
	endOff := int(h.packedSize) - 8
	if h.ver != 0 {
		startOff = 12
		endOff = int(h.packedSize)
	}
	in, err := cruncher.NewBackwardInput(data, startOff, endOff)
	if err != nil {
		return nil, err
	}
	br := cruncher.NewMSBBitReader(in)
	readBits := func(count uint32) (uint32, error) {
		if useBytes {
			return br.ReadBits8(count)
		}
		return br.ReadBitsBE32(count)
	}

	// Anchor-bit initialization.
	var anchor uint32
	if useBytes {
		b, err := in.ReadByte()
		if err != nil {
			return nil, err
		}
		anchor = uint32(b)
	} else {
		anchor, err = in.ReadBE32()
		if err != nil {
			return nil, err
		}
	}
	tmp := anchor
	var count uint32
	for tmp != 0 {
		tmp <<= 1
		count++
	}
	if count > 0 {
		count--
	}
	if count > 0 {
		shift := 32 - count
		rem := count
		if useBytes {
			if rem < 24 {
				return nil, cruncher.ErrDecompress
			}
			rem -= 24
		}
		if rem > 0 {
			br.Reset(anchor>>shift, uint8(rem))
		}
	}

	raw, err := archiveutil.AllocOutput(h.rawSize)
	if err != nil {
		return nil, err
	}
	out, err := cruncher.NewBackwardOutput(raw, 0, int(h.rawSize))
	if err != nil {
		return nil, err
	}

	litVLCOld := cruncher.NewVLC(1, 2, 2, 3, 10)
	litVLCNew := cruncher.NewVLC(1, 2, 2, 3, 8, 15)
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
			var litLen uint32
			if h.ver != 0 {
				litLen, err = litVLCNew.DecodeCascade(readBits)
			} else {
				litLen, err = litVLCOld.DecodeCascade(readBits)
			}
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
		cnt, err := cntVLC.Decode(readBits, cntBase)
		if err != nil {
			return nil, err
		}
		cnt += 2

		var dist uint32
		if cnt == 2 {
			b, err := readBits(1)
			if err != nil {
				return nil, err
			}
			if b != 0 {
				d, err := readBits(9)
				if err != nil {
					return nil, err
				}
				dist = d + 0x40
			} else {
				d, err := readBits(6)
				if err != nil {
					return nil, err
				}
				dist = d
			}
			if useBytes {
				dist += cnt - 1
			} else {
				dist += cnt
			}
		} else {
			distBase, err := distBaseVLC.DecodeCascade(readBits)
			if err != nil {
				return nil, err
			}
			if distBase < 2 {
				distBase ^= 1
			}
			d, err := distVLC.Decode(readBits, distBase)
			if err != nil {
				return nil, err
			}
			if useBytes {
				if d != 0 {
					dist = d + cnt - 1
				} else {
					dist = 1
				}
			} else {
				dist = d + cnt
			}
		}
		if err := out.Copy(int(dist), int(cnt)); err != nil {
			return nil, err
		}
	}

	// Optional Atari ST 4-bitplane picture-mode C2P unshuffling.
	if h.ver != 0 && br.Available() > 0 {
		picFlag, err := readBits(1)
		if err != nil {
			return nil, err
		}
		if picFlag != 0 {
			picSize := uint32(32000)
			if h.ver == 2 && br.Available() >= 17 {
				customFlag, err := readBits(1)
				if err != nil {
					return nil, err
				}
				if customFlag != 0 {
					v, err := readBits(16)
					if err != nil {
						return nil, err
					}
					picSize = v*8 + 8
				}
			}
			if uint32(h.rawSize) < picSize {
				return nil, cruncher.ErrDecompress
			}
			for i := uint32(h.rawSize) - picSize; i < uint32(h.rawSize); i += 8 {
				var vals [4]uint16
				for j := uint32(0); j < 8; j += 2 {
					w := binary.BigEndian.Uint16(raw[i+6-j : i+8-j])
					for k := 0; k < 16; k++ {
						vals[k&3] = (vals[k&3] << 1) | (w >> 15)
						w <<= 1
					}
				}
				for j := uint32(0); j < 4; j++ {
					binary.BigEndian.PutUint16(raw[i+j*2:i+j*2+2], vals[j])
				}
			}
		}
	}

	if !in.EOF() {
		return nil, fmt.Errorf("packice: unconsumed input (%d bytes left)", in.Available())
	}
	return raw, nil
}

func decode(data []byte, h *header) ([]byte, error) {
	if h.ver == 0 {
		return decompressInternal(data, h, false)
	}
	if h.ver == 1 {
		if raw, err := decompressInternal(data, h, false); err == nil {
			return raw, nil
		}
	}
	return decompressInternal(data, h, true)
}

func outputName(origName string) string {
	base := filepath.Base(origName)
	if base == "" || base == "." || base == "/" || base == `\` {
		return "output.bin"
	}
	low := strings.ToLower(base)
	for _, suf := range []string{".ice", ".pck"} {
		if strings.HasSuffix(low, suf) && len(base) > len(suf) {
			return base[:len(base)-len(suf)]
		}
	}
	return base + ".out"
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	h, err := parseHeader(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    h.variant,
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	h, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	return []format.Entry{{
		Name:           outputName(opts.OriginalName),
		Size:           h.rawSize,
		CompressedSize: h.packedSize,
		Method:         "Pack-Ice " + h.variant,
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	h, err := parseHeader(r, size)
	if err != nil {
		return err
	}
	data, err := archiveutil.ReadSlice(r, size, 0, size)
	if err != nil {
		return err
	}
	raw, err := decode(data, h)
	if err != nil {
		return err
	}
	return sink.WriteEntry(format.Entry{
		Name:           outputName(opts.OriginalName),
		Size:           int64(len(raw)),
		CompressedSize: h.packedSize,
		Method:         "Pack-Ice " + h.variant,
	}, bytes.NewReader(raw))
}
