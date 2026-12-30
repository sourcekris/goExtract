// Package packfire implements extraction for Atari ST Pack-Fire v2.0 ("FIRE")
// compressed files by Axe of Delight.
package packfire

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

const (
	magic     = "FIRE"
	headerLen = 12
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for Atari ST Pack-Fire ("FIRE") files.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "packfire" }
func (f *Format) Name() string         { return "Atari ST Pack-Fire" }
func (f *Format) Extensions() []string { return []string{"fir", "fire"} }
func (f *Format) Headerless() bool     { return false }

type header struct {
	packedSize uint32
	rawSize    uint32
}

func parseHeader(r io.ReaderAt, size int64) (*header, error) {
	if size < headerLen+1 {
		return nil, fmt.Errorf("packfire: file too short")
	}
	var head [headerLen]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return nil, err
	}
	if string(head[0:4]) != magic {
		return nil, fmt.Errorf("packfire: invalid magic")
	}
	packedSize := binary.BigEndian.Uint32(head[4:8])
	rawSize := binary.BigEndian.Uint32(head[8:12])
	if packedSize <= headerLen || int64(packedSize) > size || rawSize == 0 {
		return nil, fmt.Errorf("packfire: invalid header sizes")
	}
	if _, err := archiveutil.CheckOutputSize(int64(rawSize), 0); err != nil {
		return nil, err
	}
	return &header{packedSize: packedSize, rawSize: rawSize}, nil
}

type fireBits struct {
	data []byte
	pos  int
	d7   byte
}

func (s *fireBits) takeByte() (byte, error) {
	if s.pos <= headerLen {
		return 0, fmt.Errorf("packfire: unexpected EOF")
	}
	s.pos--
	return s.data[s.pos], nil
}

func (s *fireBits) bit() (uint32, error) {
	carry := (s.d7 & 0x80) != 0
	s.d7 <<= 1
	if s.d7 == 0 {
		next, err := s.takeByte()
		if err != nil {
			return 0, err
		}
		b := uint32(next >> 7)
		s.d7 = next << 1
		if carry {
			s.d7 |= 1
		}
		return b, nil
	}
	if carry {
		return 1, nil
	}
	return 0, nil
}

func (s *fireBits) bits(n uint32) (uint32, error) {
	var acc uint32
	for i := uint32(0); i < n; i++ {
		b, err := s.bit()
		if err != nil {
			return 0, err
		}
		acc = (acc << 1) | b
	}
	return acc, nil
}

var (
	direktBits = [4]uint32{2, 2, 3, 10}
	direktMax  = [4]uint32{3, 3, 7, 1023}
	direktAdd  = [4]uint32{1, 4, 7, 14}

	offsetBits = [4]uint32{4, 8, 12, 16}
	offsetBase = [4]uint32{0, 16, 256 + 16, 4096 + 256 + 16}

	moreBits = [3]uint32{4, 6, 8}
	moreBase = [3]uint32{5, 16 + 5, 64 + 16 + 5}
)

func decode(data []byte, h *header) ([]byte, error) {
	s := &fireBits{data: data, pos: int(h.packedSize)}
	initByte, err := s.takeByte()
	if err != nil {
		return nil, err
	}
	s.d7 = initByte

	raw, err := archiveutil.AllocOutput(int64(h.rawSize))
	if err != nil {
		return nil, err
	}
	out, err := cruncher.NewBackwardOutput(raw, 0, int(h.rawSize))
	if err != nil {
		return nil, err
	}

	getLongOffset := func() (uint32, error) {
		idx, err := s.bits(2)
		if err != nil {
			return 0, err
		}
		v, err := s.bits(offsetBits[idx])
		if err != nil {
			return 0, err
		}
		return v + offsetBase[idx], nil
	}

	getShortOffset := func() (bool, uint32, error) {
		idx, err := s.bits(2)
		if err != nil {
			return false, 0, err
		}
		if idx == 0 {
			return true, 0, nil
		}
		v, err := s.bits(offsetBits[idx-1])
		if err != nil {
			return false, 0, err
		}
		return false, v + offsetBase[idx-1], nil
	}

	for {
		// Literal block check.
		b, err := s.bit()
		if err != nil {
			return nil, err
		}
		if b != 0 {
			var litCount uint32 = 1
			b2, err := s.bit()
			if err != nil {
				return nil, err
			}
			if b2 != 0 {
				var v uint32
				var k int
				for k = 0; k < 4; k++ {
					v, err = s.bits(direktBits[k])
					if err != nil {
						return nil, err
					}
					if v != direktMax[k] {
						break
					}
				}
				if k == 4 {
					k = 3
				}
				litCount = v + direktAdd[k] + 1
			}
			for i := uint32(0); i < litCount; i++ {
				lit, err := s.takeByte()
				if err != nil {
					return nil, err
				}
				if err := out.WriteByte(lit); err != nil {
					return nil, err
				}
			}
		}

		if out.EOF() {
			break
		}

		// Match / special command.
		cmd, err := s.bits(2)
		if err != nil {
			return nil, err
		}
		switch cmd {
		case 0: // %00: gleich_morestring
			sub, err := s.bits(2)
			if err != nil {
				return nil, err
			}
			if sub == 0 {
				// %0000: repeat last written byte (cnt+1) times, or no-op if cnt == 0
				cnt, err := getLongOffset()
				if err != nil {
					return nil, err
				}
				if cnt == 0 {
					continue
				}
				if err := out.Copy(1, int(cnt)+1); err != nil {
					return nil, err
				}
			} else {
				v, err := s.bits(moreBits[sub-1])
				if err != nil {
					return nil, err
				}
				length := int(v + moreBase[sub-1])
				off, err := getLongOffset()
				if err != nil {
					return nil, err
				}
				if err := out.Copy(int(off)+length, length); err != nil {
					return nil, err
				}
			}

		case 1: // %01: length 2 with 8-bit offset
			off, err := s.bits(8)
			if err != nil {
				return nil, err
			}
			if err := out.Copy(int(off)+2, 2); err != nil {
				return nil, err
			}

		case 2: // %10: length 3 or literal 0x00
			spec, off, err := getShortOffset()
			if err != nil {
				return nil, err
			}
			if spec {
				if err := out.WriteByte(0x00); err != nil {
					return nil, err
				}
			} else {
				if err := out.Copy(int(off)+3, 3); err != nil {
					return nil, err
				}
			}

		case 3: // %11
			b1, err := s.bit()
			if err != nil {
				return nil, err
			}
			if b1 == 0 {
				// %110: single-bit literal (1 << bits(3))
				bi, err := s.bits(3)
				if err != nil {
					return nil, err
				}
				if err := out.WriteByte(byte(1 << bi)); err != nil {
					return nil, err
				}
			} else {
				b2, err := s.bit()
				if err != nil {
					return nil, err
				}
				if b2 == 0 {
					// %1110: length 4 or repeat last written byte
					spec, off, err := getShortOffset()
					if err != nil {
						return nil, err
					}
					if spec {
						if err := out.Copy(1, 1); err != nil {
							return nil, err
						}
					} else {
						if err := out.Copy(int(off)+4, 4); err != nil {
							return nil, err
						}
					}
				} else {
					// %1111: length 5 or literal 0xFF
					spec, off, err := getShortOffset()
					if err != nil {
						return nil, err
					}
					if spec {
						if err := out.WriteByte(0xff); err != nil {
							return nil, err
						}
					} else {
						if err := out.Copy(int(off)+5, 5); err != nil {
							return nil, err
						}
					}
				}
			}
		}
	}
	return raw, nil
}

func outputName(origName string) string {
	base := filepath.Base(origName)
	if base == "" || base == "." || base == "/" || base == `\` {
		return "output.bin"
	}
	low := strings.ToLower(base)
	for _, suf := range []string{".fire", ".fir"} {
		if strings.HasSuffix(low, suf) && len(base) > len(suf) {
			return base[:len(base)-len(suf)]
		}
	}
	return base + ".out"
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if _, err := parseHeader(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact, Variant: "v2.0"}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	h, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	return []format.Entry{{
		Name:           outputName(opts.OriginalName),
		Size:           int64(h.rawSize),
		CompressedSize: int64(h.packedSize),
		Method:         "Pack-Fire",
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	h, err := parseHeader(r, size)
	if err != nil {
		return err
	}
	data, err := archiveutil.ReadSlice(r, size, 0, int64(h.packedSize))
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
		CompressedSize: int64(h.packedSize),
		Method:         "Pack-Fire",
	}, bytes.NewReader(raw))
}
