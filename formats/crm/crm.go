// Package crm implements extraction for Amiga Crunch-Mania archives
// (CrM!, Crm!, CrM2, Crm2, plus clones DCS!, Iron, MSS!, mss!, CD\xb3\xb9, 0x18051973),
// supporting standard LZ, LZH, and sampled delta-coded modes.
package crm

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

// Format implements format.Format for Amiga Crunch-Mania files.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "crm" }
func (f *Format) Name() string         { return "Amiga Crunch-Mania" }
func (f *Format) Extensions() []string { return []string{"crm", "crm2"} }
func (f *Format) Headerless() bool     { return false }

type header struct {
	variant    string
	isLZH      bool
	isSampled  bool
	rawSize    uint32
	packedSize uint32
}

func normalizeMagic(b []byte) (string, bool) {
	sig := string(b[0:4])
	switch sig {
	case "CrM!", "CrM2", "Crm!", "Crm2":
		return sig, true
	case "\x18\x05\x19\x73", "CD\xb3\xb9", "Iron", "MSS!":
		return "CrM2", true
	case "mss!":
		return "Crm2", true
	case "DCS!":
		return "CrM!", true
	default:
		return "", false
	}
}

func parseHeader(r io.ReaderAt, size int64) (*header, error) {
	if size < 20 {
		return nil, fmt.Errorf("crm: file too short")
	}
	var head [14]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return nil, err
	}
	norm, ok := normalizeMagic(head[0:4])
	if !ok {
		return nil, fmt.Errorf("crm: invalid magic")
	}
	rawSize := binary.BigEndian.Uint32(head[6:10])
	packedSize := binary.BigEndian.Uint32(head[10:14])
	if rawSize == 0 || packedSize < 6 || int64(packedSize)+14 > size {
		return nil, fmt.Errorf("crm: invalid header sizes")
	}
	if _, err := archiveutil.CheckOutputSize(int64(rawSize), 0); err != nil {
		return nil, err
	}
	return &header{
		variant:    norm,
		isLZH:      norm[3] == '2',
		isSampled:  norm[2] == 'm',
		rawSize:    rawSize,
		packedSize: packedSize,
	}, nil
}

func decode(data []byte, h *header) ([]byte, error) {
	return decodeAt(data, h, int(h.packedSize)+14-6)
}

func decodeAt(data []byte, h *header, bufOff int) ([]byte, error) {
	in, err := cruncher.NewBackwardInput(data, 14, bufOff)
	if err != nil {
		return nil, err
	}
	br := cruncher.NewLSBBitReader(in)
	origBits := binary.BigEndian.Uint32(data[bufOff : bufOff+4])
	origShift := binary.BigEndian.Uint16(data[bufOff+4 : bufOff+6])
	if origShift > 16 {
		return nil, fmt.Errorf("crm: invalid initial shift %d", origShift)
	}
	br.Reset(origBits>>(16-origShift), uint8(origShift+16))

	readBits := br.ReadBits8
	readBit := func() (uint32, error) { return br.ReadBits8(1) }

	raw, err := archiveutil.AllocOutput(int64(h.rawSize))
	if err != nil {
		return nil, err
	}
	out, err := cruncher.NewBackwardOutput(raw, 0, int(h.rawSize))
	if err != nil {
		return nil, err
	}

	if h.isLZH {
		readHuffTable := func(codeLength uint32) (*cruncher.HuffTree, error) {
			maxDepth, err := readBits(4)
			if err != nil || maxDepth == 0 {
				return nil, cruncher.ErrDecompress
			}
			var lenTable [15]uint32
			for i := uint32(0); i < maxDepth; i++ {
				bits := i + 1
				if codeLength < bits {
					bits = codeLength
				}
				v, err := readBits(bits)
				if err != nil {
					return nil, err
				}
				lenTable[i] = v
			}
			tree := &cruncher.HuffTree{}
			var code uint32
			for depth := uint32(1); depth <= maxDepth; depth++ {
				for i := uint32(0); i < lenTable[depth-1]; i++ {
					val, err := readBits(codeLength)
					if err != nil {
						return nil, err
					}
					if err := tree.Insert(cruncher.HuffCode{
						Length: depth,
						Code:   code >> (maxDepth - depth),
						Value:  val,
					}); err != nil {
						return nil, err
					}
					code += 1 << (maxDepth - depth)
				}
			}
			return tree, nil
		}

		for {
			lenDec, err := readHuffTable(9)
			if err != nil {
				return nil, err
			}
			distDec, err := readHuffTable(4)
			if err != nil {
				return nil, err
			}
			itemsRaw, err := readBits(16)
			if err != nil {
				return nil, err
			}
			items := itemsRaw + 1
			for i := uint32(0); i < items; i++ {
				cnt, err := lenDec.Decode(readBit)
				if err != nil {
					return nil, err
				}
				if (cnt & 0x100) != 0 {
					if err := out.WriteByte(byte(cnt)); err != nil {
						return nil, err
					}
				} else {
					cnt += 3
					distBits, err := distDec.Decode(readBit)
					if err != nil {
						return nil, err
					}
					var dist uint32
					if distBits == 0 {
						b, err := readBits(1)
						if err != nil {
							return nil, err
						}
						dist = b + 1
					} else {
						v, err := readBits(distBits)
						if err != nil {
							return nil, err
						}
						dist = (v | (uint32(1) << distBits)) + 1
					}
					if err := out.Copy(int(dist), int(cnt)); err != nil {
						return nil, err
					}
				}
			}
			more, err := readBit()
			if err != nil {
				return nil, err
			}
			if more == 0 {
				break
			}
		}
	} else {
		lenTree, _ := cruncher.NewHuffTree(
			cruncher.HuffCode{Length: 1, Code: 0b000, Value: 0},
			cruncher.HuffCode{Length: 2, Code: 0b010, Value: 1},
			cruncher.HuffCode{Length: 3, Code: 0b110, Value: 2},
			cruncher.HuffCode{Length: 3, Code: 0b111, Value: 3},
		)
		distTree, _ := cruncher.NewHuffTree(
			cruncher.HuffCode{Length: 1, Code: 0b00, Value: 1},
			cruncher.HuffCode{Length: 2, Code: 0b10, Value: 0},
			cruncher.HuffCode{Length: 2, Code: 0b11, Value: 2},
		)
		lenVLC := cruncher.NewVLC(1, 2, 4, 8)
		distVLC := cruncher.NewVLC(5, 9, 14)

		for !out.EOF() {
			flag, err := readBit()
			if err != nil {
				return nil, err
			}
			if flag != 0 {
				b, err := readBits(8)
				if err != nil {
					return nil, err
				}
				if err := out.WriteByte(byte(b)); err != nil {
					return nil, err
				}
			} else {
				lenIdx, err := lenTree.Decode(readBit)
				if err != nil {
					return nil, err
				}
				cnt, err := lenVLC.Decode(readBits, lenIdx)
				if err != nil {
					return nil, err
				}
				cnt += 2
				if cnt == 23 {
					b, err := readBit()
					if err != nil {
						return nil, err
					}
					if b != 0 {
						v, err := readBits(5)
						if err != nil {
							return nil, err
						}
						cnt = v + 15
					} else {
						v, err := readBits(14)
						if err != nil {
							return nil, err
						}
						cnt = v + 15
					}
					for i := uint32(0); i < cnt; i++ {
						lit, err := readBits(8)
						if err != nil {
							return nil, err
						}
						if err := out.WriteByte(byte(lit)); err != nil {
							return nil, err
						}
					}
				} else {
					if cnt > 23 {
						cnt--
					}
					distIdx, err := distTree.Decode(readBit)
					if err != nil {
						return nil, err
					}
					dist, err := distVLC.Decode(readBits, distIdx)
					if err != nil {
						return nil, err
					}
					if err := out.Copy(int(dist), int(cnt)); err != nil {
						return nil, err
					}
				}
			}
		}
	}

	if !out.EOF() {
		return nil, fmt.Errorf("crm: incomplete output")
	}
	if h.isSampled {
		archiveutil.UndoDelta(raw, 1)
	}
	return raw, nil
}

func outputName(origName string) string {
	base := filepath.Base(origName)
	if base == "" || base == "." || base == "/" || base == `\` {
		return "output.bin"
	}
	low := strings.ToLower(base)
	for _, suf := range []string{".crm2", ".crm"} {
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
		Size:           int64(h.rawSize),
		CompressedSize: int64(h.packedSize) + 14,
		Method:         h.variant,
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	h, err := parseHeader(r, size)
	if err != nil {
		return err
	}
	data, err := archiveutil.ReadSlice(r, size, 0, int64(h.packedSize)+14)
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
		CompressedSize: int64(h.packedSize) + 14,
		Method:         h.variant,
	}, bytes.NewReader(raw))
}

// DecodeXPKChunk decompresses a Crunch-Mania payload stored inside an XPK
// CRM2 or CRMS chunk into dst.
func DecodeXPKChunk(chunk, dst []byte) error {
	h, err := parseHeader(bytes.NewReader(chunk), int64(len(chunk)))
	if err != nil {
		return err
	}
	if int(h.rawSize) != len(dst) {
		return fmt.Errorf("crm: XPK chunk raw size mismatch (%d != %d)", h.rawSize, len(dst))
	}
	raw, err := decode(chunk, h)
	if err != nil {
		return err
	}
	copy(dst, raw)
	return nil
}
