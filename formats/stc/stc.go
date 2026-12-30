// Package stc implements extraction for Amiga StoneCracker archives across all
// 8 generations: v2.69–2.81 (Gen 1), v2.92–2.99 (Gen 2), S300/1AM (Gen 3),
// S310 (Gen 4), S400 (Gen 5), S401/2AM (Gen 6), S403/Z&G!/ZULU (Gen 7), and
// S404/AYS! (Gen 8).
package stc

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

// Format implements format.Format for Amiga StoneCracker files.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "stc" }
func (f *Format) Name() string         { return "Amiga StoneCracker" }
func (f *Format) Extensions() []string { return []string{"stc", "s404"} }
func (f *Format) Headerless() bool     { return false }

var genNames = [8]string{
	"v2.71",
	"v2.92",
	"S300",
	"S310",
	"S400",
	"S401",
	"S403",
	"S404",
}

type header struct {
	gen        int // 1..8
	dataOffset int
	packedSize int // total size including dataOffset
	rawSize    int
	rleSize    int
	rle        [3]byte
	modes      [4]uint32
}

func detectGen(hdr uint32) (int, bool) {
	if hdr >= 0x08090a08 && hdr <= 0x08090a0e && hdr != 0x08090a09 {
		return 2, true
	}
	if (hdr&0xff) >= 0x08 && (hdr&0xff) <= 0x0e {
		b0 := byte(hdr >> 24)
		b1 := byte(hdr >> 16)
		b2 := byte(hdr >> 8)
		if b0 != b1 && b0 != b2 && b1 != b2 {
			return 1, true
		}
	}
	switch hdr & 0xffffff00 {
	case 0x31414d00: // "1AM\0"
		return 3, true
	case 0x32414d00: // "2AM\0"
		return 6, true
	}
	switch hdr {
	case 0x53333030: // "S300"
		return 3, true
	case 0x53333130: // "S310"
		return 4, true
	case 0x53343030: // "S400"
		return 5, true
	case 0x53343031: // "S401"
		return 6, true
	case 0x53343033, 0x5a264721, 0x5a554c55: // "S403", "Z&G!", "ZULU"
		return 7, true
	case 0x53343034, 0x41595321: // "S404", "AYS!"
		return 8, true
	}
	return 0, false
}

func initGen(r io.ReaderAt, size int64, hdr uint32, gen int) (*header, error) {
	h := &header{gen: gen}
	readModes := func(val uint32) error {
		for i := 0; i < 4; i++ {
			m := val >> 24
			if m < 8 || m > 14 {
				return fmt.Errorf("stc: invalid mode %d", m)
			}
			h.modes[i] = m
			val <<= 8
		}
		return nil
	}

	var raw [18]byte
	n := int64(18)
	if size < n {
		n = size
	}
	if _, err := r.ReadAt(raw[:n], 0); err != nil {
		return nil, err
	}

	var pSize uint32
	var rSize uint32

	switch gen {
	case 1:
		h.dataOffset = 18
		if size < 18 {
			return nil, fmt.Errorf("stc: truncated gen1 header")
		}
		h.rle[0] = byte(hdr >> 24)
		h.rle[1] = byte(hdr >> 16)
		h.rle[2] = byte(hdr >> 8)
		h.modes[0] = hdr & 0xff
		for i := 1; i < 3; i++ {
			m := uint32(raw[i+15])
			if m < 4 || m > 7 {
				return nil, fmt.Errorf("stc: invalid gen1 mode %d", m)
			}
			h.modes[i] = m
		}
		h.rleSize = int(binary.BigEndian.Uint32(raw[4:8]))
		rSize = binary.BigEndian.Uint32(raw[8:12])
		pSize = binary.BigEndian.Uint32(raw[12:16])
	case 2:
		if err := readModes(hdr); err != nil {
			return nil, err
		}
		h.dataOffset = 12
		if size < 12 {
			return nil, fmt.Errorf("stc: truncated header")
		}
		rSize = binary.BigEndian.Uint32(raw[4:8])
		pSize = binary.BigEndian.Uint32(raw[8:12])
	case 4, 5, 6:
		h.dataOffset = 12
		if size < 12 {
			return nil, fmt.Errorf("stc: truncated header")
		}
		rSize = binary.BigEndian.Uint32(raw[4:8])
		pSize = binary.BigEndian.Uint32(raw[8:12])
	case 3:
		h.dataOffset = 16
		if size < 16 {
			return nil, fmt.Errorf("stc: truncated S300 header")
		}
		if err := readModes(binary.BigEndian.Uint32(raw[4:8])); err != nil {
			return nil, err
		}
		rSize = binary.BigEndian.Uint32(raw[8:12])
		pSize = binary.BigEndian.Uint32(raw[12:16])
	case 7, 8:
		h.dataOffset = 16
		if size < 18 {
			return nil, fmt.Errorf("stc: truncated S403/S404 header")
		}
		rSize = binary.BigEndian.Uint32(raw[8:12])
		pSize = binary.BigEndian.Uint32(raw[12:16]) + 2
	default:
		return nil, fmt.Errorf("stc: unsupported generation %d", gen)
	}

	if rSize == 0 || pSize == 0 {
		return nil, fmt.Errorf("stc: zero size")
	}
	if _, err := archiveutil.CheckOutputSize(int64(rSize), 0); err != nil {
		return nil, err
	}
	if gen == 1 {
		if h.rleSize <= 0 || h.rleSize > int(rSize) || int(pSize) > h.rleSize || rSize > 1<<20 {
			return nil, fmt.Errorf("stc: gen1 sanity bounds failed")
		}
	}
	totalPacked := int64(pSize) + int64(h.dataOffset)
	if totalPacked > size {
		return nil, fmt.Errorf("stc: packed size exceeds file (%d > %d)", totalPacked, size)
	}
	h.rawSize = int(rSize)
	h.packedSize = int(totalPacked)
	return h, nil
}

func parseHeader(r io.ReaderAt, size int64) (*header, error) {
	if size < 12 {
		return nil, fmt.Errorf("stc: file too short")
	}
	var b [4]byte
	if _, err := r.ReadAt(b[:], 0); err != nil {
		return nil, err
	}
	hdr := binary.BigEndian.Uint32(b[:])
	gen, ok := detectGen(hdr)
	if !ok {
		return nil, fmt.Errorf("stc: invalid magic")
	}
	if gen == 2 {
		if h, err := initGen(r, size, hdr, 2); err == nil {
			return h, nil
		}
		return initGen(r, size, hdr, 1)
	}
	return initGen(r, size, hdr, gen)
}

func decodeGen1(data []byte, h *header, raw []byte) error {
	in, err := cruncher.NewBackwardInput(data, h.dataOffset, h.packedSize)
	if err != nil {
		return err
	}
	br := cruncher.NewMSBBitReader(in)
	readBits := br.ReadBitsBE32
	readBit := func() (uint32, error) { return br.ReadBitsBE32(1) }

	tmpBuf, err := archiveutil.AllocOutput(int64(h.rleSize))
	if err != nil {
		return err
	}
	out, err := cruncher.NewBackwardOutput(tmpBuf, 0, h.rleSize)
	if err != nil {
		return err
	}

	val, err := in.ReadBE32()
	if err != nil {
		return err
	}
	tmp := val
	var cnt uint32
	for tmp != 0 {
		tmp <<= 1
		cnt++
	}
	if cnt > 0 {
		cnt--
	}
	if cnt > 0 {
		br.Reset(val>>(32-cnt), uint8(cnt))
	}

	cntVLC := cruncher.NewVLC(3, int(h.modes[2]+1), -1, 0, 0, 0, int(h.modes[1]+1))
	distBits := [7]uint32{0, 0, 0, 8, 9, 10, h.modes[0] + 1}
	scTree, _ := cruncher.NewHuffTree(
		cruncher.HuffCode{Length: 2, Code: 0b000, Value: 0x80},
		cruncher.HuffCode{Length: 3, Code: 0b010, Value: 0x81},
		cruncher.HuffCode{Length: 3, Code: 0b011, Value: 6},
		cruncher.HuffCode{Length: 2, Code: 0b010, Value: 3},
		cruncher.HuffCode{Length: 3, Code: 0b110, Value: 4},
		cruncher.HuffCode{Length: 3, Code: 0b111, Value: 5},
	)

	for !out.EOF() {
		idx, err := scTree.Decode(readBit)
		if err != nil {
			return err
		}
		c, err := cntVLC.Decode(readBits, idx&0x7f)
		if err != nil {
			return err
		}
		if (idx & 0x80) != 0 {
			if c == 0 {
				c = 8
			}
			for i := uint32(0); i < c; i++ {
				b, err := readBits(8)
				if err != nil {
					return err
				}
				if err := out.WriteByte(byte(b)); err != nil {
					return err
				}
			}
		} else {
			d, err := readBits(distBits[idx])
			if err != nil {
				return err
			}
			if err := out.Copy(int(d), int(c)); err != nil {
				return err
			}
		}
	}

	fin, err := cruncher.NewForwardInput(tmpBuf, 0, h.rleSize, 0)
	if err != nil {
		return err
	}
	fout, err := cruncher.NewForwardOutput(raw, 0, h.rawSize)
	if err != nil {
		return err
	}
	for !fout.EOF() {
		cmd, err := fin.ReadByte()
		if err != nil {
			return err
		}
		if cmd == h.rle[0] {
			nb, err := fin.ReadByte()
			if err != nil {
				return err
			}
			c := uint32(nb) + 1
			if c == 1 {
				if err := fout.WriteByte(cmd); err != nil {
					return err
				}
			} else {
				v, err := fin.ReadByte()
				if err != nil {
					return err
				}
				for i := uint32(0); i <= c; i++ {
					if err := fout.WriteByte(v); err != nil {
						return err
					}
				}
			}
		} else if cmd == h.rle[1] {
			nb, err := fin.ReadByte()
			if err != nil {
				return err
			}
			c := uint32(nb) + 1
			if c == 1 {
				if err := fout.WriteByte(cmd); err != nil {
					return err
				}
			} else {
				for i := uint32(0); i <= c; i++ {
					if err := fout.WriteByte(h.rle[2]); err != nil {
						return err
					}
				}
			}
		} else {
			if err := fout.WriteByte(cmd); err != nil {
				return err
			}
		}
	}
	if !fin.EOF() {
		return cruncher.ErrDecompress
	}
	return nil
}

func decodeGen23(data []byte, h *header, raw []byte) error {
	in, err := cruncher.NewBackwardInput(data, h.dataOffset, h.packedSize)
	if err != nil {
		return err
	}
	br := cruncher.NewLSBBitReader(in)
	out, err := cruncher.NewBackwardOutput(raw, 0, h.rawSize)
	if err != nil {
		return err
	}

	val, err := in.ReadBE32()
	if err != nil {
		return err
	}
	if val != 0 {
		for i := uint32(31); i > 0; i-- {
			if (val & (uint32(1) << i)) != 0 {
				br.Reset(val&((uint32(1)<<i)-1), uint8(i))
				break
			}
		}
	}
	readBits := br.ReadBitsBE32
	readBit := func() (uint32, error) { return br.ReadBitsBE32(1) }

	readCount := func(thresh, bits uint32) (uint32, error) {
		var ret uint32
		for {
			v, err := readBits(bits)
			if err != nil {
				return 0, err
			}
			tmp := cruncher.RotateBits(v, bits)
			ret += tmp
			if tmp != thresh {
				break
			}
		}
		return ret, nil
	}

	gen3 := h.gen >= 3
	for !out.EOF() {
		flag, err := readBit()
		if err != nil {
			return err
		}
		if flag != 0 {
			c, err := readCount(7, 3)
			if err != nil {
				return err
			}
			if gen3 {
				c++
			}
			if c == 0 {
				return cruncher.ErrDecompress
			}
			for i := uint32(0); i < c; i++ {
				b, err := readBits(8)
				if err != nil {
					return err
				}
				if err := out.WriteByte(byte(b)); err != nil {
					return err
				}
			}
		} else {
			mRaw, err := readBits(2)
			if err != nil {
				return err
			}
			mode := cruncher.RotateBits(mRaw, 2)
			modeBits := h.modes[mode] + 1
			var c uint32
			if mode == 3 {
				b, err := readBit()
				if err != nil {
					return err
				}
				if b != 0 {
					v, err := readCount(7, 3)
					if err != nil {
						return err
					}
					c = v + 5
					if gen3 {
						modeBits = 8
					}
				} else {
					v, err := readCount(127, 7)
					if err != nil {
						return err
					}
					if gen3 {
						c = v + 5
					} else {
						c = v + 19
					}
				}
			} else {
				c = mode + 2
			}
			dRaw, err := readBits(modeBits)
			if err != nil {
				return err
			}
			dist := cruncher.RotateBits(dRaw, modeBits) + 1
			if err := out.Copy(int(dist), int(c)); err != nil {
				return err
			}
		}
	}
	return nil
}

func decodeGen456(data []byte, h *header, raw []byte) error {
	in, err := cruncher.NewForwardInput(data, h.dataOffset, h.packedSize, 0)
	if err != nil {
		return err
	}
	br := cruncher.NewMSBBitReader(in)
	out, err := cruncher.NewForwardOutput(raw, 0, h.rawSize)
	if err != nil {
		return err
	}
	readBits := func(n uint32) (uint32, error) {
		if h.gen == 4 {
			return br.ReadBitsBE32(n)
		}
		return br.ReadBitsBE16(n)
	}
	readBit := func() (uint32, error) { return readBits(1) }
	readCount := func(thresh, bits uint32) (uint32, error) {
		var ret uint32
		for {
			tmp, err := readBits(bits)
			if err != nil {
				return 0, err
			}
			ret += tmp
			if tmp != thresh {
				break
			}
		}
		return ret, nil
	}

	modes := [4]uint32{10, 11, 12, 8}
	for !out.EOF() {
		flag, err := readBit()
		if err != nil {
			return err
		}
		if flag != 0 {
			mode, err := readBits(2)
			if err != nil {
				return err
			}
			dist, err := readBits(modes[mode])
			if err != nil {
				return err
			}
			var c uint32
			if mode >= 2 {
				if h.gen == 4 {
					v, err := readCount(15, 4)
					if err != nil {
						return err
					}
					c = v + 3
				} else {
					v, err := readCount(7, 3)
					if err != nil {
						return err
					}
					c = v + 3
				}
			} else {
				c = mode + 3
			}
			rem := uint32(h.rawSize - out.Offset())
			if c > rem {
				c = rem
			}
			if err := out.Copy(int(dist), int(c)); err != nil {
				return err
			}
		} else {
			c, err := readCount(7, 3)
			if err != nil {
				return err
			}
			if h.gen == 6 {
				c++
			}
			if c == 0 {
				return cruncher.ErrDecompress
			}
			for i := uint32(0); i < c; i++ {
				b, err := readBits(8)
				if err != nil {
					return err
				}
				if err := out.WriteByte(byte(b)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func decodeGen7(data []byte, h *header, raw []byte) error {
	in, err := cruncher.NewBackwardInput(data, h.dataOffset, h.packedSize-2)
	if err != nil {
		return err
	}
	br := cruncher.NewLSBBitReader(in)
	out, err := cruncher.NewBackwardOutput(raw, 0, h.rawSize)
	if err != nil {
		return err
	}

	bitCount := binary.BigEndian.Uint16(data[h.packedSize-2 : h.packedSize])
	if bitCount > 16 {
		return cruncher.ErrDecompress
	}
	val, err := in.ReadBE16()
	if err != nil {
		return err
	}
	br.Reset(uint32(val), uint8(bitCount))

	readBits := br.ReadBitsBE16
	readBit := func() (uint32, error) { return br.ReadBitsBE16(1) }
	distVLC := cruncher.NewVLC(5, 8, 10, 12)

	for !out.EOF() {
		flag, err := readBit()
		if err != nil {
			return err
		}
		if flag != 0 {
			base, err := readBits(2)
			if err != nil {
				return err
			}
			d, err := distVLC.Decode(readBits, base)
			if err != nil {
				return err
			}
			dist := d + 1
			c := uint32(2)
			b, err := readBit()
			if err != nil {
				return err
			}
			if b == 0 {
				c++
				b, err = readBit()
				if err != nil {
					return err
				}
				if b == 0 {
					c++
					b, err = readBit()
					if err != nil {
						return err
					}
					if b == 0 {
						c++
						for {
							tmp, err := readBits(3)
							if err != nil {
								return err
							}
							c += tmp
							if tmp != 7 {
								break
							}
						}
					}
				}
			}
			if err := out.Copy(int(dist), int(c)); err != nil {
				return err
			}
		} else {
			b, err := readBits(8)
			if err != nil {
				return err
			}
			if err := out.WriteByte(byte(b)); err != nil {
				return err
			}
		}
	}
	return nil
}

func decodeGen8(data []byte, h *header, raw []byte) error {
	in, err := cruncher.NewBackwardInput(data, h.dataOffset, h.packedSize-2)
	if err != nil {
		return err
	}
	br := cruncher.NewMSBBitReader(in)
	out, err := cruncher.NewBackwardOutput(raw, 0, h.rawSize)
	if err != nil {
		return err
	}

	bitCount := binary.BigEndian.Uint16(data[h.packedSize-2:h.packedSize]) & 15
	val, err := in.ReadBE16()
	if err != nil {
		return err
	}
	if bitCount > 0 {
		br.Reset(uint32(val>>(16-bitCount)), uint8(bitCount))
	}
	modeBits, err := in.ReadBE16()
	if err != nil || modeBits < 10 || modeBits > 14 {
		return cruncher.ErrDecompress
	}

	readBits := br.ReadBitsBE16
	readBit := func() (uint32, error) { return br.ReadBitsBE16(1) }

	cntVLC := cruncher.NewVLC(0, 1, 2, 3, 2, 1, 0, 8, -3, 2, 0, 5)
	distVLC := cruncher.NewVLC(5, 9, int(modeBits))
	cntTree, _ := cruncher.NewHuffTree(
		cruncher.HuffCode{Length: 1, Code: 0b00000000, Value: 0x80},
		cruncher.HuffCode{Length: 2, Code: 0b00000011, Value: 1},
		cruncher.HuffCode{Length: 3, Code: 0b00000101, Value: 2},
		cruncher.HuffCode{Length: 4, Code: 0b00001000, Value: 7},
		cruncher.HuffCode{Length: 5, Code: 0b00010010, Value: 3},
		cruncher.HuffCode{Length: 6, Code: 0b00100110, Value: 4},
		cruncher.HuffCode{Length: 7, Code: 0b01001110, Value: 5},
		cruncher.HuffCode{Length: 8, Code: 0b10011110, Value: 6},
		cruncher.HuffCode{Length: 8, Code: 0b10011111, Value: 0x8b},
	)
	distTree, _ := cruncher.NewHuffTree(
		cruncher.HuffCode{Length: 1, Code: 0b01, Value: 2},
		cruncher.HuffCode{Length: 2, Code: 0b00, Value: 1},
		cruncher.HuffCode{Length: 2, Code: 0b01, Value: 0},
	)

	for !out.EOF() {
		idx, err := cntTree.Decode(readBit)
		if err != nil {
			return err
		}
		c, err := cntVLC.Decode(readBits, idx&0x7f)
		if err != nil {
			return err
		}
		c++
		if c == 278 {
			for {
				tmp, err := readBits(8)
				if err != nil {
					return err
				}
				c += tmp
				if tmp != 0xff {
					break
				}
			}
		}
		if (idx & 0x80) != 0 {
			for i := uint32(0); i < c; i++ {
				b, err := readBits(8)
				if err != nil {
					return err
				}
				if err := out.WriteByte(byte(b)); err != nil {
					return err
				}
			}
		} else {
			dIdx, err := distTree.Decode(readBit)
			if err != nil {
				return err
			}
			d, err := distVLC.Decode(readBits, dIdx)
			if err != nil {
				return err
			}
			if err := out.Copy(int(d+1), int(c)); err != nil {
				return err
			}
		}
	}
	return nil
}

func decode(data []byte, h *header) ([]byte, error) {
	raw, err := archiveutil.AllocOutput(int64(h.rawSize))
	if err != nil {
		return nil, err
	}
	switch h.gen {
	case 1:
		err = decodeGen1(data, h, raw)
	case 2, 3:
		err = decodeGen23(data, h, raw)
	case 4, 5, 6:
		err = decodeGen456(data, h, raw)
	case 7:
		err = decodeGen7(data, h, raw)
	case 8:
		err = decodeGen8(data, h, raw)
	default:
		return nil, fmt.Errorf("stc: unsupported generation %d", h.gen)
	}
	if err != nil {
		return nil, err
	}
	return raw, nil
}

func outputName(origName string) string {
	base := filepath.Base(origName)
	if base == "" || base == "." || base == "/" || base == `\` {
		return "output.bin"
	}
	low := strings.ToLower(base)
	for _, suf := range []string{".stc", ".s404"} {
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
	// Gen 1 (2.71) and Gen 2 (2.92) lack fixed ASCII magic bytes, so require
	// tight size alignment and full verified decode in Probe to eliminate false positives.
	if h.gen <= 2 {
		if size-int64(h.packedSize) > 4 || h.rawSize > 4<<20 {
			return format.ProbeResult{}
		}
		data, err := archiveutil.ReadSlice(r, size, 0, int64(h.packedSize))
		if err != nil {
			return format.ProbeResult{}
		}
		if _, err := decode(data, h); err != nil {
			return format.ProbeResult{}
		}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    genNames[h.gen-1],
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
		CompressedSize: int64(h.packedSize),
		Method:         "StoneCracker-" + genNames[h.gen-1],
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
		Method:         "StoneCracker-" + genNames[h.gen-1],
	}, bytes.NewReader(raw))
}
