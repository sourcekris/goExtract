package xpk

import (
	"encoding/binary"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/cruncher"
)

func init() {
	RegisterSubCodec("SQSH", decSQSH)
	RegisterSubCodec("NUKE", decNUKE)
	RegisterSubCodec("DUKE", decNUKE)
	RegisterSubCodec("FAST", decFAST)
	RegisterSubCodec("RAKE", decRAKE)
	RegisterSubCodec("FRHT", decRAKE)
	RegisterSubCodec("RDCN", decRDCN)
	RegisterSubCodec("SLZ3", decSLZ3)
	RegisterSubCodec("TDCS", decTDCS)
	RegisterSubCodec("ILZR", decILZR)
	RegisterSubCodec("MASH", decMASH)
	RegisterSubCodec("ACCA", decACCA)
	RegisterSubCodec("LZBS", decLZBS)
}

func decSQSH(_ string, chunk, dst, _ []byte, _ *any, _ int) error {
	if len(chunk) < 3 {
		return cruncher.ErrDecompress
	}
	rawSize := int(binary.BigEndian.Uint16(chunk[0:2]))
	if rawSize != len(dst) {
		return cruncher.ErrDecompress
	}
	in, err := cruncher.NewForwardInput(chunk, 2, len(chunk), 0)
	if err != nil {
		return err
	}
	br := cruncher.NewMSBBitReader(in)
	readBits := br.ReadBits8
	readBit := func() (uint32, error) { return br.ReadBits8(1) }
	readSigned := func(bits uint32) (int32, error) {
		v, err := readBits(bits)
		if err != nil {
			return 0, err
		}
		ret := int32(v)
		if (ret & (1 << (bits - 1))) != 0 {
			ret |= ^int32(0) << bits
		}
		return ret, nil
	}

	out, err := cruncher.NewForwardOutput(dst, 0, rawSize)
	if err != nil {
		return err
	}

	modDec, _ := cruncher.NewHuffTree(
		cruncher.HuffCode{Length: 1, Code: 0b0001, Value: 0},
		cruncher.HuffCode{Length: 2, Code: 0b0000, Value: 1},
		cruncher.HuffCode{Length: 3, Code: 0b0010, Value: 2},
		cruncher.HuffCode{Length: 4, Code: 0b0110, Value: 3},
		cruncher.HuffCode{Length: 4, Code: 0b0111, Value: 4},
	)
	lenDec, _ := cruncher.NewHuffTree(
		cruncher.HuffCode{Length: 1, Code: 0b0000, Value: 0},
		cruncher.HuffCode{Length: 2, Code: 0b0010, Value: 1},
		cruncher.HuffCode{Length: 3, Code: 0b0110, Value: 2},
		cruncher.HuffCode{Length: 4, Code: 0b1110, Value: 3},
		cruncher.HuffCode{Length: 4, Code: 0b1111, Value: 4},
	)
	distDec, _ := cruncher.NewHuffTree(
		cruncher.HuffCode{Length: 1, Code: 0b01, Value: 1},
		cruncher.HuffCode{Length: 2, Code: 0b00, Value: 0},
		cruncher.HuffCode{Length: 2, Code: 0b01, Value: 2},
	)

	curSample, err := in.ReadByte()
	if err != nil {
		return err
	}
	if err := out.WriteByte(curSample); err != nil {
		return err
	}

	var accum1, accum2, prevBits uint32
	bitTable := [7][8]uint32{
		{2, 3, 4, 5, 6, 7, 8, 0},
		{3, 2, 4, 5, 6, 7, 8, 0},
		{4, 3, 5, 2, 6, 7, 8, 0},
		{5, 4, 6, 2, 3, 7, 8, 0},
		{6, 5, 7, 2, 3, 4, 8, 0},
		{7, 6, 8, 2, 3, 4, 5, 0},
		{8, 7, 6, 2, 3, 4, 5, 0},
	}
	lenVLC := cruncher.NewVLC(1, 1, 1, 3, 5)
	distVLC := cruncher.NewVLC(8, 12, 14)

	for !out.EOF() {
		var bits, cnt uint32
		doRepeat := false

		if accum1 >= 8 {
			handleCond := func() {
				if bits == 8 {
					if accum2 < 20 {
						cnt = 1
					} else {
						cnt = 2
						accum2 += 8
					}
				} else {
					cnt = 5
					accum2 += 8
				}
			}
			handleTable := func(newBits uint32) error {
				if prevBits < 2 || prevBits > 8 || newBits == 0 || newBits > 8 {
					return cruncher.ErrDecompress
				}
				bits = bitTable[prevBits-2][newBits-1]
				if bits == 0 {
					return cruncher.ErrDecompress
				}
				handleCond()
				return nil
			}

			m, err := modDec.Decode(readBit)
			if err != nil {
				return err
			}
			switch m {
			case 0:
				if prevBits == 8 {
					bits = 8
					handleCond()
				} else {
					bits = prevBits
					cnt = 5
					accum2 += 8
				}
			case 1:
				doRepeat = true
			case 2:
				if err := handleTable(2); err != nil {
					return err
				}
			case 3:
				if err := handleTable(3); err != nil {
					return err
				}
			case 4:
				v, err := readBits(2)
				if err != nil {
					return err
				}
				if err := handleTable(v + 4); err != nil {
					return err
				}
			default:
				return cruncher.ErrDecompress
			}
		} else {
			b, err := readBit()
			if err != nil {
				return err
			}
			if b != 0 {
				doRepeat = true
			} else {
				cnt = 1
				bits = 8
			}
		}

		if doRepeat {
			li, err := lenDec.Decode(readBit)
			if err != nil {
				return err
			}
			v, err := lenVLC.Decode(readBits, li)
			if err != nil {
				return err
			}
			cnt = v + 2
			if cnt >= 3 {
				if accum1 > 0 {
					accum1--
				}
				if cnt > 3 && accum1 > 0 {
					accum1--
				}
			}
			di, err := distDec.Decode(readBit)
			if err != nil {
				return err
			}
			d, err := distVLC.Decode(readBits, di)
			if err != nil {
				return err
			}
			dist := d + 1
			rem := uint32(out.Remaining())
			if cnt > rem {
				cnt = rem
			}
			if err := out.Copy(int(dist), int(cnt)); err != nil {
				return err
			}
			curSample = dst[out.Offset()-1]
		} else {
			rem := uint32(out.Remaining())
			if cnt > rem {
				cnt = rem
			}
			for i := uint32(0); i < cnt; i++ {
				s, err := readSigned(bits)
				if err != nil {
					return err
				}
				curSample = byte(int32(curSample) - s)
				if err := out.WriteByte(curSample); err != nil {
					return err
				}
			}
			if accum1 != 31 {
				accum1++
			}
			prevBits = bits
		}
		accum2 -= accum2 >> 3
	}
	return nil
}

func decNUKE(fourcc string, chunk, dst, _ []byte, _ *any, _ int) error {
	fwd, err := cruncher.NewForwardInput(chunk, 0, len(chunk), 0)
	if err != nil {
		return err
	}
	bwd, err := cruncher.NewBackwardInput(chunk, 0, len(chunk))
	if err != nil {
		return err
	}
	fwd.Link(bwd)
	bwd.Link(fwd)

	bit1 := cruncher.NewMSBBitReader(fwd)
	bit2 := cruncher.NewMSBBitReader(fwd)
	bit4 := cruncher.NewLSBBitReader(fwd)
	bitX := cruncher.NewMSBBitReader(fwd)

	readBit := func() (uint32, error) { return bit1.ReadBitsBE16(1) }
	read2 := func() (uint32, error) { return bit2.ReadBitsBE16(2) }
	read4 := func() (uint32, error) { return bit4.ReadBitsBE32(4) }
	readBits := bitX.ReadBitsBE16

	out, err := cruncher.NewForwardOutput(dst, 0, len(dst))
	if err != nil {
		return err
	}
	vlc := cruncher.NewVLC(
		4, 6, 8, 9,
		-4, 7, 9, 11, 13, 14,
		-5, 7, 9, 11, 13, 14,
	)

	for {
		b, err := readBit()
		if err != nil {
			return err
		}
		if b == 0 {
			var cnt uint32
			b2, err := readBit()
			if err != nil {
				return err
			}
			if b2 != 0 {
				cnt = 1
			} else {
				for {
					tmp, err := read2()
					if err != nil {
						return err
					}
					if tmp != 0 {
						cnt += 5 - tmp
						break
					}
					cnt += 3
				}
			}
			for i := uint32(0); i < cnt; i++ {
				ch, err := bwd.ReadByte()
				if err != nil {
					return err
				}
				if err := out.WriteByte(ch); err != nil {
					return err
				}
			}
		}
		if out.EOF() {
			break
		}
		dIdx, err := read4()
		if err != nil {
			return err
		}
		dist, err := vlc.Decode(readBits, dIdx)
		if err != nil {
			return err
		}
		var cnt uint32
		switch {
		case dIdx < 4:
			cnt = 2
		case dIdx < 10:
			cnt = 3
		default:
			c2, err := read2()
			if err != nil {
				return err
			}
			if c2 == 0 {
				cnt = 6
				for {
					tmp, err := read4()
					if err != nil {
						return err
					}
					if tmp != 0 {
						cnt += 16 - tmp
						break
					}
					cnt += 15
				}
			} else {
				cnt = 7 - c2
			}
		}
		if err := out.Copy(int(dist), int(cnt)); err != nil {
			return err
		}
	}
	if fourcc == "DUKE" {
		archiveutil.UndoDelta(dst, 1)
	}
	return nil
}

func decFAST(_ string, chunk, dst, _ []byte, _ *any, _ int) error {
	fwd, err := cruncher.NewForwardInput(chunk, 0, len(chunk), 0)
	if err != nil {
		return err
	}
	bwd, err := cruncher.NewBackwardInput(chunk, 0, len(chunk))
	if err != nil {
		return err
	}
	fwd.Link(bwd)
	bwd.Link(fwd)
	br := cruncher.NewMSBBitReader(bwd)
	out, err := cruncher.NewForwardOutput(dst, 0, len(dst))
	if err != nil {
		return err
	}
	for !out.EOF() {
		b, err := br.ReadBitsBE16(1)
		if err != nil {
			return err
		}
		if b == 0 {
			ch, err := fwd.ReadByte()
			if err != nil {
				return err
			}
			if err := out.WriteByte(ch); err != nil {
				return err
			}
		} else {
			ld, err := bwd.ReadBE16()
			if err != nil {
				return err
			}
			cnt := 18 - int(ld&0xf)
			if cnt > out.Remaining() {
				cnt = out.Remaining()
			}
			if err := out.Copy(int(ld>>4), cnt); err != nil {
				return err
			}
		}
	}
	return nil
}

var rakeTable = [255][2]uint8{
	{1, 0x01}, {3, 0x03}, {5, 0x05}, {6, 0x09}, {7, 0x0c}, {9, 0x13}, {12, 0x34}, {18, 0xc0},
	{18, 0xc2}, {18, 0xc3}, {18, 0xc6}, {16, 0x79}, {18, 0xc7}, {18, 0xd6}, {18, 0xd7}, {18, 0xd8},
	{17, 0xa8}, {17, 0x92}, {17, 0x8a}, {17, 0x82}, {16, 0x6c}, {17, 0x94}, {18, 0xda}, {18, 0xca},
	{16, 0x7b}, {13, 0x36}, {13, 0x39}, {13, 0x48}, {14, 0x49}, {14, 0x50}, {15, 0x62}, {15, 0x5e},
	{16, 0x6f}, {17, 0x83}, {17, 0x87}, {15, 0x56}, {11, 0x21}, {12, 0x31}, {13, 0x38}, {13, 0x3d},
	{8, 0x0f}, {4, 0x04}, {6, 0x08}, {10, 0x1c}, {12, 0x27}, {13, 0x42}, {13, 0x3a}, {12, 0x30},
	{12, 0x32}, {9, 0x16}, {8, 0x11}, {7, 0x0b}, {5, 0x06}, {10, 0x19}, {10, 0x1a}, {10, 0x18},
	{11, 0x26}, {17, 0x98}, {17, 0x99}, {17, 0x9b}, {17, 0x9e}, {17, 0x9f}, {17, 0xa6}, {16, 0x73},
	{17, 0x7f}, {17, 0x81}, {17, 0x84}, {17, 0x85}, {15, 0x5d}, {14, 0x4d}, {14, 0x4f}, {13, 0x45},
	{13, 0x3c}, {9, 0x17}, {10, 0x1d}, {12, 0xff}, {13, 0x41}, {17, 0x8c}, {18, 0xaa}, {19, 0xdb},
	{19, 0xdc}, {16, 0x77}, {15, 0x63}, {16, 0x7c}, {16, 0x76}, {16, 0x71}, {16, 0x7d}, {12, 0x2c},
	{13, 0x3b}, {16, 0x7a}, {16, 0x75}, {15, 0x55}, {15, 0x60}, {16, 0x74}, {17, 0xa4}, {18, 0xab},
	{18, 0xac}, {7, 0x0a}, {6, 0x07}, {9, 0x15}, {11, 0x20}, {11, 0x24}, {10, 0x1b}, {8, 0x10},
	{9, 0x12}, {12, 0x33}, {14, 0x4b}, {15, 0x53}, {19, 0xdd}, {19, 0xde}, {18, 0xad}, {19, 0xdf},
	{19, 0xe0}, {18, 0xae}, {17, 0x88}, {18, 0xaf}, {19, 0xe1}, {19, 0xe2}, {13, 0x37}, {12, 0x2e},
	{18, 0xb0}, {18, 0xb1}, {19, 0xe3}, {19, 0xe4}, {18, 0xb2}, {18, 0xb3}, {19, 0xe5}, {19, 0xe6},
	{19, 0xe7}, {19, 0xe8}, {18, 0xb4}, {17, 0x9a}, {18, 0xb5}, {18, 0xb6}, {18, 0xb7}, {19, 0xe9},
	{19, 0xea}, {18, 0xb8}, {19, 0xeb}, {19, 0xec}, {19, 0xed}, {19, 0xee}, {18, 0xb9}, {19, 0xef},
	{19, 0xf0}, {18, 0xbb}, {18, 0xbc}, {19, 0xf1}, {19, 0xf2}, {18, 0xbd}, {18, 0xbe}, {19, 0xf3},
	{19, 0xf4}, {18, 0xbf}, {18, 0xc1}, {19, 0xf5}, {19, 0xf6}, {18, 0xc4}, {18, 0xc5}, {17, 0x95},
	{18, 0xc8}, {18, 0xc9}, {19, 0xf7}, {19, 0xf8}, {18, 0xcb}, {18, 0xcc}, {19, 0xf9}, {19, 0xfa},
	{18, 0xcd}, {18, 0xce}, {17, 0x96}, {18, 0xcf}, {18, 0xd0}, {19, 0xfb}, {19, 0xfc}, {18, 0xd1},
	{18, 0xd2}, {18, 0xd3}, {17, 0x9c}, {17, 0x9d}, {18, 0xd4}, {18, 0xd5}, {17, 0xa0}, {17, 0xa1},
	{17, 0xa2}, {17, 0xa3}, {17, 0xa5}, {19, 0xfd}, {19, 0xfe}, {18, 0xd9}, {17, 0xa7}, {16, 0x66},
	{15, 0x54}, {15, 0x57}, {16, 0x6b}, {16, 0x68}, {14, 0x4c}, {14, 0x4e}, {12, 0x28}, {11, 0x23},
	{8, 0x0e}, {7, 0x0d}, {10, 0x1f}, {13, 0x47}, {15, 0x64}, {15, 0x58}, {15, 0x59}, {15, 0x5a},
	{12, 0x29}, {13, 0x3e}, {15, 0x5f}, {17, 0x8e}, {18, 0xba}, {18, 0xa9}, {16, 0x70}, {14, 0x4a},
	{12, 0x2a}, {9, 0x14}, {11, 0x22}, {12, 0x2f}, {16, 0x7e}, {16, 0x67}, {16, 0x69}, {16, 0x65},
	{15, 0x51}, {16, 0x78}, {16, 0x6a}, {13, 0x46}, {11, 0x25}, {16, 0x72}, {16, 0x6e}, {15, 0x5b},
	{15, 0x61}, {15, 0x52}, {13, 0x40}, {13, 0x43}, {13, 0x44}, {13, 0x3f}, {15, 0x5c}, {17, 0x93},
	{17, 0x80}, {17, 0x8d}, {17, 0x8b}, {17, 0x86}, {17, 0x89}, {17, 0x97}, {17, 0x8f}, {17, 0x90},
	{17, 0x91}, {16, 0x6d}, {12, 0x2b}, {12, 0x2d}, {12, 0x35}, {10, 0x1e}, {3, 0x02},
}

func decRAKE(_ string, chunk, dst, _ []byte, _ *any, _ int) error {
	if len(chunk) < 4 {
		return cruncher.ErrDecompress
	}
	mid := int(binary.BigEndian.Uint16(chunk[2:4]))
	if mid >= len(chunk) || mid < 4 {
		return cruncher.ErrDecompress
	}
	fwd, err := cruncher.NewForwardInput(chunk, mid+(mid&1), len(chunk), 0)
	if err != nil {
		return err
	}
	bwd, err := cruncher.NewBackwardInput(chunk, 4, mid)
	if err != nil {
		return err
	}
	br := cruncher.NewMSBBitReader(fwd)
	tmp := uint32(binary.BigEndian.Uint16(chunk[0:2]))
	if tmp > 32 {
		return cruncher.ErrDecompress
	}
	content, err := fwd.ReadBE32()
	if err != nil {
		return err
	}
	br.Reset(content>>tmp, uint8(32-tmp))

	readBits := br.ReadBitsBE32
	readBit := func() (uint32, error) { return br.ReadBitsBE32(1) }

	out, err := cruncher.NewBackwardOutput(dst, 0, len(dst))
	if err != nil {
		return err
	}

	lenDec := &cruncher.HuffTree{}
	var hufCode uint32
	for _, it := range rakeTable {
		bits := uint32(it[0])
		if err := lenDec.Insert(cruncher.HuffCode{
			Length: bits,
			Code:   hufCode >> (32 - bits),
			Value:  uint32(it[1]),
		}); err != nil {
			return err
		}
		hufCode += uint32(1) << (32 - bits)
	}

	for !out.EOF() {
		b, err := readBit()
		if err != nil {
			return err
		}
		if b == 0 {
			ch, err := bwd.ReadByte()
			if err != nil {
				return err
			}
			if err := out.WriteByte(ch); err != nil {
				return err
			}
		} else {
			cnt, err := lenDec.Decode(readBit)
			if err != nil {
				return err
			}
			cnt += 2
			var dist uint32
			b1, err := readBit()
			if err != nil {
				return err
			}
			if b1 == 0 {
				v, err := bwd.ReadByte()
				if err != nil {
					return err
				}
				dist = uint32(v) + 1
			} else {
				b2, err := readBit()
				if err != nil {
					return err
				}
				if b2 == 0 {
					hi, err := readBits(3)
					if err != nil {
						return err
					}
					lo, err := bwd.ReadByte()
					if err != nil {
						return err
					}
					dist = ((hi << 8) | uint32(lo)) + 0x101
				} else {
					hi, err := readBits(6)
					if err != nil {
						return err
					}
					lo, err := bwd.ReadByte()
					if err != nil {
						return err
					}
					dist = ((hi << 8) | uint32(lo)) + 0x901
				}
			}
			if err := out.Copy(int(dist), int(cnt)); err != nil {
				return err
			}
		}
	}
	return nil
}

func decRDCN(_ string, chunk, dst, _ []byte, _ *any, _ int) error {
	in, err := cruncher.NewForwardInput(chunk, 0, len(chunk), 0)
	if err != nil {
		return err
	}
	br := cruncher.NewMSBBitReader(in)
	out, err := cruncher.NewForwardOutput(dst, 0, len(dst))
	if err != nil {
		return err
	}
	for !out.EOF() {
		b, err := br.ReadBitsBE16(1)
		if err != nil {
			return err
		}
		if b == 0 {
			ch, err := in.ReadByte()
			if err != nil {
				return err
			}
			if err := out.WriteByte(ch); err != nil {
				return err
			}
		} else {
			tmp, err := in.ReadByte()
			if err != nil {
				return err
			}
			cnt := uint32(tmp & 0xf)
			code := uint32(tmp >> 4)
			var dist uint32
			var rep byte
			doRLE := false
			switch code {
			case 0:
				rep, err = in.ReadByte()
				if err != nil {
					return err
				}
				cnt += 3
				doRLE = true
			case 1:
				hi, err := in.ReadByte()
				if err != nil {
					return err
				}
				cnt = (cnt | (uint32(hi) << 4)) + 19
				rep, err = in.ReadByte()
				if err != nil {
					return err
				}
				doRLE = true
			case 2:
				hi, err := in.ReadByte()
				if err != nil {
					return err
				}
				dist = (cnt | (uint32(hi) << 4)) + 3
				c2, err := in.ReadByte()
				if err != nil {
					return err
				}
				cnt = uint32(c2) + 16
			default:
				hi, err := in.ReadByte()
				if err != nil {
					return err
				}
				dist = (cnt | (uint32(hi) << 4)) + 3
				cnt = code
			}
			if doRLE {
				for i := uint32(0); i < cnt; i++ {
					if err := out.WriteByte(rep); err != nil {
						return err
					}
				}
			} else {
				if err := out.Copy(int(dist), int(cnt)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func decSLZ3(_ string, chunk, dst, _ []byte, _ *any, _ int) error {
	in, err := cruncher.NewForwardInput(chunk, 0, len(chunk), 0)
	if err != nil {
		return err
	}
	br := cruncher.NewMSBBitReader(in)
	out, err := cruncher.NewForwardOutput(dst, 0, len(dst))
	if err != nil {
		return err
	}
	for !out.EOF() {
		b, err := br.ReadBits8(1)
		if err != nil {
			return err
		}
		if b == 0 {
			ch, err := in.ReadByte()
			if err != nil {
				return err
			}
			if err := out.WriteByte(ch); err != nil {
				return err
			}
		} else {
			tmp, err := in.ReadByte()
			if err != nil || tmp == 0 {
				return cruncher.ErrDecompress
			}
			lo, err := in.ReadByte()
			if err != nil {
				return err
			}
			dist := (int(tmp&0xf0) << 4) | int(lo)
			cnt := int(tmp&0xf) + 2
			if err := out.Copy(dist, cnt); err != nil {
				return err
			}
		}
	}
	return nil
}

func decTDCS(_ string, chunk, dst, _ []byte, _ *any, _ int) error {
	in, err := cruncher.NewForwardInput(chunk, 0, len(chunk), 0)
	if err != nil {
		return err
	}
	br := cruncher.NewMSBBitReader(in)
	out, err := cruncher.NewForwardOutput(dst, 0, len(dst))
	if err != nil {
		return err
	}
	for !out.EOF() {
		op, err := br.ReadBitsBE32(2)
		if err != nil {
			return err
		}
		var dist, cnt uint32
		switch op {
		case 0:
			ch, err := in.ReadByte()
			if err != nil {
				return err
			}
			if err := out.WriteByte(ch); err != nil {
				return err
			}
		case 1:
			b0, err := in.ReadByte()
			if err != nil {
				return err
			}
			b1, err := in.ReadByte()
			if err != nil {
				return err
			}
			tmp := uint32(b0)<<8 | uint32(b1)
			cnt = (tmp & 3) + 3
			dist = ((tmp >> 2) ^ 0x3fff) + 1
		case 2:
			b0, err := in.ReadByte()
			if err != nil {
				return err
			}
			b1, err := in.ReadByte()
			if err != nil {
				return err
			}
			tmp := uint32(b0)<<8 | uint32(b1)
			cnt = (tmp & 0xf) + 3
			dist = ((tmp >> 4) ^ 0xfff) + 1
		case 3:
			b0, err := in.ReadByte()
			if err != nil {
				return err
			}
			b1, err := in.ReadByte()
			if err != nil {
				return err
			}
			c0, err := in.ReadByte()
			if err != nil {
				return err
			}
			d := uint32(b0)<<8 | uint32(b1)
			if d == 0 {
				return cruncher.ErrDecompress
			}
			dist = (d ^ 0xffff) + 1
			cnt = uint32(c0) + 3
		}
		if cnt > 0 && dist > 0 {
			if err := out.Copy(int(dist), int(cnt)); err != nil {
				return err
			}
		}
	}
	return nil
}

func decILZR(_ string, chunk, dst, _ []byte, _ *any, _ int) error {
	if len(chunk) < 2 {
		return cruncher.ErrDecompress
	}
	if int(binary.BigEndian.Uint16(chunk[0:2])) != len(dst) {
		return cruncher.ErrDecompress
	}
	in, err := cruncher.NewForwardInput(chunk, 2, len(chunk), 0)
	if err != nil {
		return err
	}
	br := cruncher.NewMSBBitReader(in)
	out, err := cruncher.NewForwardOutput(dst, 0, len(dst))
	if err != nil {
		return err
	}
	bits := uint32(8)
	for !out.EOF() {
		b, err := br.ReadBits8(1)
		if err != nil {
			return err
		}
		if b != 0 {
			v, err := br.ReadBits8(8)
			if err != nil {
				return err
			}
			if err := out.WriteByte(byte(v)); err != nil {
				return err
			}
		} else {
			for uint64(out.Offset()) > (uint64(1) << bits) {
				bits++
			}
			pos, err := br.ReadBits8(bits)
			if err != nil {
				return err
			}
			c, err := br.ReadBits8(4)
			if err != nil {
				return err
			}
			if int(pos) >= out.Offset() {
				return cruncher.ErrDecompress
			}
			if err := out.Copy(out.Offset()-int(pos), int(c+3)); err != nil {
				return err
			}
		}
	}
	return nil
}

func decMASH(_ string, chunk, dst, _ []byte, _ *any, _ int) error {
	in, err := cruncher.NewForwardInput(chunk, 0, len(chunk), 0)
	if err != nil {
		return err
	}
	br := cruncher.NewMSBBitReader(in)
	readBits := br.ReadBits8
	readBit := func() (uint32, error) { return br.ReadBits8(1) }
	out, err := cruncher.NewForwardOutput(dst, 0, len(dst))
	if err != nil {
		return err
	}

	litDec, _ := cruncher.NewHuffTree(
		cruncher.HuffCode{Length: 1, Code: 0b000000, Value: 0},
		cruncher.HuffCode{Length: 2, Code: 0b000010, Value: 1},
		cruncher.HuffCode{Length: 3, Code: 0b000110, Value: 2},
		cruncher.HuffCode{Length: 4, Code: 0b001110, Value: 3},
		cruncher.HuffCode{Length: 5, Code: 0b011110, Value: 4},
		cruncher.HuffCode{Length: 6, Code: 0b111110, Value: 5},
		cruncher.HuffCode{Length: 6, Code: 0b111111, Value: 6},
	)
	vlc := cruncher.NewVLC(5, 7, 9, 10, 11, 12, 13, 14)

	for !out.EOF() {
		litLen, err := litDec.Decode(readBit)
		if err != nil {
			return err
		}
		if litLen == 6 {
			var litBits uint32
			for litBits = 1; litBits <= 17; litBits++ {
				b, err := readBit()
				if err != nil {
					return err
				}
				if b == 0 {
					break
				}
			}
			if litBits == 17 {
				return cruncher.ErrDecompress
			}
			v, err := readBits(litBits)
			if err != nil {
				return err
			}
			litLen = v + (1 << litBits) + 4
		}
		for i := uint32(0); i < litLen; i++ {
			ch, err := in.ReadByte()
			if err != nil {
				return err
			}
			if err := out.WriteByte(ch); err != nil {
				return err
			}
		}

		var cnt, dist uint32
		b1, err := readBit()
		if err != nil {
			return err
		}
		if b1 != 0 {
			var cBits uint32
			for cBits = 1; cBits <= 16; cBits++ {
				b, err := readBit()
				if err != nil {
					return err
				}
				if b == 0 {
					break
				}
			}
			if cBits == 16 {
				return cruncher.ErrDecompress
			}
			v, err := readBits(cBits)
			if err != nil {
				return err
			}
			cnt = v + (1 << cBits) + 2
			idx, err := readBits(3)
			if err != nil {
				return err
			}
			dist, err = vlc.Decode(readBits, idx)
			if err != nil {
				return err
			}
		} else {
			b2, err := readBit()
			if err != nil {
				return err
			}
			if b2 != 0 {
				idx, err := readBits(3)
				if err != nil {
					return err
				}
				dist, err = vlc.Decode(readBits, idx)
				if err != nil {
					return err
				}
				cnt = 3
			} else {
				dist, err = readBits(9)
				if err != nil {
					return err
				}
				cnt = 2
			}
		}
		if dist == 0 && out.EOF() {
			break
		}
		rem := uint32(out.Remaining())
		if cnt > rem {
			cnt = rem
		}
		if err := out.Copy(int(dist), int(cnt)); err != nil {
			return err
		}
	}
	return nil
}

func decACCA(_ string, chunk, dst, _ []byte, _ *any, _ int) error {
	staticBytes := [16]byte{
		0x00, 0x01, 0x02, 0x03, 0x04, 0x08, 0x10, 0x20,
		0x40, 0x55, 0x60, 0x80, 0xaa, 0xc0, 0xe0, 0xff,
	}
	in, err := cruncher.NewForwardInput(chunk, 0, len(chunk), 0)
	if err != nil {
		return err
	}
	br := cruncher.NewMSBBitReader(in)
	out, err := cruncher.NewForwardOutput(dst, 0, len(dst))
	if err != nil {
		return err
	}
	for !out.EOF() {
		b, err := br.ReadBitsBE16(1)
		if err != nil {
			return err
		}
		if b == 0 {
			ch, err := in.ReadByte()
			if err != nil {
				return err
			}
			if err := out.WriteByte(ch); err != nil {
				return err
			}
		} else {
			tmp, err := in.ReadByte()
			if err != nil {
				return err
			}
			cnt := uint32(tmp & 0xf)
			code := uint32(tmp >> 4)
			var dist uint32
			var rep byte
			doRLE := false
			switch code {
			case 0:
				rep, err = in.ReadByte()
				if err != nil {
					return err
				}
				cnt += 3
				doRLE = true
			case 14:
				cnt += 3
				doRLE = true
			case 1:
				hi, err := in.ReadByte()
				if err != nil {
					return err
				}
				cnt = (cnt | (uint32(hi) << 4)) + 19
				rep, err = in.ReadByte()
				if err != nil {
					return err
				}
				doRLE = true
			case 2:
				rep = staticBytes[cnt]
				cnt = 2
				doRLE = true
			case 15:
				hi, err := in.ReadByte()
				if err != nil {
					return err
				}
				dist = (cnt | (uint32(hi) << 4)) + 3
				c2, err := in.ReadByte()
				if err != nil {
					return err
				}
				cnt = uint32(c2) + 14
			default:
				hi, err := in.ReadByte()
				if err != nil {
					return err
				}
				dist = (cnt | (uint32(hi) << 4)) + 3
				cnt = code
			}
			if doRLE {
				for i := uint32(0); i < cnt; i++ {
					if err := out.WriteByte(rep); err != nil {
						return err
					}
				}
			} else {
				if err := out.Copy(int(dist), int(cnt)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func decLZBS(_ string, chunk, dst, _ []byte, _ *any, _ int) error {
	if len(chunk) < 1 {
		return cruncher.ErrDecompress
	}
	in, err := cruncher.NewForwardInput(chunk, 1, len(chunk), 0)
	if err != nil {
		return err
	}
	br := cruncher.NewMSBBitReader(in)
	readBits := func(n uint32) (uint32, error) {
		v, err := br.ReadBits8(n)
		if err != nil {
			return 0, err
		}
		return cruncher.RotateBits(v, n), nil
	}
	out, err := cruncher.NewForwardOutput(dst, 0, len(dst))
	if err != nil {
		return err
	}
	var bits uint32
	maxBits := uint32(chunk[0])
	for !out.EOF() {
		b, err := readBits(1)
		if err != nil {
			return err
		}
		if b == 0 {
			v, err := readBits(8)
			if err != nil {
				return err
			}
			if err := out.WriteByte(byte(v)); err != nil {
				return err
			}
		} else {
			c, err := readBits(8)
			if err != nil {
				return err
			}
			cnt := c + 2
			if cnt == 2 {
				lits, err := readBits(12)
				if err != nil || lits == 0 {
					return cruncher.ErrDecompress
				}
				for i := uint32(0); i < lits; i++ {
					v, err := readBits(8)
					if err != nil {
						return err
					}
					if err := out.WriteByte(byte(v)); err != nil {
						return err
					}
				}
			} else {
				for uint64(out.Offset()) >= (uint64(1)<<bits) && bits < maxBits {
					bits++
				}
				dist, err := readBits(bits)
				if err != nil {
					return err
				}
				if err := out.Copy(int(dist), int(cnt)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
