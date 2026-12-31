package xpk

import (
	"encoding/binary"
	"hash/crc32"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/cruncher"
)

func init() {
	RegisterSubCodec("HFMN", decHFMN)
	RegisterSubCodec("HUFF", decHUFF)
	RegisterSubCodec("SDHC", decSDHC)
	RegisterSubCodec("SMPL", decSMPL)
	RegisterSubCodec("LHLB", decLHLB)
	RegisterSubCodec("LIN1", decLIN1)
	RegisterSubCodec("LIN3", decLIN1)
	RegisterSubCodec("LIN2", decLIN2)
	RegisterSubCodec("LIN4", decLIN2)
	RegisterSubCodec("ELZX", decLZX)
	RegisterSubCodec("SLZX", decLZX)
}

func decHFMN(_ string, chunk, dst, _ []byte, _ *any, _ int) error {
	if len(chunk) < 4 {
		return cruncher.ErrDecompress
	}
	tmp := binary.BigEndian.Uint16(chunk[0:2])
	if (tmp & 3) != 0 {
		return cruncher.ErrDecompress
	}
	hdrSize := int(tmp & 0x1ff)
	if hdrSize+4 > len(chunk) {
		return cruncher.ErrDecompress
	}
	rawSize := int(binary.BigEndian.Uint16(chunk[hdrSize+2 : hdrSize+4]))
	if rawSize == 0 || rawSize != len(dst) {
		return cruncher.ErrDecompress
	}
	hdrSize += 4

	treeIn, err := cruncher.NewForwardInput(chunk, 2, hdrSize, 0)
	if err != nil {
		return err
	}
	treeBR := cruncher.NewMSBBitReader(treeIn)
	dec := &cruncher.HuffTree{}

	code := uint32(1)
	codeBits := uint32(1)
	for {
		b, err := treeBR.ReadBits8(1)
		if err != nil {
			return err
		}
		if b == 0 {
			litRaw, err := treeBR.ReadBits8(8)
			if err != nil {
				return err
			}
			lit := cruncher.RotateBits(litRaw, 8)
			if err := dec.Insert(cruncher.HuffCode{Length: codeBits, Code: code, Value: lit}); err != nil {
				return err
			}
			for (code&1) == 0 && codeBits > 0 {
				codeBits--
				code >>= 1
			}
			if codeBits == 0 {
				break
			}
			code--
		} else {
			if codeBits >= 32 {
				return cruncher.ErrDecompress
			}
			code = (code << 1) + 1
			codeBits++
		}
	}

	in, err := cruncher.NewForwardInput(chunk, hdrSize, len(chunk), 0)
	if err != nil {
		return err
	}
	br := cruncher.NewMSBBitReader(in)
	readBit := func() (uint32, error) { return br.ReadBits8(1) }
	out, err := cruncher.NewForwardOutput(dst, 0, len(dst))
	if err != nil {
		return err
	}
	for !out.EOF() {
		sym, err := dec.Decode(readBit)
		if err != nil {
			return err
		}
		if err := out.WriteByte(byte(sym)); err != nil {
			return err
		}
	}
	return nil
}

func decHUFF(_ string, chunk, dst, _ []byte, _ *any, _ int) error {
	if len(chunk) < 6 {
		return cruncher.ErrDecompress
	}
	if binary.BigEndian.Uint16(chunk[0:2]) != 0 {
		return cruncher.ErrDecompress
	}
	if binary.BigEndian.Uint32(chunk[2:6]) != 0xabadcafe {
		return cruncher.ErrDecompress
	}

	in, err := cruncher.NewForwardInput(chunk, 6, len(chunk), 0)
	if err != nil {
		return err
	}
	br := cruncher.NewMSBBitReader(in)
	readBit := func() (uint32, error) { return br.ReadBits8(1) }
	out, err := cruncher.NewForwardOutput(dst, 0, len(dst))
	if err != nil {
		return err
	}

	dec := &cruncher.HuffTree{}
	for i := uint32(0); i < 256; i++ {
		rawLen, err := in.ReadByte()
		if err != nil {
			return err
		}
		codeBits := uint8(rawLen + 1)
		if codeBits == 0 {
			continue
		}
		if codeBits > 32 {
			return cruncher.ErrDecompress
		}
		var code uint32
		shift := -int(codeBits)
		for j := uint8(0); j < codeBits; j += 8 {
			b, err := in.ReadByte()
			if err != nil {
				return err
			}
			code = (code << 8) | uint32(b)
			shift += 8
		}
		mask := uint32((uint64(1) << codeBits) - 1)
		code = (code >> uint(shift)) & mask
		if err := dec.Insert(cruncher.HuffCode{Length: uint32(codeBits), Code: code, Value: i}); err != nil {
			return err
		}
	}

	for !out.EOF() {
		sym, err := dec.Decode(readBit)
		if err != nil {
			return err
		}
		if err := out.WriteByte(byte(sym)); err != nil {
			return err
		}
	}
	return nil
}

func decSDHC(_ string, chunk, dst, _ []byte, _ *any, recursion int) error {
	if len(chunk) < 2 {
		return cruncher.ErrDecompress
	}
	mode := binary.BigEndian.Uint16(chunk[0:2])
	payload := chunk[2:]
	if (mode & 0x8000) != 0 {
		raw, _, _, err := decodeRecursive(payload, recursion+1)
		if err != nil {
			return err
		}
		if len(raw) != len(dst) {
			return cruncher.ErrDecompress
		}
		copy(dst, raw)
	} else {
		if len(payload) != len(dst) {
			return cruncher.ErrDecompress
		}
		copy(dst, payload)
	}

	length := len(dst) &^ 3
	deltaMono := func() {
		var ctr uint16
		for i := 0; i < length; i += 2 {
			tmp := (uint16(dst[i]) << 8) | uint16(dst[i+1])
			ctr += tmp
			dst[i] = byte(ctr >> 8)
			dst[i+1] = byte(ctr)
		}
	}
	deltaStereo := func() {
		var ctr1, ctr2 uint16
		for i := 0; i < length; i += 4 {
			ctr1 += (uint16(dst[i]) << 8) | uint16(dst[i+1])
			ctr2 += (uint16(dst[i+2]) << 8) | uint16(dst[i+3])
			dst[i] = byte(ctr1 >> 8)
			dst[i+1] = byte(ctr1)
			dst[i+2] = byte(ctr2 >> 8)
			dst[i+3] = byte(ctr2)
		}
	}

	switch mode & 15 {
	case 1:
		archiveutil.UndoDelta(dst[:length], 1)
		fallthrough
	case 0:
		archiveutil.UndoDelta(dst[:length], 1)
	case 3:
		deltaMono()
		fallthrough
	case 2:
		deltaMono()
	case 11:
		deltaStereo()
		fallthrough
	case 10:
		deltaStereo()
	default:
		return cruncher.ErrDecompress
	}
	return nil
}

func decSMPL(_ string, chunk, dst, _ []byte, _ *any, _ int) error {
	if len(chunk) < 2 || binary.BigEndian.Uint16(chunk[0:2]) != 1 {
		return cruncher.ErrDecompress
	}
	in, err := cruncher.NewForwardInput(chunk, 2, len(chunk), 0)
	if err != nil {
		return err
	}
	br := cruncher.NewMSBBitReader(in)
	readBit := func() (uint32, error) { return br.ReadBits8(1) }
	out, err := cruncher.NewForwardOutput(dst, 0, len(dst))
	if err != nil {
		return err
	}

	dec := &cruncher.HuffTree{}
	for i := uint32(0); i < 256; i++ {
		codeLen, err := br.ReadBits8(4)
		if err != nil {
			return err
		}
		if codeLen == 0 {
			continue
		}
		if codeLen == 15 {
			ex, err := br.ReadBits8(4)
			if err != nil {
				return err
			}
			codeLen = ex + 15
		}
		code, err := br.ReadBits8(codeLen)
		if err != nil {
			return err
		}
		if err := dec.Insert(cruncher.HuffCode{Length: codeLen, Code: code, Value: i}); err != nil {
			return err
		}
	}

	var accum byte
	for !out.EOF() {
		sym, err := dec.Decode(readBit)
		if err != nil {
			return err
		}
		accum += byte(sym)
		if err := out.WriteByte(accum); err != nil {
			return err
		}
	}
	return nil
}

func decLHLB(_ string, chunk, dst, _ []byte, _ *any, _ int) error {
	in, err := cruncher.NewForwardInput(chunk, 0, len(chunk), 0)
	if err != nil {
		return err
	}
	br := cruncher.NewMSBBitReader(in)
	readBits := br.ReadBitsBE16
	readBit := func() (uint32, error) { return br.ReadBitsBE16(1) }
	out, err := cruncher.NewForwardOutput(dst, 0, len(dst))
	if err != nil {
		return err
	}

	dec, err := cruncher.NewDynamicHuffman(317, 317)
	if err != nil {
		return err
	}
	vlc := cruncher.NewVLC(5, 5, 6, 6, 6, 7, 7, 7, 7, 8, 8, 8, 9, 9, 9, 10)

	for !out.EOF() {
		code, err := dec.Decode(readBit)
		if err != nil {
			return err
		}
		if code == 316 {
			break
		}
		if dec.MaxFrequency() < 0x8000 {
			dec.Update(code)
		}
		if code < 256 {
			if err := out.WriteByte(byte(code)); err != nil {
				return err
			}
		} else {
			base, err := readBits(4)
			if err != nil {
				return err
			}
			dist, err := vlc.Decode(readBits, base)
			if err != nil {
				return err
			}
			cnt := int(code - 255)
			if dist != 0 {
				if err := out.Copy(int(dist), cnt); err != nil {
					return err
				}
			} else {
				for i := 0; i < cnt; i++ {
					if err := out.WriteByte(0); err != nil {
						return err
					}
				}
			}
		}
	}
	for i := out.Offset(); i < len(dst); i++ {
		dst[i] = 0
	}
	return nil
}

func decLIN1(_ string, chunk, dst, _ []byte, _ *any, _ int) error {
	if len(chunk) < 5 || binary.BigEndian.Uint32(chunk[0:4]) != 0 {
		return cruncher.ErrDecompress
	}
	in, err := cruncher.NewForwardInput(chunk, 5, len(chunk), 0)
	if err != nil {
		return err
	}
	br := cruncher.NewMSBBitReader(in)
	out, err := cruncher.NewForwardOutput(dst, 0, len(dst))
	if err != nil {
		return err
	}

	for !out.EOF() {
		flag, err := br.ReadBits8(1)
		if err != nil {
			return err
		}
		if flag == 0 {
			b, err := in.ReadByte()
			if err != nil {
				return err
			}
			if err := out.WriteByte(b ^ 0x55); err != nil {
				return err
			}
		} else {
			cnt := uint32(3)
			f2, err := br.ReadBits8(1)
			if err != nil {
				return err
			}
			if f2 != 0 {
				cnt, err = br.ReadBits8(2)
				if err != nil {
					return err
				}
				if cnt == 3 {
					cnt, err = br.ReadBits8(3)
					if err != nil {
						return err
					}
					if cnt == 7 {
						cnt, err = br.ReadBits8(4)
						if err != nil {
							return err
						}
						if cnt == 15 {
							b, err := in.ReadByte()
							if err != nil {
								return err
							}
							if b == 0xff {
								return cruncher.ErrDecompress
							}
							cnt = uint32(b) + 3
						} else {
							cnt += 14
						}
					} else {
						cnt += 7
					}
				} else {
					cnt += 4
				}
			}

			sel, err := br.ReadBits8(2)
			if err != nil {
				return err
			}
			var dist uint32
			switch sel {
			case 0:
				b, err := in.ReadByte()
				if err != nil {
					return err
				}
				dist = uint32(b) + 1
			case 1:
				hi, err := br.ReadBits8(2)
				if err != nil {
					return err
				}
				lo, err := in.ReadByte()
				if err != nil {
					return err
				}
				dist = (hi << 8) | uint32(lo) + 0x101
			case 2:
				hi, err := br.ReadBits8(4)
				if err != nil {
					return err
				}
				lo, err := in.ReadByte()
				if err != nil {
					return err
				}
				dist = (hi << 8) | uint32(lo) + 0x501
			case 3:
				hi, err := br.ReadBits8(6)
				if err != nil {
					return err
				}
				lo, err := in.ReadByte()
				if err != nil {
					return err
				}
				dist = (hi << 8) | uint32(lo) + 0x1501
			}

			rem := uint32(out.Remaining())
			if cnt > rem {
				cnt = rem
			}
			if cnt == 0 {
				return cruncher.ErrDecompress
			}
			if err := out.Copy(int(dist), int(cnt)); err != nil {
				return err
			}
		}
	}
	return nil
}

func decLIN2(fourcc string, chunk, dst, _ []byte, _ *any, _ int) error {
	ver := 2
	if fourcc == "LIN4" {
		ver = 4
	}
	if len(chunk) < 10 || binary.BigEndian.Uint32(chunk[0:4]) != 0 {
		return cruncher.ErrDecompress
	}

	endOff := len(chunk) - 1
	for endOff > 0 {
		endOff--
		if chunk[endOff] == 0xff {
			break
		}
	}
	tableSub := 0x11
	midAdd := 0x16
	if ver == 4 {
		tableSub = 0x21
		midAdd = 0x26
	}
	if endOff < tableSub+10 {
		return cruncher.ErrDecompress
	}
	endOff -= tableSub

	tmp := int(binary.BigEndian.Uint32(chunk[4:8]))
	if endOff+midAdd < tmp+10 || tmp < midAdd {
		return cruncher.ErrDecompress
	}
	midOff := endOff - tmp + midAdd

	fwdIn, err := cruncher.NewForwardInput(chunk, 10, midOff, 0)
	if err != nil {
		return err
	}
	midIn, err := cruncher.NewForwardInput(chunk, midOff, endOff, 0)
	if err != nil {
		return err
	}
	bwdIn, err := cruncher.NewBackwardInput(chunk, midOff, endOff)
	if err != nil {
		return err
	}
	midIn.Link(bwdIn)
	bwdIn.Link(midIn)

	bitsReader := cruncher.NewMSBBitReader(fwdIn)
	bitReader := cruncher.NewMSBBitReader(midIn)

	shiftByte, err := midIn.ReadByte()
	if err != nil || shiftByte > 8 {
		return cruncher.ErrDecompress
	}
	initByte, err := midIn.ReadByte()
	if err != nil {
		return err
	}
	bitReader.Reset(uint32(initByte>>shiftByte), 8-shiftByte)

	buf4Incomplete := chunk[9] != 0
	var nibbleContent byte
	if buf4Incomplete {
		nibbleContent, err = bwdIn.ReadByte()
		if err != nil {
			return err
		}
	}

	read4Bits := func(fullByte bool) (byte, error) {
		if !fullByte {
			buf4Incomplete = !buf4Incomplete
			if !buf4Incomplete {
				return nibbleContent & 0xf, nil
			}
			var rerr error
			nibbleContent, rerr = bwdIn.ReadByte()
			if rerr != nil {
				return 0, rerr
			}
			return nibbleContent >> 4, nil
		}
		if buf4Incomplete {
			ret := nibbleContent & 0xf
			var rerr error
			nibbleContent, rerr = bwdIn.ReadByte()
			if rerr != nil {
				return 0, rerr
			}
			return ret | (nibbleContent & 0xf0), nil
		}
		return bwdIn.ReadByte()
	}

	litTable := chunk[endOff:]
	out, err := cruncher.NewForwardOutput(dst, 0, len(dst))
	if err != nil {
		return err
	}

	var lenDec *cruncher.HuffTree
	if ver == 2 {
		lenDec, err = cruncher.NewHuffTree(
			cruncher.HuffCode{Length: 1, Code: 0b000000, Value: 3},
			cruncher.HuffCode{Length: 3, Code: 0b000100, Value: 4},
			cruncher.HuffCode{Length: 3, Code: 0b000101, Value: 5},
			cruncher.HuffCode{Length: 3, Code: 0b000110, Value: 6},
			cruncher.HuffCode{Length: 6, Code: 0b111000, Value: 7},
			cruncher.HuffCode{Length: 6, Code: 0b111001, Value: 8},
			cruncher.HuffCode{Length: 6, Code: 0b111010, Value: 9},
			cruncher.HuffCode{Length: 6, Code: 0b111011, Value: 10},
			cruncher.HuffCode{Length: 6, Code: 0b111100, Value: 11},
			cruncher.HuffCode{Length: 6, Code: 0b111101, Value: 12},
			cruncher.HuffCode{Length: 6, Code: 0b111110, Value: 13},
			cruncher.HuffCode{Length: 6, Code: 0b111111, Value: 0},
		)
	} else {
		lenDec, err = cruncher.NewHuffTree(
			cruncher.HuffCode{Length: 2, Code: 0b0000000, Value: 3},
			cruncher.HuffCode{Length: 2, Code: 0b0000001, Value: 4},
			cruncher.HuffCode{Length: 2, Code: 0b0000010, Value: 5},
			cruncher.HuffCode{Length: 4, Code: 0b0001100, Value: 6},
			cruncher.HuffCode{Length: 4, Code: 0b0001101, Value: 7},
			cruncher.HuffCode{Length: 4, Code: 0b0001110, Value: 8},
			cruncher.HuffCode{Length: 7, Code: 0b1111000, Value: 9},
			cruncher.HuffCode{Length: 7, Code: 0b1111001, Value: 10},
			cruncher.HuffCode{Length: 7, Code: 0b1111010, Value: 11},
			cruncher.HuffCode{Length: 7, Code: 0b1111011, Value: 12},
			cruncher.HuffCode{Length: 7, Code: 0b1111100, Value: 13},
			cruncher.HuffCode{Length: 7, Code: 0b1111101, Value: 14},
			cruncher.HuffCode{Length: 7, Code: 0b1111110, Value: 15},
			cruncher.HuffCode{Length: 7, Code: 0b1111111, Value: 0},
		)
	}
	if err != nil {
		return err
	}

	readBits1 := func() (uint32, error) { return bitsReader.ReadBits8(1) }
	minBits := uint32(1)

	for !out.EOF() {
		flag, err := bitsReader.ReadBits8(1)
		if err != nil {
			return err
		}
		if flag == 0 {
			litFlag, err := bitReader.ReadBits8(1)
			if err != nil {
				return err
			}
			if litFlag != 0 {
				b, err := read4Bits(true)
				if err != nil {
					return err
				}
				if err := out.WriteByte(b); err != nil {
					return err
				}
			} else {
				nib, err := read4Bits(false)
				if err != nil {
					return err
				}
				idx := int(nib)
				if ver == 4 {
					lb, err := bitReader.ReadBits8(1)
					if err != nil {
						return err
					}
					idx = (idx << 1) + int(lb)
				}
				if idx >= len(litTable) {
					return cruncher.ErrDecompress
				}
				if err := out.WriteByte(litTable[idx]); err != nil {
					return err
				}
			}
		} else {
			cnt, err := lenDec.Decode(readBits1)
			if err != nil {
				return err
			}
			if cnt == 0 {
				cnt, err = bitsReader.ReadBits8(4)
				if err != nil {
					return err
				}
				if cnt == 0xf {
					cnt, err = bitsReader.ReadBits8(8)
					if err != nil {
						return err
					}
					if cnt == 0xff {
						return cruncher.ErrDecompress
					}
					cnt += 3
				} else if ver == 2 {
					cnt += 14
				} else {
					cnt += 16
				}
			}

			var dist uint32
			for {
				b3, err := bitsReader.ReadBits8(3)
				if err != nil {
					return err
				}
				bits := b3 + minBits
				dist, err = bitsReader.ReadBits8(bits)
				if err != nil {
					return err
				}
				isMax := dist == ((uint32(1)<<bits)-1) && bits == minBits+7
				if isMax {
					minBits++
				}
				dist += (((uint32(1) << bits) - 1) &^ ((uint32(1) << minBits) - 1)) + 1
				if !isMax {
					break
				}
			}

			rem := uint32(out.Remaining())
			if cnt > rem {
				cnt = rem
			}
			if cnt == 0 {
				return cruncher.ErrDecompress
			}
			if err := out.Copy(int(dist), int(cnt)); err != nil {
				return err
			}
		}
	}
	return nil
}

func decLZX(fourcc string, chunk, dst, _ []byte, _ *any, _ int) error {
	isSampled := fourcc == "SLZX"
	if len(chunk) < 41 {
		return cruncher.ErrDecompress
	}
	if string(chunk[0:4]) != "LZX\x00" {
		return cruncher.ErrDecompress
	}
	rawSize := int(binary.LittleEndian.Uint32(chunk[12:16]))
	packedLen := int(binary.LittleEndian.Uint32(chunk[16:20]))
	rawCRC := binary.LittleEndian.Uint32(chunk[32:36])
	hdrCRC := binary.LittleEndian.Uint32(chunk[36:40])

	mode := chunk[21]
	if mode != 0 && mode != 2 {
		return cruncher.ErrDecompress
	}
	isCompressed := mode == 2

	packedOff := 41 + int(chunk[40]) + int(chunk[24])
	packedEnd := packedOff + packedLen
	if packedOff < 41 || packedEnd < packedOff || packedEnd > len(chunk) {
		return cruncher.ErrDecompress
	}

	h := crc32.NewIEEE()
	_, _ = h.Write(chunk[10:36])
	_, _ = h.Write([]byte{0, 0, 0, 0})
	_, _ = h.Write(chunk[40:packedOff])
	if h.Sum32() != hdrCRC {
		return cruncher.ErrDecompress
	}

	if rawSize != len(dst) {
		return cruncher.ErrDecompress
	}
	if !isCompressed {
		if packedLen != rawSize {
			return cruncher.ErrDecompress
		}
		copy(dst, chunk[packedOff:packedOff+rawSize])
		return nil
	}

	in, err := cruncher.NewForwardInput(chunk, packedOff, packedEnd, 0)
	if err != nil {
		return err
	}
	br := cruncher.NewLSBBitReader(in)
	readBits := br.ReadBitsBE16
	readBit := func() (uint32, error) { return br.ReadBitsBE16(1) }
	out, err := cruncher.NewForwardOutput(dst, 0, len(dst))
	if err != nil {
		return err
	}

	var litTable [768]uint8
	litDec := &cruncher.HuffTree{}
	prevDist := uint32(1)
	vlc := cruncher.NewVLC(
		0, 0, 0, 0, 1, 1, 2, 2,
		3, 3, 4, 4, 5, 5, 6, 6,
		7, 7, 8, 8, 9, 9, 10, 10,
		11, 11, 12, 12, 13, 13, 14, 14,
	)

	buildHuff := func(dec *cruncher.HuffTree, lens []uint8) error {
		var maxD uint8
		for _, l := range lens {
			if l > maxD {
				maxD = l
			}
		}
		if maxD == 0 {
			return nil
		}
		return dec.CreateOrderly(lens)
	}

	for !out.EOF() {
		method, err := readBits(3)
		if err != nil || method < 1 || method > 3 {
			return cruncher.ErrDecompress
		}
		distDec := &cruncher.HuffTree{}
		if method == 3 {
			var dLens [8]uint8
			for i := 0; i < 8; i++ {
				v, err := readBits(3)
				if err != nil {
					return err
				}
				dLens[i] = uint8(v)
			}
			if err := buildHuff(distDec, dLens[:]); err != nil {
				return err
			}
		}

		b2, err := readBits(8)
		if err != nil {
			return err
		}
		b1, err := readBits(8)
		if err != nil {
			return err
		}
		b0, err := readBits(8)
		if err != nil {
			return err
		}
		blockLen := int((b2 << 16) | (b1 << 8) | b0)
		if blockLen > out.Remaining() {
			return cruncher.ErrDecompress
		}

		if method != 1 {
			litDec.Reset()
			pos := 0
			for block := 0; block < 2; block++ {
				adjust := uint32(1)
				maxPos := 256
				if block != 0 {
					adjust = 0
					maxPos = 768
				}
				var blLens [20]uint8
				for i := 0; i < 20; i++ {
					v, err := readBits(4)
					if err != nil {
						return err
					}
					blLens[i] = uint8(v)
				}
				blDec := &cruncher.HuffTree{}
				if err := buildHuff(blDec, blLens[:]); err != nil {
					return err
				}
				for pos < maxPos {
					sym, err := blDec.Decode(readBit)
					if err != nil {
						return err
					}
					doRep := func(cnt int, val uint8) {
						if cnt > maxPos-pos {
							cnt = maxPos - pos
						}
						for ; cnt > 0; cnt-- {
							litTable[pos] = val
							pos++
						}
					}
					symDec := func(v uint32) uint8 {
						return uint8((uint32(litTable[pos]) + 17 - v) % 17)
					}
					switch sym {
					case 17:
						ex, err := readBits(4)
						if err != nil {
							return err
						}
						doRep(int(ex+3+adjust), 0)
					case 18:
						ex, err := readBits(6 - adjust)
						if err != nil {
							return err
						}
						doRep(int(ex+19+adjust), 0)
					case 19:
						ex, err := readBit()
						if err != nil {
							return err
						}
						s2, err := blDec.Decode(readBit)
						if err != nil {
							return err
						}
						doRep(int(ex+3+adjust), symDec(s2))
					default:
						litTable[pos] = symDec(sym)
						pos++
					}
				}
			}
			if err := buildHuff(litDec, litTable[:]); err != nil {
				return err
			}
		}

		for blockLen > 0 {
			sym, err := litDec.Decode(readBit)
			if err != nil {
				return err
			}
			if sym < 256 {
				if err := out.WriteByte(byte(sym)); err != nil {
					return err
				}
				blockLen--
			} else {
				sym -= 256
				var dist uint32
				if (sym&0x1f) >= 8 && method == 3 {
					dist, err = vlc.Decode(func(cnt uint32) (uint32, error) {
						hi, err := readBits(cnt - 3)
						if err != nil {
							return 0, err
						}
						lo, err := distDec.Decode(readBit)
						if err != nil {
							return 0, err
						}
						return (hi << 3) | lo, nil
					}, sym&0x1f)
					if err != nil {
						return err
					}
				} else {
					dist, err = vlc.Decode(readBits, sym&0x1f)
					if err != nil {
						return err
					}
					if dist == 0 {
						dist = prevDist
					}
				}
				prevDist = dist
				cnt, err := vlc.Decode(readBits, sym>>5)
				if err != nil {
					return err
				}
				cnt += 3
				if int(cnt) > blockLen {
					return cruncher.ErrDecompress
				}
				if err := out.Copy(int(dist), int(cnt)); err != nil {
					return err
				}
				blockLen -= int(cnt)
			}
		}
	}

	if crc32.ChecksumIEEE(dst) != rawCRC {
		return cruncher.ErrDecompress
	}
	if isSampled {
		archiveutil.UndoDelta(dst, 1)
	}
	return nil
}
