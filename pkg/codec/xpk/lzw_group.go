package xpk

import (
	"encoding/binary"

	"github.com/sourcekris/goExtract/pkg/codec/cruncher"
)

func init() {
	RegisterSubCodec("BLZW", decBLZW)
	RegisterSubCodec("LZW2", decLZW2)
	RegisterSubCodec("LZW3", decLZW2)
	RegisterSubCodec("LZW4", decLZW4)
	RegisterSubCodec("LZW5", decLZW5)
	RegisterSubCodec("ZENO", decZENO)
}

type lzwTable struct {
	maxCode      uint32
	literalCodes uint32
	stackLength  uint32
	freeIndex    uint32
	prevCode     uint32
	newCode      uint32
	prefix       []uint32
	suffix       []byte
	stack        []byte
}

func newLZWTable(maxCode, literalCodes, stackLength, firstCode uint32) *lzwTable {
	return &lzwTable{
		maxCode:      maxCode,
		literalCodes: literalCodes,
		stackLength:  stackLength,
		freeIndex:    literalCodes,
		prevCode:     firstCode,
		prefix:       make([]uint32, maxCode-literalCodes),
		suffix:       make([]byte, maxCode-literalCodes),
		stack:        make([]byte, stackLength),
	}
}

func (l *lzwTable) reset(firstCode uint32) {
	l.freeIndex = l.literalCodes
	l.prevCode = firstCode
}

func (l *lzwTable) isLiteral(code uint32) bool {
	return code < l.freeIndex
}

func (l *lzwTable) add(code uint32) {
	if l.freeIndex < l.maxCode {
		idx := l.freeIndex - l.literalCodes
		l.suffix[idx] = byte(l.newCode)
		l.prefix[idx] = l.prevCode
		l.freeIndex++
	}
	l.prevCode = code
}

func (l *lzwTable) write(code uint32, addNew bool, out *cruncher.ForwardOutput) error {
	suffixLookup := func(val uint32) (uint32, error) {
		if val >= l.freeIndex {
			return 0, cruncher.ErrDecompress
		}
		if val < l.literalCodes {
			return val, nil
		}
		return uint32(l.suffix[val-l.literalCodes]), nil
	}

	var stackPos uint32
	tmp := l.newCode
	if addNew {
		code = l.prevCode
	}
	v, err := suffixLookup(code)
	if err != nil {
		return err
	}
	l.newCode = v
	for code >= l.literalCodes {
		if stackPos+1 >= l.stackLength {
			return cruncher.ErrDecompress
		}
		l.stack[stackPos] = byte(l.newCode)
		stackPos++
		code = l.prefix[code-l.literalCodes]
		v, err := suffixLookup(code)
		if err != nil {
			return err
		}
		l.newCode = v
	}
	if stackPos >= l.stackLength {
		return cruncher.ErrDecompress
	}
	l.stack[stackPos] = byte(l.newCode)
	stackPos++
	for stackPos > 0 {
		stackPos--
		if err := out.WriteByte(l.stack[stackPos]); err != nil {
			return err
		}
	}
	if addNew {
		if err := out.WriteByte(byte(tmp)); err != nil {
			return err
		}
	}
	return nil
}

func decBLZW(_ string, chunk, dst, _ []byte, _ *any, _ int) error {
	if len(chunk) < 4 {
		return cruncher.ErrDecompress
	}
	maxBits := uint32(binary.BigEndian.Uint16(chunk[0:2]))
	if maxBits < 9 || maxBits > 20 {
		return cruncher.ErrDecompress
	}
	stackLen := uint32(binary.BigEndian.Uint16(chunk[2:4])) + 5

	in, err := cruncher.NewForwardInput(chunk, 4, len(chunk), 0)
	if err != nil {
		return err
	}
	br := cruncher.NewMSBBitReader(in)
	out, err := cruncher.NewForwardOutput(dst, 0, len(dst))
	if err != nil {
		return err
	}

	codeBits := uint32(9)
	firstCode, err := br.ReadBits8(codeBits)
	if err != nil {
		return err
	}
	dec := newLZWTable(1<<maxBits, 259, stackLen, firstCode)
	if err := dec.write(firstCode, false, out); err != nil {
		return err
	}

	for !out.EOF() {
		code, err := br.ReadBits8(codeBits)
		if err != nil {
			return err
		}
		switch code {
		case 256:
			return cruncher.ErrDecompress
		case 257:
			codeBits = 9
			firstCode, err = br.ReadBits8(codeBits)
			if err != nil {
				return err
			}
			dec.reset(firstCode)
			if err := dec.write(firstCode, false, out); err != nil {
				return err
			}
		case 258:
			if codeBits >= 24 {
				return cruncher.ErrDecompress
			}
			codeBits++
		default:
			if err := dec.write(code, !dec.isLiteral(code), out); err != nil {
				return err
			}
			dec.add(code)
		}
	}
	return nil
}

func decLZW2(_ string, chunk, dst, _ []byte, _ *any, _ int) error {
	in, err := cruncher.NewForwardInput(chunk, 0, len(chunk), 0)
	if err != nil {
		return err
	}
	br := cruncher.NewLSBBitReader(in)
	out, err := cruncher.NewForwardOutput(dst, 0, len(dst))
	if err != nil {
		return err
	}

	for !out.EOF() {
		b, err := br.ReadBitsBE32(1)
		if err != nil {
			return err
		}
		if b == 0 {
			lit, err := in.ReadByte()
			if err != nil {
				return err
			}
			if err := out.WriteByte(lit); err != nil {
				return err
			}
		} else {
			hi, err := in.ReadByte()
			if err != nil {
				return err
			}
			lo, err := in.ReadByte()
			if err != nil {
				return err
			}
			dist := (uint32(hi) << 8) | uint32(lo)
			if dist == 0 {
				return cruncher.ErrDecompress
			}
			dist = 65536 - dist
			cByte, err := in.ReadByte()
			if err != nil {
				return err
			}
			if err := out.Copy(int(dist), int(cByte)+4); err != nil {
				return err
			}
		}
	}
	return nil
}

func decLZW4(_ string, chunk, dst, _ []byte, _ *any, _ int) error {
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
		b, err := br.ReadBitsBE32(1)
		if err != nil {
			return err
		}
		if b == 0 {
			lit, err := in.ReadByte()
			if err != nil {
				return err
			}
			if err := out.WriteByte(lit); err != nil {
				return err
			}
		} else {
			hi, err := in.ReadByte()
			if err != nil {
				return err
			}
			lo, err := in.ReadByte()
			if err != nil {
				return err
			}
			dist := (uint32(hi) << 8) | uint32(lo)
			if dist == 0 {
				return cruncher.ErrDecompress
			}
			dist = 65536 - dist
			cByte, err := in.ReadByte()
			if err != nil {
				return err
			}
			if err := out.Copy(int(dist), int(cByte)+3); err != nil {
				return err
			}
		}
	}
	return nil
}

func decLZW5(_ string, chunk, dst, _ []byte, _ *any, _ int) error {
	in, err := cruncher.NewForwardInput(chunk, 0, len(chunk), 0)
	if err != nil {
		return err
	}
	br := cruncher.NewMSBBitReader(in)
	out, err := cruncher.NewForwardOutput(dst, 0, len(dst))
	if err != nil {
		return err
	}

	readLD := func() (uint32, error) {
		hi, err := in.ReadByte()
		if err != nil {
			return 0, err
		}
		lo, err := in.ReadByte()
		if err != nil {
			return 0, err
		}
		v := (uint32(hi) << 8) | uint32(lo)
		if v == 0 {
			return 0, cruncher.ErrDecompress
		}
		return v, nil
	}

	for !out.EOF() {
		mode, err := br.ReadBitsBE32(2)
		if err != nil {
			return err
		}
		switch mode {
		case 0:
			lit, err := in.ReadByte()
			if err != nil {
				return err
			}
			if err := out.WriteByte(lit); err != nil {
				return err
			}
		case 1:
			v, err := readLD()
			if err != nil {
				return err
			}
			cnt := int((v & 3) + 2)
			dist := int(0x4000 - (v >> 2))
			if err := out.Copy(dist, cnt); err != nil {
				return err
			}
		case 2:
			v, err := readLD()
			if err != nil {
				return err
			}
			cnt := int((v & 15) + 2)
			dist := int(0x1000 - (v >> 4))
			if err := out.Copy(dist, cnt); err != nil {
				return err
			}
		case 3:
			v, err := readLD()
			if err != nil {
				return err
			}
			cByte, err := in.ReadByte()
			if err != nil {
				return err
			}
			cnt := int(cByte) + 3
			dist := int(0x10000 - v)
			if err := out.Copy(dist, cnt); err != nil {
				return err
			}
		default:
			return cruncher.ErrDecompress
		}
	}
	return nil
}

func decZENO(_ string, chunk, dst, _ []byte, _ *any, _ int) error {
	if len(chunk) < 6 {
		return cruncher.ErrDecompress
	}
	if binary.BigEndian.Uint32(chunk[0:4]) != 0 {
		return cruncher.ErrDecompress
	}
	maxBits := uint32(chunk[4])
	if maxBits < 9 || maxBits > 20 {
		return cruncher.ErrDecompress
	}
	startOffset := int(chunk[5]) + 6
	if startOffset >= len(chunk) {
		return cruncher.ErrDecompress
	}

	in, err := cruncher.NewForwardInput(chunk, startOffset, len(chunk), 0)
	if err != nil {
		return err
	}
	br := cruncher.NewMSBBitReader(in)
	out, err := cruncher.NewForwardOutput(dst, 0, len(dst))
	if err != nil {
		return err
	}

	maxCode := uint32(1) << maxBits
	const stackLength = 5000
	prefix := make([]uint32, maxCode-258)
	suffix := make([]byte, maxCode-258)
	stack := make([]byte, stackLength)

	var freeIndex, codeBits uint32
	initDict := func() {
		codeBits = 9
		freeIndex = 258
	}

	initDict()
	prevCode, err := br.ReadBits8(9)
	if err != nil {
		return err
	}
	newCode := prevCode
	suffix[freeIndex-258] = 0
	prefix[freeIndex-258] = 0
	freeIndex++
	if err := out.WriteByte(byte(newCode)); err != nil {
		return err
	}

	for !out.EOF() {
		if freeIndex+3 >= (uint32(1)<<codeBits) && codeBits < maxBits {
			codeBits++
		}
		code, err := br.ReadBits8(codeBits)
		if err != nil {
			return err
		}
		switch code {
		case 256:
			return cruncher.ErrDecompress
		case 257:
			initDict()
		default:
			var stackPos uint32
			tmp := code
			if tmp == freeIndex {
				stack[stackPos] = byte(newCode)
				stackPos++
				tmp = prevCode
			}
			if tmp >= 258 {
				for tmp >= 258 {
					if stackPos+1 >= stackLength || tmp >= freeIndex {
						return cruncher.ErrDecompress
					}
					stack[stackPos] = suffix[tmp-258]
					stackPos++
					tmp = prefix[tmp-258]
				}
				newCode = tmp
				stack[stackPos] = byte(newCode)
				stackPos++
				for stackPos > 0 {
					stackPos--
					if err := out.WriteByte(stack[stackPos]); err != nil {
						return err
					}
				}
			} else {
				newCode = tmp
				if err := out.WriteByte(byte(tmp)); err != nil {
					return err
				}
				if stackPos > 0 {
					if err := out.WriteByte(stack[0]); err != nil {
						return err
					}
				}
			}
			if freeIndex < maxCode {
				suffix[freeIndex-258] = byte(newCode)
				prefix[freeIndex-258] = prevCode
				freeIndex++
			}
			prevCode = code
		}
	}
	return nil
}
