// Package cruncher provides shared forward/backward byte streams, MSB/LSB bit
// readers, variable-length code decoders, and canonical/explicit Huffman trees
// for classic Amiga and Atari ST file crunchers (PowerPacker, RNC, Pack-Ice,
// File Imploder, Crunch-Mania, StoneCracker, LOB).
package cruncher

import (
	"encoding/binary"
	"errors"
	"fmt"
)

var (
	// ErrDecompress indicates malformed or truncated compressed stream data.
	ErrDecompress = errors.New("cruncher: decompression error")
)

// RotateBits reverses the lowest count bits of value (MSB <-> LSB).
func RotateBits(value, count uint32) uint32 {
	var ret uint32
	for i := uint32(0); i < count; i++ {
		ret = (ret << 1) | (value & 1)
		value >>= 1
	}
	return ret
}

// ForwardInput reads bytes forward from data[startOffset:endOffset].
type ForwardInput struct {
	data             []byte
	cur              int
	end              int
	overrunAllowance int
	linked           *BackwardInput
}

// NewForwardInput creates a bounds-checked forward input stream.
func NewForwardInput(data []byte, startOffset, endOffset, overrunAllowance int) (*ForwardInput, error) {
	if startOffset < 0 || endOffset < startOffset || endOffset > len(data) {
		return nil, ErrDecompress
	}
	return &ForwardInput{
		data:             data,
		cur:              startOffset,
		end:              endOffset,
		overrunAllowance: overrunAllowance,
	}, nil
}

func (f *ForwardInput) Link(b *BackwardInput) { f.linked = b }
func (f *ForwardInput) Offset() int           { return f.cur }
func (f *ForwardInput) EndOffset() int        { return f.end }
func (f *ForwardInput) EOF() bool             { return f.cur >= f.end }
func (f *ForwardInput) Available() int        { return f.end - f.cur }

func (f *ForwardInput) SetOffset(off int) error {
	if off < 0 || off > f.end {
		return ErrDecompress
	}
	f.cur = off
	if f.linked != nil {
		f.linked.end = f.cur
	}
	return nil
}

func (f *ForwardInput) ReadByte() (byte, error) {
	if f.cur >= f.end {
		if f.overrunAllowance > 0 {
			f.overrunAllowance--
			return 0, nil
		}
		return 0, ErrDecompress
	}
	b := f.data[f.cur]
	f.cur++
	if f.linked != nil {
		f.linked.end = f.cur
	}
	return b, nil
}

func (f *ForwardInput) ReadBE16() (uint16, error) {
	b0, err := f.ReadByte()
	if err != nil {
		return 0, err
	}
	b1, err := f.ReadByte()
	if err != nil {
		return 0, err
	}
	return uint16(b0)<<8 | uint16(b1), nil
}

func (f *ForwardInput) ReadLE16() (uint16, error) {
	b0, err := f.ReadByte()
	if err != nil {
		return 0, err
	}
	b1, err := f.ReadByte()
	if err != nil {
		return 0, err
	}
	return uint16(b1)<<8 | uint16(b0), nil
}

func (f *ForwardInput) ReadBE32() (uint32, error) {
	b0, err := f.ReadByte()
	if err != nil {
		return 0, err
	}
	b1, err := f.ReadByte()
	if err != nil {
		return 0, err
	}
	b2, err := f.ReadByte()
	if err != nil {
		return 0, err
	}
	b3, err := f.ReadByte()
	if err != nil {
		return 0, err
	}
	return uint32(b0)<<24 | uint32(b1)<<16 | uint32(b2)<<8 | uint32(b3), nil
}

func (f *ForwardInput) ReadLE32() (uint32, error) {
	b0, err := f.ReadByte()
	if err != nil {
		return 0, err
	}
	b1, err := f.ReadByte()
	if err != nil {
		return 0, err
	}
	b2, err := f.ReadByte()
	if err != nil {
		return 0, err
	}
	b3, err := f.ReadByte()
	if err != nil {
		return 0, err
	}
	return uint32(b3)<<24 | uint32(b2)<<16 | uint32(b1)<<8 | uint32(b0), nil
}

// BackwardInput reads bytes backward from endOffset down to startOffset.
type BackwardInput struct {
	data   []byte
	cur    int
	end    int
	linked *ForwardInput
}

// NewBackwardInput creates a bounds-checked backward input stream.
func NewBackwardInput(data []byte, startOffset, endOffset int) (*BackwardInput, error) {
	if startOffset < 0 || endOffset < startOffset || endOffset > len(data) {
		return nil, ErrDecompress
	}
	return &BackwardInput{
		data: data,
		cur:  endOffset,
		end:  startOffset,
	}, nil
}

func (b *BackwardInput) Link(f *ForwardInput) { b.linked = f }
func (b *BackwardInput) Offset() int          { return b.cur }
func (b *BackwardInput) EOF() bool            { return b.cur <= b.end }
func (b *BackwardInput) Available() int       { return b.cur - b.end }

func (b *BackwardInput) SetOffset(off int) error {
	if off < b.end || off > len(b.data) {
		return ErrDecompress
	}
	b.cur = off
	if b.linked != nil {
		b.linked.end = b.cur
	}
	return nil
}

func (b *BackwardInput) ReadByte() (byte, error) {
	if b.cur <= b.end {
		return 0, ErrDecompress
	}
	b.cur--
	v := b.data[b.cur]
	if b.linked != nil {
		b.linked.end = b.cur
	}
	return v, nil
}

func (b *BackwardInput) ReadBE16() (uint16, error) {
	b0, err := b.ReadByte()
	if err != nil {
		return 0, err
	}
	b1, err := b.ReadByte()
	if err != nil {
		return 0, err
	}
	return uint16(b1)<<8 | uint16(b0), nil
}

func (b *BackwardInput) ReadLE16() (uint16, error) {
	b0, err := b.ReadByte()
	if err != nil {
		return 0, err
	}
	b1, err := b.ReadByte()
	if err != nil {
		return 0, err
	}
	return uint16(b0)<<8 | uint16(b1), nil
}

func (b *BackwardInput) ReadBE32() (uint32, error) {
	b0, err := b.ReadByte()
	if err != nil {
		return 0, err
	}
	b1, err := b.ReadByte()
	if err != nil {
		return 0, err
	}
	b2, err := b.ReadByte()
	if err != nil {
		return 0, err
	}
	b3, err := b.ReadByte()
	if err != nil {
		return 0, err
	}
	return uint32(b3)<<24 | uint32(b2)<<16 | uint32(b1)<<8 | uint32(b0), nil
}

// ByteWordSource is satisfied by ForwardInput and BackwardInput.
type ByteWordSource interface {
	ReadByte() (byte, error)
	ReadBE16() (uint16, error)
	ReadLE16() (uint16, error)
	ReadBE32() (uint32, error)
	Available() int
}

// LSBBitReader reads bits LSB-first from a ByteWordSource.
type LSBBitReader struct {
	src        ByteWordSource
	bufContent uint32
	bufLength  uint8
}

func NewLSBBitReader(src ByteWordSource) *LSBBitReader {
	return &LSBBitReader{src: src}
}

func (r *LSBBitReader) BufContent() uint32 { return r.bufContent }
func (r *LSBBitReader) BufLength() uint8   { return r.bufLength }
func (r *LSBBitReader) Reset(content uint32, length uint8) {
	r.bufContent = content
	r.bufLength = length
}
func (r *LSBBitReader) Available() int { return r.src.Available()*8 + int(r.bufLength) }

func (r *LSBBitReader) ReadBitsGeneric(count uint32, readWord func() (uint32, uint8, error)) (uint32, error) {
	if count > 32 {
		return 0, ErrDecompress
	}
	var ret, pos uint32
	for count > 0 {
		if r.bufLength == 0 {
			w, wl, err := readWord()
			if err != nil {
				return 0, err
			}
			r.bufContent = w
			r.bufLength = wl
		}
		maxCount := uint8(count)
		if r.bufLength < maxCount {
			maxCount = r.bufLength
		}
		var mask uint32
		if maxCount == 32 {
			mask = 0xffffffff
		} else {
			mask = (uint32(1) << maxCount) - 1
		}
		ret |= (r.bufContent & mask) << pos
		if maxCount == 32 {
			r.bufContent = 0
		} else {
			r.bufContent >>= maxCount
		}
		r.bufLength -= maxCount
		count -= uint32(maxCount)
		pos += uint32(maxCount)
	}
	return ret, nil
}

func (r *LSBBitReader) ReadBits8(count uint32) (uint32, error) {
	return r.ReadBitsGeneric(count, func() (uint32, uint8, error) {
		v, err := r.src.ReadByte()
		return uint32(v), 8, err
	})
}

func (r *LSBBitReader) ReadBitsBE16(count uint32) (uint32, error) {
	return r.ReadBitsGeneric(count, func() (uint32, uint8, error) {
		v, err := r.src.ReadBE16()
		return uint32(v), 16, err
	})
}

func (r *LSBBitReader) ReadBitsLE16(count uint32) (uint32, error) {
	return r.ReadBitsGeneric(count, func() (uint32, uint8, error) {
		v, err := r.src.ReadLE16()
		return uint32(v), 16, err
	})
}

func (r *LSBBitReader) ReadBitsBE32(count uint32) (uint32, error) {
	return r.ReadBitsGeneric(count, func() (uint32, uint8, error) {
		v, err := r.src.ReadBE32()
		return v, 32, err
	})
}

// MSBBitReader reads bits MSB-first from a ByteWordSource.
type MSBBitReader struct {
	src        ByteWordSource
	bufContent uint32
	bufLength  uint8
}

func NewMSBBitReader(src ByteWordSource) *MSBBitReader {
	return &MSBBitReader{src: src}
}

func (r *MSBBitReader) BufContent() uint32 { return r.bufContent }
func (r *MSBBitReader) BufLength() uint8   { return r.bufLength }
func (r *MSBBitReader) Reset(content uint32, length uint8) {
	r.bufContent = content
	r.bufLength = length
}
func (r *MSBBitReader) Available() int { return r.src.Available()*8 + int(r.bufLength) }

func (r *MSBBitReader) ReadBitsGeneric(count uint32, readWord func() (uint32, uint8, error)) (uint32, error) {
	if count > 32 {
		return 0, ErrDecompress
	}
	var ret uint32
	for count > 0 {
		if r.bufLength == 0 {
			w, wl, err := readWord()
			if err != nil {
				return 0, err
			}
			r.bufContent = w
			r.bufLength = wl
		}
		maxCount := uint8(count)
		if r.bufLength < maxCount {
			maxCount = r.bufLength
		}
		r.bufLength -= maxCount
		var mask uint32
		if maxCount == 32 {
			mask = 0xffffffff
		} else {
			mask = (uint32(1) << maxCount) - 1
		}
		if maxCount == 32 {
			ret = r.bufContent
		} else {
			ret = (ret << maxCount) | ((r.bufContent >> r.bufLength) & mask)
		}
		count -= uint32(maxCount)
	}
	return ret, nil
}

func (r *MSBBitReader) ReadBits8(count uint32) (uint32, error) {
	return r.ReadBitsGeneric(count, func() (uint32, uint8, error) {
		v, err := r.src.ReadByte()
		return uint32(v), 8, err
	})
}

func (r *MSBBitReader) ReadBitsBE16(count uint32) (uint32, error) {
	return r.ReadBitsGeneric(count, func() (uint32, uint8, error) {
		v, err := r.src.ReadBE16()
		return uint32(v), 16, err
	})
}

func (r *MSBBitReader) ReadBitsLE16(count uint32) (uint32, error) {
	return r.ReadBitsGeneric(count, func() (uint32, uint8, error) {
		v, err := r.src.ReadLE16()
		return uint32(v), 16, err
	})
}

func (r *MSBBitReader) ReadBitsBE32(count uint32) (uint32, error) {
	return r.ReadBitsGeneric(count, func() (uint32, uint8, error) {
		v, err := r.src.ReadBE32()
		return v, 32, err
	})
}

// ForwardOutput writes decompressed bytes forward into buf[start:end].
type ForwardOutput struct {
	buf   []byte
	start int
	cur   int
	end   int
}

func NewForwardOutput(buf []byte, startOffset, endOffset int) (*ForwardOutput, error) {
	if startOffset < 0 || endOffset < startOffset || endOffset > len(buf) {
		return nil, ErrDecompress
	}
	return &ForwardOutput{buf: buf, start: startOffset, cur: startOffset, end: endOffset}, nil
}

func (o *ForwardOutput) EOF() bool        { return o.cur >= o.end }
func (o *ForwardOutput) Offset() int      { return o.cur }
func (o *ForwardOutput) StartOffset() int { return o.start }
func (o *ForwardOutput) EndOffset() int   { return o.end }
func (o *ForwardOutput) Remaining() int   { return o.end - o.cur }

func (o *ForwardOutput) WriteByte(v byte) error {
	if o.cur >= o.end {
		return ErrDecompress
	}
	o.buf[o.cur] = v
	o.cur++
	return nil
}

func (o *ForwardOutput) Copy(distance, count int) error {
	if distance <= 0 || count < 0 || o.cur+count > o.end || o.start+distance > o.cur {
		return ErrDecompress
	}
	for i := 0; i < count; i++ {
		o.buf[o.cur] = o.buf[o.cur-distance]
		o.cur++
	}
	return nil
}

func (o *ForwardOutput) CopyDefault(distance, count int, def byte) error {
	if distance <= 0 || count < 0 || o.cur+count > o.end {
		return ErrDecompress
	}
	prevCount := 0
	if o.start+distance > o.cur {
		prevCount = o.start + distance - o.cur
		if prevCount > count {
			prevCount = count
		}
		for i := 0; i < prevCount; i++ {
			o.buf[o.cur] = def
			o.cur++
		}
	}
	for i := prevCount; i < count; i++ {
		o.buf[o.cur] = o.buf[o.cur-distance]
		o.cur++
	}
	return nil
}

// CopyPrev copies count bytes from distance bytes back, seamlessly reaching
// into prev (bytes decoded prior to o.start) when distance exceeds o.cur-o.start.
func (o *ForwardOutput) CopyPrev(distance, count int, prev []byte) error {
	if distance <= 0 || count < 0 || o.cur+count > o.end {
		return ErrDecompress
	}
	prevCount := 0
	if o.start+distance > o.cur {
		need := o.start + distance - o.cur
		if need > len(prev) {
			return ErrDecompress
		}
		prevStart := len(prev) - need
		prevCount = need
		if prevCount > count {
			prevCount = count
		}
		for i := 0; i < prevCount; i++ {
			o.buf[o.cur] = prev[prevStart+i]
			o.cur++
		}
	}
	for i := prevCount; i < count; i++ {
		o.buf[o.cur] = o.buf[o.cur-distance]
		o.cur++
	}
	return nil
}

// BackwardOutput writes decompressed bytes backward from endOffset down to startOffset.
type BackwardOutput struct {
	buf   []byte
	start int
	cur   int
	end   int
}

func NewBackwardOutput(buf []byte, startOffset, endOffset int) (*BackwardOutput, error) {
	if startOffset < 0 || endOffset < startOffset || endOffset > len(buf) {
		return nil, ErrDecompress
	}
	return &BackwardOutput{buf: buf, start: startOffset, cur: endOffset, end: endOffset}, nil
}

func (o *BackwardOutput) EOF() bool   { return o.cur <= o.start }
func (o *BackwardOutput) Offset() int { return o.cur }

func (o *BackwardOutput) WriteByte(v byte) error {
	if o.cur <= o.start {
		return ErrDecompress
	}
	o.cur--
	o.buf[o.cur] = v
	return nil
}

func (o *BackwardOutput) Copy(distance, count int) error {
	if distance <= 0 || count < 0 || o.start+count > o.cur || o.cur+distance > o.end {
		return ErrDecompress
	}
	for i := 0; i < count; i++ {
		o.buf[o.cur-1] = o.buf[o.cur+distance-1]
		o.cur--
	}
	return nil
}

func (o *BackwardOutput) CopyDefault(distance, count int, def byte) error {
	if distance <= 0 || count < 0 || o.start+count > o.cur {
		return ErrDecompress
	}
	prevCount := 0
	if o.cur+distance > o.end {
		prevCount = o.cur + distance - o.end
		if prevCount > count {
			prevCount = count
		}
		for i := 0; i < prevCount; i++ {
			o.buf[o.cur-1] = def
			o.cur--
		}
	}
	for i := prevCount; i < count; i++ {
		o.buf[o.cur-1] = o.buf[o.cur+distance-1]
		o.cur--
	}
	return nil
}

// VLC implements temisu/ancient's VariableLengthCodeDecoder.
// Negative bit lengths reset the base offset to 0 (while using |v| bits).
type VLC struct {
	bitLengths []uint32
	offsets    []uint32
}

func NewVLC(args ...int) VLC {
	v := VLC{
		bitLengths: make([]uint32, len(args)),
		offsets:    make([]uint32, len(args)),
	}
	var length uint32
	for i, a := range args {
		if a < 0 {
			bits := uint32(-a)
			v.bitLengths[i] = bits
			v.offsets[i] = 0
			length = 1 << bits
		} else {
			bits := uint32(a)
			v.bitLengths[i] = bits
			v.offsets[i] = length
			length += 1 << bits
		}
	}
	return v
}

func (v VLC) Decode(readBits func(uint32) (uint32, error), base uint32) (uint32, error) {
	if int(base) >= len(v.bitLengths) {
		return 0, ErrDecompress
	}
	bits := v.bitLengths[base]
	if bits == 0 {
		return v.offsets[base], nil
	}
	val, err := readBits(bits)
	if err != nil {
		return 0, err
	}
	return v.offsets[base] + val, nil
}

func (v VLC) DecodeCascade(readBits func(uint32) (uint32, error)) (uint32, error) {
	n := len(v.bitLengths)
	for i := 0; i < n; i++ {
		bits := v.bitLengths[i]
		if bits == 0 {
			return 0, ErrDecompress
		}
		tmp, err := readBits(bits)
		if err != nil {
			return 0, err
		}
		if i == n-1 || tmp != (uint32(1)<<bits)-1 {
			return v.offsets[i] - uint32(i) + tmp, nil
		}
	}
	return 0, ErrDecompress
}

// HuffCode describes a single explicit Huffman code mapping.
type HuffCode struct {
	Length uint32
	Code   uint32
	Value  uint32
}

type huffNode struct {
	left  uint32
	right uint32
	value uint32
}

// HuffTree implements a binary Huffman decoding tree (explicit or canonical).
type HuffTree struct {
	table      []huffNode
	hasEmpty   bool
	emptyValue uint32
}

func NewHuffTree(codes ...HuffCode) (*HuffTree, error) {
	h := &HuffTree{}
	for _, c := range codes {
		if err := h.Insert(c); err != nil {
			return nil, err
		}
	}
	return h, nil
}

func (h *HuffTree) Reset() {
	h.table = h.table[:0]
	h.hasEmpty = false
}

func (h *HuffTree) SetEmpty(val uint32) {
	h.table = h.table[:0]
	h.hasEmpty = true
	h.emptyValue = val
}

func (h *HuffTree) Insert(code HuffCode) error {
	var i uint32
	length := uint32(len(h.table))
	for currentBit := int(code.Length); currentBit >= 0; currentBit-- {
		var codeBit uint32
		if currentBit > 0 && ((code.Code>>uint(currentBit-1))&1) != 0 {
			codeBit = 1
		}
		if i != length {
			if currentBit == 0 || (h.table[i].left == 0 && h.table[i].right == 0) {
				return ErrDecompress
			}
			var next *uint32
			if codeBit != 0 {
				next = &h.table[i].right
			} else {
				next = &h.table[i].left
			}
			if *next == 0 {
				*next = length
				i = length
			} else {
				i = *next
			}
		} else {
			var n huffNode
			if currentBit > 0 {
				if codeBit == 0 {
					n.left = length + 1
				} else {
					n.right = length + 1
				}
			} else {
				n.value = code.Value
			}
			h.table = append(h.table, n)
			length++
			i++
		}
	}
	return nil
}

// CreateOrderly builds a canonical MSB-first Huffman tree from bit lengths.
func (h *HuffTree) CreateOrderly(bitLengths []uint8) error {
	var minDepth uint8 = 32
	var maxDepth uint8
	var firstIdx [33]int
	var lastIdx [33]int
	for i := range firstIdx {
		firstIdx[i] = -1
	}
	nextIdx := make([]int, len(bitLengths))
	for i, l := range bitLengths {
		if l > 32 {
			return ErrDecompress
		}
		if l == 0 {
			continue
		}
		if l < minDepth {
			minDepth = l
		}
		if l > maxDepth {
			maxDepth = l
		}
		if firstIdx[l] == -1 {
			firstIdx[l] = i
			lastIdx[l] = i
		} else {
			nextIdx[lastIdx[l]] = i
			lastIdx[l] = i
		}
	}
	if maxDepth == 0 {
		return ErrDecompress
	}
	var code uint32
	for depth := minDepth; depth <= maxDepth; depth++ {
		if firstIdx[depth] == -1 {
			continue
		}
		nextIdx[lastIdx[depth]] = len(bitLengths)
		for i := firstIdx[depth]; i < len(bitLengths); i = nextIdx[i] {
			if err := h.Insert(HuffCode{
				Length: uint32(depth),
				Code:   code >> (maxDepth - depth),
				Value:  uint32(i),
			}); err != nil {
				return err
			}
			code += 1 << (maxDepth - depth)
		}
	}
	return nil
}

func (h *HuffTree) Decode(readBit func() (uint32, error)) (uint32, error) {
	if len(h.table) == 0 {
		if h.hasEmpty {
			return h.emptyValue, nil
		}
		return 0, ErrDecompress
	}
	var i uint32
	for h.table[i].left != 0 || h.table[i].right != 0 {
		b, err := readBit()
		if err != nil {
			return 0, err
		}
		if b != 0 {
			i = h.table[i].right
		} else {
			i = h.table[i].left
		}
		if i == 0 || int(i) >= len(h.table) {
			return 0, ErrDecompress
		}
	}
	return h.table[i].value, nil
}

// ReadBE32 safely reads a big-endian uint32 at off from b.
func ReadBE32(b []byte, off int) (uint32, error) {
	if off < 0 || off+4 > len(b) {
		return 0, fmt.Errorf("%w: BE32 out of bounds at %d", ErrDecompress, off)
	}
	return binary.BigEndian.Uint32(b[off : off+4]), nil
}

// ReadBE16 safely reads a big-endian uint16 at off from b.
func ReadBE16(b []byte, off int) (uint16, error) {
	if off < 0 || off+2 > len(b) {
		return 0, fmt.Errorf("%w: BE16 out of bounds at %d", ErrDecompress, off)
	}
	return binary.BigEndian.Uint16(b[off : off+2]), nil
}
