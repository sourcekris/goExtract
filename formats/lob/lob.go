// Package lob implements extraction for Amiga LOB's File Compressor archives
// (\x01LOB, \x02LOB, \x03LOB) across all 6 compression methods (BMC RLE, HUF,
// 12-bit LZW, 9-12-bit LZB, MSP LZ, MSS LZSS) and 1-3 recursive passes.
package lob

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

// Format implements format.Format for Amiga LOB compressed files.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "lob" }
func (f *Format) Name() string         { return "LOB's File Compressor" }
func (f *Format) Extensions() []string { return []string{"lob"} }
func (f *Format) Headerless() bool     { return false }

type header struct {
	passes     int
	method     byte
	rawSize    int // first pass rawSize (exact for passes==1)
	packedSize int // total size including 4-byte LOB header + HUF table
}

func parseHeader(r io.ReaderAt, size int64) (*header, error) {
	if size < 12 {
		return nil, fmt.Errorf("lob: file too short")
	}
	var head [12]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return nil, err
	}
	passes := int(head[0])
	if passes < 1 || passes > 3 || string(head[1:4]) != "LOB" {
		return nil, fmt.Errorf("lob: invalid magic")
	}
	method := head[4]
	if method < 1 || method > 6 {
		return nil, fmt.Errorf("lob: invalid method %d", method)
	}
	rawSize := int(binary.BigEndian.Uint32(head[4:8]) & 0xffffff)
	if rawSize <= 0 {
		return nil, fmt.Errorf("lob: invalid raw size")
	}
	if _, err := archiveutil.CheckOutputSize(int64(rawSize), 0); err != nil {
		return nil, err
	}
	packedSize := int64(binary.BigEndian.Uint32(head[8:12])) + 12
	if packedSize < 12 || packedSize > size {
		return nil, fmt.Errorf("lob: packed size out of bounds")
	}
	if method == 2 {
		count := int64(2)
		for i := int64(0); i < count; i += 2 {
			if packedSize+count > size {
				return nil, fmt.Errorf("lob: truncated HUF table")
			}
			var pair [2]byte
			if _, err := r.ReadAt(pair[:], packedSize+i); err != nil {
				return nil, err
			}
			t1 := int64(pair[0])
			t2 := int64(pair[1])
			if t1 != t2 {
				mx := t1
				if t2 > mx {
					mx = t2
				}
				if mx+i+4 > count {
					count = mx + i + 4
				}
				if count > 1024 {
					return nil, fmt.Errorf("lob: HUF table overflow")
				}
			}
		}
		packedSize += count
	}
	if packedSize > size {
		return nil, fmt.Errorf("lob: archive truncated")
	}
	return &header{
		passes:     passes,
		method:     method,
		rawSize:    rawSize,
		packedSize: int(packedSize),
	}, nil
}

type lzwState struct {
	maxCode   uint32
	litCodes  uint32
	freeIdx   uint32
	prevCode  uint32
	newCode   byte
	prefix    []uint32
	suffix    []byte
	stack     []byte
}

func newLZWState(maxCode, litCodes, stackLen, firstCode uint32) *lzwState {
	return &lzwState{
		maxCode:  maxCode,
		litCodes: litCodes,
		freeIdx:  litCodes,
		prevCode: firstCode,
		prefix:   make([]uint32, maxCode-litCodes),
		suffix:   make([]byte, maxCode-litCodes),
		stack:    make([]byte, stackLen),
	}
}

func (l *lzwState) reset(firstCode uint32) {
	l.freeIdx = l.litCodes
	l.prevCode = firstCode
}

func (l *lzwState) add(code uint32) {
	if l.freeIdx < l.maxCode {
		l.suffix[l.freeIdx-l.litCodes] = l.newCode
		l.prefix[l.freeIdx-l.litCodes] = l.prevCode
		l.freeIdx++
	}
	l.prevCode = code
}

func (l *lzwState) write(code uint32, addNew bool, emit func(byte) error) error {
	lookup := func(v uint32) (byte, error) {
		if v >= l.freeIdx {
			return 0, cruncher.ErrDecompress
		}
		if v < l.litCodes {
			return byte(v), nil
		}
		return l.suffix[v-l.litCodes], nil
	}

	tmp := l.newCode
	if addNew {
		if code > l.freeIdx {
			return cruncher.ErrDecompress
		}
		code = l.prevCode
	}
	sp := 0
	var err error
	l.newCode, err = lookup(code)
	if err != nil {
		return err
	}
	for code >= l.litCodes {
		if sp+1 >= len(l.stack) {
			return cruncher.ErrDecompress
		}
		l.stack[sp] = l.newCode
		sp++
		code = l.prefix[code-l.litCodes]
		l.newCode, err = lookup(code)
		if err != nil {
			return err
		}
	}
	l.stack[sp] = l.newCode
	sp++
	for sp > 0 {
		sp--
		if err := emit(l.stack[sp]); err != nil {
			return err
		}
	}
	if addNew {
		if err := emit(tmp); err != nil {
			return err
		}
	}
	return nil
}

func decompressRound(packed []byte) ([]byte, error) {
	if len(packed) < 8 {
		return nil, cruncher.ErrDecompress
	}
	method := packed[0]
	if method < 1 || method > 6 {
		return nil, cruncher.ErrDecompress
	}
	rawSize := int(binary.BigEndian.Uint32(packed[0:4]) & 0xffffff)
	packedSize := int(binary.BigEndian.Uint32(packed[4:8])) + 8
	if rawSize <= 0 || packedSize < 8 || packedSize > len(packed) {
		return nil, cruncher.ErrDecompress
	}
	raw, err := archiveutil.AllocOutput(int64(rawSize))
	if err != nil {
		return nil, err
	}

	in, err := cruncher.NewForwardInput(packed, 8, packedSize, 0)
	if err != nil {
		return nil, err
	}
	br := cruncher.NewMSBBitReader(in)
	readBit := func() (uint32, error) { return br.ReadBits8(1) }
	readBits := br.ReadBits8
	out, err := cruncher.NewForwardOutput(raw, 0, rawSize)
	if err != nil {
		return nil, err
	}

	switch method {
	case 1: // BMC (RLE)
		for !out.EOF() {
			cnt, err := in.ReadByte()
			if err != nil {
				return nil, err
			}
			if cnt < 0x80 {
				for i := 0; i < int(cnt)+1; i++ {
					b, err := in.ReadByte()
					if err != nil {
						return nil, err
					}
					if err := out.WriteByte(b); err != nil {
						return nil, err
					}
				}
			} else {
				b, err := in.ReadByte()
				if err != nil {
					return nil, err
				}
				if err := out.WriteByte(b); err != nil {
					return nil, err
				}
				if err := out.Copy(1, 0x100-int(cnt)); err != nil {
					return nil, err
				}
			}
		}

	case 2: // HUF
		var tree [1024]uint16
		count := 2
		for i := 0; i < count; i += 2 {
			if packedSize+i+2 > len(packed) {
				return nil, cruncher.ErrDecompress
			}
			t1 := int(packed[packedSize+i])
			t2 := int(packed[packedSize+i+1])
			if t1 != t2 {
				t1 = t1*2 + 2
				t2 = t2*2 + 2
				tree[i] = uint16(t2)
				tree[i+1] = uint16(t1)
				if t1+i+2 > count {
					count = t1 + i + 2
				}
				if t2+i+2 > count {
					count = t2 + i + 2
				}
				if count > 1024 {
					return nil, cruncher.ErrDecompress
				}
			} else {
				tree[i] = 0
				tree[i+1] = uint16(t1)
			}
		}
		huff := &cruncher.HuffTree{}
		var branch func(node int, length, bits uint32) error
		branch = func(node int, length, bits uint32) error {
			if node >= count {
				return cruncher.ErrDecompress
			}
			if tree[node] != 0 {
				length++
				bits <<= 1
				if length >= 32 {
					return cruncher.ErrDecompress
				}
				if err := branch(node+int(tree[node]), length, bits); err != nil {
					return err
				}
				if node+1 >= count {
					return cruncher.ErrDecompress
				}
				return branch(node+int(tree[node+1]), length, bits|1)
			}
			if length == 0 {
				return cruncher.ErrDecompress
			}
			return huff.Insert(cruncher.HuffCode{
				Length: length,
				Code:   bits,
				Value:  uint32(tree[node+1]),
			})
		}
		if err := branch(0, 0, 0); err != nil {
			return nil, err
		}
		for !out.EOF() {
			v, err := huff.Decode(readBit)
			if err != nil {
				return nil, err
			}
			if err := out.WriteByte(byte(v)); err != nil {
				return nil, err
			}
		}

	case 3: // 12-bit LZW
		first, err := readBits(12)
		if err != nil {
			return nil, err
		}
		dec := newLZWState(4096, 256, 65536, first)
		if err := dec.write(first, false, out.WriteByte); err != nil {
			return nil, err
		}
		for !out.EOF() {
			code, err := readBits(12)
			if err != nil {
				return nil, err
			}
			if code == 0xfff {
				first, err = readBits(12)
				if err != nil {
					return nil, err
				}
				dec.reset(first)
				if err := dec.write(first, false, out.WriteByte); err != nil {
					return nil, err
				}
			} else {
				if err := dec.write(code, code >= dec.freeIdx, out.WriteByte); err != nil {
					return nil, err
				}
				dec.add(code)
			}
		}

	case 4: // 9..12-bit LZB
		codeBits := uint32(9)
		first, err := readBits(codeBits)
		if err != nil || first == 0 {
			return nil, cruncher.ErrDecompress
		}
		first--
		dec := newLZWState(4096, 256, 65536, first)
		if err := dec.write(first, false, out.WriteByte); err != nil {
			return nil, err
		}
		for !out.EOF() {
			if codeBits != 12 && dec.freeIdx+1 >= (uint32(1)<<codeBits) {
				codeBits++
			}
			code, err := readBits(codeBits)
			if err != nil {
				return nil, err
			}
			if code == 0 {
				codeBits = 9
				first, err = readBits(codeBits)
				if err != nil || first == 0 {
					return nil, cruncher.ErrDecompress
				}
				first--
				dec.reset(first)
				if err := dec.write(first, false, out.WriteByte); err != nil {
					return nil, err
				}
			} else {
				code--
				if err := dec.write(code, code >= dec.freeIdx, out.WriteByte); err != nil {
					return nil, err
				}
				dec.add(code)
			}
		}

	case 5: // MSP
		tree, _ := cruncher.NewHuffTree(
			cruncher.HuffCode{Length: 2, Code: 0b000, Value: 0},
			cruncher.HuffCode{Length: 2, Code: 0b001, Value: 1},
			cruncher.HuffCode{Length: 3, Code: 0b100, Value: 2},
			cruncher.HuffCode{Length: 3, Code: 0b101, Value: 3},
			cruncher.HuffCode{Length: 3, Code: 0b110, Value: 4},
			cruncher.HuffCode{Length: 3, Code: 0b111, Value: 5},
		)
		for i := 0; i < 2; i++ {
			b, err := in.ReadByte()
			if err != nil {
				return nil, err
			}
			if err := out.WriteByte(b); err != nil {
				return nil, err
			}
		}
		for !out.EOF() {
			val, err := tree.Decode(readBit)
			if err != nil {
				return nil, err
			}
			switch val {
			case 0:
				v, err := readBits(3)
				if err != nil {
					return nil, err
				}
				for i := uint32(0); i < v+1; i++ {
					b, err := in.ReadByte()
					if err != nil {
						return nil, err
					}
					if err := out.WriteByte(b); err != nil {
						return nil, err
					}
				}
			case 1, 2, 3:
				d, err := readBits(val + 7)
				if err != nil {
					return nil, err
				}
				if err := out.Copy(int(d+1), int(val+1)); err != nil {
					return nil, err
				}
			case 4:
				c, err := readBits(8)
				if err != nil {
					return nil, err
				}
				d, err := readBits(12)
				if err != nil {
					return nil, err
				}
				if err := out.Copy(int(d+1), int(c+4)); err != nil {
					return nil, err
				}
			case 5:
				c, err := readBits(8)
				if err != nil {
					return nil, err
				}
				for i := uint32(0); i < c+9; i++ {
					b, err := in.ReadByte()
					if err != nil {
						return nil, err
					}
					if err := out.WriteByte(b); err != nil {
						return nil, err
					}
				}
			}
		}

	case 6: // MSS (LZSS)
		for !out.EOF() {
			flag, err := readBit()
			if err != nil {
				return nil, err
			}
			if flag != 0 {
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
				dist := (int(b1&0xf0) << 4) | int(b2)
				cnt := int(b1&0x0f) + 3
				if err := out.Copy(dist, cnt); err != nil {
					return nil, err
				}
			}
		}
	}
	return raw, nil
}

func decodeAll(data []byte, h *header) ([]byte, error) {
	cur := data[4:]
	var err error
	for pass := 0; pass < h.passes; pass++ {
		cur, err = decompressRound(cur)
		if err != nil {
			return nil, fmt.Errorf("lob: pass %d: %w", pass+1, err)
		}
	}
	return cur, nil
}

func outputName(origName string) string {
	base := filepath.Base(origName)
	if base == "" || base == "." || base == "/" || base == `\` {
		return "output.bin"
	}
	low := strings.ToLower(base)
	if strings.HasSuffix(low, ".lob") && len(base) > 4 {
		return base[:len(base)-4]
	}
	return base + ".out"
}

func variantName(passes int) string {
	switch passes {
	case 2:
		return "2-pass"
	case 3:
		return "3-pass"
	default:
		return "1-pass"
	}
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	h, err := parseHeader(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    variantName(h.passes),
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	h, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	origSize := int64(h.rawSize)
	if h.passes > 1 {
		data, err := archiveutil.ReadSlice(r, size, 0, size)
		if err != nil {
			return nil, err
		}
		raw, err := decodeAll(data, h)
		if err != nil {
			return nil, err
		}
		origSize = int64(len(raw))
	}
	return []format.Entry{{
		Name:           outputName(opts.OriginalName),
		Size:           origSize,
		CompressedSize: int64(h.packedSize),
		Method:         "LOB-" + variantName(h.passes),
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
	raw, err := decodeAll(data, h)
	if err != nil {
		return err
	}
	return sink.WriteEntry(format.Entry{
		Name:           outputName(opts.OriginalName),
		Size:           int64(len(raw)),
		CompressedSize: int64(h.packedSize),
		Method:         "LOB-" + variantName(h.passes),
	}, bytes.NewReader(raw))
}
