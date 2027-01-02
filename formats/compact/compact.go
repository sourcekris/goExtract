// Package compact implements extraction for 4BSD Unix compact (0xFF 0x1F)
// adaptive Huffman single-file compressed archives.
package compact

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	maxSymCount = 258
	rootIndex   = maxSymCount*2 - 2
	symEOF      = 256
	symNewChar  = 257
	probeMaxLen = 16 << 20
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for 4BSD Unix compact (.C) files.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "compact" }
func (f *Format) Name() string         { return "4BSD Unix Compact" }
func (f *Format) Extensions() []string { return []string{"C"} }
func (f *Format) Headerless() bool     { return false }

type huffNode struct {
	frequency uint32
	index     uint32
	parent    uint32
	leftLeaf  uint32
	rightLeaf uint32
}

type dynHuff struct {
	count   uint32
	nodes   [maxSymCount*2 - 1]huffNode
	codeMap [maxSymCount*2 - 1]uint32
}

func newDynHuff(initialCount uint32) *dynHuff {
	d := &dynHuff{count: initialCount}
	for i := uint32(0); i < initialCount; i++ {
		idx := i + (maxSymCount-initialCount)*2
		d.nodes[i] = huffNode{
			frequency: 1,
			index:     idx,
			parent:    maxSymCount*2 - initialCount + (i >> 1),
		}
		d.codeMap[idx] = i
	}
	for i, j := maxSymCount*2-initialCount, uint32(0); i < maxSymCount*2-1; i, j = i+1, j+2 {
		l := j
		if j >= initialCount {
			l = j + (maxSymCount-initialCount)*2
		}
		r := j + 1
		if j+1 >= initialCount {
			r = j + 1 + (maxSymCount-initialCount)*2
		}
		d.nodes[i] = huffNode{
			frequency: d.nodes[l].frequency + d.nodes[r].frequency,
			index:     i,
			parent:    maxSymCount + (i >> 1),
			leftLeaf:  l,
			rightLeaf: r,
		}
		d.codeMap[i] = i
	}
	return d
}

func (d *dynHuff) decode(readBit func() (uint32, error)) (uint32, error) {
	if d.count == 0 {
		return 0, fmt.Errorf("compact: empty huffman tree")
	}
	if d.count == 1 {
		return 0, nil
	}
	code := uint32(rootIndex)
	for code >= maxSymCount {
		b, err := readBit()
		if err != nil {
			return 0, err
		}
		if b != 0 {
			code = d.nodes[code].rightLeaf
		} else {
			code = d.nodes[code].leftLeaf
		}
	}
	return code, nil
}

func (d *dynHuff) update(code uint32) error {
	if code >= d.count {
		return fmt.Errorf("compact: invalid huffman code %d", code)
	}
	if d.count == 1 {
		d.nodes[0].frequency = 1
		return nil
	}
	for code != rootIndex {
		d.nodes[code].frequency++
		index := d.nodes[code].index
		destIndex := index
		freq := d.nodes[code].frequency

		for destIndex != rootIndex && freq > d.nodes[d.codeMap[destIndex+1]].frequency {
			destIndex++
		}
		if index != destIndex {
			destCode := d.codeMap[destIndex]
			d.nodes[code].index, d.nodes[destCode].index = d.nodes[destCode].index, d.nodes[code].index
			d.codeMap[index], d.codeMap[destIndex] = d.codeMap[destIndex], d.codeMap[index]

			p1 := d.nodes[code].parent
			p2 := d.nodes[destCode].parent
			var ref1, ref2 *uint32
			if d.nodes[p1].leftLeaf == code {
				ref1 = &d.nodes[p1].leftLeaf
			} else {
				ref1 = &d.nodes[p1].rightLeaf
			}
			if d.nodes[p2].leftLeaf == destCode {
				ref2 = &d.nodes[p2].leftLeaf
			} else {
				ref2 = &d.nodes[p2].rightLeaf
			}
			*ref1, *ref2 = *ref2, *ref1
			d.nodes[code].parent, d.nodes[destCode].parent = p2, p1
		}
		code = d.nodes[code].parent
	}
	d.nodes[code].frequency++
	return nil
}

func (d *dynHuff) addCode() error {
	if d.count >= maxSymCount {
		return fmt.Errorf("compact: huffman symbol overflow")
	}
	newIndex := (maxSymCount - d.count - 1) * 2
	insertIndex := newIndex + 2
	insertNode := maxSymCount*2 - d.count - 1

	d.nodes[d.count] = huffNode{
		frequency: 0,
		index:     newIndex,
		parent:    insertNode,
	}
	d.codeMap[newIndex] = d.count

	d.codeMap[insertIndex-1] = d.codeMap[insertIndex]
	d.nodes[d.codeMap[insertIndex-1]].index--

	repNode := d.codeMap[(maxSymCount-d.count)*2]
	parentNode := d.nodes[repNode].parent
	if d.nodes[parentNode].leftLeaf == repNode {
		d.nodes[parentNode].leftLeaf = insertNode
	} else {
		d.nodes[parentNode].rightLeaf = insertNode
	}
	d.nodes[repNode].parent = insertNode

	d.nodes[insertNode] = huffNode{
		frequency: d.nodes[repNode].frequency,
		index:     insertIndex,
		parent:    parentNode,
		leftLeaf:  d.count,
		rightLeaf: repNode,
	}
	d.codeMap[insertIndex] = insertNode

	if d.nodes[d.nodes[parentNode].leftLeaf].index > d.nodes[d.nodes[parentNode].rightLeaf].index {
		d.nodes[parentNode].leftLeaf, d.nodes[parentNode].rightLeaf = d.nodes[parentNode].rightLeaf, d.nodes[parentNode].leftLeaf
	}
	d.count++
	return nil
}

type streamMSBReader struct {
	br       *bufio.Reader
	bitBuf   uint32
	bitCount uint
}

func (m *streamMSBReader) readBits(n uint) (uint32, error) {
	for m.bitCount < n {
		b, err := m.br.ReadByte()
		if err != nil {
			return 0, fmt.Errorf("compact: unexpected EOF")
		}
		m.bitBuf = (m.bitBuf << 8) | uint32(b)
		m.bitCount += 8
	}
	m.bitCount -= n
	return (m.bitBuf >> m.bitCount) & ((1 << n) - 1), nil
}

func decodeFromReader(r io.Reader, dst io.Writer, maxOut int64) (int64, error) {
	if maxOut <= 0 {
		maxOut = archiveutil.DefaultMaxMemberBytes
	}
	br := bufio.NewReaderSize(r, 4096)
	b0, err := br.ReadByte()
	if err != nil {
		return 0, fmt.Errorf("compact: stream too short")
	}
	b1, err := br.ReadByte()
	if err != nil {
		return 0, fmt.Errorf("compact: stream too short")
	}
	if b0 != 0xff || b1 != 0x1f {
		return 0, fmt.Errorf("compact: invalid magic")
	}

	mr := &streamMSBReader{br: br}
	readBit := func() (uint32, error) {
		b, err := mr.readBits(1)
		return b ^ 1, err
	}

	dec := newDynHuff(3)
	var mapper [maxSymCount]uint16
	mapper[0] = symEOF
	mapper[1] = symNewChar
	firstByte, err := mr.readBits(8)
	if err != nil {
		return 0, err
	}
	mapper[2] = uint16(firstByte)
	codeCount := uint32(3)

	var written int64
	var one [1]byte
	emit := func(b byte) error {
		if written+1 > maxOut {
			return fmt.Errorf("compact: output exceeds safety limit")
		}
		if dst != nil {
			one[0] = b
			if _, err := dst.Write(one[:]); err != nil {
				return err
			}
		}
		written++
		return nil
	}
	if err := emit(byte(firstByte)); err != nil {
		return written, err
	}

	for {
		code, err := dec.decode(readBit)
		if err != nil {
			return written, err
		}
		if err := dec.update(code); err != nil {
			return written, err
		}
		sym := mapper[code]
		if sym == symNewChar {
			if codeCount >= maxSymCount {
				return written, fmt.Errorf("compact: too many distinct symbols")
			}
			if err := dec.addCode(); err != nil {
				return written, err
			}
			if err := dec.update(codeCount); err != nil {
				return written, err
			}
			b, err := mr.readBits(8)
			if err != nil {
				return written, err
			}
			mapper[codeCount] = uint16(b)
			codeCount++
			sym = uint16(b)
		} else if sym == symEOF {
			break
		}
		if err := emit(byte(sym)); err != nil {
			return written, err
		}
	}

	// Ensure no unconsumed trailing bytes remain.
	if _, err := br.ReadByte(); err == nil {
		return written, fmt.Errorf("compact: trailing data after EOF symbol")
	} else if err != io.EOF {
		return written, err
	}
	return written, nil
}

func outputName(origName string) string {
	base := filepath.Base(origName)
	if base == "" || base == "." || base == "/" || base == `\` {
		return "output.bin"
	}
	if strings.HasSuffix(base, ".C") && len(base) > 2 {
		return base[:len(base)-2]
	}
	if strings.HasSuffix(strings.ToLower(base), ".c") && len(base) > 2 {
		return base[:len(base)-2]
	}
	return base + ".out"
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if size < 4 || size > probeMaxLen {
		return format.ProbeResult{}
	}
	var head [2]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return format.ProbeResult{}
	}
	if head[0] != 0xff || head[1] != 0x1f {
		return format.ProbeResult{}
	}
	n, err := decodeFromReader(io.NewSectionReader(r, 0, size), nil, probeMaxLen)
	if err != nil || n == 0 {
		return format.ProbeResult{}
	}
	return format.ProbeResult{Confidence: format.ConfidenceExact}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	n, err := decodeFromReader(io.NewSectionReader(r, 0, size), nil, 0)
	if err != nil {
		return nil, err
	}
	return []format.Entry{{
		Name:           outputName(opts.OriginalName),
		Size:           n,
		CompressedSize: size - 2,
		Method:         "Adaptive-Huffman",
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	var out bytes.Buffer
	n, err := decodeFromReader(io.NewSectionReader(r, 0, size), &out, 0)
	if err != nil {
		return err
	}
	return sink.WriteEntry(format.Entry{
		Name:           outputName(opts.OriginalName),
		Size:           n,
		CompressedSize: size - 2,
		Method:         "Adaptive-Huffman",
	}, bytes.NewReader(out.Bytes()))
}
