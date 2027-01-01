// Package semone implements native extraction for Vladimir V. Semenyuk's
// SEMONE (.one) single-file DOS archiver (v0.6), supporting all 8 methods:
//   - 1: Store (-ms)
//   - 2: Static Huffman (-mf)
//   - 3: LZBAH (-mb: 64,050-byte sliding window + multi-tree block Huffman + recent pos/dist + RLE)
//   - 4..7: LZBAH + Multimedia delta/channel unfilter MM1..MM4 (-mm / -mm1..-mm4)
//   - 8: Order-0 16-bit Adaptive Arithmetic coding (-mn)
package semone

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math/bits"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	magic      = "SEM"
	headerSize = 43 // "SEM"(3) + ver(2) + chk(1) + icrc(4) + ecrc(4) + method(2) + flags(2) + csize(4) + osize(4) + dosdt(4) + attr(1) + name(12)

	methodStore = 1
	methodHuff  = 2
	methodLZBAH = 3
	methodMM1   = 4
	methodMM2   = 5
	methodMM3   = 6
	methodMM4   = 7
	methodArith = 8

	windowSize   = 0xFA32 // 64050 bytes
	mainSyms     = 297    // 0x129: 0..255 lit, 256..285 dist slots, 286..289 posHist, 290..293 distHist, 294 repeat, 295 RLE, 296 ctrl
	lenSyms      = 18     // 0x12
	rleSyms      = 256    // 0x100
	arithSyms    = 297    // 0x129 (0..255 lit, 256 EOF)
	arithEOF     = 256
	arithMaxTot  = 8192 // DSEG [0x0c]
	leafSentinel = 0x4E20
)

func init() {
	format.Register(&Format{})
}

// Format implements format.Format for SEMONE (.one) archives.
type Format struct{}

func New() *Format { return &Format{} }

func (f *Format) ID() string           { return "semone" }
func (f *Format) Name() string         { return "SEMONE Archive" }
func (f *Format) Extensions() []string { return []string{"one"} }
func (f *Format) Headerless() bool     { return false }

type header struct {
	version     uint16
	checksum    byte
	internalCRC uint32
	externalCRC uint32
	method      uint16
	flags       uint16
	compSize    int64
	origSize    int64
	modTime     time.Time
	dosAttr     byte
	name        string
}

func semCRC32(data []byte) uint32 {
	// SEMONE initializes CRC-32 to 0xFFFFFFFF and does not apply final XOR.
	return ^crc32.ChecksumIEEE(data)
}

func calcHeaderChecksum(icrc, ecrc uint32, method, flags uint16, csize, osize, dosdt uint32, attr byte, rawName []byte) byte {
	x := icrc ^ ecrc ^ uint32(method) ^ uint32(flags) ^ csize ^ osize ^ dosdt ^ uint32(attr)
	for _, b := range rawName {
		x ^= uint32(b)
	}
	return byte(x) ^ byte(x>>8) ^ byte(x>>16) ^ byte(x>>24)
}

func dosDateTime(dosDate, dosTime uint16) time.Time {
	if dosDate == 0 && dosTime == 0 {
		return time.Time{}
	}
	year := int((dosDate>>9)&0x7F) + 1980
	month := time.Month((dosDate >> 5) & 0x0F)
	day := int(dosDate & 0x1F)
	hour := int((dosTime >> 11) & 0x1F)
	minute := int((dosTime >> 5) & 0x3F)
	sec := int(dosTime&0x1F) * 2
	if month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || sec > 59 {
		return time.Time{}
	}
	return time.Date(year, month, day, hour, minute, sec, 0, time.UTC)
}

func methodName(m uint16) string {
	switch m {
	case methodStore:
		return "store"
	case methodHuff:
		return "fast-huff"
	case methodLZBAH:
		return "lzbah"
	case methodMM1:
		return "lzbah-mm1"
	case methodMM2:
		return "lzbah-mm2"
	case methodMM3:
		return "lzbah-mm3"
	case methodMM4:
		return "lzbah-mm4"
	case methodArith:
		return "arith"
	default:
		return fmt.Sprintf("method-%d", m)
	}
}

func parseHeader(r io.ReaderAt, size int64) (header, error) {
	if size < headerSize {
		return header{}, errors.New("semone: file too short")
	}
	var buf [headerSize]byte
	if _, err := r.ReadAt(buf[:], 0); err != nil {
		return header{}, err
	}
	if string(buf[0:3]) != magic {
		return header{}, errors.New("semone: invalid signature")
	}
	ver := binary.LittleEndian.Uint16(buf[3:5])
	if ver < 10000 || ver >= 20000 {
		return header{}, fmt.Errorf("semone: unsupported version %d", ver)
	}
	chk := buf[5]
	icrc := binary.LittleEndian.Uint32(buf[6:10])
	ecrc := binary.LittleEndian.Uint32(buf[10:14])
	meth := binary.LittleEndian.Uint16(buf[14:16])
	flg := binary.LittleEndian.Uint16(buf[16:18])
	csz := binary.LittleEndian.Uint32(buf[18:22])
	osz := binary.LittleEndian.Uint32(buf[22:26])
	dosdt := binary.LittleEndian.Uint32(buf[26:30])
	attr := buf[30]
	rawName := buf[31:43]

	if calcHeaderChecksum(icrc, ecrc, meth, flg, csz, osz, dosdt, attr, rawName) != chk {
		return header{}, errors.New("semone: header checksum mismatch")
	}
	if int64(headerSize)+int64(csz) != size {
		return header{}, fmt.Errorf("semone: archive size mismatch (%d != %d)", int64(headerSize)+int64(csz), size)
	}
	if meth < methodStore || meth > methodArith {
		return header{}, fmt.Errorf("semone: unsupported method %d", meth)
	}
	trimmed := strings.TrimRight(string(rawName), " \x00")
	if trimmed == "" {
		return header{}, errors.New("semone: empty filename")
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < 0x20 || trimmed[i] > 0x7E {
			return header{}, errors.New("semone: non-printable filename")
		}
	}
	cleanName, err := archiveutil.CleanName([]byte(trimmed))
	if err != nil {
		return header{}, fmt.Errorf("semone: invalid filename: %w", err)
	}

	return header{
		version:     ver,
		checksum:    chk,
		internalCRC: icrc,
		externalCRC: ecrc,
		method:      meth,
		flags:       flg,
		compSize:    int64(csz),
		origSize:    int64(osz),
		modTime:     dosDateTime(uint16(dosdt>>16), uint16(dosdt)),
		dosAttr:     attr,
		name:        cleanName,
	}, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	h, err := parseHeader(r, size)
	if err != nil {
		return format.ProbeResult{}
	}
	minor := (h.version - 10000) / 100
	build := (h.version - 10000) % 100
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    fmt.Sprintf("v0.%db%02d", minor, build),
	}
}

func (f *Format) List(r io.ReaderAt, size int64, _ format.ExtractOptions) ([]format.Entry, error) {
	h, err := parseHeader(r, size)
	if err != nil {
		return nil, err
	}
	return []format.Entry{{
		Name:           h.name,
		Size:           h.origSize,
		CompressedSize: h.compSize,
		ModTime:        h.modTime,
		Method:         methodName(h.method),
		CRC:            ^h.internalCRC,
		HasCRC:         true,
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, _ format.ExtractOptions) error {
	h, err := parseHeader(r, size)
	if err != nil {
		return err
	}
	if h.origSize > 0 {
		if _, err := archiveutil.CheckOutputSize(h.origSize, 0); err != nil {
			return fmt.Errorf("semone: %s: %w", h.name, err)
		}
	}

	comp, err := archiveutil.ReadSlice(r, size, headerSize, h.compSize)
	if err != nil {
		return fmt.Errorf("semone: read payload: %w", err)
	}
	if got := semCRC32(comp); got != h.externalCRC {
		return fmt.Errorf("semone: external CRC-32 mismatch (got 0x%08x, want 0x%08x)", got, h.externalCRC)
	}

	var out []byte
	switch h.method {
	case methodStore:
		if h.compSize != h.origSize {
			return fmt.Errorf("semone: stored size mismatch (%d != %d)", h.compSize, h.origSize)
		}
		out = comp
	case methodHuff:
		out, err = decodeMethodHuff(comp, h.origSize)
		if err != nil {
			return fmt.Errorf("semone: decode fast-huff: %w", err)
		}
	case methodLZBAH, methodMM1, methodMM2, methodMM3, methodMM4:
		out, err = decodeMethodLZBAH(comp, h.origSize, h.method)
		if err != nil {
			return fmt.Errorf("semone: decode %s: %w", methodName(h.method), err)
		}
	case methodArith:
		out, err = decodeMethodArith(comp, h.origSize)
		if err != nil {
			return fmt.Errorf("semone: decode arith: %w", err)
		}
	default:
		return fmt.Errorf("semone: unsupported method %d", h.method)
	}

	if int64(len(out)) != h.origSize {
		return fmt.Errorf("semone: decoded size mismatch (%d != %d)", len(out), h.origSize)
	}
	if got := semCRC32(out); got != h.internalCRC {
		return fmt.Errorf("semone: internal CRC-32 mismatch (got 0x%08x, want 0x%08x)", got, h.internalCRC)
	}

	entry := format.Entry{
		Name:           h.name,
		Size:           h.origSize,
		CompressedSize: h.compSize,
		ModTime:        h.modTime,
		Method:         methodName(h.method),
		CRC:            ^h.internalCRC,
		HasCRC:         true,
	}
	return sink.WriteEntry(entry, bytes.NewReader(out))
}

// semBitReader reads bits MSB-first from a byte stream (SEMONE 0x0020 & 0x0091).
type semBitReader struct {
	src    []byte
	pos    int
	cur    byte
	bitPos int // 0..7 (0 = MSB bit 7); 8 means cur needs loading
}

func newBitReader(src []byte) *semBitReader {
	br := &semBitReader{src: src, bitPos: 8}
	return br
}

func (b *semBitReader) readBit() (int, error) {
	if b.bitPos >= 8 {
		if b.pos >= len(b.src) {
			return 0, io.ErrUnexpectedEOF
		}
		b.cur = b.src[b.pos]
		b.pos++
		b.bitPos = 0
	}
	bit := int((b.cur >> uint(7-b.bitPos)) & 1)
	b.bitPos++
	return bit, nil
}

func (b *semBitReader) readBits(n int) (int, error) {
	if n == 0 {
		return 0, nil
	}
	var val int
	for i := 0; i < n; i++ {
		bit, err := b.readBit()
		if err != nil {
			return 0, err
		}
		val = (val << 1) | bit
	}
	return val, nil
}

// huffNode mirrors SEMONE's 10-byte Huffman node struct.
type huffNode struct {
	child  [2]int // leafSentinel (0x4E20) marks a leaf
	sym    int
	weight int32
}

type semHuffTree struct {
	n        int
	nodes    []huffNode
	root     int
	nextNode int
	prevLens []int
	minLen   int
	lut      []int // optional 2^minLen fast prefix lookup table
}

func newSemHuffTree(n int) *semHuffTree {
	t := &semHuffTree{
		n:        n,
		nodes:    make([]huffNode, 2*n),
		prevLens: make([]int, n),
	}
	initLen := bits.Len(uint(n - 1))
	for i := range t.prevLens {
		t.prevLens[i] = initLen
	}
	t.resetNodes()
	return t
}

func (t *semHuffTree) resetNodes() {
	for i := 0; i < 2*t.n; i++ {
		sym := 0x7D0
		if i < t.n {
			sym = i
		}
		t.nodes[i] = huffNode{
			child:  [2]int{leafSentinel, leafSentinel},
			sym:    sym,
			weight: 0,
		}
	}
	t.nextNode = t.n
}

// quickSort mirrors SEMONE's exact Hoare quicksort at 0x0328 so equal-length
// symbol tie-breaking matches SEMONE.EXE bit-for-bit.
func quickSort(order []int, nodes []huffNode, lo, hi int, desc bool) {
	i, j := lo, hi
	pivot := nodes[order[(lo+hi)/2]].weight
	for i <= j {
		if desc {
			for nodes[order[i]].weight > pivot {
				i++
			}
			for nodes[order[j]].weight < pivot {
				j--
			}
		} else {
			for nodes[order[i]].weight < pivot {
				i++
			}
			for nodes[order[j]].weight > pivot {
				j--
			}
		}
		if i <= j {
			order[i], order[j] = order[j], order[i]
			i++
			j--
		}
	}
	if lo < j {
		quickSort(order, nodes, lo, j, desc)
	}
	if i < hi {
		quickSort(order, nodes, i, hi, desc)
	}
}

func assignDepths(nodes []huffNode, idx int, depth int32) {
	nodes[idx].weight = depth
	for c := 0; c < 2; c++ {
		if nodes[idx].child[c] != leafSentinel {
			assignDepths(nodes, nodes[idx].child[c], depth+1)
		}
	}
}

// buildFromUniformWeights mirrors 0x0538 (called on all-1 weights) followed by
// 0x1fbe (buildFromLengths).
func (t *semHuffTree) buildFromUniformWeights() error {
	t.resetNodes()
	order := make([]int, t.n)
	for i := 0; i < t.n; i++ {
		t.nodes[i].weight = 1
		order[i] = i
	}
	quickSort(order, t.nodes, 0, t.n-1, true)
	top := t.n - 1
	for top > 0 {
		for k := top; k >= 1; k-- {
			if t.nodes[order[k]].weight > t.nodes[order[k-1]].weight {
				order[k], order[k-1] = order[k-1], order[k]
			} else {
				break
			}
		}
		nn := t.nextNode
		t.nextNode++
		t.nodes[nn].child[0] = order[top-1]
		t.nodes[nn].child[1] = order[top]
		t.nodes[nn].weight = t.nodes[order[top-1]].weight + t.nodes[order[top]].weight
		top--
		order[top] = nn
	}
	t.root = t.nextNode - 1
	for i := 0; i <= t.root; i++ {
		t.nodes[i].weight = 0
	}
	assignDepths(t.nodes, t.root, 0)
	lens := make([]int, t.n)
	for i := 0; i < t.n; i++ {
		lens[i] = int(t.nodes[i].weight)
	}
	return t.buildFromLengths(lens)
}

// buildFromLengths mirrors 0x1fbe + optional 0x2244 fast-prefix table.
func (t *semHuffTree) buildFromLengths(lens []int) error {
	t.minLen = 100
	active := 0
	for i := 0; i < t.n; i++ {
		if lens[i] > 0 {
			active++
			if lens[i] < t.minLen {
				t.minLen = lens[i]
			}
		}
	}
	if active == 0 {
		return errors.New("empty Huffman tree")
	}
	if active == 1 {
		// Degenerate single-symbol tree: root is that single leaf.
		t.resetNodes()
		for i := 0; i < t.n; i++ {
			if lens[i] > 0 {
				t.root = i
				break
			}
		}
		t.minLen = 0
		t.lut = nil
		return nil
	}

	t.resetNodes()
	order := make([]int, t.n)
	for i := 0; i < t.n; i++ {
		t.nodes[i].weight = int32(lens[i])
		order[i] = i
	}
	quickSort(order, t.nodes, 0, t.n-1, false)

	first := 0
	for first < t.n && t.nodes[order[first]].weight == 0 {
		first++
	}
	top := t.n - 1
	for top > first {
		for k := top; k >= first+1; k-- {
			if t.nodes[order[k]].weight < t.nodes[order[k-1]].weight {
				order[k], order[k-1] = order[k-1], order[k]
			} else {
				break
			}
		}
		if t.nextNode >= len(t.nodes) {
			return errors.New("Huffman tree node overflow")
		}
		nn := t.nextNode
		t.nextNode++
		t.nodes[nn].child[0] = order[top-1]
		t.nodes[nn].child[1] = order[top]
		t.nodes[nn].weight = t.nodes[order[top-1]].weight - 1
		top--
		order[top] = nn
	}
	t.root = t.nextNode - 1
	t.lut = nil
	return nil
}

func (t *semHuffTree) buildLUT() {
	if t.minLen <= 0 || t.minLen > 8 {
		t.minLen = 0
		t.lut = nil
		return
	}
	for t.minLen > 0 {
		size := 1 << uint(t.minLen)
		lut := make([]int, size)
		ok := true
		for p := 0; p < size; p++ {
			node := t.root
			for bit := t.minLen - 1; bit >= 0; bit-- {
				if node == leafSentinel || node < 0 || node >= len(t.nodes) {
					ok = false
					break
				}
				node = t.nodes[node].child[(p>>uint(bit))&1]
			}
			if !ok || node == leafSentinel {
				ok = false
				break
			}
			lut[p] = node
		}
		if ok {
			t.lut = lut
			return
		}
		t.minLen--
	}
	t.lut = nil
}

func (t *semHuffTree) decode(br *semBitReader) (int, error) {
	node := t.root
	if t.lut != nil && t.minLen > 0 {
		p, err := br.readBits(t.minLen)
		if err != nil {
			return 0, err
		}
		node = t.lut[p]
	}
	for depth := 0; depth < 64; depth++ {
		if node < 0 || node >= len(t.nodes) {
			return 0, errors.New("corrupt Huffman tree traversal")
		}
		if t.nodes[node].child[0] == leafSentinel {
			return t.nodes[node].sym, nil
		}
		bit, err := br.readBit()
		if err != nil {
			return 0, err
		}
		node = t.nodes[node].child[bit]
	}
	return 0, errors.New("Huffman code depth exceeded")
}

// applyPreset mirrors SEMONE 0x07bf (26 preset code-length tables, IDs 0..25).
func applyPreset(preset int, prev []int, n int) ([]int, error) {
	lens := make([]int, mainSyms)
	setRange := func(lo, hi, val int) {
		for i := lo; i <= hi && i < len(lens); i++ {
			lens[i] = val
		}
	}
	copyPrev := func(hi int) {
		for i := 0; i <= hi && i < len(prev) && i < len(lens); i++ {
			lens[i] = prev[i]
		}
	}
	setPrefix := func(vals ...int) {
		copy(lens, vals)
	}

	switch preset {
	case 0:
		copyPrev(0x128)
	case 1:
		copyPrev(0xFF)
	case 2:
		copyPrev(0x11)
	case 3:
		setPrefix(1, 1)
	case 4:
		setPrefix(1, 2, 2)
	case 5:
		setPrefix(1, 2, 3, 4, 4)
	case 6:
		setPrefix(1, 2, 4, 5, 3, 5)
	case 7:
		setPrefix(1, 2, 4)
		setRange(3, 14, 6)
	case 8:
		setPrefix(2, 3, 2)
		setRange(3, 14, 5)
	case 9:
		setPrefix(1, 2, 4, 4)
		setRange(4, 17, 7)
	case 10:
		setPrefix(1, 3, 3, 4, 4)
		setRange(5, 17, 7)
	case 11:
		setPrefix(2, 2, 2, 4, 4)
		setRange(5, 17, 7)
	case 12:
		setPrefix(2, 2, 3, 3, 4, 5, 5, 6, 6, 6, 6, 6, 5, 7, 8, 8)
	case 13:
		setPrefix(3, 2, 2, 3, 4, 4, 4, 6, 5, 7, 8, 9, 9)
	case 14:
		setPrefix(4, 2, 2, 3, 3, 4, 4, 5, 6, 7, 8, 9, 9)
	case 15:
		setPrefix(4, 4, 3, 3, 3, 3, 4, 4, 3, 4, 5, 6, 7, 7)
	case 16:
		setPrefix(3, 3, 3, 3, 3, 4, 4, 4, 4, 4, 5, 6, 7, 8, 9, 9)
	case 17:
		setPrefix(4, 3, 2, 3, 3, 3, 4, 5, 4, 6, 7, 8, 9, 10, 10)
	case 18:
		setPrefix(4, 3, 3, 2, 3, 3, 4, 5, 4, 6, 7, 8, 9, 9)
	case 19:
		setPrefix(2, 2)
		setRange(2, 255, 10)
	case 20:
		setPrefix(1, 1)
	case 21:
		setRange(0, 255, 8)
	case 22:
		setRange(0, 255, 8)
		lens[1] = 9
		setRange(256, 296, 16)
		lens[0x230/2] = 12
		lens[0x22e/2] = 12
		lens[0x250/2] = 13
		lens[0x23a/2] = 13
		lens[0x238/2] = 13
		lens[0x22c/2] = 13
		lens[0x226/2] = 13
		lens[0x23c/2] = 14
		lens[0x236/2] = 14
		lens[0x232/2] = 14
		lens[0x22a/2] = 14
		lens[0x228/2] = 14
		lens[0x224/2] = 14
	case 23:
		setRange(0, 255, 8)
		lens[1] = 9
		setRange(256, 296, 16)
		lens[0x250/2] = 11
		lens[0x21e/2] = 13
		lens[0x222/2] = 13
		lens[0x224/2] = 13
		lens[0x226/2] = 13
		lens[0x228/2] = 13
		lens[0x22a/2] = 13
		lens[0x22c/2] = 13
		lens[0x22e/2] = 13
	case 24:
		setRange(0, 255, 8)
		lens[1] = 9
		setRange(256, 296, 14)
		setRange(0x11e, 0x126, 0)
	case 25:
		setRange(0, 255, 9)
		setRange(256, 296, 7)
	default:
		return nil, fmt.Errorf("unknown Huffman preset %d", preset)
	}
	return lens[:n], nil
}

// readTree mirrors SEMONE 0x1d63 + 0x1fbe (+ optional LUT).
func (t *semHuffTree) readTree(br *semBitReader, savePrev bool, useLUT bool) error {
	var lens []int
	b0, err := br.readBit()
	if err != nil {
		return err
	}
	if b0 == 1 {
		preset, err := br.readBits(8)
		if err != nil {
			return err
		}
		lens, err = applyPreset(preset, t.prevLens, t.n)
		if err != nil {
			return err
		}
	} else {
		b1, err := br.readBit()
		if err != nil {
			return err
		}
		if b1 == 0 {
			// Sparse length-by-length encoding (0x1da0..0x1efb).
			lens = make([]int, t.n)
			bw := bits.Len(uint(t.n - 1))
			maxL, err := br.readBits(bw)
			if err != nil {
				return err
			}
			for l := 1; l <= maxL; l++ {
				has, err := br.readBit()
				if err != nil {
					return err
				}
				if has != 1 {
					continue
				}
				cntBits := bw
				if l < bw {
					cntBits = l
				}
				cnt, err := br.readBits(cntBits)
				if err != nil {
					return err
				}
				cnt++
				sym := -1
				for j := 0; j < cnt; j++ {
					tag, err := br.readBits(2)
					if err != nil {
						return err
					}
					switch tag {
					case 0:
						ex, err := br.readBits(1)
						if err != nil {
							return err
						}
						sym += 1 + ex
					case 1:
						ex, err := br.readBits(3)
						if err != nil {
							return err
						}
						sym += 3 + ex
					case 2:
						ex, err := br.readBits(5)
						if err != nil {
							return err
						}
						sym += 11 + ex
					case 3:
						ex, err := br.readBits(8)
						if err != nil {
							return err
						}
						sym += 43 + ex
					}
					if sym < 0 || sym >= t.n {
						return fmt.Errorf("Huffman symbol %d out of range [0,%d)", sym, t.n)
					}
					lens[sym] = l
				}
			}
		} else {
			// Differential from prevLens (0x1efd..0x1f71).
			lens = make([]int, t.n)
			w, err := br.readBits(4)
			if err != nil {
				return err
			}
			for i := 0; i < t.n; i++ {
				d, err := br.readBits(2)
				if err != nil {
					return err
				}
				if d != 3 {
					v := t.prevLens[i] + d - 1
					if v < 0 {
						return fmt.Errorf("negative differential code length at symbol %d", i)
					}
					lens[i] = v
				} else {
					v, err := br.readBits(w)
					if err != nil {
						return err
					}
					lens[i] = v
				}
			}
		}
	}

	if savePrev {
		copy(t.prevLens, lens)
	}
	if err := t.buildFromLengths(lens); err != nil {
		return err
	}
	if useLUT {
		t.buildLUT()
	}
	return nil
}

// decodeMethodHuff implements SEMONE method 2 (-mf, 0x3b99).
func decodeMethodHuff(comp []byte, origSize int64) ([]byte, error) {
	if origSize == 0 {
		return nil, nil
	}
	out, err := archiveutil.AllocOutput(origSize)
	if err != nil {
		return nil, err
	}
	out = out[:0]

	br := newBitReader(comp)
	tree := newSemHuffTree(mainSyms)
	if err := tree.readTree(br, true, true); err != nil {
		return nil, err
	}
	for {
		sym, err := tree.decode(br)
		if err != nil {
			return nil, err
		}
		if sym == 256 {
			break
		}
		if sym > 255 {
			return nil, fmt.Errorf("unexpected symbol %d in fast-huff stream", sym)
		}
		if int64(len(out)) >= origSize {
			return nil, errors.New("output exceeds original size")
		}
		out = append(out, byte(sym))
	}
	return out, nil
}

// mmFilter implements SEMONE's MM1..MM4 multimedia unfilter (0x4c53 & 0x6c07).
type mmFilter struct {
	prev    byte
	chPrev  [4]byte
	chIdx   byte
	mmOrder byte // 0=MM1, 1=MM2, 2=MM3, 3=MM4
}

func (m *mmFilter) reset() {
	m.prev = 0
	m.chPrev = [4]byte{}
	m.chIdx = 0
}

func (m *mmFilter) decode(b byte) byte {
	b += m.prev
	m.prev = b
	if m.mmOrder > 0 {
		b += m.chPrev[m.chIdx]
		m.chPrev[m.chIdx] = b
		if m.chIdx >= m.mmOrder {
			m.chIdx = 0
		} else {
			m.chIdx++
		}
	}
	return b
}

func buildLZBAHTables() (lenBase [19]int, lenExtra [19]int, distBase [31]int, distExtra [31]int) {
	for i := 0; i <= 6; i++ {
		lenBase[i] = i
		lenExtra[i] = 0
	}
	for i := 7; i <= 18; i++ {
		lenBase[i] = (1 << uint(i-7)) + 6
		lenExtra[i] = i - 7
	}
	distBase[0] = 0
	distExtra[0] = 0
	acc := 1
	for i := 0; i <= 29; i++ {
		acc += 1 << uint(i>>1)
		distBase[i+1] = acc - 1
		distExtra[i+1] = (i + 1) >> 1
	}
	return
}

func subMod(a, b int) int {
	d := a - b
	if d < 0 {
		d += windowSize
	}
	return d
}

// decodeMethodLZBAH implements SEMONE methods 3..7 (-mb / -mm1..-mm4, 0x6cfd).
func decodeMethodLZBAH(comp []byte, origSize int64, initMethod uint16) ([]byte, error) {
	if origSize == 0 {
		return nil, nil
	}
	out, err := archiveutil.AllocOutput(origSize)
	if err != nil {
		return nil, err
	}
	out = out[:0]

	var win [windowSize]byte
	for i := range win {
		win[i] = 0xFF
	}

	lenBase, lenExtra, distBase, distExtra := buildLZBAHTables()

	mainTree := newSemHuffTree(mainSyms)
	if err := mainTree.buildFromUniformWeights(); err != nil {
		return nil, err
	}
	mainTree.buildLUT()

	lenTree := newSemHuffTree(lenSyms)
	if err := lenTree.buildFromUniformWeights(); err != nil {
		return nil, err
	}

	rleTree := newSemHuffTree(rleSyms)
	if err := rleTree.buildFromUniformWeights(); err != nil {
		return nil, err
	}

	br := newBitReader(comp)
	wpos := 0
	distSplit := 15
	method := initMethod
	isPlain := method == methodLZBAH
	var mm mmFilter
	mm.reset()
	if !isPlain {
		mm.mmOrder = byte(method - methodMM1)
	}

	var posHist [4]int
	var distHist [4]int
	var posPtr, distPtr int
	lastPos, lastLen := 0, 0

	emitByte := func(b byte) error {
		if int64(len(out)) >= origSize {
			return errors.New("output exceeds original size")
		}
		if isPlain {
			out = append(out, b)
		} else {
			out = append(out, mm.decode(b))
		}
		return nil
	}

	copyMatch := func(srcPos, matchLen int) error {
		if int64(len(out))+int64(matchLen) > origSize {
			return errors.New("match exceeds original size")
		}
		si, di := srcPos, wpos
		for k := 0; k < matchLen; k++ {
			b := win[si]
			win[di] = b
			if err := emitByte(b); err != nil {
				return err
			}
			si++
			if si >= windowSize {
				si -= windowSize
			}
			di++
			if di >= windowSize {
				di -= windowSize
			}
		}
		wpos = di
		return nil
	}

	pushHistory := func(dist, matchLen int) {
		distHist[distPtr] = dist
		if distPtr > 0 {
			distPtr--
		} else {
			distPtr = 3
		}
		lastPos = wpos
		lastLen = matchLen
		posHist[posPtr] = wpos
		if posPtr > 0 {
			posPtr--
		} else {
			posPtr = 3
		}
	}

	for {
		sym, err := mainTree.decode(br)
		if err != nil {
			return nil, err
		}

		if sym < 256 {
			b := byte(sym)
			win[wpos] = b
			wpos++
			if wpos >= windowSize {
				wpos -= windowSize
			}
			if err := emitByte(b); err != nil {
				return nil, err
			}
			continue
		}

		switch {
		case sym <= 0x11D:
			// Normal distance-slot match (256..285).
			slot := sym - 0x100
			exD, err := br.readBits(distExtra[slot])
			if err != nil {
				return nil, err
			}
			dist := distBase[slot] + exD + 3
			if dist > windowSize {
				return nil, fmt.Errorf("distance %d exceeds window", dist)
			}
			srcPos := subMod(wpos, dist)

			lSlot, err := lenTree.decode(br)
			if err != nil {
				return nil, err
			}
			if lSlot < 0 || lSlot >= len(lenBase) {
				return nil, fmt.Errorf("invalid length slot %d", lSlot)
			}
			matchLen := lenBase[lSlot] + 3
			if slot > distSplit {
				matchLen = lenBase[lSlot] + 4
			}
			if lenExtra[lSlot] > 0 {
				exL, err := br.readBits(lenExtra[lSlot])
				if err != nil {
					return nil, err
				}
				matchLen += exL
			}

			pushHistory(dist, matchLen)
			if err := copyMatch(srcPos, matchLen); err != nil {
				return nil, err
			}

		case sym == 0x126:
			// Repeat last match (294).
			srcPos := lastPos
			matchLen := lastLen
			dist := subMod(wpos, lastPos)
			pushHistory(dist, matchLen)
			if err := copyMatch(srcPos, matchLen); err != nil {
				return nil, err
			}

		case sym >= 0x11E && sym <= 0x121:
			// Recent position slot (286..289).
			idx := (posPtr + 1 + (sym - 0x11E)) & 3
			srcPos := posHist[idx]
			lSlot, err := lenTree.decode(br)
			if err != nil {
				return nil, err
			}
			matchLen := lenBase[lSlot] + 3
			if lenExtra[lSlot] > 0 {
				exL, err := br.readBits(lenExtra[lSlot])
				if err != nil {
					return nil, err
				}
				matchLen += exL
			}
			dist := subMod(wpos, srcPos)
			pushHistory(dist, matchLen)
			if err := copyMatch(srcPos, matchLen); err != nil {
				return nil, err
			}

		case sym >= 0x122 && sym <= 0x125:
			// Recent distance slot (290..293).
			idx := (distPtr + 1 + (sym - 0x122)) & 3
			dist := distHist[idx]
			if dist > windowSize {
				return nil, fmt.Errorf("history distance %d exceeds window", dist)
			}
			lSlot, err := lenTree.decode(br)
			if err != nil {
				return nil, err
			}
			matchLen := lenBase[lSlot] + 3
			if lenExtra[lSlot] > 0 {
				exL, err := br.readBits(lenExtra[lSlot])
				if err != nil {
					return nil, err
				}
				matchLen += exL
			}
			srcPos := subMod(wpos, dist)
			pushHistory(dist, matchLen)
			if err := copyMatch(srcPos, matchLen); err != nil {
				return nil, err
			}

		case sym == 0x127:
			// RLE byte run (295).
			var rleByte byte
			if method == methodLZBAH {
				v, err := rleTree.decode(br)
				if err != nil {
					return nil, err
				}
				rleByte = byte(v)
			}
			lSlot, err := lenTree.decode(br)
			if err != nil {
				return nil, err
			}
			matchLen := lenBase[lSlot]
			if lenExtra[lSlot] > 0 {
				exL, err := br.readBits(lenExtra[lSlot])
				if err != nil {
					return nil, err
				}
				matchLen += exL
			}
			if method == methodLZBAH {
				matchLen += 3
			} else {
				matchLen += 6
			}
			if int64(len(out))+int64(matchLen) > origSize {
				return nil, errors.New("RLE run exceeds original size")
			}
			for k := 0; k < matchLen; k++ {
				win[wpos] = rleByte
				wpos++
				if wpos >= windowSize {
					wpos -= windowSize
				}
				if err := emitByte(rleByte); err != nil {
					return nil, err
				}
			}

		case sym == 0x128:
			// Control escape (296).
			cmd, err := br.readBits(2)
			if err != nil {
				return nil, err
			}
			switch cmd {
			case 0:
				return out, nil
			case 1:
				distSplit, err = br.readBits(5)
				if err != nil {
					return nil, err
				}
				if fMain, err := br.readBit(); err != nil {
					return nil, err
				} else if fMain == 1 {
					if err := mainTree.readTree(br, true, true); err != nil {
						return nil, err
					}
				}
				if fLen, err := br.readBit(); err != nil {
					return nil, err
				} else if fLen == 1 {
					if err := lenTree.readTree(br, true, false); err != nil {
						return nil, err
					}
				}
				if fRLE, err := br.readBit(); err != nil {
					return nil, err
				} else if fRLE == 1 {
					if err := rleTree.readTree(br, true, false); err != nil {
						return nil, err
					}
				}
			case 2:
				newMeth, err := br.readBits(16)
				if err != nil {
					return nil, err
				}
				method = uint16(newMeth)
				mm.reset()
				isPlain = method == methodLZBAH
				if !isPlain {
					if method < methodMM1 || method > methodMM4 {
						return nil, fmt.Errorf("invalid mid-stream MM method %d", method)
					}
					mm.mmOrder = byte(method - methodMM1)
				}
			}
		default:
			return nil, fmt.Errorf("invalid LZBAH symbol %d", sym)
		}
	}
}

// decodeMethodArith implements SEMONE method 8 (-mn, 0x3239 + 0x294b..0x2c76):
// 16-bit Witten-Neal-Cleary adaptive arithmetic coding over 297 symbols
// (0..255 literals, 256 EOF) with rescaling when total exceeds 8192.
func decodeMethodArith(comp []byte, origSize int64) ([]byte, error) {
	if origSize == 0 {
		return nil, nil
	}
	out, err := archiveutil.AllocOutput(origSize)
	if err != nil {
		return nil, err
	}
	out = out[:0]

	br := newBitReader(comp)
	readBitZeroPad := func() int {
		bit, err := br.readBit()
		if err != nil {
			return 0
		}
		return bit
	}

	var low uint16 = 0
	var high uint16 = 0xFFFF
	v16, err := br.readBits(16)
	if err != nil {
		return nil, err
	}
	value := uint16(v16)

	// Maintain flat symbol frequencies (identical to SEMONE's 16-bucket table).
	var freq [arithSyms]uint16
	for i := range freq {
		freq[i] = 1
	}
	var total uint32 = arithSyms

	for {
		rng := uint32(high-low) + 1
		count := ((uint32(value-low)+1)*total - 1) / rng

		var cum uint32
		sym := 0
		for sym < arithSyms {
			next := cum + uint32(freq[sym])
			if count < next {
				break
			}
			cum = next
			sym++
		}
		if sym >= arithSyms {
			return nil, errors.New("arithmetic count out of range")
		}
		lowCount := cum
		highCount := cum + uint32(freq[sym])

		// Update model (matches 0x2bef..0x2c70: increment & rescale BEFORE range update).
		oldTotal := total
		freq[sym]++
		total++
		if total > arithMaxTot {
			var newTot uint32
			for i := 0; i < arithSyms; i++ {
				f := freq[i] >> 1
				if f == 0 {
					f = 1
				}
				freq[i] = f
				newTot += uint32(f)
			}
			total = newTot
		}

		// Update arithmetic range (0x2aec) using oldTotal.
		high = low + uint16((rng*highCount)/oldTotal-1)
		low = low + uint16((rng*lowCount)/oldTotal)
		for {
			if (low^high)&0x8000 == 0 {
				value = (value << 1) | uint16(readBitZeroPad())
				low <<= 1
				high = (high << 1) | 1
			} else if (low&0x4000) != 0 && (high&0x4000) == 0 {
				value = ((value << 1) ^ 0x8000) | uint16(readBitZeroPad())
				low = (low << 1) & 0x7FFF
				high = (high << 1) | 0x8001
			} else {
				break
			}
		}

		if sym == arithEOF {
			break
		}
		if sym > 255 {
			return nil, fmt.Errorf("unexpected symbol %d in arithmetic stream", sym)
		}
		if int64(len(out)) >= origSize {
			return nil, errors.New("output exceeds original size")
		}
		out = append(out, byte(sym))
	}
	return out, nil
}
