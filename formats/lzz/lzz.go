package lzz

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"strings"
	"time"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/archtime"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	lzzHeaderSize   = 0x101
	lzzNameOffset   = 0x28
	lzzMethodOffset = 0xAD

	lzzMethodStore   = 2
	lzzMethodChiefLZ = 4

	clzSymbols     = 629
	clzNodes       = clzSymbols*2 - 1 // 1257
	clzRoot        = 1
	clzEndSymbol   = 256
	clzFirstMatch  = 257
	clzLengthSpan  = 62
	clzMinLength   = 3
	clzMaxRootFreq = 2000
)

var (
	lzzMagic = [9]byte{0x08, 'a', 'C', 'h', 'i', 'e', 'f', 'M', '#'}

	clzExtraBits = [6]uint{4, 6, 8, 10, 12, 14}
	clzBaseDist  = [6]int{0, 16, 80, 336, 1360, 5456}
)

func init() {
	format.Register(&Format{})
}

// Format implements native extraction for Dr. Abimbola Olowofoyeku's ChiefLZ
// single-file archives (.lzz, magic 0x08 "aChiefM#"), using ChiefLZ's 629-symbol
// adaptive Huffman + LZ77 codec with IEEE CRC-32 verification.
type Format struct{}

func (f *Format) ID() string           { return "lzz" }
func (f *Format) Name() string         { return "ChiefLZ Single Archive (LZZ)" }
func (f *Format) Extensions() []string { return []string{"lzz"} }
func (f *Format) Headerless() bool     { return false }

type lzzHeader struct {
	name     string
	origSize uint32
	compSize int64
	modTime  time.Time
	crc32    uint32
	method   byte
}

func parseLZZ(r io.ReaderAt, size int64) (lzzHeader, error) {
	var h lzzHeader
	if size < lzzHeaderSize {
		return h, errors.New("lzz: archive too small")
	}
	var raw [lzzHeaderSize]byte
	if _, err := r.ReadAt(raw[:], 0); err != nil {
		return h, err
	}
	if !bytes.Equal(raw[:9], lzzMagic[:]) {
		return h, errors.New("lzz: invalid magic")
	}
	meth := raw[lzzMethodOffset]
	if meth != lzzMethodChiefLZ && meth != lzzMethodStore {
		return h, fmt.Errorf("lzz: unsupported method %d", meth)
	}
	origSize := binary.LittleEndian.Uint32(raw[0x0B:0x0F])
	if origSize > 0x7FFFFFFF {
		return h, errors.New("lzz: invalid uncompressed size")
	}
	compSize := size - lzzHeaderSize
	if origSize > 0 && compSize == 0 {
		return h, errors.New("lzz: missing payload")
	}
	if meth == lzzMethodStore && int64(origSize) != compSize {
		return h, fmt.Errorf("lzz: stored size mismatch (%d != %d)", compSize, origSize)
	}

	dosTime := binary.LittleEndian.Uint16(raw[0x13:0x15])
	dosDate := binary.LittleEndian.Uint16(raw[0x15:0x17])
	wantCRC := binary.LittleEndian.Uint32(raw[0x1B:0x1F])

	nameLen := int(raw[lzzNameOffset])
	if lzzNameOffset+1+nameLen > lzzHeaderSize {
		nameLen = 0
	}
	for i := 0; i < nameLen; i++ {
		if raw[lzzNameOffset+1+i] < 0x20 {
			return h, errors.New("lzz: invalid control byte in filename")
		}
	}
	name := "data"
	if nameLen > 0 {
		s := strings.TrimLeft(strings.ReplaceAll(strings.TrimSpace(string(raw[lzzNameOffset+1:lzzNameOffset+1+nameLen])), "\\", "/"), "/")
		if s != "" {
			name = s
		}
	}

	h = lzzHeader{
		name:     name,
		origSize: origSize,
		compSize: compSize,
		modTime:  archtime.FromDOSParts(dosDate, dosTime),
		crc32:    wantCRC,
		method:   meth,
	}
	return h, nil
}

func (f *Format) Probe(r io.ReaderAt, size int64) format.ProbeResult {
	if _, err := parseLZZ(r, size); err != nil {
		return format.ProbeResult{}
	}
	return format.ProbeResult{
		Confidence: format.ConfidenceExact,
		Variant:    "ChiefLZ Single",
	}
}

func (f *Format) List(r io.ReaderAt, size int64, opts format.ExtractOptions) ([]format.Entry, error) {
	h, err := parseLZZ(r, size)
	if err != nil {
		return nil, err
	}
	meth := "ChiefLZ"
	if h.method == lzzMethodStore {
		meth = "Store"
	}
	return []format.Entry{{
		Name:           h.name,
		Size:           int64(h.origSize),
		CompressedSize: h.compSize,
		ModTime:        h.modTime,
		Method:         meth,
		CRC:            h.crc32,
		HasCRC:         true,
	}}, nil
}

func (f *Format) Extract(r io.ReaderAt, size int64, sink format.EntrySink, opts format.ExtractOptions) error {
	h, err := parseLZZ(r, size)
	if err != nil {
		return err
	}
	payload := make([]byte, h.compSize)
	if h.compSize > 0 {
		if _, err := r.ReadAt(payload, lzzHeaderSize); err != nil {
			return err
		}
	}

	var data []byte
	var shortQuirk bool
	switch h.method {
	case lzzMethodStore:
		data = payload
	case lzzMethodChiefLZ:
		if h.origSize == 0 {
			data = nil
		} else {
			var hitEnd bool
			data, hitEnd, err = decompressChiefLZ(payload, int(h.origSize))
			if err != nil {
				return fmt.Errorf("lzz: decode %s: %w", h.name, err)
			}
			// Official LZA32.EXE (ChiefLZ v1.01) has a historical off-by-one bug
			// in single-file mode on inputs <= 67 bytes: its encoder writes
			// origSize and CRC-32 for all N bytes, yet emits clzEndSymbol (256)
			// after N-1 bytes (so LZA32.EXE /U extracts those N-1 bytes).
			// Accept this exact quirk only when an explicit clzEndSymbol arrived
			// at origSize-1 and the header CRC-32 matches data + one trailing byte.
			if len(data) == int(h.origSize)-1 && hitEnd && h.origSize >= 1 && h.origSize <= 67 {
				shortQuirk = true
			} else if len(data) != int(h.origSize) {
				return fmt.Errorf("lzz: decode %s: chieflz: truncated output (%d != %d)", h.name, len(data), h.origSize)
			}
		}
	default:
		return fmt.Errorf("lzz: unsupported method %d", h.method)
	}

	gotCRC := crc32.ChecksumIEEE(data)
	if shortQuirk {
		matched := false
		var tail [1]byte
		for b := 0; b < 256; b++ {
			tail[0] = byte(b)
			if crc32.Update(gotCRC, crc32.IEEETable, tail[:]) == h.crc32 {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("lzz: %s CRC-32 mismatch: got 0x%08X, want 0x%08X", h.name, gotCRC, h.crc32)
		}
	} else if gotCRC != h.crc32 {
		return fmt.Errorf("lzz: %s CRC-32 mismatch: got 0x%08X, want 0x%08X", h.name, gotCRC, h.crc32)
	}

	meth := "ChiefLZ"
	if h.method == lzzMethodStore {
		meth = "Store"
	}
	return sink.WriteEntry(format.Entry{
		Name:           h.name,
		Size:           int64(len(data)),
		CompressedSize: h.compSize,
		ModTime:        h.modTime,
		Method:         meth,
		CRC:            h.crc32,
		HasCRC:         true,
	}, bytes.NewReader(data))
}

// clzModel holds ChiefLZ's 629-symbol adaptive Huffman binary tree.
type clzModel struct {
	freq   [clzNodes + 1]uint16
	parent [clzNodes + 1]uint16
	child0 [clzNodes + 1]uint16
	child1 [clzNodes + 1]uint16
}

func (m *clzModel) init() {
	for i := 2; i <= clzNodes; i++ {
		m.freq[i] = 1
		m.parent[i] = uint16(i >> 1)
	}
	for i := 1; i < clzSymbols; i++ {
		m.child0[i] = uint16(i * 2)
		m.child1[i] = uint16(i*2 + 1)
	}
}

func clzValid(n int) bool { return n >= clzRoot && n <= clzNodes }

func (m *clzModel) propagate(node, sibling int) bool {
	for step := 0; step <= clzNodes; step++ {
		if !clzValid(node) || !clzValid(sibling) {
			return false
		}
		p := int(m.parent[node])
		if !clzValid(p) {
			return false
		}
		m.freq[p] = m.freq[node] + m.freq[sibling]
		if p == clzRoot {
			if m.freq[clzRoot] == clzMaxRootFreq {
				for i := clzRoot; i <= clzNodes; i++ {
					m.freq[i] >>= 1
				}
			}
			return true
		}
		g := int(m.parent[p])
		if !clzValid(g) {
			return false
		}
		sib := int(m.child0[g])
		if sib == p {
			sib = int(m.child1[g])
		}
		if !clzValid(sib) {
			return false
		}
		node = p
		sibling = sib
	}
	return false
}

func (m *clzModel) update(node int) bool {
	if !clzValid(node) {
		return false
	}
	m.freq[node]++
	p := int(m.parent[node])
	if !clzValid(p) {
		return false
	}
	if p == clzRoot {
		return true
	}
	sib := int(m.child0[p])
	if sib == node {
		sib = int(m.child1[p])
	}
	if !clzValid(sib) || !m.propagate(node, sib) {
		return false
	}

	for step := 0; step <= clzNodes; step++ {
		g := int(m.parent[p])
		if !clzValid(g) {
			return false
		}
		left := int(m.child0[g])
		uncle := left
		if p == left {
			uncle = int(m.child1[g])
		}
		if !clzValid(uncle) {
			return false
		}
		if m.freq[uncle] < m.freq[node] {
			if p == left {
				m.child1[g] = uint16(node)
			} else {
				m.child0[g] = uint16(node)
			}
			nodeSib := int(m.child0[p])
			if node == nodeSib {
				nodeSib = int(m.child1[p])
				m.child0[p] = uint16(uncle)
			} else {
				m.child1[p] = uint16(uncle)
			}
			if !clzValid(nodeSib) {
				return false
			}
			m.parent[uncle] = uint16(p)
			m.parent[node] = uint16(g)
			if !m.propagate(uncle, nodeSib) {
				return false
			}
			node = uncle
		}
		node = int(m.parent[node])
		if !clzValid(node) {
			return false
		}
		p = int(m.parent[node])
		if !clzValid(p) {
			return false
		}
		if p == clzRoot {
			return true
		}
	}
	return false
}

type clzBits struct {
	in   []byte
	pos  int
	word uint16
	left int
}

func (b *clzBits) readBit() (int, bool) {
	if b.left == 0 {
		if b.pos+2 > len(b.in) {
			return 0, false
		}
		b.word = binary.LittleEndian.Uint16(b.in[b.pos : b.pos+2])
		b.pos += 2
		b.left = 16
	}
	bit := int((b.word >> 15) & 1)
	b.word <<= 1
	b.left--
	return bit, true
}

// readBitsLSB assembles an n-bit value LSB-first from bits pulled MSB-first
// out of little-endian 16-bit words (matching ChiefLZ's encoder).
func (b *clzBits) readBitsLSB(count uint) (int, bool) {
	val := 0
	for i := uint(0); i < count; i++ {
		bit, ok := b.readBit()
		if !ok {
			return 0, false
		}
		if bit != 0 {
			val |= 1 << i
		}
	}
	return val, true
}

func (m *clzModel) decodeSymbol(b *clzBits) (int, error) {
	node := clzRoot
	for step := 0; step <= clzNodes; step++ {
		bit, ok := b.readBit()
		if !ok {
			return -1, io.ErrUnexpectedEOF
		}
		if bit == 0 {
			node = int(m.child0[node])
		} else {
			node = int(m.child1[node])
		}
		if !clzValid(node) {
			return -1, errors.New("chieflz: malformed Huffman tree")
		}
		if node >= clzSymbols {
			if !m.update(node) {
				return -1, errors.New("chieflz: Huffman tree update failed")
			}
			return node - clzSymbols, nil
		}
	}
	return -1, errors.New("chieflz: Huffman decode depth exceeded")
}

// Decompress decodes a ChiefLZ method-4 adaptive-Huffman + LZ77 stream into
// exactly origSize bytes. Exported for reuse by formats/lza.
func Decompress(in []byte, origSize int) ([]byte, error) {
	out, _, err := decompressChiefLZ(in, origSize)
	if err != nil {
		return nil, err
	}
	if len(out) != origSize {
		return nil, fmt.Errorf("chieflz: truncated output (%d != %d)", len(out), origSize)
	}
	return out, nil
}

func decompressChiefLZ(in []byte, origSize int) ([]byte, bool, error) {
	if origSize == 0 {
		return nil, false, nil
	}
	if len(in) == 0 {
		return nil, false, io.ErrUnexpectedEOF
	}
	var model clzModel
	model.init()
	bits := clzBits{in: in}

	out, err := archiveutil.AllocOutput(int64(origSize))
	if err != nil {
		return nil, false, err
	}
	produced := 0
	hitEnd := false
	for produced < origSize {
		sym, err := model.decodeSymbol(&bits)
		if err != nil {
			return nil, false, err
		}
		if sym == clzEndSymbol {
			hitEnd = true
			break
		}
		if sym < clzEndSymbol {
			out[produced] = byte(sym)
			produced++
			continue
		}
		code := sym - clzFirstMatch
		length := code%clzLengthSpan + clzMinLength
		bucket := code / clzLengthSpan
		if bucket >= len(clzExtraBits) {
			return nil, false, fmt.Errorf("chieflz: invalid distance bucket %d", bucket)
		}
		extra, ok := bits.readBitsLSB(clzExtraBits[bucket])
		if !ok {
			return nil, false, io.ErrUnexpectedEOF
		}
		dist := clzBaseDist[bucket] + extra + length
		if dist > produced {
			return nil, false, fmt.Errorf("chieflz: match distance %d exceeds output %d", dist, produced)
		}
		src := produced - dist
		if rem := origSize - produced; length > rem {
			length = rem
		}
		for i := 0; i < length; i++ {
			out[produced+i] = out[src+i]
		}
		produced += length
	}
	return out[:produced], hitEnd, nil
}
