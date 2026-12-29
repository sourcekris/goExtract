package zip

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sort"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/bitreader"
	"github.com/sourcekris/goExtract/pkg/codec/lzma"
)

// decodeZipLZMA decodes ZIP Method 14 (LZMA, PKWARE APPNOTE 5.8.8):
//   - 2 bytes LZMA SDK version (ignored)
//   - 2 bytes properties size (must be >= 5)
//   - 5 bytes LZMA1 properties (lc/lp/pb + 4-byte LE dictSize)
//   - Raw LZMA1 stream
func decodeZipLZMA(r io.Reader, flags uint16, uncompSize uint64) ([]byte, error) {
	if _, err := archiveutil.CheckOutputSize(int64(uncompSize), archiveutil.DefaultMaxMemberBytes); err != nil {
		return nil, err
	}
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, fmt.Errorf("zip lzma: read header: %w", err)
	}
	propSize := int(binary.LittleEndian.Uint16(hdr[2:4]))
	if propSize < 5 || propSize > 64 {
		return nil, fmt.Errorf("zip lzma: invalid properties size %d", propSize)
	}
	propBuf := make([]byte, propSize)
	if _, err := io.ReadFull(r, propBuf); err != nil {
		return nil, fmt.Errorf("zip lzma: read properties: %w", err)
	}
	var props5 [5]byte
	copy(props5[:], propBuf[:5])

	target := int64(uncompSize)
	if (flags & 0x02) != 0 {
		// EOS marker present; allow EOPM termination while still capping output.
		target = -1
	}
	out, err := lzma.DecodeRaw(r, props5, target, archiveutil.DefaultMaxMemberBytes)
	if err != nil {
		return nil, fmt.Errorf("zip lzma: decode: %w", err)
	}
	return out, nil
}

// decodeZipShrink decodes ZIP Method 1 (PKZIP Shrink, PKWARE APPNOTE 5.2.1):
// 9..13-bit LSB-first dynamic LZW with control code 256 (1=grow bits, 2=partial leaf clear).
func decodeZipShrink(r io.Reader, uncompSize uint64) ([]byte, error) {
	capHint, err := archiveutil.CheckOutputSize(int64(uncompSize), archiveutil.DefaultMaxMemberBytes)
	if err != nil {
		return nil, err
	}
	if uncompSize == 0 {
		return nil, nil
	}

	const (
		minBits   = 9
		maxBits   = 13
		tableSize = 1 << maxBits // 8192
		clearCode = 256
		firstFree = 257
	)

	var parent [tableSize]int16
	var value [tableSize]byte
	var stack [tableSize]byte
	for i := 0; i < 256; i++ {
		parent[i] = -1
		value[i] = byte(i)
	}
	for i := 256; i < tableSize; i++ {
		parent[i] = -1
	}

	br := bitreader.NewLSB(r)
	codeBits := minBits
	freeCode := firstFree

	partialClear := func() {
		var isParent [tableSize]bool
		for i := firstFree; i < tableSize; i++ {
			if p := parent[i]; p >= firstFree {
				isParent[p] = true
			}
		}
		for i := firstFree; i < tableSize; i++ {
			if parent[i] >= 0 && !isParent[i] {
				parent[i] = -1
			}
		}
		freeCode = firstFree
	}

	readNextCode := func() (int, bool, error) {
		for {
			raw, err := br.ReadBits(codeBits)
			if err != nil {
				if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
					return 0, false, nil
				}
				return 0, false, err
			}
			c := int(raw)
			if c != clearCode {
				return c, true, nil
			}
			subRaw, err := br.ReadBits(codeBits)
			if err != nil {
				return 0, false, fmt.Errorf("zip shrink: truncated control code: %w", err)
			}
			switch int(subRaw) {
			case 1:
				if codeBits >= maxBits {
					return 0, false, fmt.Errorf("zip shrink: code width exceeds %d bits", maxBits)
				}
				codeBits++
			case 2:
				partialClear()
			default:
				return 0, false, fmt.Errorf("zip shrink: unknown control subcode %d", subRaw)
			}
		}
	}

	out := make([]byte, 0, capHint)
	oldCode, ok, err := readNextCode()
	if err != nil {
		return nil, err
	}
	if !ok {
		return out, nil
	}
	if oldCode >= 256 {
		return nil, fmt.Errorf("zip shrink: invalid initial code %d", oldCode)
	}
	firstChar := byte(oldCode)
	out = append(out, firstChar)

	for uint64(len(out)) < uncompSize {
		code, ok, err := readNextCode()
		if err != nil {
			return nil, err
		}
		if !ok {
			break
		}

		inCode := code
		kwkwk := false
		if code >= firstFree && parent[code] < 0 {
			kwkwk = true
			code = oldCode
		}

		sp := 0
		cur := code
		for cur >= 256 {
			if cur >= tableSize || parent[cur] < 0 || sp >= tableSize {
				return nil, fmt.Errorf("zip shrink: invalid code %d", cur)
			}
			stack[sp] = value[cur]
			sp++
			cur = int(parent[cur])
		}
		firstChar = byte(cur)
		stack[sp] = firstChar
		sp++

		for i := sp - 1; i >= 0 && uint64(len(out)) < uncompSize; i-- {
			out = append(out, stack[i])
		}
		if kwkwk && uint64(len(out)) < uncompSize {
			out = append(out, firstChar)
		}

		// Allocate next free table slot if available.
		for freeCode < tableSize && parent[freeCode] >= 0 {
			freeCode++
		}
		if freeCode < tableSize {
			parent[freeCode] = int16(oldCode)
			value[freeCode] = firstChar
			freeCode++
		}
		oldCode = inCode
	}

	return out, nil
}

// sfNode is a binary decoding trie node for PKZIP Implode Shannon-Fano trees.
type sfNode struct {
	left, right int16
	sym         int16 // >= 0 for leaf
}

type sfTree struct {
	nodes []sfNode
}

func reverseBits(v uint32, n int) uint32 {
	var r uint32
	for i := 0; i < n; i++ {
		r = (r << 1) | (v & 1)
		v >>= 1
	}
	return r
}

func readSFTree(br *bitreader.LSBReader, expectedSyms int) (*sfTree, error) {
	nRaw, err := br.ReadBits(8)
	if err != nil {
		return nil, fmt.Errorf("zip implode: read SF tree count: %w", err)
	}
	numPairs := int(nRaw) + 1

	lengths := make([]int, 0, expectedSyms)
	for i := 0; i < numPairs; i++ {
		bRaw, err := br.ReadBits(8)
		if err != nil {
			return nil, fmt.Errorf("zip implode: read SF tree byte %d: %w", i, err)
		}
		b := byte(bRaw)
		count := int(b>>4) + 1
		bitLen := int(b&0x0F) + 1
		for j := 0; j < count; j++ {
			lengths = append(lengths, bitLen)
		}
	}
	if len(lengths) != expectedSyms {
		return nil, fmt.Errorf("zip implode: SF tree symbol count %d != %d", len(lengths), expectedSyms)
	}

	type symLen struct {
		sym int
		len int
	}
	items := make([]symLen, expectedSyms)
	for i, l := range lengths {
		items[i] = symLen{sym: i, len: l}
	}
	// PKWARE APPNOTE 5.2.3: sort by bit length descending, then symbol value descending.
	sort.Slice(items, func(i, j int) bool {
		if items[i].len != items[j].len {
			return items[i].len > items[j].len
		}
		return items[i].sym > items[j].sym
	})

	tree := &sfTree{
		nodes: []sfNode{{left: -1, right: -1, sym: -1}},
	}
	var code uint32
	var codeInc uint32
	lastLen := 0
	for _, it := range items {
		code += codeInc
		if it.len != lastLen {
			lastLen = it.len
			codeInc = uint32(1) << uint(16-lastLen)
		}
		// Bits are emitted LSB-first after reversing the bitLen-bit canonical code.
		lsbCode := reverseBits(code>>uint(16-it.len), it.len)
		cur := int16(0)
		for b := 0; b < it.len; b++ {
			bit := (lsbCode >> uint(b)) & 1
			if bit == 0 {
				if tree.nodes[cur].left < 0 {
					tree.nodes[cur].left = int16(len(tree.nodes))
					tree.nodes = append(tree.nodes, sfNode{left: -1, right: -1, sym: -1})
				}
				cur = tree.nodes[cur].left
			} else {
				if tree.nodes[cur].right < 0 {
					tree.nodes[cur].right = int16(len(tree.nodes))
					tree.nodes = append(tree.nodes, sfNode{left: -1, right: -1, sym: -1})
				}
				cur = tree.nodes[cur].right
			}
		}
		tree.nodes[cur].sym = int16(it.sym)
	}
	return tree, nil
}

func (t *sfTree) decode(br *bitreader.LSBReader) (int, error) {
	cur := int16(0)
	for {
		n := t.nodes[cur]
		if n.sym >= 0 {
			return int(n.sym), nil
		}
		bit, err := br.ReadBit()
		if err != nil {
			return 0, err
		}
		if bit == 0 {
			cur = n.left
		} else {
			cur = n.right
		}
		if cur < 0 {
			return 0, errors.New("zip implode: invalid Shannon-Fano code")
		}
	}
}

// decodeZipImplode decodes ZIP Method 6 (PKZIP Implode, PKWARE APPNOTE 5.2.3):
// 2 or 3 Shannon-Fano trees + 4 KiB / 8 KiB sliding dictionary.
func decodeZipImplode(r io.Reader, flags uint16, uncompSize uint64) ([]byte, error) {
	capHint, err := archiveutil.CheckOutputSize(int64(uncompSize), archiveutil.DefaultMaxMemberBytes)
	if err != nil {
		return nil, err
	}
	if uncompSize == 0 {
		return nil, nil
	}

	eightK := (flags & 0x02) != 0
	hasLitTree := (flags & 0x04) != 0

	dictBits := 6
	if eightK {
		dictBits = 7
	}
	minMatchLen := 2
	if hasLitTree {
		minMatchLen = 3
	}

	br := bitreader.NewLSB(r)

	var litTree *sfTree
	if hasLitTree {
		litTree, err = readSFTree(br, 256)
		if err != nil {
			return nil, err
		}
	}
	lenTree, err := readSFTree(br, 64)
	if err != nil {
		return nil, err
	}
	distTree, err := readSFTree(br, 64)
	if err != nil {
		return nil, err
	}

	out := make([]byte, 0, capHint)
	for uint64(len(out)) < uncompSize {
		flag, err := br.ReadBit()
		if err != nil {
			return nil, fmt.Errorf("zip implode: read flag: %w", err)
		}
		if flag == 1 {
			var lit byte
			if litTree != nil {
				sym, err := litTree.decode(br)
				if err != nil {
					return nil, fmt.Errorf("zip implode: decode literal: %w", err)
				}
				lit = byte(sym)
			} else {
				v, err := br.ReadBits(8)
				if err != nil {
					return nil, fmt.Errorf("zip implode: read raw literal: %w", err)
				}
				lit = byte(v)
			}
			out = append(out, lit)
			continue
		}

		// Match: dictBits low distance bits + distance tree high bits + length tree.
		lowDist, err := br.ReadBits(dictBits)
		if err != nil {
			return nil, fmt.Errorf("zip implode: read low distance: %w", err)
		}
		highDist, err := distTree.decode(br)
		if err != nil {
			return nil, fmt.Errorf("zip implode: decode high distance: %w", err)
		}
		dist := (highDist << uint(dictBits)) | int(lowDist) + 1

		lenCode, err := lenTree.decode(br)
		if err != nil {
			return nil, fmt.Errorf("zip implode: decode length: %w", err)
		}
		matchLen := lenCode + minMatchLen
		if lenCode == 63 {
			extra, err := br.ReadBits(8)
			if err != nil {
				return nil, fmt.Errorf("zip implode: read extra length: %w", err)
			}
			matchLen += int(extra)
		}

		for i := 0; i < matchLen && uint64(len(out)) < uncompSize; i++ {
			if dist > len(out) {
				// PKZIP Implode zero-initializes dictionary history prior to byte 0.
				out = append(out, 0)
			} else {
				out = append(out, out[len(out)-dist])
			}
		}
	}
	return out, nil
}
