package gsarc

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/sourcekris/goExtract/pkg/codec/bitreader"
	"github.com/sourcekris/goExtract/pkg/codec/lzwstd"
	"github.com/sourcekris/goExtract/pkg/codec/ringbuf"
	"github.com/sourcekris/goExtract/pkg/codec/rle90"
)

// Method 4: ARC Squeezed (static binary Huffman tree + RLE90).
func decodeSqueezed(r io.Reader, origLen int64) ([]byte, error) {
	var ncBuf [2]byte
	if _, err := io.ReadFull(r, ncBuf[:]); err != nil {
		return nil, fmt.Errorf("gsarc/squeeze: read node count: %w", err)
	}
	numNodes := int(binary.LittleEndian.Uint16(ncBuf[:]))
	if numNodes == 0 || numNodes > 256 {
		return nil, fmt.Errorf("gsarc/squeeze: invalid node count %d", numNodes)
	}

	type sqNode struct {
		left  int16
		right int16
	}
	nodes := make([]sqNode, numNodes)
	rawTree := make([]byte, numNodes*4)
	if _, err := io.ReadFull(r, rawTree); err != nil {
		return nil, fmt.Errorf("gsarc/squeeze: read tree: %w", err)
	}
	for i := 0; i < numNodes; i++ {
		nodes[i].left = int16(binary.LittleEndian.Uint16(rawTree[i*4 : i*4+2]))
		nodes[i].right = int16(binary.LittleEndian.Uint16(rawTree[i*4+2 : i*4+4]))
	}

	br := bitreader.NewLSB(r)
	var unpacked bytes.Buffer
	for {
		cur := 0
		steps := 0
		for cur >= 0 {
			if cur >= numNodes {
				return nil, errors.New("gsarc/squeeze: node index out of range")
			}
			steps++
			if steps > 512 {
				return nil, errors.New("gsarc/squeeze: cyclic Huffman tree")
			}
			bit, err := br.ReadBit()
			if err != nil {
				if errors.Is(err, io.EOF) {
					goto doneHuff
				}
				return nil, err
			}
			if bit == 0 {
				cur = int(nodes[cur].left)
			} else {
				cur = int(nodes[cur].right)
			}
		}
		sym := -(cur + 1)
		if sym == 256 {
			break
		}
		if sym < 0 || sym > 255 {
			return nil, fmt.Errorf("gsarc/squeeze: invalid symbol %d", sym)
		}
		unpacked.WriteByte(byte(sym))
	}
doneHuff:
	return decodeRLE90(bytes.NewReader(unpacked.Bytes()), origLen)
}

func decodeRLE90(r io.Reader, origLen int64) ([]byte, error) {
	dec := rle90.NewReader(r)
	var out bytes.Buffer
	if origLen > 0 && origLen <= 1<<20 {
		out.Grow(int(origLen))
	}
	var lr io.Reader = dec
	if origLen >= 0 {
		lr = io.LimitReader(dec, origLen)
	}
	if _, err := io.Copy(&out, lr); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// Methods 5, 6, 7: ARC Crunched (12-bit MSB-first hashed LZW; methods 6 & 7 add RLE90;
// method 7 uses the fast hash variant).
func decodeCrunched567(r io.Reader, origLen int64, useRLE90, fastHash bool) ([]byte, error) {
	type crunchEntry struct {
		used   bool
		next   int
		parent int
		val    byte
	}
	var table [4096]crunchEntry
	var stack [4096]byte

	insert := func(parent int, b byte) {
		var idx int
		if fastHash {
			idx = (((parent + int(b)) & 0xffff) * 15073) & 0xfff
		} else {
			v := ((parent + int(b)) | 0x0800) & 0xffff
			idx = ((v * v) >> 6) & 0xfff
		}
		if table[idx].used {
			for table[idx].next != 0 {
				idx = table[idx].next
			}
			next := (idx + 101) & 0xfff
			for table[next].used {
				next = (next + 101) & 0xfff
			}
			table[idx].next = next
			idx = next
		}
		table[idx] = crunchEntry{used: true, parent: parent, val: b}
	}

	for i := 0; i < 256; i++ {
		insert(-1, byte(i))
	}
	freeCodes := 4096 - 256

	br := bitreader.NewMSB(r)
	firstCode, err := br.ReadBits(12)
	if err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, nil
		}
		return nil, err
	}
	if !table[firstCode].used {
		return nil, fmt.Errorf("gsarc/crunch: invalid initial code %d", firstCode)
	}

	var lzwOut bytes.Buffer
	if !useRLE90 && origLen > 0 && origLen <= 1<<20 {
		lzwOut.Grow(int(origLen))
	}
	lastCode := int(firstCode)
	lastByte := table[lastCode].val
	lzwOut.WriteByte(lastByte)

	for {
		if !useRLE90 && int64(lzwOut.Len()) >= origLen {
			break
		}
		rawCode, err := br.ReadBits(12)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				break
			}
			return nil, err
		}
		code := int(rawCode)
		sp := 0
		cur := code
		if !table[cur].used {
			cur = lastCode
			stack[sp] = lastByte
			sp++
		}
		for table[cur].parent != -1 {
			if sp >= 4095 {
				return nil, errors.New("gsarc/crunch: decode stack overflow")
			}
			stack[sp] = table[cur].val
			sp++
			cur = table[cur].parent
			if cur < 0 || cur >= 4096 || !table[cur].used {
				return nil, errors.New("gsarc/crunch: corrupt table link")
			}
		}
		b := table[cur].val
		stack[sp] = b
		sp++

		for sp > 0 {
			sp--
			lzwOut.WriteByte(stack[sp])
		}

		if freeCodes > 0 {
			insert(lastCode, b)
			freeCodes--
		}
		lastCode = code
		lastByte = b
	}

	if useRLE90 {
		return decodeRLE90(bytes.NewReader(lzwOut.Bytes()), origLen)
	}
	res := lzwOut.Bytes()
	if int64(len(res)) > origLen {
		res = res[:origLen]
	}
	return res, nil
}

// Method 8: ARC Crunched LZW (1-byte maxBits header + Unix compress LZW + RLE90).
func decodeCrunched8(r io.Reader, origLen int64) ([]byte, error) {
	var hdr [1]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, fmt.Errorf("gsarc/m8: read maxBits: %w", err)
	}
	maxBits := int(hdr[0])
	if maxBits < 9 || maxBits > 16 {
		return nil, fmt.Errorf("gsarc/m8: invalid maxBits %d", maxBits)
	}
	var lzwOut bytes.Buffer
	if err := lzwstd.Decode(r, &lzwOut, lzwstd.UnixCompressConfig(maxBits, -1)); err != nil {
		return nil, err
	}
	return decodeRLE90(bytes.NewReader(lzwOut.Bytes()), origLen)
}

// Method 9: ARC Squashed (13-bit Unix compress LZW, no RLE90).
func decodeSquashed9(r io.Reader, origLen int64) ([]byte, error) {
	var out bytes.Buffer
	if origLen > 0 && origLen <= 1<<20 {
		out.Grow(int(origLen))
	}
	if err := lzwstd.Decode(r, &out, lzwstd.UnixCompressConfig(13, origLen)); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// Method 10: NoGate PAK Crushed (adaptive 8192-entry LZW with usage-counter eviction
// and literal-bit mode switching, followed by RLE90).
func decodeCrushed10(r io.Reader, origLen int64) ([]byte, error) {
	const maxSyms = 8192

	type node struct {
		parent int
		chr    byte
	}
	nodes := make([]node, maxSyms)
	for i := 0; i < 256; i++ {
		nodes[i] = node{parent: -1, chr: byte(i)}
	}
	numSyms := 257 // 0..255 literals, 256 (0x100) EOF
	prevSym := -1

	usage := make([]int, maxSyms)
	usageIdx := 0x101

	var stringRing [500]bool
	ringIdx := 0
	numRecentStrings := 0

	symbolSize := 1
	nextSizeBump := 2
	useLiteralBit := true

	br := bitreader.NewLSB(r)
	var lzwOut bytes.Buffer
	stack := make([]byte, maxSyms)

	findFirstByte := func(sym int) (byte, error) {
		steps := 0
		for nodes[sym].parent >= 0 {
			steps++
			if steps > maxSyms {
				return 0, errors.New("gsarc/crush: cyclic LZW table")
			}
			sym = nodes[sym].parent
		}
		return nodes[sym].chr, nil
	}

	for {
		var sym int
		if useLiteralBit {
			bit, err := br.ReadBit()
			if err != nil {
				if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
					break
				}
				return nil, err
			}
			if bit != 0 {
				v, err := br.ReadBits(symbolSize)
				if err != nil {
					if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
						break
					}
					return nil, err
				}
				sym = int(v) + 256
			} else {
				v, err := br.ReadBits(8)
				if err != nil {
					if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
						break
					}
					return nil, err
				}
				sym = int(v)
			}
		} else {
			v, err := br.ReadBits(symbolSize)
			if err != nil {
				if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
					break
				}
				return nil, err
			}
			sym = int(v)
			if sym < 0x100 {
				sym ^= 0xff
			}
		}

		if sym == 0x100 {
			break
		}
		if sym < 0 || sym >= maxSyms {
			return nil, fmt.Errorf("gsarc/crush: symbol %d out of range", sym)
		}

		// Mark usage = 4 along current symbol's parent chain (if already populated).
		if sym < numSyms {
			m := sym
			steps := 0
			for m >= 0 {
				steps++
				if steps > maxSyms {
					return nil, errors.New("gsarc/crush: cyclic usage chain")
				}
				usage[m] = 4
				m = nodes[m].parent
			}
		}

		// Update 500-symbol sliding window of recent string vs literal ratio.
		if stringRing[ringIdx] {
			numRecentStrings--
		}
		if sym < 0x100 {
			stringRing[ringIdx] = false
		} else {
			stringRing[ringIdx] = true
			numRecentStrings++
		}
		ringIdx++
		if ringIdx == len(stringRing) {
			ringIdx = 0
		}

		manyLiterals := numRecentStrings < 375
		if manyLiterals != useLiteralBit {
			useLiteralBit = manyLiterals
			nextSizeBump = 1 << uint(symbolSize)
			if !useLiteralBit {
				nextSizeBump -= 0x100
			}
		}

		// Update LZW tree.
		if numSyms < maxSyms {
			if prevSym < 0 {
				if sym >= numSyms {
					return nil, fmt.Errorf("gsarc/crush: invalid initial symbol %d", sym)
				}
				prevSym = sym
			} else {
				var postfix byte
				var err error
				if sym < numSyms {
					postfix, err = findFirstByte(sym)
				} else if sym == numSyms {
					postfix, err = findFirstByte(prevSym)
				} else {
					return nil, fmt.Errorf("gsarc/crush: invalid symbol %d (numSyms=%d)", sym, numSyms)
				}
				if err != nil {
					return nil, err
				}
				nodes[numSyms] = node{parent: prevSym, chr: postfix}
				numSyms++
				prevSym = sym
			}
			usage[numSyms-1] = 2
		} else {
			if sym >= numSyms {
				return nil, fmt.Errorf("gsarc/crush: invalid symbol %d in full table", sym)
			}
			minIdx := 0x101
			minUsage := int(^uint(0) >> 1)
			idx := usageIdx
			for {
				idx++
				if idx == maxSyms {
					idx = 0x101
				}
				if usage[idx] < minUsage {
					minIdx = idx
					minUsage = usage[idx]
				}
				usage[idx]--
				if usage[idx] <= 0 {
					break
				}
				if idx == usageIdx {
					break
				}
			}
			usageIdx = idx

			postfix, err := findFirstByte(sym)
			if err != nil {
				return nil, err
			}
			nodes[minIdx] = node{parent: prevSym, chr: postfix}
			prevSym = sym
			usage[minIdx] = 2
		}

		// Emit bytes of prevSym in forward order.
		sp := 0
		c := prevSym
		for c >= 0 {
			if sp >= maxSyms {
				return nil, errors.New("gsarc/crush: output stack overflow")
			}
			stack[sp] = nodes[c].chr
			sp++
			c = nodes[c].parent
		}
		for sp > 0 {
			sp--
			lzwOut.WriteByte(stack[sp])
		}

		if numSyms-257 >= nextSizeBump && symbolSize < 13 {
			symbolSize++
			nextSizeBump = 1 << uint(symbolSize)
			if !useLiteralBit {
				nextSizeBump -= 0x100
			}
		}
	}

	return decodeRLE90(bytes.NewReader(lzwOut.Bytes()), origLen)
}

// Method 11: NoGate PAK Distilled (8 KiB LZSS + serialized binary tree + static offset prefix tree).
var distillOffsetLengths = [64]int{
	3, 4, 4, 4, 5, 5, 5, 5, 5, 5, 5, 5, 6, 6, 6, 6,
	6, 6, 6, 6, 6, 6, 6, 6, 7, 7, 7, 7, 7, 7, 7, 7,
	7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
	8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,
}

var distillOffsetCodes = [64]uint16{
	0x00, 0x02, 0x04, 0x0c, 0x01, 0x06, 0x0a, 0x0e,
	0x11, 0x16, 0x1a, 0x1e, 0x05, 0x09, 0x0d, 0x15,
	0x19, 0x1d, 0x25, 0x29, 0x2d, 0x35, 0x39, 0x3d,
	0x03, 0x07, 0x0b, 0x13, 0x17, 0x1b, 0x23, 0x27,
	0x2b, 0x33, 0x37, 0x3b, 0x43, 0x47, 0x4b, 0x53,
	0x57, 0x5b, 0x63, 0x67, 0x6b, 0x73, 0x77, 0x7b,
	0x0f, 0x1f, 0x2f, 0x3f, 0x4f, 0x5f, 0x6f, 0x7f,
	0x8f, 0x9f, 0xaf, 0xbf, 0xcf, 0xdf, 0xef, 0xff,
}

type binTrieNode struct {
	isLeaf bool
	val    int
	ch     [2]int
}

func buildDistillOffsetTrie() []binTrieNode {
	trie := []binTrieNode{{ch: [2]int{-1, -1}}}
	for sym := 0; sym < 64; sym++ {
		code := distillOffsetCodes[sym]
		length := distillOffsetLengths[sym]
		cur := 0
		for b := 0; b < length; b++ {
			bit := (code >> uint(b)) & 1
			if trie[cur].ch[bit] < 0 {
				trie[cur].ch[bit] = len(trie)
				trie = append(trie, binTrieNode{ch: [2]int{-1, -1}})
			}
			cur = trie[cur].ch[bit]
		}
		trie[cur].isLeaf = true
		trie[cur].val = sym
	}
	return trie
}

var distillOffsetTrie = buildDistillOffsetTrie()

func decodeTrieSym(trie []binTrieNode, br *bitreader.LSBReader) (int, error) {
	cur := 0
	for {
		if cur < 0 || cur >= len(trie) {
			return 0, errors.New("gsarc/distill: invalid prefix code")
		}
		if trie[cur].isLeaf {
			return trie[cur].val, nil
		}
		bit, err := br.ReadBit()
		if err != nil {
			return 0, err
		}
		cur = trie[cur].ch[bit]
	}
}

func decodeDistilled11(r io.Reader, origLen int64) ([]byte, error) {
	var hdr [3]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, fmt.Errorf("gsarc/distill: read header: %w", err)
	}
	numNodes := int(binary.LittleEndian.Uint16(hdr[0:2]))
	codeLen := int(hdr[2])
	if numNodes < 2 || numNodes > 0x274 || (numNodes&1) != 0 {
		return nil, fmt.Errorf("gsarc/distill: invalid node count %d", numNodes)
	}
	if codeLen < 1 || codeLen > 16 {
		return nil, fmt.Errorf("gsarc/distill: invalid code length %d", codeLen)
	}

	br := bitreader.NewLSB(r)
	rawNodes := make([]int, numNodes)
	for i := 0; i < numNodes; i++ {
		v, err := br.ReadBits(codeLen)
		if err != nil {
			return nil, fmt.Errorf("gsarc/distill: read tree node %d: %w", i, err)
		}
		rawNodes[i] = int(v)
	}

	// Build binary prefix trie from serialized node array rooted at numNodes-2.
	var mainTrie []binTrieNode
	var build func(nodeIdx, depth int) (int, error)
	build = func(nodeIdx, depth int) (int, error) {
		if depth > 64 {
			return -1, errors.New("gsarc/distill: tree depth exceeds limit")
		}
		idx := len(mainTrie)
		mainTrie = append(mainTrie, binTrieNode{ch: [2]int{-1, -1}})
		if nodeIdx >= numNodes {
			mainTrie[idx].isLeaf = true
			mainTrie[idx].val = nodeIdx - numNodes
			return idx, nil
		}
		if nodeIdx < 0 || nodeIdx+1 >= numNodes {
			return -1, errors.New("gsarc/distill: node index out of range")
		}
		c0, err := build(rawNodes[nodeIdx], depth+1)
		if err != nil {
			return -1, err
		}
		c1, err := build(rawNodes[nodeIdx+1], depth+1)
		if err != nil {
			return -1, err
		}
		mainTrie[idx].ch[0] = c0
		mainTrie[idx].ch[1] = c1
		return idx, nil
	}
	if _, err := build(numNodes-2, 0); err != nil {
		return nil, err
	}

	var out bytes.Buffer
	if origLen > 0 && origLen <= 1<<20 {
		out.Grow(int(origLen))
	}
	rb := ringbuf.New(8192, ' ', &out, origLen)

	var pos int64
	for !rb.Done() {
		sym, err := decodeTrieSym(mainTrie, br)
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, err
		}
		if sym < 256 {
			if err := rb.WriteByte(byte(sym)); err != nil {
				return nil, err
			}
			pos++
			continue
		}
		if sym == 256 {
			break
		}

		length := sym - 0x101 + 3
		offSym, err := decodeTrieSym(distillOffsetTrie, br)
		if err != nil {
			return nil, err
		}

		var extraLen int
		switch {
		case pos >= 0x1000-0x3c:
			extraLen = 7
		case pos >= 0x800-0x3c:
			extraLen = 6
		case pos >= 0x400-0x3c:
			extraLen = 5
		case pos >= 0x200-0x3c:
			extraLen = 4
		case pos >= 0x100-0x3c:
			extraLen = 3
		case pos >= 0x80-0x3c:
			extraLen = 2
		case pos >= 0x40-0x3c:
			extraLen = 1
		}
		var extra uint32
		if extraLen > 0 {
			extra, err = br.ReadBits(extraLen)
			if err != nil {
				return nil, err
			}
		}
		dist := (offSym << uint(extraLen)) + int(extra) + 1
		if err := rb.CopyFromDist(dist, length); err != nil {
			return nil, err
		}
		pos += int64(length)
	}
	return out.Bytes(), nil
}
