package esp

import (
	"encoding/binary"
	"fmt"
	"io"
)

const (
	espWinSize     = 32768
	espWinMask     = espWinSize - 1
	espMaxDecompSz = 256 << 20
)

var defaultXORKey = [4]byte{'G', 'y', 'i', 'K'}

// xorStream applies ESP's 4-byte repeating XOR key (default "GyiK" for v1.6+).
func xorStream(src []byte, key [4]byte, active bool) []byte {
	if !active || key == ([4]byte{}) {
		return src
	}
	out := make([]byte, len(src))
	for i, b := range src {
		out[i] = b ^ key[i&3]
	}
	return out
}

// espBitReader implements UNESP.EXE's LSB-first 16-bit-word bitstream reader
// (0x0300 / 0x0400).
type espBitReader struct {
	data []byte
	pos  int
	buf  uint64
	bits int
}

func newESPBitReader(src []byte) *espBitReader {
	return &espBitReader{data: src}
}

func (br *espBitReader) ensure(n int) error {
	for br.bits < n {
		if br.pos+2 <= len(br.data) {
			w := uint64(binary.LittleEndian.Uint16(br.data[br.pos : br.pos+2]))
			br.buf |= w << uint(br.bits)
			br.pos += 2
			br.bits += 16
		} else if br.pos < len(br.data) {
			// Handle odd trailing byte cleanly without failing on valid EOF padding.
			br.buf |= uint64(br.data[br.pos]) << uint(br.bits)
			br.pos++
			br.bits += 16
		} else {
			return io.ErrUnexpectedEOF
		}
	}
	return nil
}

func (br *espBitReader) readBits(n int) (uint32, error) {
	if n == 0 {
		return 0, nil
	}
	if err := br.ensure(n); err != nil {
		return 0, err
	}
	v := uint32(br.buf & ((uint64(1) << uint(n)) - 1))
	br.buf >>= uint(n)
	br.bits -= n
	return v, nil
}

// huffNode is a binary trie node for ESP canonical Huffman decoding.
// child[b] >= 0 is an internal node index; child[b] < 0 encodes leaf symbol -(child[b]+1).
type huffNode struct {
	child [2]int32
}

type huffTree struct {
	fastSym [256]uint16 // symbol for codes <= 8 bits
	fastLen [256]uint8  // code length (1..8), or 0 if code > 8 bits (use trie)
	nodes   []huffNode
}

// buildESPHuffTree builds ESP's canonical Huffman tree (UNESP.EXE @ 0x05E4..0x07D9).
// ESP assigns canonical codes in ascending length order, and in DESCENDING symbol
// order within each length, packed root-bit-first into the LSB-first bitstream.
func buildESPHuffTree(lengths []uint8) (*huffTree, error) {
	n := len(lengths)
	var blCount [17]int
	for _, l := range lengths {
		if l > 16 {
			l = 0
		}
		blCount[l]++
	}
	if blCount[0] == n {
		return nil, fmt.Errorf("esp: empty Huffman tree")
	}

	// Verify exact Kraft sum == 1<<16 (0x0631..0x0652).
	kraft := 0
	for l := 1; l <= 16; l++ {
		kraft += blCount[l] << uint(16-l)
		if kraft > 1<<16 {
			return nil, fmt.Errorf("esp: oversubscribed Huffman tree")
		}
	}
	if kraft != 1<<16 {
		return nil, fmt.Errorf("esp: incomplete Huffman tree (kraft=%d)", kraft)
	}

	t := &huffTree{
		nodes: make([]huffNode, 1, n*2),
	}

	code := 0
	for l := 1; l <= 16; l++ {
		// Within each length, UNESP assigns codes in descending symbol order!
		for sym := n - 1; sym >= 0; sym-- {
			cl := lengths[sym]
			if cl > 16 {
				cl = 0
			}
			if int(cl) != l {
				continue
			}

			// Insert (code, l) into binary trie (root bit = MSB of l-bit code).
			cur := int32(0)
			rev := 0
			for bitIdx := l - 1; bitIdx >= 0; bitIdx-- {
				b := (code >> uint(bitIdx)) & 1
				rev |= b << uint(l-1-bitIdx)
				if bitIdx == 0 {
					t.nodes[cur].child[b] = -int32(sym + 1)
				} else {
					nxt := t.nodes[cur].child[b]
					if nxt == 0 {
						nxt = int32(len(t.nodes))
						t.nodes = append(t.nodes, huffNode{})
						t.nodes[cur].child[b] = nxt
					}
					cur = nxt
				}
			}

			if l <= 8 {
				step := 1 << uint(l)
				for idx := rev; idx < 256; idx += step {
					t.fastSym[idx] = uint16(sym)
					t.fastLen[idx] = uint8(l)
				}
			}
			code++
		}
		code <<= 1
	}

	return t, nil
}

func (t *huffTree) decode(br *espBitReader) (int, error) {
	if br.bits >= 8 || br.ensure(8) == nil {
		idx := byte(br.buf & 0xFF)
		if l := t.fastLen[idx]; l != 0 {
			br.buf >>= uint(l)
			br.bits -= int(l)
			return int(t.fastSym[idx]), nil
		}
	}

	// Fallback / long code (>8 bits or near EOF): walk trie bit-by-bit.
	cur := int32(0)
	for {
		b, err := br.readBits(1)
		if err != nil {
			return 0, err
		}
		nxt := t.nodes[cur].child[b]
		if nxt < 0 {
			return int(-(nxt + 1)), nil
		}
		if nxt == 0 {
			return 0, fmt.Errorf("esp: invalid Huffman code")
		}
		cur = nxt
	}
}

// readESPTree reads an ESP canonical Huffman table of size numSyms (0x04CA..0x05E2).
func readESPTree(br *espBitReader, numSyms int) (*huffTree, error) {
	// 1. Read code-length tree (19 symbols).
	clZero, err := br.readBits(5)
	if err != nil {
		return nil, err
	}
	if clZero > 19 {
		clZero = 19
	}
	clPresent := 19 - int(clZero)
	var clLens [19]uint8
	for i := 0; i < clPresent; i++ {
		v, err := br.readBits(3)
		if err != nil {
			return nil, err
		}
		if v <= 6 {
			clLens[i] = uint8(v)
		} else {
			l := uint8(7)
			for {
				b, err := br.readBits(1)
				if err != nil {
					return nil, err
				}
				if b == 0 {
					break
				}
				l++
				if l > 16 {
					return nil, fmt.Errorf("esp: code length overflow")
				}
			}
			clLens[i] = l
		}
	}

	clTree, err := buildESPHuffTree(clLens[:])
	if err != nil {
		return nil, fmt.Errorf("esp: code-length tree: %w", err)
	}

	// 2. Read main symbol code lengths.
	mainZero, err := br.readBits(9)
	if err != nil {
		return nil, err
	}
	if int(mainZero) > numSyms {
		mainZero = uint32(numSyms)
	}
	limit := numSyms - int(mainZero)
	lens := make([]uint8, numSyms)

	for i := 0; i < limit; {
		sym, err := clTree.decode(br)
		if err != nil {
			return nil, err
		}
		switch {
		case sym > 2:
			lens[i] = uint8(sym - 2)
			i++
		case sym == 0:
			lens[i] = 0
			i++
		case sym == 1:
			extra, err := br.readBits(4)
			if err != nil {
				return nil, err
			}
			run := int(extra) + 3
			if i+run > numSyms {
				return nil, fmt.Errorf("esp: zero-run overflow (%d+%d > %d)", i, run, numSyms)
			}
			i += run
		case sym == 2:
			extra, err := br.readBits(9)
			if err != nil {
				return nil, err
			}
			run := int(extra) + 20
			if i+run > numSyms {
				return nil, fmt.Errorf("esp: long zero-run overflow (%d+%d > %d)", i, run, numSyms)
			}
			i += run
		}
	}

	return buildESPHuffTree(lens)
}

// decodeESPStream decompresses an ESP LZSS + dual canonical Huffman stream
// (UNESP.EXE @ 0x0003..0x07D9), used for both the central directory and solid
// file data streams (methods 0..3).
func decodeESPStream(src []byte, xorKey [4]byte, useXOR bool) ([]byte, error) {
	buf := xorStream(src, xorKey, useXOR)
	br := newESPBitReader(buf)

	// UNESP.EXE @ 0x0056 discards 1 leading bit at stream start.
	if _, err := br.readBits(1); err != nil {
		return nil, fmt.Errorf("esp: truncated stream header: %w", err)
	}

	var win [espWinSize]byte
	wpos := 0
	out := make([]byte, 0, len(buf)*2)

	for {
		litTree, err := readESPTree(br, 272)
		if err != nil {
			return nil, fmt.Errorf("esp: lit/dist tree: %w", err)
		}
		lenTree, err := readESPTree(br, 254)
		if err != nil {
			return nil, fmt.Errorf("esp: length tree: %w", err)
		}

		for {
			sym, err := litTree.decode(br)
			if err != nil {
				return nil, fmt.Errorf("esp: decode symbol: %w", err)
			}
			if sym < 256 {
				if len(out) >= espMaxDecompSz {
					return nil, fmt.Errorf("esp: decompressed output exceeds limit")
				}
				b := byte(sym)
				win[wpos] = b
				wpos = (wpos + 1) & espWinMask
				out = append(out, b)
				continue
			}

			al := sym - 256
			var dist int
			if al <= 1 {
				dist = al + 1
			} else {
				cl := al - 1
				extra, err := br.readBits(cl)
				if err != nil {
					return nil, fmt.Errorf("esp: decode dist extra: %w", err)
				}
				if extra == 0x3FFF {
					// End-of-block marker; next bit 1 = end of stream, 0 = next block.
					stop, err := br.readBits(1)
					if err != nil {
						return nil, fmt.Errorf("esp: decode block stop bit: %w", err)
					}
					if stop != 0 {
						return out, nil
					}
					break
				}
				dist = ((1 << uint(cl)) | int(extra)) + 1
			}

			lenSym, err := lenTree.decode(br)
			if err != nil {
				return nil, fmt.Errorf("esp: decode length: %w", err)
			}
			length := lenSym + 3
			if len(out)+length > espMaxDecompSz {
				return nil, fmt.Errorf("esp: decompressed output exceeds limit")
			}

			srcPos := (wpos - dist) & espWinMask
			for k := 0; k < length; k++ {
				b := win[srcPos]
				srcPos = (srcPos + 1) & espWinMask
				win[wpos] = b
				wpos = (wpos + 1) & espWinMask
				out = append(out, b)
			}
		}
	}
}

// applyDelta1 applies ESP /MM 1-channel cumulative byte delta filter (0x14D8..0x14E0).
func applyDelta1(data []byte) {
	var acc byte
	for i, b := range data {
		acc += b
		data[i] = acc
	}
}

// applyMM2 applies ESP v1.9 /MM2 3-channel planar RGB delta inverse transform
// (UNESP.EXE @ 0x1772..0x1912) to a single extracted file.
func applyMM2(src []byte) []byte {
	n := len(src)
	if n == 0 {
		return src
	}
	q := n / 3
	rem := n % 3
	planeLen := q
	if rem != 0 {
		planeLen++
	}
	off0 := 0
	off1 := planeLen
	off2 := planeLen * 2
	if rem == 1 {
		off2--
	}

	out := make([]byte, 0, planeLen*3)
	var b0, b1, b2 byte
	for i := 0; i < planeLen; i++ {
		var p0, p1, p2 byte
		if off0+i < n {
			p0 = src[off0+i]
		}
		if off1+i < n {
			p1 = src[off1+i]
		}
		if off2+i < n {
			p2 = src[off2+i]
		}
		al := p0
		b0 += al
		al += p1
		b1 += al
		al += p2
		b2 += al
		out = append(out, b0, b1, b2)
	}
	return out[:n]
}
