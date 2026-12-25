package bsa

import "errors"

// Method 7: LZ77 + dynamic canonical Huffman decoder with persistent 128 KiB ring
// (ported from roytam1/bsabsn bsn_lz.c).

const (
	lzMaxBits   = 20
	lzRingSize  = 131072
	lzRingMask  = lzRingSize - 1
)

type lzBitReader struct {
	data   []byte
	bitpos uint64
}

func (br *lzBitReader) getBit() int {
	byi := br.bitpos >> 3
	if byi >= uint64(len(br.data)) {
		br.bitpos++
		return 0
	}
	bit := int((br.data[byi] >> (7 - (br.bitpos & 7))) & 1)
	br.bitpos++
	return bit
}

func (br *lzBitReader) read(n int) int {
	v := 0
	for i := 0; i < n; i++ {
		v = (v << 1) | br.getBit()
	}
	return v
}

func (br *lzBitReader) peek(n int) int {
	p := br.bitpos
	v := br.read(n)
	br.bitpos = p
	return v
}

type lzHTree struct {
	maxlen   int
	count    [lzMaxBits + 1]int
	first    [lzMaxBits + 1]int
	off      [lzMaxBits + 1]int
	symVal   []int
	isConst  bool
	constSym int
}

func buildLZHTree(lens []int) (*lzHTree, error) {
	t := &lzHTree{}
	total := 0
	for _, l := range lens {
		if l < 0 || l > lzMaxBits {
			return nil, errors.New("bsa/lz: invalid Huffman code length")
		}
		if l > t.maxlen {
			t.maxlen = l
		}
		if l > 0 {
			t.count[l]++
			total++
		}
	}
	if total == 0 {
		return nil, errors.New("bsa/lz: empty Huffman tree")
	}

	t.symVal = make([]int, total)
	code := 0
	idx := 0
	for l := 1; l <= t.maxlen; l++ {
		t.first[l] = code
		t.off[l] = idx
		code = (code + t.count[l]) << 1
		idx += t.count[l]
	}

	k := 0
	for l := 1; l <= t.maxlen; l++ {
		for s, sl := range lens {
			if sl == l {
				t.symVal[k] = s
				k++
			}
		}
	}
	return t, nil
}

func constLZHTree(sym int) *lzHTree {
	return &lzHTree{isConst: true, constSym: sym}
}

func (t *lzHTree) decode(br *lzBitReader) (int, error) {
	if t.isConst {
		return t.constSym, nil
	}
	code := 0
	for l := 1; l <= t.maxlen; l++ {
		code = (code << 1) | br.getBit()
		d := code - t.first[l]
		if t.count[l] > 0 && d >= 0 && d < t.count[l] {
			return t.symVal[t.off[l]+d], nil
		}
	}
	return 0, errors.New("bsa/lz: invalid Huffman code")
}

func readLZCodeVal(br *lzBitReader) int {
	top := br.peek(3)
	br.read(3)
	if top < 7 {
		return top
	}
	extra := 0
	for br.getBit() != 0 {
		extra++
		if extra > lzMaxBits {
			break
		}
	}
	return 7 + extra
}

func readLZCodeLens(br *lzBitReader, n, cntBits, gap int) (*lzHTree, error) {
	cnt := br.read(cntBits)
	if cnt == 0 {
		return constLZHTree(br.read(cntBits)), nil
	}
	lens := make([]int, n)
	for i := 0; i < cnt; {
		v := readLZCodeVal(br)
		if i < n {
			lens[i] = v
		}
		i++
		if gap > 0 && i == gap {
			z := br.read(2)
			for z > 0 && i < n {
				lens[i] = 0
				i++
				z--
			}
		}
	}
	return buildLZHTree(lens)
}

func readLZLitLens(br *lzBitReader, meta *lzHTree) (*lzHTree, error) {
	cnt := br.read(9)
	if cnt == 0 {
		return constLZHTree(br.read(9)), nil
	}
	lens := make([]int, 510)
	for i := 0; i < cnt; {
		v, err := meta.decode(br)
		if err != nil {
			return nil, err
		}
		switch {
		case v > 2:
			if i < 510 {
				lens[i] = v - 2
			}
			i++
		case v == 0:
			if i < 510 {
				lens[i] = 0
			}
			i++
		case v == 1:
			run := br.read(4) + 3
			for run > 0 && i < 510 {
				lens[i] = 0
				i++
				run--
			}
		default:
			run := br.read(9) + 20
			for run > 0 && i < 510 {
				lens[i] = 0
				i++
				run--
			}
		}
	}
	return buildLZHTree(lens)
}

type lzRingState struct {
	ring [lzRingSize]byte
	wpos int
}

func (st *lzRingState) decode(packed []byte, outSize int) ([]byte, error) {
	if outSize == 0 {
		return nil, nil
	}
	br := &lzBitReader{data: packed}
	capHint := outSize
	if capHint > 1<<20 {
		capHint = 1 << 20
	}
	out := make([]byte, 0, capHint)
	maxBitsLimit := uint64(len(packed))*8 + 256

	n := br.read(16)
	for len(out) < outSize {
		if br.bitpos > maxBitsLimit {
			return nil, errors.New("bsa/lz: bitstream exhausted")
		}
		meta, err := readLZCodeLens(br, 19, 5, 3)
		if err != nil {
			return nil, err
		}
		lit, err := readLZLitLens(br, meta)
		if err != nil {
			return nil, err
		}
		distTree, err := readLZCodeLens(br, 17, 5, 0)
		if err != nil {
			return nil, err
		}

		for i := 0; i < n && len(out) < outSize; i++ {
			s, err := lit.decode(br)
			if err != nil {
				return nil, err
			}
			if s < 256 {
				b := byte(s)
				st.ring[st.wpos] = b
				st.wpos = (st.wpos + 1) & lzRingMask
				out = append(out, b)
			} else {
				length := s - 253
				d, err := distTree.decode(br)
				if err != nil {
					return nil, err
				}
				var dist int
				if d <= 1 {
					dist = d + 1
				} else {
					eb := d - 1
					dist = (1 << uint(eb)) + br.read(eb) + 1
				}
				for j := 0; j < length && len(out) < outSize; j++ {
					b := st.ring[(st.wpos-dist)&lzRingMask]
					st.ring[st.wpos] = b
					st.wpos = (st.wpos + 1) & lzRingMask
					out = append(out, b)
				}
			}
		}

		if len(out) >= outSize {
			break
		}
		n = br.read(16)
		if n == 0 && (br.bitpos>>3) >= uint64(len(packed)) {
			break
		}
	}

	return out, nil
}
