package bsa

import "errors"

// Methods 2, 3, 5, 6: LZSS + dynamic canonical Huffman with persistent 64 KiB ring
// (ported from roytam1/bsabsn bsn_m23.c).

const (
	m23MaxBits  = 16
	m23RingSize = 65536
	m23RingMask = m23RingSize - 1
)

type m23BitReader struct {
	data   []byte
	bitpos uint64
	eof    bool
}

func (br *m23BitReader) getBit() int {
	byi := br.bitpos >> 3
	if byi >= uint64(len(br.data)) {
		br.eof = true
		br.bitpos++
		return 1
	}
	bit := int((br.data[byi] >> (7 - (br.bitpos & 7))) & 1)
	br.bitpos++
	return bit
}

func (br *m23BitReader) read(n int) int {
	v := 0
	for i := 0; i < n; i++ {
		v = (v << 1) | br.getBit()
	}
	return v
}

type m23Tree struct {
	maxlen   int
	count    [m23MaxBits + 1]int
	first    [m23MaxBits + 1]int
	off      [m23MaxBits + 1]int
	symVal   []int
	isConst  bool
	constSym int
}

func buildM23Tree(lens []int) (*m23Tree, error) {
	t := &m23Tree{}
	total := 0
	for _, l := range lens {
		if l < 0 || l > m23MaxBits {
			return nil, errors.New("bsa/m23: invalid code length")
		}
		if l > 0 {
			t.count[l]++
			total++
		}
		if l > t.maxlen {
			t.maxlen = l
		}
	}
	kraft := 0
	for l := 1; l <= t.maxlen; l++ {
		kraft += t.count[l] << uint(16-l)
	}
	if kraft != 65536 {
		return nil, errors.New("bsa/m23: invalid Huffman Kraft sum")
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

func constM23Tree(sym int) *m23Tree {
	return &m23Tree{isConst: true, constSym: sym}
}

func (t *m23Tree) decode(br *m23BitReader) (int, error) {
	if t.isConst {
		return t.constSym, nil
	}
	code := 0
	for l := 1; l <= t.maxlen; l++ {
		code = (code << 1) | br.getBit()
		if br.eof {
			return 0, errors.New("bsa/m23: unexpected EOF")
		}
		d := code - t.first[l]
		if t.count[l] > 0 && d >= 0 && d < t.count[l] {
			return t.symVal[t.off[l]+d], nil
		}
	}
	return 0, errors.New("bsa/m23: invalid Huffman code")
}

type m23Decoder struct {
	br       m23BitReader
	pre      *m23Tree
	lit      *m23Tree
	dist     *m23Tree
	blkCount int
	method   int
}

func (d *m23Decoder) readCodeVal() int {
	top := d.br.read(3)
	if top < 7 || d.br.eof {
		return top
	}
	extra := 0
	for d.br.getBit() != 0 {
		extra++
		if extra > m23MaxBits || d.br.eof {
			break
		}
	}
	return 7 + extra
}

func (d *m23Decoder) readPre(count, kbit, special int) (*m23Tree, error) {
	n := d.br.read(kbit)
	if d.br.eof {
		return nil, errors.New("bsa/m23: truncated pre-table")
	}
	if n == 0 {
		mval := d.br.read(kbit)
		if d.br.eof {
			return nil, errors.New("bsa/m23: truncated const pre-table")
		}
		return constM23Tree(mval), nil
	}
	lens := make([]int, count)
	for i := 0; i < n; {
		c := d.readCodeVal()
		if d.br.eof {
			return nil, errors.New("bsa/m23: truncated pre-table lengths")
		}
		if i < count {
			lens[i] = c
		}
		i++
		if i == special {
			v := d.br.read(2)
			if d.br.eof {
				return nil, errors.New("bsa/m23: truncated pre-table gap")
			}
			for v > 0 {
				if i < count {
					lens[i] = 0
				}
				i++
				v--
			}
		}
	}
	return buildM23Tree(lens)
}

func (d *m23Decoder) readLit() (*m23Tree, error) {
	n := d.br.read(9)
	if d.br.eof {
		return nil, errors.New("bsa/m23: truncated literal table")
	}
	if n == 0 {
		mval := d.br.read(9)
		if d.br.eof {
			return nil, errors.New("bsa/m23: truncated const literal table")
		}
		return constM23Tree(mval), nil
	}
	lens := make([]int, 510)
	for i := 0; i < n; {
		c, err := d.pre.decode(&d.br)
		if err != nil {
			return nil, err
		}
		if c > 2 {
			if i < 510 {
				lens[i] = c - 2
			}
			i++
			continue
		}
		var run int
		switch c {
		case 0:
			run = 1
		case 1:
			run = 3 + d.br.read(4)
		default:
			run = 0x14 + d.br.read(9)
		}
		if d.br.eof {
			return nil, errors.New("bsa/m23: truncated literal zero run")
		}
		for run > 0 {
			if i < 510 {
				lens[i] = 0
			}
			i++
			run--
		}
	}
	return buildM23Tree(lens)
}

func (d *m23Decoder) readHeader() error {
	d.blkCount = d.br.read(16)
	if d.br.eof {
		return errors.New("bsa/m23: truncated block header")
	}
	var err error
	d.pre, err = d.readPre(19, 5, 3)
	if err != nil {
		return err
	}
	d.lit, err = d.readLit()
	if err != nil {
		return err
	}
	d.dist, err = d.readPre(14, 4, -1)
	return err
}

func (d *m23Decoder) decodeExt() (int, error) {
	d.blkCount--
	if d.blkCount == 0 {
		if err := d.readHeader(); err != nil {
			return 0, err
		}
	}
	return d.lit.decode(&d.br)
}

func (d *m23Decoder) decodeDist(sym *int) (int, error) {
	c, err := d.dist.decode(&d.br)
	if err != nil {
		return 0, err
	}
	var base int
	if c > 0 {
		e := d.br.read(c - 1)
		if d.br.eof {
			return 0, errors.New("bsa/m23: truncated distance bits")
		}
		base = (1 << uint(c-1)) | e
	}

	switch d.method {
	case 2:
		if *sym >= 0x180 {
			base += 0x2000
			*sym -= 0x80
		}
	case 5:
		if *sym >= 0x180 {
			base += 0x2000
			*sym -= 0x80
		}
		if *sym == 0x17d {
			x, err := d.decodeExt()
			if err != nil {
				return 0, err
			}
			*sym += x
		}
	default: // methods 3 and 6
		switch {
		case *sym >= 0x1c0:
			base += 0x6000
			*sym -= 0xc0
		case *sym >= 0x180:
			base += 0x4000
			*sym -= 0x80
		case *sym >= 0x140:
			base += 0x2000
			*sym -= 0x40
		}
		if *sym == 0x13d {
			x, err := d.decodeExt()
			if err != nil {
				return 0, err
			}
			*sym += x
		}
	}
	return base, nil
}

type m23RingState struct {
	ring [m23RingSize]byte
	wpos int
}

func (st *m23RingState) decode(packed, trail []byte, outSize, method int) ([]byte, error) {
	if outSize == 0 {
		return nil, nil
	}
	inbuf := make([]byte, len(packed)+len(trail))
	copy(inbuf, packed)
	copy(inbuf[len(packed):], trail)

	d := &m23Decoder{
		br:       m23BitReader{data: inbuf},
		blkCount: 1,
		method:   method,
	}

	capHint := outSize
	if capHint > 1<<20 {
		capHint = 1 << 20
	}
	out := make([]byte, 0, capHint)

	for len(out) < outSize {
		d.blkCount--
		if d.blkCount == 0 {
			if err := d.readHeader(); err != nil {
				return nil, err
			}
		}
		if d.br.eof {
			break
		}
		s, err := d.lit.decode(&d.br)
		if err != nil {
			return nil, err
		}
		if s < 0x100 {
			b := byte(s)
			st.ring[st.wpos] = b
			st.wpos = (st.wpos + 1) & m23RingMask
			out = append(out, b)
		} else {
			sym := s
			base, err := d.decodeDist(&sym)
			if err != nil {
				return nil, err
			}
			length := sym - 0xfd
			if length < 3 || len(out)+length > outSize {
				return nil, errors.New("bsa/m23: invalid match length")
			}
			src := (st.wpos - 1 - base) & m23RingMask
			for k := 0; k < length; k++ {
				b := st.ring[src]
				st.ring[st.wpos] = b
				out = append(out, b)
				src = (src + 1) & m23RingMask
				st.wpos = (st.wpos + 1) & m23RingMask
			}
		}
	}

	return out, nil
}
