package lzhuf

import (
	"errors"
	"io"

	"github.com/sourcekris/goExtract/pkg/codec/bitreader"
	"github.com/sourcekris/goExtract/pkg/codec/ringbuf"
)

const (
	lh1NChar   = 256 + 58 // 256 literals + 58 match lengths (3..60)
	lh1T       = lh1NChar*2 - 1
	lh1R       = lh1T - 1
	lh1MaxFreq = 0x8000
)

func lh1DCodeAndLen(n uint32) (dCode uint32, dLen int) {
	switch {
	case n < 32 || n >= 256:
		return 0, 3
	case n < 80:
		return (n - 16) >> 4, 4
	case n < 144:
		return (n - 48) >> 3, 5
	case n < 192:
		return (n - 96) >> 2, 6
	case n < 240:
		return (n - 144) >> 1, 7
	default:
		return n - 192, 8
	}
}

type lh1State struct {
	freq [lh1T + 1]uint16
	prnt [lh1T + lh1NChar]uint16
	son  [lh1T]uint16
}

func newLH1State() *lh1State {
	s := &lh1State{}
	for i := 0; i < lh1NChar; i++ {
		s.freq[i] = 1
		s.son[i] = uint16(i + lh1T)
		s.prnt[i+lh1T] = uint16(i)
	}
	i := 0
	for j := lh1NChar; j <= lh1R; j++ {
		s.freq[j] = s.freq[i] + s.freq[i+1]
		s.son[j] = uint16(i)
		s.prnt[i] = uint16(j)
		s.prnt[i+1] = uint16(j)
		i += 2
	}
	s.freq[lh1T] = 0xffff
	s.prnt[lh1R] = 0
	return s
}

func (s *lh1State) reconst() {
	j := 0
	for i := 0; i < lh1T; i++ {
		if s.son[i] >= lh1T {
			s.freq[j] = (s.freq[i] + 1) / 2
			s.son[j] = s.son[i]
			j++
		}
	}
	for i, j := 0, lh1NChar; j < lh1T; i, j = i+2, j+1 {
		f := s.freq[i] + s.freq[i+1]
		s.freq[j] = f
		k := j - 1
		for f < s.freq[k] {
			k--
		}
		k++
		copy(s.freq[k+1:j+1], s.freq[k:j])
		s.freq[k] = f
		copy(s.son[k+1:j+1], s.son[k:j])
		s.son[k] = uint16(i)
	}
	for i := 0; i < lh1T; i++ {
		k := int(s.son[i])
		s.prnt[k] = uint16(i)
		if k < lh1T {
			s.prnt[k+1] = uint16(i)
		}
	}
}

func (s *lh1State) update(c int) {
	if s.freq[lh1R] == lh1MaxFreq {
		s.reconst()
	}
	c = int(s.prnt[c+lh1T])
	for {
		s.freq[c]++
		k := s.freq[c]
		l := c + 1
		if k > s.freq[l] {
			for k > s.freq[l] {
				l++
			}
			l--
			s.freq[c] = s.freq[l]
			s.freq[l] = k

			i := int(s.son[c])
			s.prnt[i] = uint16(l)
			if i < lh1T {
				s.prnt[i+1] = uint16(l)
			}

			j := int(s.son[l])
			s.son[l] = uint16(i)
			s.prnt[j] = uint16(c)
			if j < lh1T {
				s.prnt[j+1] = uint16(c)
			}
			s.son[c] = uint16(j)
			c = l
		}
		c = int(s.prnt[c])
		if c == 0 {
			break
		}
	}
}

func (s *lh1State) decodeChar(br *bitreader.MSBReader) (int, error) {
	c := int(s.son[lh1R])
	for c < lh1T {
		b, err := br.ReadBit()
		if err != nil {
			return 0, err
		}
		c = int(s.son[c+int(b)])
	}
	c -= lh1T
	s.update(c)
	return c, nil
}

func decodePosition(br *bitreader.MSBReader) (int, error) {
	i, err := br.ReadBits(8)
	if err != nil {
		return 0, err
	}
	dCode, dLen := lh1DCodeAndLen(i)
	c := dCode << 6
	j := dLen - 2
	extra, err := br.ReadBits(j)
	if err != nil {
		return 0, err
	}
	i = ((i << uint(j)) | extra) & 0x3f
	return int(c | i), nil
}

// DecodeLH1 decompresses standard LHarc -lh1- (4 KiB LZSS + adaptive Huffman),
// used by ARX and MicroFox PUT (-lZ1-).
func DecodeLH1(r io.Reader, w io.Writer, origLen int64) error {
	_, err := decodeLH1WithInit(r, w, origLen, false)
	return err
}

// DecodeLH1Counted decompresses standard LHarc -lh1- and returns the exact
// number of compressed input bytes consumed.
func DecodeLH1Counted(r io.Reader, w io.Writer, origLen int64) (int64, error) {
	return decodeLH1WithInit(r, w, origLen, false)
}

// DecodeLZHUF decompresses classic Okumura LZHUF.C (4 KiB LZSS + adaptive
// Huffman where window [0..4035] is initialized to 0x20 spaces and [4036..4095]
// to 0x00 zeroes, starting at position 4036), used by Amiga LhWarp and AmiPack.
func DecodeLZHUF(r io.Reader, w io.Writer, origLen int64) error {
	_, err := decodeLH1WithInit(r, w, origLen, true)
	return err
}

func decodeLH1WithInit(r io.Reader, w io.Writer, origLen int64, zeroTail bool) (int64, error) {
	rb := ringbuf.New(4096, 0x20, w, origLen)
	if zeroTail {
		const startPos = 4096 - 60
		for i := startPos; i < 4096; i++ {
			rb.Buf[i] = 0
		}
		rb.Pos = startPos
	}
	br := bitreader.NewMSB(r)
	st := newLH1State()

	for !rb.Done() {
		c, err := st.decodeChar(br)
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return br.BytesConsumed(), err
		}
		if c < 256 {
			if err := rb.WriteByte(byte(c)); err != nil {
				return br.BytesConsumed(), err
			}
			continue
		}
		dist, err := decodePosition(br)
		if err != nil {
			return br.BytesConsumed(), err
		}
		length := c - 253
		if err := rb.CopyFromDist(dist+1, length); err != nil {
			return br.BytesConsumed(), err
		}
	}
	return br.BytesConsumed(), nil
}
