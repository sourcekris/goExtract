package ace

import (
	"encoding/binary"
	"errors"
)

// aceBitStream implements ACE's 32-bit little-endian-word, MSB-first bitstream.
// Up to 31 trailing zero bits beyond the end of input are peekable for
// fixed-width Huffman table lookups.
type aceBitStream struct {
	words  []uint32
	bitLen int
	bitPos int
}

func newAceBitStream(data []byte) *aceBitStream {
	nWords := (len(data) + 3) / 4
	words := make([]uint32, nWords+1) // +1 trailing zero word for safe peeking
	for i := 0; i < len(data)/4; i++ {
		words[i] = binary.LittleEndian.Uint32(data[i*4 : i*4+4])
	}
	if rem := len(data) % 4; rem != 0 {
		var tmp [4]byte
		copy(tmp[:], data[len(data)-rem:])
		words[nWords-1] = binary.LittleEndian.Uint32(tmp[:])
	}
	return &aceBitStream{
		words:  words,
		bitLen: nWords * 32,
	}
}

func (bs *aceBitStream) peekBits(n int) (uint32, error) {
	if n == 0 {
		return 0, nil
	}
	if n < 0 || n > 31 {
		return 0, errors.New("ace: invalid peek bit count")
	}
	if bs.bitPos+n > bs.bitLen+31 {
		return 0, errors.New("ace: unexpected EOF in bitstream")
	}
	wIdx := bs.bitPos >> 5
	off := bs.bitPos & 31
	if off+n <= 32 {
		return (bs.words[wIdx] << uint(off)) >> uint(32-n), nil
	}
	hi := (bs.words[wIdx] << uint(off)) >> uint(32-n)
	loBits := off + n - 32
	lo := bs.words[wIdx+1] >> uint(32-loBits)
	return hi | lo, nil
}

func (bs *aceBitStream) skipBits(n int) error {
	if bs.bitPos+n > bs.bitLen+31 {
		return errors.New("ace: skip past EOF in bitstream")
	}
	bs.bitPos += n
	return nil
}

func (bs *aceBitStream) readBits(n int) (uint32, error) {
	if bs.bitPos+n > bs.bitLen {
		return 0, errors.New("ace: unexpected EOF reading bits")
	}
	v, err := bs.peekBits(n)
	if err != nil {
		return 0, err
	}
	bs.bitPos += n
	return v, nil
}

func (bs *aceBitStream) readKnownWidthUint(bits int) (int, error) {
	if bits < 2 {
		return bits, nil
	}
	v, err := bs.readBits(bits - 1)
	if err != nil {
		return 0, err
	}
	return int(v) + (1 << uint(bits-1)), nil
}

func (bs *aceBitStream) readGolombRice(rBits int, signed bool) (int, error) {
	val := 0
	if rBits > 0 {
		v, err := bs.readBits(rBits)
		if err != nil {
			return 0, err
		}
		val = int(v)
	}
	const maxQuotient = 65536
	for q := 0; q < maxQuotient; q++ {
		b, err := bs.readBits(1)
		if err != nil {
			return 0, err
		}
		if b == 0 {
			break
		}
		val += 1 << uint(rBits)
	}
	if !signed {
		return val, nil
	}
	if val&1 != 0 {
		return -(val >> 1) - 1, nil
	}
	return val >> 1, nil
}
