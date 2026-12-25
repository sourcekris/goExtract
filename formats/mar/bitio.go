package mar

import (
	"fmt"
	"io"

	"github.com/sourcekris/goExtract/pkg/codec/bitreader"
)

type bitReader struct {
	r *bitreader.MSBReader
}

func newBitReader(r io.Reader) *bitReader {
	return &bitReader{r: bitreader.NewMSB(r)}
}

func (br *bitReader) getBit() (int, error) {
	b, err := br.r.ReadBit()
	return int(b), err
}

func (br *bitReader) getBits(n int) (int, error) {
	if n <= 0 || n > 25 {
		return 0, fmt.Errorf("mar: invalid bit count %d", n)
	}
	v, err := br.r.ReadBits(n)
	return int(v), err
}
