package mar

import (
	"errors"
	"fmt"
	"io"
)

const (
	lz77SymbolNb = 0x320
	lz77LenMin   = 3
	lz77LenMax   = 259
)

type lz77Range struct {
	start int
	code  int
	len   int
}

var lz77Info = [32]lz77Range{
	{0x0000, 0, 0}, {0x0001, 1, 0}, {0x0002, 2, 0}, {0x0003, 3, 0},
	{0x0004, 4, 1}, {0x0006, 5, 1}, {0x0008, 6, 2}, {0x000C, 7, 2},
	{0x0010, 8, 3}, {0x0018, 9, 3}, {0x0020, 10, 4}, {0x0030, 11, 4},
	{0x0040, 12, 5}, {0x0060, 13, 5}, {0x0080, 14, 6}, {0x00C0, 15, 6},
	{0x0100, 16, 7}, {0x0180, 17, 7}, {0x0200, 18, 8}, {0x0300, 19, 8},
	{0x0400, 20, 9}, {0x0600, 21, 9}, {0x0800, 22, 10}, {0x0C00, 23, 10},
	{0x1000, 24, 11}, {0x1800, 25, 11}, {0x2000, 26, 12}, {0x3000, 27, 12},
	{0x4000, 28, 13}, {0x6000, 29, 13}, {0x8000, 30, 14}, {0xC000, 31, 14},
}

func decodeLZ77(br *bitReader, out []byte) error {
	i := 0
	n := len(out)
	lastDist := 1
	ht := newHufTable(lz77SymbolNb, lenMax, formatHuffman)

	for {
		bit, err := br.getBit()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return err
		}
		if bit == 0 {
			break
		}

		symbolNb, err := br.getBits(16)
		if err != nil {
			return err
		}
		symbolNb++

		if err := ht.getLens(br); err != nil {
			return err
		}
		if err := ht.compCodes(); err != nil {
			return err
		}
		if err := ht.compDecodeTable(); err != nil {
			return err
		}

		for s := 0; s < symbolNb; s++ {
			code, err := ht.getHufSym(br)
			if err != nil {
				return err
			}

			if code >= 0x100 {
				code -= 0x100
				lenCode := code >> 5
				distCode := code & 0x1F
				if lenCode >= len(lz77Info) || distCode >= len(lz77Info) {
					return fmt.Errorf("mar: invalid LZ77 symbol code %d", code)
				}

				var length, lenLen int
				if lenCode < 16 {
					length = lz77Info[lenCode].start + lz77LenMin
					lenLen = lz77Info[lenCode].len
				} else {
					length = lz77LenMax
					lenLen = 0
				}

				dist := lz77Info[distCode].start
				distLen := lz77Info[distCode].len

				if lenLen != 0 {
					extra, err := br.getBits(lenLen)
					if err != nil {
						return err
					}
					length += extra
				}
				if distLen != 0 {
					extra, err := br.getBits(distLen)
					if err != nil {
						return err
					}
					dist += extra
				}

				if dist == 0 {
					dist = lastDist
				} else {
					lastDist = dist
				}

				if dist <= 0 || dist > i {
					return fmt.Errorf("mar: invalid LZ77 match distance %d at pos %d", dist, i)
				}

				for k := 0; k < length; k++ {
					if i >= n {
						return fmt.Errorf("mar: LZ77 output buffer overflow")
					}
					out[i] = out[i-dist]
					i++
				}
			} else {
				if i >= n {
					return fmt.Errorf("mar: LZ77 output buffer overflow")
				}
				out[i] = byte(code)
				i++
			}
		}
	}
	return nil
}
