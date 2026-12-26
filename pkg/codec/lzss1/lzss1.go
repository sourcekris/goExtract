// Package lzss1 implements classic Okumura 4 KiB LZSS decompression
// (used by Microsoft SZDD/SZ/KWAJ and EDI Install EDILZSS).
package lzss1

import (
	"fmt"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
)

const (
	WindowSize = 4096
	windowMask = WindowSize - 1
)

// Decompress decodes an Okumura 4 KiB LZSS bitstream.
// initOffsetFromEnd is typically 18 (LZSS18: SZ, KWAJ:2, EDI Pack) or 16 (LZSS16: SZDD mode 'A').
// fillByte is the initial history buffer byte (typically 0x20 space).
// If lenKnown is true, decoding stops once expectedLen bytes are produced.
func Decompress(src []byte, initOffsetFromEnd int, fillByte byte, expectedLen int64, lenKnown bool) ([]byte, error) {
	var win [WindowSize]byte
	if fillByte != 0 {
		for i := range win {
			win[i] = fillByte
		}
	}
	curPos := (WindowSize - initOffsetFromEnd) & windowMask

	var out []byte
	if lenKnown && expectedLen > 0 {
		capHint, err := archiveutil.CheckOutputSize(expectedLen, 0)
		if err != nil {
			return nil, fmt.Errorf("lzss1: %w", err)
		}
		out = make([]byte, 0, capHint)
	}

	pos := 0
	for pos < len(src) {
		if lenKnown && int64(len(out)) >= expectedLen {
			break
		}
		flags := src[pos]
		pos++
		for bit := 0; bit < 8; bit++ {
			if lenKnown && int64(len(out)) >= expectedLen {
				break
			}
			if (flags>>uint(bit))&1 != 0 {
				if pos >= len(src) {
					return out, nil
				}
				b := src[pos]
				pos++
				win[curPos] = b
				curPos = (curPos + 1) & windowMask
				out = append(out, b)
				if _, err := archiveutil.CheckOutputSize(int64(len(out)), 0); err != nil {
					return nil, fmt.Errorf("lzss1: %w", err)
				}
			} else {
				if pos+2 > len(src) {
					return out, nil
				}
				x0 := int(src[pos])
				x1 := int(src[pos+1])
				pos += 2
				matchPos := ((x1 & 0xf0) << 4) | x0
				matchLen := (x1 & 0x0f) + 3
				for k := 0; k < matchLen; k++ {
					if lenKnown && int64(len(out)) >= expectedLen {
						break
					}
					b := win[(matchPos+k)&windowMask]
					win[curPos] = b
					curPos = (curPos + 1) & windowMask
					out = append(out, b)
				}
				if _, err := archiveutil.CheckOutputSize(int64(len(out)), 0); err != nil {
					return nil, fmt.Errorf("lzss1: %w", err)
				}
			}
		}
	}
	return out, nil
}
