// Package lzstac implements the Stac Electronics LZS (LZStac) sliding-window
// decompressor used by LZS221 ("sTaC"), Symantec NPack ("MSTSM"), and related
// DOS/network compression formats.
package lzstac

import (
	"bytes"
	"fmt"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
)

const (
	ringSize    = 2048
	ringMask    = ringSize - 1
	maxMatchLen = 0x80000000
)

// Options configures LZStac stream decoding.
type Options struct {
	// SingleBlock stops after decoding at most one LZS block (used by NPack).
	SingleBlock bool
	// DisallowZeroBlocks treats an empty input slice as an error.
	DisallowZeroBlocks bool
	// MaxOutput bounds the decompressed byte count; <= 0 uses archiveutil.DefaultMaxMemberBytes.
	MaxOutput int64
}

type bitReader struct {
	src      []byte
	bytePos  int
	bitBuf   uint32
	bitCount uint
}

func (b *bitReader) readBits(n uint) (uint32, error) {
	for b.bitCount < n {
		if b.bytePos >= len(b.src) {
			return 0, fmt.Errorf("lzstac: unexpected EOF")
		}
		b.bitBuf = (b.bitBuf << 8) | uint32(b.src[b.bytePos])
		b.bytePos++
		b.bitCount += 8
	}
	b.bitCount -= n
	return (b.bitBuf >> b.bitCount) & ((1 << n) - 1), nil
}

func (b *bitReader) skipToByteBoundary() {
	b.bitCount = 0
	b.bitBuf = 0
}

// Decode decompresses an LZStac stream and returns the decoded bytes and the
// number of input bytes consumed.
func Decode(src []byte, opts Options) ([]byte, int, error) {
	maxOut := opts.MaxOutput
	if maxOut <= 0 {
		maxOut = archiveutil.DefaultMaxMemberBytes
	}

	br := &bitReader{src: src}
	var ring [ringSize]byte
	var curpos int
	var out bytes.Buffer
	blockCount := 0

	for {
		if blockCount == 0 && len(src) == 0 && !opts.DisallowZeroBlocks {
			break
		}
		if blockCount > 0 && opts.SingleBlock {
			break
		}

		if err := decodeBlock(br, &ring, &curpos, &out, maxOut); err != nil {
			return nil, br.bytePos, err
		}
		blockCount++
		if br.bytePos >= len(src) {
			break
		}
	}
	return out.Bytes(), br.bytePos, nil
}

func decodeBlock(br *bitReader, ring *[ringSize]byte, curpos *int, out *bytes.Buffer, maxOut int64) error {
	defer br.skipToByteBoundary()

	for {
		flag, err := br.readBits(1)
		if err != nil {
			return fmt.Errorf("lzstac: end-of-block marker not found: %w", err)
		}
		if flag == 0 {
			lit, err := br.readBits(8)
			if err != nil {
				return err
			}
			if int64(out.Len())+1 > maxOut {
				return fmt.Errorf("lzstac: output exceeds limit (%d bytes)", maxOut)
			}
			b := byte(lit)
			out.WriteByte(b)
			ring[*curpos&ringMask] = b
			*curpos++
			continue
		}

		// Match or end-of-block marker.
		shortOff, err := br.readBits(1)
		if err != nil {
			return err
		}
		var offset uint32
		if shortOff == 0 {
			offCode, err := br.readBits(11)
			if err != nil {
				return err
			}
			if offCode == 0 {
				return fmt.Errorf("lzstac: invalid 11-bit zero offset")
			}
			offset = offCode - 1
		} else {
			offCode, err := br.readBits(7)
			if err != nil {
				return err
			}
			if offCode == 0 {
				// Stop code: end of block.
				return nil
			}
			offset = offCode - 1
		}

		// Match length prefix code:
		// 00 -> 2, 01 -> 3, 10 -> 4, 1100 -> 5, 1101 -> 6, 1110 -> 7, 1111 -> 8 + 4-bit nibbles.
		v, err := br.readBits(2)
		if err != nil {
			return err
		}
		var matchLen int
		if v < 3 {
			matchLen = int(v) + 2
		} else {
			v2, err := br.readBits(2)
			if err != nil {
				return err
			}
			if v2 < 3 {
				matchLen = int(v2) + 5
			} else {
				matchLen = 8
				for {
					nib, err := br.readBits(4)
					if err != nil {
						return err
					}
					matchLen += int(nib)
					if matchLen > maxMatchLen {
						return fmt.Errorf("lzstac: match length overflow")
					}
					if nib < 15 {
						break
					}
				}
			}
		}

		if int64(out.Len())+int64(matchLen) > maxOut {
			return fmt.Errorf("lzstac: output exceeds limit (%d bytes)", maxOut)
		}
		histPos := *curpos - 1 - int(offset)
		for i := 0; i < matchLen; i++ {
			b := ring[(histPos+i)&ringMask]
			out.WriteByte(b)
			ring[*curpos&ringMask] = b
			*curpos++
		}
	}
}
