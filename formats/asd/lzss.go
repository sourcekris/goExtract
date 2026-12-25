package asd

import (
	"bufio"
	"errors"
	"io"
)

const (
	v1BufferSize    = 4096
	v1DecoderMinHit = 3
)

// decompressV1 decodes an ASD 0.1.x LZSS solid stream.
func decompressV1(r io.Reader, disp *solidDispatcher) error {
	br := bufio.NewReader(r)

	extraByte, err := br.ReadByte()
	if err != nil {
		if errors.Is(err, io.EOF) && len(disp.hdr.files) == 0 {
			return nil
		}
		return err
	}
	asdExtra := int(extraByte)

	buffer := make([]byte, v1BufferSize)
	for i := range buffer {
		buffer[i] = '0'
	}
	bpos := 0

	for !disp.done() {
		control, err := br.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return err
		}

		for k := byte(128); ; k >>= 1 {
			if disp.done() {
				break
			}
			if control&k != 0 {
				var matchBuf [2]byte
				if _, err := io.ReadFull(br, matchBuf[:]); err != nil {
					if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
						return nil
					}
					return err
				}
				i := int(matchBuf[0])
				j := int(matchBuf[1])

				hit := (i >> 4) + v1DecoderMinHit
				if hit == 15+v1DecoderMinHit {
					hit += asdExtra
				}
				pos := ((i & 0x0f) * 256) + j

				for l := 0; l < hit; l++ {
					idx := ((bpos-pos-1)%v1BufferSize + v1BufferSize) % v1BufferSize
					mb := buffer[idx]
					if err := disp.writeByte(mb); err != nil {
						return err
					}
					buffer[bpos] = mb
					bpos = (bpos + 1) % v1BufferSize
					if disp.done() {
						break
					}
				}
			} else {
				lit, err := br.ReadByte()
				if err != nil {
					if errors.Is(err, io.EOF) {
						return nil
					}
					return err
				}
				if err := disp.writeByte(lit); err != nil {
					return err
				}
				buffer[bpos] = lit
				bpos = (bpos + 1) % v1BufferSize
			}
			if k == 1 {
				break
			}
		}
	}

	return nil
}
