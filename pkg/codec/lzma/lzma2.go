package lzma

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// ParseLZMA2DictSize decodes the 1-byte LZMA2 dictionary size property (0..40).
func ParseLZMA2DictSize(prop byte) (int, error) {
	if prop > 40 {
		return 0, fmt.Errorf("lzma2: invalid dict property %d", prop)
	}
	if prop == 40 {
		return maxDictCap, nil
	}
	sz := (2 | uint64(prop&1)) << uint(prop/2+11)
	if sz > uint64(maxDictCap) {
		return maxDictCap, nil
	}
	return int(sz), nil
}

// NewLZMA2Reader returns a streaming io.Reader that decodes an LZMA2 chunked
// stream with the given dictionary size (in bytes).
func NewLZMA2Reader(r io.Reader, dictSize int) io.Reader {
	return &lzma2Reader{
		r:         r,
		dict:      newDictionary(dictSize),
		needDict:  true,
		needProps: true,
		needState: true,
	}
}

type lzma2Reader struct {
	r         io.Reader
	dict      *dictionary
	ds        *decoderState
	needDict  bool
	needProps bool
	needState bool
	pending   bytes.Buffer
	eof       bool
	err       error
}

func (l *lzma2Reader) Read(p []byte) (int, error) {
	for l.pending.Len() == 0 {
		if l.err != nil {
			return 0, l.err
		}
		if l.eof {
			return 0, io.EOF
		}
		if err := l.nextChunk(); err != nil {
			if errors.Is(err, io.EOF) {
				l.eof = true
				return 0, io.EOF
			}
			l.err = err
			return 0, err
		}
	}
	return l.pending.Read(p)
}

func (l *lzma2Reader) nextChunk() error {
	var ctrlBuf [1]byte
	if _, err := io.ReadFull(l.r, ctrlBuf[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return io.ErrUnexpectedEOF
		}
		return err
	}
	ctrl := ctrlBuf[0]

	// 0x00: End of LZMA2 stream.
	if ctrl == 0x00 {
		return io.EOF
	}

	// 0x01 or 0x02: Uncompressed chunk.
	if ctrl == 0x01 || ctrl == 0x02 {
		if ctrl == 0x01 {
			l.dict.reset()
			l.needDict = false
			l.needState = true
		} else if l.needDict {
			return errors.New("lzma2: uncompressed chunk without dictionary reset")
		}
		var szBuf [2]byte
		if _, err := io.ReadFull(l.r, szBuf[:]); err != nil {
			return fmt.Errorf("lzma2: read uncompressed size: %w", err)
		}
		uSize := int(binary.BigEndian.Uint16(szBuf[:])) + 1
		raw := make([]byte, uSize)
		if _, err := io.ReadFull(l.r, raw); err != nil {
			return fmt.Errorf("lzma2: read uncompressed payload: %w", err)
		}
		for _, b := range raw {
			l.dict.putByte(b)
		}
		l.pending.Write(raw)
		return nil
	}

	if ctrl < 0x80 {
		return fmt.Errorf("lzma2: invalid control byte 0x%02x", ctrl)
	}

	// 0x80..0xFF: LZMA1 compressed chunk.
	resetMode := (ctrl >> 5) & 0x03
	var hdr [4]byte
	if _, err := io.ReadFull(l.r, hdr[:]); err != nil {
		return fmt.Errorf("lzma2: read chunk header: %w", err)
	}
	uSize := ((int64(ctrl&0x1F) << 16) | int64(binary.BigEndian.Uint16(hdr[0:2]))) + 1
	cSize := int(binary.BigEndian.Uint16(hdr[2:4])) + 1

	if resetMode >= 2 {
		var pBuf [1]byte
		if _, err := io.ReadFull(l.r, pBuf[:]); err != nil {
			return fmt.Errorf("lzma2: read props byte: %w", err)
		}
		props, err := ParseProperties(pBuf[0])
		if err != nil {
			return err
		}
		if l.ds == nil {
			l.ds = newDecoderState(props, l.dict)
		} else {
			l.ds.setProperties(props)
		}
		l.needProps = false
	} else if l.needProps || l.ds == nil {
		return errors.New("lzma2: missing initial LZMA properties")
	}

	if resetMode == 3 {
		l.dict.reset()
		l.needDict = false
	} else if l.needDict {
		return errors.New("lzma2: missing initial dictionary reset")
	}

	if resetMode >= 1 {
		l.ds.resetState()
		l.needState = false
	} else if l.needState {
		return errors.New("lzma2: missing state reset after uncompressed reset")
	}

	comp := make([]byte, cSize)
	if _, err := io.ReadFull(l.r, comp); err != nil {
		return fmt.Errorf("lzma2: read compressed chunk: %w", err)
	}

	var rd rangeDecoder
	if err := rd.init(bytes.NewReader(comp)); err != nil {
		return err
	}
	l.pending.Grow(int(uSize))
	if err := l.ds.decodeInto(&rd, &l.pending, uSize, 0); err != nil {
		return err
	}
	return nil
}
