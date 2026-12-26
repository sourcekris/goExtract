package nufx

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
)

const nufxChunkSize = 4096

// shrinkItLZW implements Apple II ShrinkIt LZW/1 (no clear code) and LZW/2
// (code 256 = clear code, persistent dictionary across consecutive LZW chunks).
// Both variants use LSB-first, 9..12-bit, early-change Welch LZW with
// firstDynCode = 257.
type shrinkItLZW struct {
	allowClear bool
	parent     [4096]uint16
	val        [4096]byte
	used       [4096]bool
	stack      [4096]byte
	currBits   int
	nextCode   int
	haveOld    bool
	oldCode    int
	lastFirst  byte
}

func newShrinkItLZW(allowClear bool) *shrinkItLZW {
	d := &shrinkItLZW{allowClear: allowClear}
	d.reset()
	return d
}

func (d *shrinkItLZW) reset() {
	for i := 0; i < 256; i++ {
		d.val[i] = byte(i)
		d.used[i] = true
	}
	for i := 256; i < 4096; i++ {
		d.used[i] = false
	}
	d.currBits = 9
	d.nextCode = 257
	d.haveOld = false
	d.oldCode = 0
	d.lastFirst = 0
}

// decodeChunk reads LSB-first codes from src until expectedLen bytes are written
// (for LZW/1) or until src is exhausted (for LZW/2 where chunk byte length is known).
// Returns the decoded bytes and exact number of input bytes consumed.
func (d *shrinkItLZW) decodeChunk(src []byte, expectedLen int, stopAtExpected bool) ([]byte, int, error) {
	if expectedLen < 0 || expectedLen > nufxChunkSize {
		return nil, 0, fmt.Errorf("nufx/lzw: invalid intermediate chunk length %d", expectedLen)
	}
	out := make([]byte, 0, expectedLen)

	pos := 0
	var bitBuf uint32
	nbits := 0

	readCode := func(width int) (int, bool) {
		for nbits < width {
			if pos >= len(src) {
				return 0, false
			}
			bitBuf |= uint32(src[pos]) << uint(nbits)
			pos++
			nbits += 8
		}
		code := int(bitBuf & ((uint32(1) << uint(width)) - 1))
		bitBuf >>= uint(width)
		nbits -= width
		return code, true
	}

	emit := func(code int) error {
		sp := 0
		c := code
		for {
			if c < 0 || c >= 4096 || !d.used[c] {
				return fmt.Errorf("nufx/lzw: invalid code %d", c)
			}
			if sp >= 4096 {
				return errors.New("nufx/lzw: stack overflow")
			}
			d.stack[sp] = d.val[c]
			sp++
			if c < 256 {
				d.lastFirst = d.val[c]
				break
			}
			c = int(d.parent[c])
		}
		for i := sp - 1; i >= 0; i-- {
			if len(out) >= expectedLen {
				if stopAtExpected {
					break
				}
				return fmt.Errorf("nufx/lzw: decoded output exceeds chunk length %d", expectedLen)
			}
			out = append(out, d.stack[i])
		}
		return nil
	}

	addDict := func(parent int, val byte) {
		if d.nextCode < 4096 {
			d.parent[d.nextCode] = uint16(parent)
			d.val[d.nextCode] = val
			d.used[d.nextCode] = true
			d.nextCode++
		}
		// Early-change: increment code width when nextCode >= (1<<currBits)-1.
		if d.currBits < 12 && d.nextCode >= (1<<uint(d.currBits))-1 {
			d.currBits++
		}
	}

	for {
		if stopAtExpected && len(out) >= expectedLen {
			break
		}
		code, ok := readCode(d.currBits)
		if !ok {
			break
		}
		if code == 256 {
			if !d.allowClear {
				return nil, pos, errors.New("nufx/lzw1: unexpected code 256")
			}
			d.reset()
			continue
		}
		if !d.haveOld {
			if err := emit(code); err != nil {
				return nil, pos, err
			}
			d.oldCode = code
			d.haveOld = true
			continue
		}
		if code < 4096 && d.used[code] {
			if err := emit(code); err != nil {
				return nil, pos, err
			}
			addDict(d.oldCode, d.lastFirst)
			d.oldCode = code
		} else if code == d.nextCode && d.nextCode < 4096 {
			addDict(d.oldCode, d.lastFirst)
			if err := emit(code); err != nil {
				return nil, pos, err
			}
			d.oldCode = code
		} else {
			return nil, pos, fmt.Errorf("nufx/lzw: bad code %d (next=%d)", code, d.nextCode)
		}
	}

	if len(out) != expectedLen {
		return nil, pos, fmt.Errorf("nufx/lzw: decoded %d bytes, expected %d", len(out), expectedLen)
	}
	// Any whole unread bytes already pulled into bitBuf (should be 0 because we
	// only read 1 byte at a time until nbits >= width, so nbits < 8) are not over-consumed.
	return out, pos, nil
}

func decodeShrinkItRLE(src []byte, rleChar byte) ([]byte, error) {
	out := make([]byte, 0, nufxChunkSize)
	for i := 0; i < len(src) && len(out) < nufxChunkSize; {
		b := src[i]
		i++
		if b != rleChar {
			out = append(out, b)
			continue
		}
		if i+2 > len(src) {
			return nil, errors.New("nufx/rle: truncated escape sequence")
		}
		val := src[i]
		cnt := int(src[i+1]) + 1
		i += 2
		if len(out)+cnt > nufxChunkSize {
			return nil, fmt.Errorf("nufx/rle: run overflows 4096-byte chunk (%d + %d)", len(out), cnt)
		}
		for k := 0; k < cnt; k++ {
			out = append(out, val)
		}
	}
	if len(out) != nufxChunkSize {
		return nil, fmt.Errorf("nufx/rle: decoded %d bytes, expected %d", len(out), nufxChunkSize)
	}
	return out, nil
}

// decodeLZW1 decompresses ShrinkIt LZW/1 (NuFX method 2).
func decodeLZW1(raw []byte, origLen int64) ([]byte, error) {
	if origLen == 0 {
		return []byte{}, nil
	}
	if len(raw) < 4 {
		return nil, errors.New("nufx/lzw1: truncated header")
	}
	wantCRC := binary.LittleEndian.Uint16(raw[0:2])
	// raw[2] is volume number
	rleChar := raw[3]
	pos := 4

	out, err := archiveutil.AllocOutput(origLen)
	if err != nil {
		return nil, err
	}
	written := int64(0)
	var gotCRC uint16

	for written < origLen {
		if pos+3 > len(raw) {
			return nil, errors.New("nufx/lzw1: truncated chunk header")
		}
		intermedLen := int(binary.LittleEndian.Uint16(raw[pos : pos+2]))
		usesLZW := raw[pos+2] != 0
		pos += 3
		if intermedLen == 0 || intermedLen > nufxChunkSize {
			return nil, fmt.Errorf("nufx/lzw1: invalid intermediate chunk length %d", intermedLen)
		}
		usesRLE := intermedLen != nufxChunkSize

		var intermed []byte
		if usesLZW {
			dec := newShrinkItLZW(false)
			var consumed int
			intermed, consumed, err = dec.decodeChunk(raw[pos:], intermedLen, true)
			if err != nil {
				return nil, err
			}
			pos += consumed
		} else {
			if pos+intermedLen > len(raw) {
				return nil, errors.New("nufx/lzw1: truncated raw chunk")
			}
			intermed = raw[pos : pos+intermedLen]
			pos += intermedLen
		}

		var chunk []byte
		if usesRLE {
			chunk, err = decodeShrinkItRLE(intermed, rleChar)
			if err != nil {
				return nil, err
			}
		} else {
			chunk = intermed
		}

		gotCRC = crc16.UpdateXMODEM(gotCRC, chunk)

		rem := origLen - written
		if rem > nufxChunkSize {
			rem = nufxChunkSize
		}
		copy(out[written:written+rem], chunk[:rem])
		written += rem
	}

	if gotCRC != wantCRC {
		return nil, fmt.Errorf("nufx/lzw1: internal CRC-16 mismatch (expected %04X, got %04X)", wantCRC, gotCRC)
	}
	return out, nil
}

// decodeLZW2 decompresses ShrinkIt LZW/2 (NuFX method 3).
func decodeLZW2(raw []byte, origLen int64) ([]byte, error) {
	if origLen == 0 {
		return []byte{}, nil
	}
	if len(raw) < 2 {
		return nil, errors.New("nufx/lzw2: truncated header")
	}
	// raw[0] is volume number
	rleChar := raw[1]
	pos := 2

	out, err := archiveutil.AllocOutput(origLen)
	if err != nil {
		return nil, err
	}
	written := int64(0)
	var dec *shrinkItLZW
	needClear := false

	for written < origLen {
		if pos+2 > len(raw) {
			return nil, errors.New("nufx/lzw2: truncated chunk header")
		}
		w := binary.LittleEndian.Uint16(raw[pos : pos+2])
		pos += 2
		usesLZW := (w & 0x8000) != 0
		intermedLen := int(w & 0x1FFF)
		if intermedLen == 0 || intermedLen > nufxChunkSize {
			return nil, fmt.Errorf("nufx/lzw2: invalid intermediate chunk length %d", intermedLen)
		}
		usesRLE := intermedLen != nufxChunkSize

		var intermed []byte
		if usesLZW {
			if pos+2 > len(raw) {
				return nil, errors.New("nufx/lzw2: truncated LZW chunk length")
			}
			totalChunkLen := int(binary.LittleEndian.Uint16(raw[pos : pos+2]))
			pos += 2
			cmprLen := totalChunkLen - 4
			if cmprLen < 0 || pos+cmprLen > len(raw) {
				return nil, fmt.Errorf("nufx/lzw2: invalid LZW chunk length %d", totalChunkLen)
			}
			if dec == nil {
				dec = newShrinkItLZW(true)
			} else if needClear {
				dec.reset()
			}
			needClear = false
			intermed, _, err = dec.decodeChunk(raw[pos:pos+cmprLen], intermedLen, false)
			if err != nil {
				return nil, err
			}
			pos += cmprLen
		} else {
			if pos+intermedLen > len(raw) {
				return nil, errors.New("nufx/lzw2: truncated raw chunk")
			}
			intermed = raw[pos : pos+intermedLen]
			pos += intermedLen
			if dec != nil {
				needClear = true
			}
		}

		var chunk []byte
		if usesRLE {
			chunk, err = decodeShrinkItRLE(intermed, rleChar)
			if err != nil {
				return nil, err
			}
		} else {
			chunk = intermed
		}

		rem := origLen - written
		if rem > nufxChunkSize {
			rem = nufxChunkSize
		}
		copy(out[written:written+rem], chunk[:rem])
		written += rem
	}
	return out, nil
}

// Ensure bytes is referenced cleanly if needed in future helpers.
var _ = bytes.Equal
