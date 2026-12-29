package lzwstd

import (
	"errors"
	"fmt"
	"io"

	"github.com/sourcekris/goExtract/pkg/codec/bitreader"
)

// Config parameterizes standard variable-width Welch LZW decoding.
type Config struct {
	LSB            bool // true for LSB-first (Zoo LZD, MDCD, Unix compress), false for MSB-first (DWC)
	MinBits        int  // initial code width (default 9)
	MaxBits        int  // maximum code width (e.g. 12, 13, 14)
	ClearCode      int  // e.g. 256 for Zoo LZD; -1 if none
	StopCode       int  // e.g. 257 for Zoo LZD; -1 if none
	FirstDynCode   int  // first dynamically assigned code (e.g. 258 for Zoo LZD, 256 for DWC)
	EarlyChange    bool  // increment code size one entry earlier (DWC, TIFF)
	BlockMode      bool  // Unix compress 8-code block alignment on code-width change & ClearCode
	DWCSpecialMode       bool  // DWC reads a 3-bit special code every 512 codes starting at code 256
	TolerateTrailingJunk bool  // stop cleanly instead of erroring on bad trailing codes (e.g. ArcFS 0x88)
	ExpectedLen          int64 // >= 0 to stop once expected output bytes have been written; -1 if unknown
}

// UnixCompressConfig returns the LZW configuration used by Unix compress, ARC method 8 (12-bit),
// and ARC method 9 / Squashed (13-bit).
func UnixCompressConfig(maxBits int, expectedLen int64) Config {
	return Config{
		LSB:          true,
		MinBits:      9,
		MaxBits:      maxBits,
		ClearCode:    256,
		StopCode:     -1,
		FirstDynCode: 257,
		EarlyChange:  false,
		BlockMode:    true,
		ExpectedLen:  expectedLen,
	}
}

// ZooLZDConfig returns the LZW configuration used by Zoo (method 1) and MDCD (method 1).
func ZooLZDConfig(expectedLen int64) Config {
	return Config{
		LSB:          true,
		MinBits:      9,
		MaxBits:      13,
		ClearCode:    256,
		StopCode:     257,
		FirstDynCode: 258,
		EarlyChange:  false,
		ExpectedLen:  expectedLen,
	}
}

// DWCConfig returns the LZW configuration used by DWC archives (method 1).
func DWCConfig(expectedLen int64) Config {
	return Config{
		LSB:            false,
		MinBits:        9,
		MaxBits:        15,
		ClearCode:      -1,
		StopCode:       -1,
		FirstDynCode:   256,
		EarlyChange:    true,
		DWCSpecialMode: true,
		ExpectedLen:    expectedLen,
	}
}

type entry struct {
	parent uint16
	value  byte
	used   bool
}

// Decode decompresses an LZW stream from r into w according to cfg.
func Decode(r io.Reader, w io.Writer, cfg Config) error {
	if cfg.DWCSpecialMode {
		return decodeDWC(r, w, cfg.ExpectedLen)
	}
	if cfg.MinBits == 0 {
		cfg.MinBits = 9
	}
	if cfg.MaxBits < cfg.MinBits || cfg.MaxBits > 16 {
		return fmt.Errorf("lzwstd: invalid bit range [%d..%d]", cfg.MinBits, cfg.MaxBits)
	}

	var readBits func(int) (uint32, error)
	if cfg.LSB {
		br := bitreader.NewLSB(r)
		readBits = br.ReadBits
	} else {
		br := bitreader.NewMSB(r)
		readBits = br.ReadBits
	}

	capSize := 1 << uint(cfg.MaxBits)
	tab := make([]entry, capSize)
	stack := make([]byte, capSize)

	var currBits int
	var nextCode int
	var haveOld bool
	var oldCode int
	var lastFirst byte
	var groupCodes int

	alignBlock := func(width int) error {
		if !cfg.BlockMode {
			return nil
		}
		if rem := groupCodes % 8; rem != 0 {
			skip := (8 - rem) * width
			for skip > 0 {
				chunk := skip
				if chunk > 16 {
					chunk = 16
				}
				if _, err := readBits(chunk); err != nil {
					if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
						groupCodes = 0
						return nil
					}
					return err
				}
				skip -= chunk
			}
		}
		groupCodes = 0
		return nil
	}

	reset := func() {
		for i := 0; i < 256; i++ {
			tab[i] = entry{value: byte(i), used: true}
		}
		for i := 256; i < capSize; i++ {
			tab[i] = entry{}
		}
		currBits = cfg.MinBits
		nextCode = cfg.FirstDynCode
		haveOld = false
		oldCode = 0
		lastFirst = 0
		groupCodes = 0
	}
	reset()

	var written int64
	emit := func(code int) error {
		sp := 0
		c := code
		for {
			if c < 0 || c >= capSize || !tab[c].used {
				return fmt.Errorf("lzwstd: invalid code %d", c)
			}
			if sp >= capSize {
				return errors.New("lzwstd: decode stack overflow")
			}
			stack[sp] = tab[c].value
			sp++
			if c < 256 {
				lastFirst = tab[c].value
				break
			}
			c = int(tab[c].parent)
		}

		// Reverse stack into output chunk.
		out := make([]byte, sp)
		for i := 0; i < sp; i++ {
			out[i] = stack[sp-1-i]
		}
		if cfg.ExpectedLen >= 0 && written+int64(len(out)) > cfg.ExpectedLen {
			out = out[:cfg.ExpectedLen-written]
		}
		if len(out) > 0 {
			if _, err := w.Write(out); err != nil {
				return err
			}
			written += int64(len(out))
		}
		return nil
	}

	addDict := func(parent int, val byte) error {
		if nextCode < capSize {
			tab[nextCode] = entry{
				parent: uint16(parent),
				value:  val,
				used:   true,
			}
			nextCode++
		}
		maxForWidth := (1 << uint(currBits)) - 1
		bump := false
		if cfg.EarlyChange {
			bump = nextCode >= maxForWidth && currBits < cfg.MaxBits
		} else if cfg.BlockMode && cfg.MaxBits == 9 && currBits == 9 && nextCode > maxForWidth {
			// Historical BSD compress / ncompress quirk: when maxbits == 9, maxcode
			// starts at (1<<9)-1 = 511 rather than 512, so hitting free_ent == 512
			// triggers a one-time width bump to 10 bits (and 8-code alignment) until CLEAR.
			bump = true
		} else {
			bump = nextCode > maxForWidth && currBits < cfg.MaxBits
		}
		if bump {
			oldWidth := currBits
			currBits++
			if err := alignBlock(oldWidth); err != nil {
				return err
			}
		}
		return nil
	}

	var codeCounter int64
	specialPending := false

	for {
		if cfg.ExpectedLen >= 0 && written >= cfg.ExpectedLen {
			return nil
		}

		width := currBits
		if specialPending && cfg.DWCSpecialMode {
			width = 3
		}
		rawCode, err := readBits(width)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil
			}
			return err
		}
		code := int(rawCode)

		if specialPending && cfg.DWCSpecialMode {
			specialPending = false
			if code != 0 {
				return fmt.Errorf("lzwstd: unsupported DWC special code %d", code)
			}
			continue
		}
		groupCodes++

		if cfg.ClearCode >= 0 && code == cfg.ClearCode {
			oldWidth := currBits
			if err := alignBlock(oldWidth); err != nil {
				return err
			}
			reset()
			continue
		}
		if cfg.StopCode >= 0 && code == cfg.StopCode {
			return nil
		}

		if !haveOld {
			if err := emit(code); err != nil {
				return err
			}
			oldCode = code
			haveOld = true
		} else if code < capSize && tab[code].used {
			if err := emit(code); err != nil {
				return err
			}
			if err := addDict(oldCode, lastFirst); err != nil {
				return err
			}
			oldCode = code
		} else if code == nextCode && nextCode < capSize {
			// Classic KwKwK case.
			if err := addDict(oldCode, lastFirst); err != nil {
				return err
			}
			if err := emit(code); err != nil {
				return err
			}
			oldCode = code
		} else {
			if cfg.TolerateTrailingJunk {
				return nil
			}
			return fmt.Errorf("lzwstd: bad code %d (next=%d)", code, nextCode)
		}

		codeCounter++
	}
}

// dwcBitReader mirrors DWC.EXE's 16-bit big-endian word-buffered MSB bitstream
// (disassembled from DWC.EXE @ 0x5246 and 0x5a39..0x5cd1).
type dwcBitReader struct {
	data []byte
	off  int
	word uint16
	used int // bits already consumed from word (0..16); 16 means load next word
}

func (b *dwcBitReader) readBits(n int) (int, error) {
	if n == 0 {
		return 0, nil
	}
	avail := 16 - b.used
	if n <= avail {
		b.used += n
		return int((b.word >> uint(16-b.used)) & uint16((1<<uint(n))-1)), nil
	}
	var hi uint16
	if avail > 0 {
		hi = (b.word & uint16((1<<uint(avail))-1)) << uint(n-avail)
	}
	rem := n - avail
	if b.off >= len(b.data) {
		return 0, io.EOF
	}
	b0 := uint16(b.data[b.off])
	var b1 uint16
	if b.off+1 < len(b.data) {
		b1 = uint16(b.data[b.off+1])
		b.off += 2
	} else {
		// Odd trailing byte: only valid if rem <= 8.
		b.off++
		if rem > 8 {
			return 0, io.EOF
		}
	}
	b.word = (b0 << 8) | b1
	b.used = rem
	return int(hi | (b.word >> uint(16-rem))), nil
}

func (b *dwcBitReader) align16() {
	if b.used < 16 {
		b.used = 16
	}
}

func (b *dwcBitReader) readByte() (byte, error) {
	if b.off >= len(b.data) {
		return 0, io.EOF
	}
	v := b.data[b.off]
	b.off++
	return v, nil
}

// decodeDWC implements Dean W. Cooper's DWC method 1 LZW+raw-fallback decoder:
// 9..15-bit MSB-first codes (max dictionary 0x5800 = 22,528), triggering a
// control flag whenever ((nextCode + 1) & 0x1FF) == 0:
//   - bit 1: one or more 16-bit-word-aligned raw uncompressed blocks (2-byte BE
//     length + raw bytes, followed by 1-bit continue flag), then dictionary reset
//   - bit 0 + 2 bits != 0 (or nextCode > 0x57FE): dictionary reset to 9 bits
//   - bit 0 + 2 bits == 0: continue, bumping code width up to 15 bits as needed
func decodeDWC(r io.Reader, w io.Writer, expectedLen int64) error {
	if expectedLen == 0 {
		return nil
	}
	src, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	if len(src) == 0 {
		return nil
	}

	const dwcMaxTab = 0x5800 // 22,528 entries (DWC.EXE @ 0x5c2c)
	parent := make([]uint16, dwcMaxTab)
	val := make([]byte, dwcMaxTab)
	for i := 0; i < 256; i++ {
		val[i] = byte(i)
	}
	stack := make([]byte, dwcMaxTab)

	br := &dwcBitReader{data: src, used: 16}
	var out []byte
	if expectedLen > 0 && expectedLen <= 16<<20 {
		out = make([]byte, 0, expectedLen)
	}

	var nextCode, currBits, oldCode int
	var lastFirst byte

	resetDict := func() (bool, error) {
		c, err := br.readBits(9)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return false, nil
			}
			return false, err
		}
		if c >= 256 {
			return false, fmt.Errorf("lzwstd: invalid DWC initial code %d", c)
		}
		out = append(out, byte(c))
		nextCode = 256
		currBits = 9
		oldCode = c
		lastFirst = byte(c)
		return true, nil
	}

	ok, err := resetDict()
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}

	for expectedLen < 0 || int64(len(out)) < expectedLen {
		code, err := br.readBits(currBits)
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return err
		}

		if code < 256 {
			out = append(out, byte(code))
			lastFirst = byte(code)
			parent[nextCode] = uint16(oldCode)
			val[nextCode] = byte(code)
			oldCode = code
			nextCode++
		} else if code < nextCode {
			sp := 0
			c := code
			for c >= 256 {
				if sp >= dwcMaxTab {
					return errors.New("lzwstd: DWC decode stack overflow")
				}
				stack[sp] = val[c]
				sp++
				c = int(parent[c])
			}
			lastFirst = byte(c)
			out = append(out, byte(c))
			for i := sp - 1; i >= 0; i-- {
				out = append(out, stack[i])
			}
			parent[nextCode] = uint16(oldCode)
			val[nextCode] = byte(c)
			oldCode = code
			nextCode++
		} else if code == nextCode {
			parent[nextCode] = uint16(oldCode)
			val[nextCode] = lastFirst
			sp := 0
			c := code
			for c >= 256 {
				if sp >= dwcMaxTab {
					return errors.New("lzwstd: DWC decode stack overflow")
				}
				stack[sp] = val[c]
				sp++
				c = int(parent[c])
			}
			lastFirst = byte(c)
			out = append(out, byte(c))
			for i := sp - 1; i >= 0; i-- {
				out = append(out, stack[i])
			}
			oldCode = code
			nextCode++
		} else {
			return fmt.Errorf("lzwstd: bad DWC code %d (next=%d)", code, nextCode)
		}

		if expectedLen >= 0 && int64(len(out)) >= expectedLen {
			break
		}

		if ((nextCode + 1) & 0x1FF) == 0 {
			flag, err := br.readBits(1)
			if err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				return err
			}
			if flag == 1 {
				for {
					br.align16()
					hi, err := br.readByte()
					if err != nil {
						return fmt.Errorf("lzwstd: truncated DWC raw block length: %w", err)
					}
					lo, err := br.readByte()
					if err != nil {
						return fmt.Errorf("lzwstd: truncated DWC raw block length: %w", err)
					}
					rawLen := (int(hi) << 8) | int(lo)
					if br.off+rawLen > len(br.data) {
						return fmt.Errorf("lzwstd: truncated DWC raw block (%d bytes)", rawLen)
					}
					out = append(out, br.data[br.off:br.off+rawLen]...)
					br.off += rawLen
					if expectedLen >= 0 && int64(len(out)) >= expectedLen {
						break
					}
					more, err := br.readBits(1)
					if err != nil {
						if errors.Is(err, io.EOF) {
							break
						}
						return err
					}
					if more == 0 {
						break
					}
				}
				if expectedLen >= 0 && int64(len(out)) >= expectedLen {
					break
				}
				ok, err := resetDict()
				if err != nil {
					return err
				}
				if !ok {
					break
				}
			} else {
				sub, err := br.readBits(2)
				if err != nil {
					if errors.Is(err, io.EOF) {
						break
					}
					return err
				}
				if sub != 0 || nextCode > 0x57FE {
					ok, err := resetDict()
					if err != nil {
						return err
					}
					if !ok {
						break
					}
				} else {
					switch {
					case nextCode > 0x3FFE:
						currBits = 15
					case nextCode > 0x1FFE:
						currBits = 14
					case nextCode > 0x0FFE:
						currBits = 13
					case nextCode > 0x07FE:
						currBits = 12
					case nextCode > 0x03FE:
						currBits = 11
					case nextCode > 0x01FE:
						currBits = 10
					}
				}
			}
		}
	}

	if expectedLen >= 0 && int64(len(out)) > expectedLen {
		out = out[:expectedLen]
	}
	if len(out) > 0 {
		if _, err := w.Write(out); err != nil {
			return err
		}
	}
	return nil
}
