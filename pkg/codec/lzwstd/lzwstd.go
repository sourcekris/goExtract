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
		MaxBits:        14,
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
		if cfg.DWCSpecialMode && (codeCounter%512) == 256 {
			specialPending = true
		}
	}
}
