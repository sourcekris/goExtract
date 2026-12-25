package lzwstd

import (
	"bytes"
	"strings"
	"testing"
)

type bitWriter struct {
	lsb   bool
	buf   uint64
	nbits uint
	out   bytes.Buffer
}

func (bw *bitWriter) writeBits(val uint32, n int) {
	if bw.lsb {
		bw.buf |= uint64(val) << bw.nbits
		bw.nbits += uint(n)
		for bw.nbits >= 8 {
			bw.out.WriteByte(byte(bw.buf & 0xff))
			bw.buf >>= 8
			bw.nbits -= 8
		}
	} else {
		bw.buf = (bw.buf << uint(n)) | uint64(val)
		bw.nbits += uint(n)
		for bw.nbits >= 8 {
			bw.nbits -= 8
			bw.out.WriteByte(byte((bw.buf >> bw.nbits) & 0xff))
		}
	}
}

func (bw *bitWriter) flush() []byte {
	if bw.nbits > 0 {
		if bw.lsb {
			bw.out.WriteByte(byte(bw.buf & 0xff))
		} else {
			bw.out.WriteByte(byte((bw.buf << (8 - bw.nbits)) & 0xff))
		}
		bw.buf = 0
		bw.nbits = 0
	}
	return bw.out.Bytes()
}

// encodeTestLZW encodes data using the matching LZW parameters for round-trip verification.
func encodeTestLZW(data []byte, cfg Config) []byte {
	bw := &bitWriter{lsb: cfg.LSB}
	capSize := 1 << uint(cfg.MaxBits)
	currBits := cfg.MinBits
	nextCode := cfg.FirstDynCode
	dict := make(map[string]int)
	var codeCounter int64

	emitCode := func(code int) {
		bw.writeBits(uint32(code), currBits)
		codeCounter++
		if cfg.DWCSpecialMode && (codeCounter%512) == 256 {
			bw.writeBits(0, 3)
		}
	}

	if cfg.ClearCode >= 0 {
		emitCode(cfg.ClearCode)
	}
	if len(data) == 0 {
		if cfg.StopCode >= 0 {
			emitCode(cfg.StopCode)
		}
		return bw.flush()
	}

	prefix := string(data[:1])
	prefixCode := int(data[0])

	for i := 1; i < len(data); i++ {
		c := data[i]
		combined := prefix + string(c)
		if code, ok := dict[combined]; ok {
			prefix = combined
			prefixCode = code
			continue
		}
		emitCode(prefixCode)

		if nextCode < capSize {
			dict[combined] = nextCode
			nextCode++
		}
		// Encoder is always 1 entry ahead of the decoder:
		// - EarlyChange=true (DWC/TIFF): decoder bumps when dec.next == (1<<currBits)-1,
		//   which corresponds to enc.next == (1<<currBits).
		// - EarlyChange=false (ZooLZD/GIF): decoder bumps when dec.next == (1<<currBits),
		//   which corresponds to enc.next == (1<<currBits)+1.
		limit := 1 << uint(currBits)
		if cfg.EarlyChange {
			if nextCode >= limit && currBits < cfg.MaxBits {
				currBits++
			}
		} else {
			if nextCode > limit && currBits < cfg.MaxBits {
				currBits++
			}
		}

		prefix = string(c)
		prefixCode = int(c)
	}

	emitCode(prefixCode)
	if cfg.StopCode >= 0 {
		emitCode(cfg.StopCode)
	}
	return bw.flush()
}

func TestZooLZDRoundTrip(t *testing.T) {
	// Include KwKwK patterns ("ABABABAB", "AAAAAA") and enough unique pairs to bump 9->10->11 bits.
	var sb strings.Builder
	sb.WriteString("ABABABABABABABABAAAAAA")
	for i := 0; i < 600; i++ {
		sb.WriteByte(byte('A' + (i % 26)))
		sb.WriteByte(byte('0' + ((i / 26) % 10)))
	}
	sb.WriteString(strings.Repeat("ZOO-LZD-TEST-PAYLOAD!", 20))
	plain := []byte(sb.String())

	cfg := ZooLZDConfig(int64(len(plain)))
	comp := encodeTestLZW(plain, cfg)

	var out bytes.Buffer
	if err := Decode(bytes.NewReader(comp), &out, cfg); err != nil {
		t.Fatalf("ZooLZD Decode error: %v", err)
	}
	if !bytes.Equal(out.Bytes(), plain) {
		t.Fatalf("ZooLZD mismatch: got len %d, want len %d", out.Len(), len(plain))
	}
}

func TestDWCLZWRoundTripWithSpecialCode(t *testing.T) {
	// Produce > 512 output codes so DWC triggers both early width increase AND the 3-bit special code at code 256 & 768.
	var plain []byte
	for i := 0; i < 900; i++ {
		plain = append(plain, byte((i*37+13)&0xff))
	}
	plain = append(plain, []byte("ABABABABABABABAB")...)

	cfg := DWCConfig(int64(len(plain)))
	comp := encodeTestLZW(plain, cfg)

	var out bytes.Buffer
	if err := Decode(bytes.NewReader(comp), &out, cfg); err != nil {
		t.Fatalf("DWC Decode error: %v", err)
	}
	if !bytes.Equal(out.Bytes(), plain) {
		t.Fatalf("DWC mismatch: got len %d, want len %d", out.Len(), len(plain))
	}
}
