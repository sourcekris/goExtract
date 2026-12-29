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

func TestDWCRawFallbackBlockAndReset(t *testing.T) {
	// Emit 256 literal 9-bit codes (bp reaches 511 -> (bp+1)&0x1FF == 0),
	// then flag=1 -> align to 16-bit word -> raw block -> continue=0 -> reset dict -> 9-bit tail.
	var bw bitWriter
	var want []byte
	for i := 0; i < 256; i++ {
		b := byte((i*17 + 5) & 0xFF)
		bw.writeBits(uint32(b), 9)
		want = append(want, b)
	}
	// Special flag bit = 1 (raw uncompressed block follows)
	bw.writeBits(1, 1)
	// Pad to 16-bit word boundary (matching DWC.EXE @ 0x5b7f)
	for (bw.out.Len()*8+int(bw.nbits))%16 != 0 {
		bw.writeBits(0, 1)
	}
	rawBlock := []byte("DWC RAW UNCOMPRESSED FALLBACK BLOCK!")
	bw.writeBits(uint32(len(rawBlock)), 16)
	for _, b := range rawBlock {
		bw.writeBits(uint32(b), 8)
	}
	want = append(want, rawBlock...)

	// Continue flag = 0 (end of raw blocks -> reset dictionary to 9-bit LZW)
	bw.writeBits(0, 1)
	tail := []byte("AFTER_RESET")
	for _, b := range tail {
		bw.writeBits(uint32(b), 9)
	}
	want = append(want, tail...)

	comp := bw.flush()
	var out bytes.Buffer
	if err := Decode(bytes.NewReader(comp), &out, DWCConfig(int64(len(want)))); err != nil {
		t.Fatalf("DWC raw fallback decode error: %v", err)
	}
	if !bytes.Equal(out.Bytes(), want) {
		t.Fatalf("DWC raw fallback mismatch: got %q, want %q", out.Bytes(), want)
	}
}

func TestUnixCompressMaxBits9BumpQuirk(t *testing.T) {
	// BSD compress -b 9 bumps code width 9->10 once nextCode hits 512, then resets
	// back to 9 bits after CLEAR (256) with 8-code block alignment.
	bw := &bitWriter{lsb: true}
	var want []byte
	// Emit 256 distinct 9-bit literals (256 codes = 32 exact 8-code groups; nextCode reaches 512).
	for i := 0; i < 256; i++ {
		b := byte(i)
		bw.writeBits(uint32(b), 9)
		want = append(want, b)
	}
	// Decoder has bumped currBits 9->10 at nextCode==512; emit 2 literals + CLEAR at 10 bits.
	bw.writeBits('A', 10)
	bw.writeBits('B', 10)
	want = append(want, 'A', 'B')
	bw.writeBits(256, 10) // CLEAR (3rd code in 8-code group -> 5*10 = 50 padding bits)
	for i := 0; i < 5; i++ {
		bw.writeBits(0, 10)
	}
	// After CLEAR, back to 9 bits.
	for _, b := range []byte("OK!") {
		bw.writeBits(uint32(b), 9)
		want = append(want, b)
	}

	comp := bw.flush()
	var out bytes.Buffer
	cfg := UnixCompressConfig(9, -1)
	if err := Decode(bytes.NewReader(comp), &out, cfg); err != nil {
		t.Fatalf("UnixCompress maxBits=9 decode error: %v", err)
	}
	if !bytes.Equal(out.Bytes(), want) {
		t.Fatalf("UnixCompress maxBits=9 mismatch: got len %d, want len %d", out.Len(), len(want))
	}
}
