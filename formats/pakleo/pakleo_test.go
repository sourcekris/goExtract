package pakleo

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

// compressPAKLEOLZW encodes data into PAKLEO's -ll1- MSB-first LZW stream
// with explicit width-increase (257), clear (258), and stop (256) codes.
func compressPAKLEOLZW(data []byte, clearAt int) []byte {
	var out bytes.Buffer
	var bitBuf uint32
	nBits := 0
	codeBits := lzwMinBits

	writeCode := func(code uint16) {
		bitBuf = (bitBuf << uint(codeBits)) | uint32(code)
		nBits += codeBits
		for nBits >= 8 {
			nBits -= 8
			out.WriteByte(byte(bitBuf >> uint(nBits)))
		}
	}

	if len(data) == 0 {
		writeCode(lzwCodeStop)
		if nBits > 0 {
			out.WriteByte(byte(bitBuf << uint(8-nBits)))
		}
		return out.Bytes()
	}

	dict := make(map[uint32]uint16, 4096)
	nextCode := lzwFirstDyn
	cur := uint16(data[0])

	for i := 1; i < len(data); i++ {
		b := data[i]
		key := (uint32(cur) << 8) | uint32(b)
		if c, ok := dict[key]; ok {
			cur = c
			continue
		}
		writeCode(cur)
		if nextCode < lzwMaxCodes {
			dict[key] = uint16(nextCode)
			nextCode++
			if clearAt > 0 && nextCode >= clearAt {
				writeCode(lzwCodeClear)
				clear(dict)
				nextCode = lzwFirstDyn
				codeBits = lzwMinBits
			} else if nextCode > (1<<uint(codeBits)) && codeBits < lzwMaxBits {
				writeCode(lzwCodeInc)
				codeBits++
			}
		}
		cur = uint16(b)
	}
	writeCode(cur)
	writeCode(lzwCodeStop)
	if nBits > 0 {
		out.WriteByte(byte(bitBuf << uint(8-nBits)))
	}
	return out.Bytes()
}

func buildTestPLL(files []struct {
	name     string
	data     []byte
	method   string
	clearAt  int
}) []byte {
	var buf bytes.Buffer
	buf.WriteString("LEOLZW - (c) Leonardus Leonardi 1993\x1a")
	for _, fi := range files {
		payload := fi.data
		if fi.method == methodLZW {
			payload = compressPAKLEOLZW(fi.data, fi.clearAt)
		}
		var hdr [fixedHdrLen]byte
		hdr[0] = 0x25
		hdr[1] = 0x00
		copy(hdr[2:7], fi.method)
		binary.LittleEndian.PutUint32(hdr[7:11], uint32(len(payload)))
		binary.LittleEndian.PutUint32(hdr[11:15], uint32(len(fi.data)))
		binary.LittleEndian.PutUint16(hdr[15:17], 0x6F3A)
		binary.LittleEndian.PutUint16(hdr[17:19], 0x596E)
		binary.LittleEndian.PutUint16(hdr[19:21], 0x0020)
		binary.LittleEndian.PutUint32(hdr[21:25], crc32PL(fi.data))
		hdr[25] = byte(len(fi.name))
		buf.Write(hdr[:])
		buf.WriteString(fi.name)
		buf.Write(payload)
	}
	return buf.Bytes()
}

func TestCRC32PLKnownVector(t *testing.T) {
	// Verified against Sembiance DEXVERT.PLL ("Hello, World!\n" -> 0x6553e743).
	got := crc32PL([]byte("Hello, World!\n"))
	if got != 0x6553e743 {
		t.Fatalf("crc32PL(\"Hello, World!\\n\") = 0x%08x, want 0x6553e743", got)
	}
}

func TestPAKLEOStoreAndLZWRoundTrip(t *testing.T) {
	var repeated bytes.Buffer
	for i := 0; i < 120; i++ {
		repeated.WriteString("PAKLEO LEOLZW -ll1- compression test with width bump and clear ")
		repeated.WriteByte('A' + byte(i%26))
		repeated.WriteString("\r\n")
	}
	kwkwk := bytes.Repeat([]byte("ABABABABAAAAABBBBB"), 32)

	arc := buildTestPLL([]struct {
		name    string
		data    []byte
		method  string
		clearAt int
	}{
		{name: `DIR\SUB\HELLO.TXT`, data: []byte("Hello, World!\n"), method: methodStore},
		{name: `DIR\KWKWK.BIN`, data: kwkwk, method: methodLZW, clearAt: 0},
		{name: `DIR\CLEARED.TXT`, data: repeated.Bytes(), method: methodLZW, clearAt: 700},
	})

	f := New()
	r := bytes.NewReader(arc)
	pr := f.Probe(r, int64(len(arc)))
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want Exact", pr)
	}

	entries, err := f.List(r, int64(len(arc)), format.ExtractOptions{})
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}
	if len(entries) != 3 || entries[0].Name != "DIR/SUB/HELLO.TXT" {
		t.Fatalf("unexpected List entries: %+v", entries)
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(r, int64(len(arc)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if string(sink.Files["DIR/SUB/HELLO.TXT"]) != "Hello, World!\n" {
		t.Fatalf("HELLO.TXT mismatch")
	}
	if !bytes.Equal(sink.Files["DIR/KWKWK.BIN"], kwkwk) {
		t.Fatalf("KWKWK.BIN mismatch")
	}
	if !bytes.Equal(sink.Files["DIR/CLEARED.TXT"], repeated.Bytes()) {
		t.Fatalf("CLEARED.TXT mismatch")
	}
}

func TestPAKLEOCRCFailure(t *testing.T) {
	arc := buildTestPLL([]struct {
		name    string
		data    []byte
		method  string
		clearAt int
	}{
		{name: "BAD.TXT", data: []byte("Hello, World!\n"), method: methodStore},
	})
	arc[len(arc)-1] ^= 0xFF
	f := New()
	err := f.Extract(bytes.NewReader(arc), int64(len(arc)), testutil.NewMemorySink(), format.ExtractOptions{})
	if err == nil {
		t.Fatal("expected CRC mismatch error, got nil")
	}
}

func TestPAKLEOTruncatedNoPanic(t *testing.T) {
	arc := buildTestPLL([]struct {
		name    string
		data    []byte
		method  string
		clearAt int
	}{
		{name: "TEST.TXT", data: []byte("PAKLEO truncation test payload"), method: methodLZW},
	})
	f := New()
	for i := 0; i < len(arc); i++ {
		tr := bytes.NewReader(arc[:i])
		_ = f.Probe(tr, int64(i))
		_ = f.Extract(tr, int64(i), testutil.NewMemorySink(), format.ExtractOptions{})
	}
}
