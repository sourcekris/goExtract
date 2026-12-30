package oberon

import (
	"bytes"
	"strings"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func encodeOberonBase64(data []byte) string {
	var sb strings.Builder
	var acc uint32
	nbits := 0
	for _, b := range data {
		acc |= uint32(b) << uint(nbits)
		nbits += 8
		for nbits >= 6 {
			sb.WriteByte(byte(baseChar + (acc & 0x3f)))
			acc >>= 6
			nbits -= 6
		}
	}
	if nbits > 0 {
		sb.WriteByte(byte(baseChar + (acc & 0x3f)))
	}
	sb.WriteByte(byte(stopBase + (len(data) % 3)))
	return sb.String()
}

func compressOberon(data []byte) []byte {
	var out bytes.Buffer
	// Write Oberon signed 7-bit LE varint
	n := len(data)
	for n >= 64 {
		out.WriteByte(byte((n & 0x7f) | 0x80))
		n >>= 7
	}
	out.WriteByte(byte(n))

	var table [16384]byte
	hash := 0
	var bitbuf byte
	nbits := 0
	putBit := func(bit int) {
		if bit != 0 {
			bitbuf |= 1 << uint(nbits)
		}
		nbits++
		if nbits == 8 {
			out.WriteByte(bitbuf)
			bitbuf = 0
			nbits = 0
		}
	}
	for _, b := range data {
		if table[hash] == b {
			putBit(0)
		} else {
			putBit(1)
			for k := 0; k < 8; k++ {
				putBit(int((b >> uint(k)) & 1))
			}
			table[hash] = b
		}
		hash = (16*hash + int(b)) & 0x3fff
	}
	if nbits > 0 {
		out.WriteByte(bitbuf)
	}
	return out.Bytes()
}

func TestOberonRawAndCompressed(t *testing.T) {
	f := New()
	p1 := []byte("MODULE First; END First.\n")
	p2 := []byte("MODULE Second; (* repeated repeated repeated *) END Second.\n")

	// 1. Compressed (%) multi-file archive
	var doc strings.Builder
	doc.WriteString("AsciiCoder.DecodeFiles % First.Mod Second.Mod ~\n\n")
	doc.WriteString(encodeOberonBase64(compressOberon(p1)) + "\n")
	doc.WriteString(encodeOberonBase64(compressOberon(p2)) + "\n")

	raw := []byte(doc.String())
	r := bytes.NewReader(raw)
	sz := int64(len(raw))
	if pr := f.Probe(r, sz); pr.Confidence != format.ConfidenceExact || pr.Variant != "Compressed" {
		t.Fatalf("Probe = %+v, want Exact Compressed", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.Files["First.Mod"], p1) || !bytes.Equal(sink.Files["Second.Mod"], p2) {
		t.Fatalf("compressed mismatch: %+v", sink.Files)
	}

	// 2. Uncompressed single-file archive
	doc2 := "AsciiCoder.DecodeFiles Plain.Mod ~\n" + encodeOberonBase64(p1) + "\n"
	raw2 := []byte(doc2)
	sink2 := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(raw2), int64(len(raw2)), sink2, format.ExtractOptions{}); err != nil {
		t.Fatalf("Raw Extract failed: %v", err)
	}
	if !bytes.Equal(sink2.Files["Plain.Mod"], p1) {
		t.Fatalf("raw mismatch: %q", sink2.Files["Plain.Mod"])
	}
}
