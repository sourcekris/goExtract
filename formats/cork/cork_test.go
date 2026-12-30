package cork

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

func packLSB9(codes ...uint32) []byte {
	var out []byte
	var buf uint64
	var bits uint
	for _, c := range codes {
		buf |= uint64(c) << bits
		bits += 9
		for bits >= 8 {
			out = append(out, byte(buf&0xff))
			buf >>= 8
			bits -= 8
		}
	}
	if bits > 0 {
		out = append(out, byte(buf&0xff))
	}
	return out
}

func buildTestCORK(name string, raw []byte) []byte {
	codes := make([]uint32, len(raw))
	for i, b := range raw {
		codes[i] = uint32(b)
	}
	comp := append([]byte{12}, packLSB9(codes...)...)

	var hdr [33]byte
	copy(hdr[0:6], "CORK\x01\x00")
	copy(hdr[6:18], name)
	binary.LittleEndian.PutUint16(hdr[19:21], crc16.ChecksumARC(raw))
	binary.LittleEndian.PutUint32(hdr[21:25], 700000000) // Unix timestamp (1992)
	binary.LittleEndian.PutUint32(hdr[25:29], uint32(len(raw)))
	binary.LittleEndian.PutUint32(hdr[29:33], uint32(len(comp)))
	return append(hdr[:], comp...)
}

func TestCORKRoundTrip(t *testing.T) {
	data := buildTestCORK("HELLO.TXT", []byte("CORK"))
	f := New()
	r := bytes.NewReader(data)
	size := int64(len(data))

	if pr := f.Probe(r, size); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want Exact", pr)
	}
	entries, err := f.List(r, size, format.ExtractOptions{})
	if err != nil || len(entries) != 1 || entries[0].Name != "HELLO.TXT" || entries[0].ModTime.Year() != 1992 {
		t.Fatalf("List = (%+v, %v)", entries, err)
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(r, size, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if string(sink.Files["HELLO.TXT"]) != "CORK" {
		t.Fatalf("extracted = %q, want CORK", sink.Files["HELLO.TXT"])
	}
}

func TestCORKBadCRCAndNegativeProbe(t *testing.T) {
	f := New()
	data := buildTestCORK("A.TXT", []byte("CORK"))
	data[19] ^= 0xff // corrupt CRC
	if err := f.Extract(bytes.NewReader(data), int64(len(data)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Fatal("expected CRC error")
	}

	bad := []byte("CORK\x02\x00invalid")
	if pr := f.Probe(bytes.NewReader(bad), int64(len(bad))); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("Probe(bad) = %+v, want None", pr)
	}
}
