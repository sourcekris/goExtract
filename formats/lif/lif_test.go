package lif

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildLIFStoreMember(name string, payload []byte) []byte {
	crc := crc16.ChecksumIBM3740(payload)
	hexHdr := fmt.Sprintf("%04x%04x%08x%08x%04x%04x%02x",
		0x1825, 0xbccb, len(payload), len(payload), crc, crc, 1)
	var hdr [54]byte
	copy(hdr[0:34], hexHdr)
	copy(hdr[34:53], name)
	return append(hdr[:], payload...)
}

func TestLIFRoundTrip(t *testing.T) {
	var arc bytes.Buffer
	arc.Write(buildLIFStoreMember("README.TXT", []byte("Knowledge Dynamics LIF")))
	arc.Write(buildLIFStoreMember("DATA.BIN", []byte{0x10, 0x20, 0x30}))

	f := New()
	r := bytes.NewReader(arc.Bytes())
	size := int64(arc.Len())

	if pr := f.Probe(r, size); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want Exact", pr)
	}
	entries, err := f.List(r, size, format.ExtractOptions{})
	if err != nil || len(entries) != 2 {
		t.Fatalf("List = (%+v, %v)", entries, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, size, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if string(sink.Files["README.TXT"]) != "Knowledge Dynamics LIF" {
		t.Fatalf("README.TXT = %q", sink.Files["README.TXT"])
	}
	if !bytes.Equal(sink.Files["DATA.BIN"], []byte{0x10, 0x20, 0x30}) {
		t.Fatalf("DATA.BIN = %x", sink.Files["DATA.BIN"])
	}
}

func TestLIFNegativeProbe(t *testing.T) {
	f := New()
	good := buildLIFStoreMember("A.TXT", []byte("hello"))
	// Corrupt payload -> compressed CRC fails in Probe.
	badCRC := append([]byte(nil), good...)
	badCRC[len(badCRC)-1] ^= 0x01
	if pr := f.Probe(bytes.NewReader(badCRC), int64(len(badCRC))); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("Probe(badCRC) = %+v, want None", pr)
	}
	// Non-hex header.
	badHex := append([]byte(nil), good...)
	badHex[0] = 'Z'
	if pr := f.Probe(bytes.NewReader(badHex), int64(len(badHex))); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("Probe(badHex) = %+v, want None", pr)
	}
}
