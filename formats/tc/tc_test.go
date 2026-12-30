package tc

import (
	"bytes"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildTCMember(seq byte, base, ext string, method byte, payload []byte) []byte {
	var hdr [19]byte
	hdr[0] = seq
	for i := 1; i < 12; i++ {
		hdr[i] = ' '
	}
	copy(hdr[1:9], base)
	copy(hdr[9:12], ext)
	hdr[12] = 0x01
	hdr[13] = 0xff
	hdr[14] = 1
	n := len(payload)
	hdr[15] = byte(n >> 16)
	hdr[16] = byte(n >> 8)
	hdr[17] = byte(n)
	hdr[18] = method
	return append(hdr[:], payload...)
}

func TestTCRoundTripAndTailFill(t *testing.T) {
	// RLE payload with escape 0x1A:
	// 'A', esc+0 (literal 0x1A), esc+5+'B' (5x'B'), esc+1+2+'C' (258x'C'), esc+2+0x00,0x01+'D' (513x'D')
	rlePayload := []byte{
		0x1a,
		'A',
		0x1a, 0x00,
		0x1a, 0x05, 'B',
		0x1a, 0x01, 0x02, 'C',
		0x1a, 0x02, 0x00, 0x01, 'D',
	}
	wantRLE := append([]byte{'A', 0x1a, 'B', 'B', 'B', 'B', 'B'}, bytes.Repeat([]byte{'C'}, 258)...)
	wantRLE = append(wantRLE, bytes.Repeat([]byte{'D'}, 513)...)

	var arc bytes.Buffer
	arc.Write(buildTCMember(1, "STORED", "TXT", 0, []byte("TRS-80 STORE")))
	arc.Write(buildTCMember(2, "PACKED", "BAS", 1, rlePayload))
	arc.WriteByte(0x00)

	f := New()
	if pr := f.Probe(bytes.NewReader(arc.Bytes()), int64(arc.Len())); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want Exact", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(arc.Bytes()), int64(arc.Len()), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if string(sink.Files["STORED.TXT"]) != "TRS-80 STORE" {
		t.Fatalf("STORED.TXT = %q", sink.Files["STORED.TXT"])
	}
	if !bytes.Equal(sink.Files["PACKED.BAS"], wantRLE) {
		t.Fatalf("PACKED.BAS len=%d, want %d", len(sink.Files["PACKED.BAS"]), len(wantRLE))
	}

	// Floppy 0xFF/0x00 fill terminator variant.
	arcFF := append([]byte(nil), arc.Bytes()[:arc.Len()-1]...)
	arcFF = append(arcFF, 0xff, 0xff, 0x00, 0x00)
	if pr := f.Probe(bytes.NewReader(arcFF), int64(len(arcFF))); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe(0xFF tail) = %+v, want Exact", pr)
	}

	// Non-archive .TC circuit file rejected.
	circuit := []byte("tjkff 1 2 3 4\r\nnot a compressor archive\r\n")
	if pr := f.Probe(bytes.NewReader(circuit), int64(len(circuit))); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("Probe(circuit) = %+v, want None", pr)
	}
}
