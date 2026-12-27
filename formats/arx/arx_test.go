package arx

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildARXStore(name string, payload []byte, useSum bool) []byte {
	hdr := make([]byte, 22+len(name))
	copy(hdr[0:5], "-lh1-")
	hdr[5] = 0x00
	binary.LittleEndian.PutUint32(hdr[6:10], 0) // 0 => uncompressed store
	binary.LittleEndian.PutUint32(hdr[10:14], uint32(len(payload)))
	hdr[20] = byte(len(name))
	copy(hdr[21:21+len(name)], name)

	var lead [2]byte
	lead[0] = byte(len(hdr))
	if useSum {
		var sum byte
		for _, b := range hdr {
			sum += b
		}
		lead[1] = sum
	}

	var out bytes.Buffer
	out.Write(lead[:])
	out.Write(hdr)
	out.Write(payload)
	out.WriteByte(0x00)
	return out.Bytes()
}

func TestARXHeaderChecksumAndZeroByte(t *testing.T) {
	f := &Format{}
	want := []byte("ARX real DOS header checksum regression payload")

	for _, useSum := range []bool{false, true} {
		arc := buildARXStore("TEST.TXT", want, useSum)
		r := bytes.NewReader(arc)
		if pr := f.Probe(r, int64(len(arc))); pr.Confidence != format.ConfidenceExact {
			t.Fatalf("Probe(useSum=%v) = %+v, want ConfidenceExact", useSum, pr)
		}
		sink := testutil.NewMemorySink()
		if err := f.Extract(r, int64(len(arc)), sink, format.ExtractOptions{}); err != nil {
			t.Fatalf("Extract(useSum=%v) error: %v", useSum, err)
		}
		if !bytes.Equal(sink.Files["TEST.TXT"], want) {
			t.Fatalf("payload mismatch for useSum=%v", useSum)
		}
	}

	// Corrupt non-zero checksum must be rejected.
	bad := buildARXStore("TEST.TXT", want, true)
	bad[1] ^= 0x55
	if bad[1] == 0 {
		bad[1] = 1
	}
	if pr := f.Probe(bytes.NewReader(bad), int64(len(bad))); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("expected ConfidenceNone for corrupt header checksum, got %+v", pr)
	}
}
