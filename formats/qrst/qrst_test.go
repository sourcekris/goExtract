package qrst

import (
	"bytes"
	"encoding/binary"
	"math"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildTestQRSTv1() ([]byte, []byte) {
	// Capacity 5 = 160 KB (40 cyl, 1 head, 8 sectors/track -> 4096B/track).
	const trackBytes = 8 * 512
	const totalBytes = 40 * trackBytes

	var hdr [baseHeadSize]byte
	copy(hdr[0:4], magic)
	binary.LittleEndian.PutUint32(hdr[4:8], math.Float32bits(1.0))
	hdr[12] = 5 // 160 KB
	hdr[13] = 1 // vol 1 of 1
	hdr[14] = 1
	hdr[0x31b] = 0 // v1-v4 track mode

	// Track 0/0: RLE (3 literal bytes "ABC" + 5 repeats of 'X')
	rlePayload := []byte{3, 'A', 'B', 'C', 5, 'X'}
	// Track 1/0: Blank fill 0xF6
	var buf bytes.Buffer
	buf.Write(hdr[:])
	// Track 0, head 0, type 2 (RLE)
	buf.Write([]byte{0, 0, 2})
	_ = binary.Write(&buf, binary.LittleEndian, uint16(len(rlePayload)))
	buf.Write(rlePayload)
	// Track 1, head 0, type 1 (blank fill 0xF6)
	buf.Write([]byte{1, 0, 1, 0xf6})

	want := make([]byte, totalBytes)
	copy(want[0:3], "ABC")
	copy(want[3:8], "XXXXX")
	for i := trackBytes; i < 2*trackBytes; i++ {
		want[i] = 0xf6
	}
	return buf.Bytes(), want
}

func TestQRSTProbeListExtract(t *testing.T) {
	data, want := buildTestQRSTv1()
	f := New()
	r := bytes.NewReader(data)
	sz := int64(len(data))

	if pr := f.Probe(r, sz); pr.Confidence != format.ConfidenceExact || pr.Variant != "v1-RLE" {
		t.Fatalf("Probe = %+v, want Exact/v1-RLE", pr)
	}
	opts := format.ExtractOptions{OriginalName: "diag._01"}
	entries, err := f.List(r, sz, opts)
	if err != nil || len(entries) != 1 || entries[0].Name != "diag._01.img" || entries[0].Size != int64(len(want)) {
		t.Fatalf("List = (%+v, %v)", entries, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, opts); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.Files["diag._01.img"], want) {
		t.Fatalf("extracted disk image mismatch")
	}

	// Reject invalid capacity code.
	bad := append([]byte(nil), data...)
	bad[12] = 99
	if pr := f.Probe(bytes.NewReader(bad), int64(len(bad))); pr.Confidence != format.ConfidenceNone {
		t.Fatalf("expected ConfidenceNone on invalid capacity, got %+v", pr)
	}
}
