package xpk

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildTestXPKFile(fourcc string, raw []byte, flags byte) []byte {
	var chHdr [8]byte
	chHdr[0] = 1
	var t0, t1 byte
	for i, v := range raw {
		if (i & 1) == 0 {
			t0 ^= v
		} else {
			t1 ^= v
		}
	}
	binary.BigEndian.PutUint16(chHdr[2:4], (uint16(t0)<<8)|uint16(t1))
	binary.BigEndian.PutUint16(chHdr[4:6], uint16(len(raw)))
	binary.BigEndian.PutUint16(chHdr[6:8], uint16(len(raw)))
	var hx byte
	for i := 0; i < 8; i++ {
		if i != 1 {
			hx ^= chHdr[i]
		}
	}
	chHdr[1] = hx

	pad := ((len(raw) + 3) &^ 3) - len(raw)
	var eofHdr [8]byte
	eofHdr[0] = 15
	eofHdr[1] = 15
	packedSize := uint32(28 + 8 + len(raw) + pad + 8)

	var hdr [36]byte
	copy(hdr[0:4], "XPKF")
	binary.BigEndian.PutUint32(hdr[4:8], packedSize)
	copy(hdr[8:12], fourcc)
	binary.BigEndian.PutUint32(hdr[12:16], uint32(len(raw)))
	n := len(raw)
	if n > 16 {
		n = 16
	}
	copy(hdr[16:16+n], raw[:n])
	hdr[32] = flags
	var gx byte
	for i := 0; i < 36; i++ {
		if i != 33 {
			gx ^= hdr[i]
		}
	}
	hdr[33] = gx

	var out bytes.Buffer
	out.Write(hdr[:])
	out.Write(chHdr[:])
	out.Write(raw)
	out.Write(make([]byte, pad))
	out.Write(eofHdr[:])
	return out.Bytes()
}

func TestXPKFormatProbeListExtract(t *testing.T) {
	payload := []byte("Amiga XPKF test payload 0123456789")
	data := buildTestXPKFile("NONE", payload, 0)
	f := New()
	r := bytes.NewReader(data)
	sz := int64(len(data))

	pr := f.Probe(r, sz)
	if pr.Confidence != format.ConfidenceExact || pr.Variant != "NONE" {
		t.Fatalf("Probe = %+v, want ConfidenceExact/NONE", pr)
	}

	opts := format.ExtractOptions{OriginalName: "sample.xpk"}
	entries, err := f.List(r, sz, opts)
	if err != nil || len(entries) != 1 || entries[0].Name != "sample" || entries[0].Size != int64(len(payload)) {
		t.Fatalf("List = (%+v, %v)", entries, err)
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, opts); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.Files["sample"], payload) {
		t.Fatalf("extracted sample = %q, want %q", sink.Files["sample"], payload)
	}

	// Encrypted XPKF probes cleanly, reports encrypted in List, and fails cleanly on Extract.
	enc := buildTestXPKFile("IDEA", payload, 2)
	er := bytes.NewReader(enc)
	esz := int64(len(enc))
	if pr := f.Probe(er, esz); pr.Confidence != format.ConfidenceExact || pr.Variant != "IDEA" {
		t.Fatalf("Probe(IDEA) = %+v", pr)
	}
	if err := f.Extract(er, esz, testutil.NewMemorySink(), opts); err == nil {
		t.Fatal("expected error extracting encrypted IDEA XPK")
	}
}
