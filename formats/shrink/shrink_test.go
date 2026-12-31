package shrink

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildTestShrink() ([]byte, []byte) {
	payload := []byte("Hello from Amiga Shrink IFF-CDAF!")
	name := "sub/readme.txt"
	namePadded := name
	if len(namePadded)%2 != 0 {
		namePadded += "\x00"
	}

	var body bytes.Buffer
	body.WriteString("CDAF")
	body.WriteString("NAME")
	_ = binary.Write(&body, binary.BigEndian, uint32(6))
	body.WriteString("shrink")

	// FILE chunk (30B fixed header + padded filename)
	var cf [cdafFileHdrSize]byte
	copy(cf[0:4], "FILE")
	binary.BigEndian.PutUint32(cf[4:8], uint32((cdafFileHdrSize-8)+len(name)))
	cf[9] = 0 // Store
	copy(cf[12:14], "AM")
	binary.BigEndian.PutUint32(cf[14:18], uint32(len(payload)))
	cf[18], cf[19], cf[20] = 94, 6, 15
	binary.BigEndian.PutUint16(cf[24:26], crc16.ChecksumARC(payload))
	body.Write(cf[:])
	body.WriteString(namePadded)

	// Optional NOTE chunk
	body.WriteString("NOTE")
	_ = binary.Write(&body, binary.BigEndian, uint32(4))
	body.WriteString("note")

	// BODY chunk
	body.WriteString("BODY")
	_ = binary.Write(&body, binary.BigEndian, uint32(len(payload)))
	body.Write(payload)
	if len(payload)%2 != 0 {
		body.WriteByte(0)
	}

	var out bytes.Buffer
	out.WriteString("FORM")
	_ = binary.Write(&out, binary.BigEndian, uint32(body.Len()))
	out.Write(body.Bytes())
	return out.Bytes(), payload
}

func TestShrinkProbeListExtract(t *testing.T) {
	data, want := buildTestShrink()
	f := New()
	r := bytes.NewReader(data)
	sz := int64(len(data))

	if pr := f.Probe(r, sz); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want ConfidenceExact", pr)
	}
	entries, err := f.List(r, sz, format.ExtractOptions{})
	if err != nil || len(entries) != 1 || entries[0].Name != "sub/readme.txt" {
		t.Fatalf("List = (%+v, %v)", entries, err)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.Files["sub/readme.txt"], want) {
		t.Fatalf("extracted payload mismatch")
	}

	// Corrupt CRC-16 must fail Extract.
	bad := append([]byte(nil), data...)
	bad[len(bad)-2] ^= 0xff
	if err := f.Extract(bytes.NewReader(bad), int64(len(bad)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Fatal("expected CRC-16 error on corrupted Shrink file")
	}
}
