package edipack

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func encodeLZSSLiterals(data []byte) []byte {
	var buf bytes.Buffer
	for i := 0; i < len(data); i += 8 {
		end := i + 8
		if end > len(data) {
			end = len(data)
		}
		buf.WriteByte(0xff)
		buf.Write(data[i:end])
	}
	return buf.Bytes()
}

func TestEDIPackV1AndV2(t *testing.T) {
	f := New()
	payload := []byte("EDI Install LZSS packed content!")
	lz := encodeLZSSLiterals(payload)

	// EDILZSS2
	var v2 bytes.Buffer
	v2.WriteString("EDILZSS2")
	var name13 [13]byte
	copy(name13[:], "SETUP.TXT")
	v2.Write(name13[:])
	var sz [4]byte
	binary.LittleEndian.PutUint32(sz[:], uint32(len(payload)))
	v2.Write(sz[:])
	v2.Write(lz)

	r2 := bytes.NewReader(v2.Bytes())
	if res := f.Probe(r2, int64(v2.Len())); res.Confidence < format.ConfidenceExact || res.Variant != "EDILZSS2" {
		t.Fatalf("v2 Probe failed: %+v", res)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(r2, int64(v2.Len()), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("v2 Extract failed: %v", err)
	}
	if !bytes.Equal(sink.Files["SETUP.TXT"], payload) {
		t.Fatalf("v2 payload mismatch: %q", sink.Files["SETUP.TXT"])
	}

	// EDILZSS1 with filename
	var v1 bytes.Buffer
	v1.WriteString("EDILZSS1")
	v1.Write(name13[:])
	v1.Write(lz)
	r1 := bytes.NewReader(v1.Bytes())
	if res := f.Probe(r1, int64(v1.Len())); res.Variant != "EDILZSS1" {
		t.Fatalf("v1 Probe failed: %+v", res)
	}
	sink1 := testutil.NewMemorySink()
	if err := f.Extract(r1, int64(v1.Len()), sink1, format.ExtractOptions{}); err != nil {
		t.Fatalf("v1 Extract failed: %v", err)
	}
	if !bytes.Equal(sink1.Files["SETUP.TXT"], payload) {
		t.Fatalf("v1 payload mismatch: %q", sink1.Files["SETUP.TXT"])
	}
}
