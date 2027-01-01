package palmdb

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildTestPRC(payload []byte) []byte {
	hdr := make([]byte, headerSize)
	copy(hdr[0:32], "TestApp")
	binary.BigEndian.PutUint16(hdr[32:34], 0x0001) // PRC
	copy(hdr[60:64], "appl")
	copy(hdr[64:68], "TEST")
	binary.BigEndian.PutUint16(hdr[76:78], 1)

	rec := make([]byte, prcRecSize)
	copy(rec[0:4], "code")
	binary.BigEndian.PutUint16(rec[4:6], 1)
	binary.BigEndian.PutUint32(rec[6:10], uint32(headerSize+prcRecSize))

	var out []byte
	out = append(out, hdr...)
	out = append(out, rec...)
	out = append(out, payload...)
	return out
}

func TestPalmDBRoundTripAndSembiance(t *testing.T) {
	f := New()
	arc := buildTestPRC([]byte("PALM-CODE-PAYLOAD"))
	if f.Probe(bytes.NewReader(arc), int64(len(arc))).Confidence != format.ConfidenceExact {
		t.Fatal("Probe rejected valid PRC")
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(arc), int64(len(arc)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if string(sink.Files["code_0001.bin"]) != "PALM-CODE-PAYLOAD" {
		t.Fatalf("got %q", sink.Files["code_0001.bin"])
	}

	for _, folder := range []string{"palmResource", "palmQueryApplication"} {
		dir := filepath.Join("..", "..", "corpus", "sembiance", "files", folder)
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, de := range entries {
			if de.IsDir() {
				continue
			}
			data, err := os.ReadFile(filepath.Join(dir, de.Name()))
			if err != nil {
				t.Fatal(err)
			}
			if f.Probe(bytes.NewReader(data), int64(len(data))).Confidence == format.ConfidenceNone {
				t.Fatalf("Probe failed on %s/%s", folder, de.Name())
			}
			s := testutil.NewMemorySink()
			if err := f.Extract(bytes.NewReader(data), int64(len(data)), s, format.ExtractOptions{TestOnly: true}); err != nil {
				t.Fatalf("Extract(%s/%s) failed: %v", folder, de.Name(), err)
			}
			if len(s.Order) == 0 {
				t.Fatalf("Extract(%s/%s) produced 0 records", folder, de.Name())
			}
		}
	}
}
