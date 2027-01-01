package pcxlib

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildTestPCXLib(payload []byte) []byte {
	hdr := make([]byte, headerSize)
	copy(hdr[0:7], magic)
	copy(hdr[10:], "Copyright (c) Genus Microprogramming")
	binary.LittleEndian.PutUint16(hdr[60:62], 350)

	mhdr := make([]byte, memberHeaderLen)
	mhdr[0] = 0x01
	copy(mhdr[1:9], "IMG1    ")
	copy(mhdr[9:13], ".PCX")
	binary.LittleEndian.PutUint32(mhdr[14:18], uint32(len(payload)))
	var out []byte
	out = append(out, hdr...)
	out = append(out, mhdr...)
	out = append(out, payload...)
	return out
}

func TestPCXLibRoundTripAndSembiance(t *testing.T) {
	f := New()
	arc := buildTestPCXLib([]byte("PCXLIB-PAYLOAD"))
	if f.Probe(bytes.NewReader(arc), int64(len(arc))).Confidence != format.ConfidenceExact {
		t.Fatal("Probe rejected valid PCXLib")
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(arc), int64(len(arc)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if string(sink.Files["IMG1.PCX"]) != "PCXLIB-PAYLOAD" {
		t.Fatalf("got %q", sink.Files["IMG1.PCX"])
	}

	dir := filepath.Join("..", "..", "corpus", "sembiance", "files", "pcxLib")
	if entries, err := os.ReadDir(dir); err == nil {
		for _, de := range entries {
			if de.IsDir() {
				continue
			}
			data, err := os.ReadFile(filepath.Join(dir, de.Name()))
			if err != nil {
				t.Fatal(err)
			}
			if f.Probe(bytes.NewReader(data), int64(len(data))).Confidence == format.ConfidenceNone {
				t.Fatalf("Probe failed on %s", de.Name())
			}
			s := testutil.NewMemorySink()
			if err := f.Extract(bytes.NewReader(data), int64(len(data)), s, format.ExtractOptions{TestOnly: true}); err != nil {
				t.Fatalf("Extract(%s) failed: %v", de.Name(), err)
			}
			if len(s.Order) == 0 {
				t.Fatalf("Extract(%s) produced 0 files", de.Name())
			}
		}
	}
}
