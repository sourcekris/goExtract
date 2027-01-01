package mmfw

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildTestMMFW(payload []byte) []byte {
	// MMFW Sounds v1 (big-endian): rcpos=30, layout "cob2na4b2f."
	// 30(hdr) + 2(c=1) + 8(o: 2*4) + 2(b2) + 32(n) + 4(a4) + 2(b2) + 1(f) = 81
	const dataStart = 30 + 2 + 8 + 2 + 32 + 4 + 2 + 1
	out := make([]byte, dataStart+len(payload))
	copy(out[0:16], "MMFW Sounds\x00\x00\x00\x00\x00")
	out[16], out[17] = 'M', 'M'
	binary.BigEndian.PutUint16(out[18:20], 1)
	binary.BigEndian.PutUint16(out[30:32], 1)
	binary.BigEndian.PutUint32(out[32:36], dataStart)
	binary.BigEndian.PutUint32(out[36:40], uint32(dataStart+len(payload)))
	copy(out[42:74], "beep.wav")
	copy(out[dataStart:], payload)
	return out
}

func TestMMFWRoundTripAndSembiance(t *testing.T) {
	f := New()
	arc := buildTestMMFW([]byte("MMFW-SOUND-DATA"))
	if f.Probe(bytes.NewReader(arc), int64(len(arc))).Confidence != format.ConfidenceExact {
		t.Fatal("Probe rejected valid MMFW")
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(arc), int64(len(arc)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if string(sink.Files["beep.wav"]) != "MMFW-SOUND-DATA" {
		t.Fatalf("got %q", sink.Files["beep.wav"])
	}

	dir := filepath.Join("..", "..", "corpus", "sembiance", "files", "mmfwArchive")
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
				t.Fatalf("Extract(%s) produced 0 resources", de.Name())
			}
		}
	}
}
