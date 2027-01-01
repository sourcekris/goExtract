package dosbackup

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildTestDOSBackup(path string, payload []byte) []byte {
	hdr := make([]byte, headerSize)
	hdr[0] = 0xFF
	binary.LittleEndian.PutUint16(hdr[1:3], 1)
	copy(hdr[5:], path)
	hdr[83] = byte(len(path) + 1)
	return append(hdr, payload...)
}

func TestDOSBackupRoundTripAndSembiance(t *testing.T) {
	f := New()
	arc := buildTestDOSBackup(`\DOCS\README.TXT`, []byte("DOS BACKUP PAYLOAD"))
	if f.Probe(bytes.NewReader(arc), int64(len(arc))).Confidence != format.ConfidenceExact {
		t.Fatal("Probe rejected valid DOS BACKUP")
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(arc), int64(len(arc)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if string(sink.Files["DOCS/README.TXT"]) != "DOS BACKUP PAYLOAD" {
		t.Fatalf("got %q", sink.Files["DOCS/README.TXT"])
	}

	dir := filepath.Join("..", "..", "corpus", "sembiance", "files", "dosBackupFile")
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
			if len(s.Order) != 1 {
				t.Fatalf("Extract(%s) produced %d files, want 1", de.Name(), len(s.Order))
			}
		}
	}
}
