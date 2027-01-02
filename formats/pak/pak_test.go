package pak

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func TestPAKProbeListExtract(t *testing.T) {
	f := &Format{}
	if f.ID() != "pak" || f.Headerless() {
		t.Fatalf("unexpected metadata: id=%q headerless=%v", f.ID(), f.Headerless())
	}

	raw := testutil.BuildTestPAK([]struct {
		Name string
		Data []byte
	}{
		{Name: "readme.txt", Data: []byte("Quake PAK test payload\n")},
		{Name: "maps/e1m1.txt", Data: []byte("Slipgate Complex")},
		{Name: "empty.bin", Data: nil},
	})
	r := bytes.NewReader(raw)
	sz := int64(len(raw))

	if pr := f.Probe(r, sz); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe = %+v, want Exact", pr)
	}
	entries, err := f.List(r, sz, format.ExtractOptions{})
	if err != nil || len(entries) != 3 {
		t.Fatalf("List = (%+v, %v), want 3 entries", entries, err)
	}

	sink := testutil.NewMemorySink()
	if err := f.Extract(r, sz, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if string(sink.Files["readme.txt"]) != "Quake PAK test payload\n" {
		t.Fatalf("readme.txt = %q", sink.Files["readme.txt"])
	}
	if string(sink.Files["maps/e1m1.txt"]) != "Slipgate Complex" {
		t.Fatalf("maps/e1m1.txt = %q", sink.Files["maps/e1m1.txt"])
	}
	if got, ok := sink.Files["empty.bin"]; !ok || len(got) != 0 {
		t.Fatalf("empty.bin = (%q, %v), want empty", got, ok)
	}
}

func TestPAKNegativeAndCorrupt(t *testing.T) {
	f := &Format{}
	for _, bad := range [][]byte{
		nil,
		{},
		[]byte("PACK"),
		[]byte("NOPE\x0c\x00\x00\x00\x00\x00\x00\x00"),
		[]byte("PACK\x0c\x00\x00\x00\x05\x00\x00\x0012345"), // tableSize % 64 != 0
		[]byte("PACK\x04\x00\x00\x00\x00\x00\x00\x00"),      // tableOff < 12
		[]byte("PACK\x0c\x00\x00\x00\x40\x00\x00\x00"),      // table exceeds EOF
	} {
		if pr := f.Probe(bytes.NewReader(bad), int64(len(bad))); pr.Confidence != format.ConfidenceNone {
			t.Errorf("Probe(%q) = %+v, want None", bad, pr)
		}
	}

	// Entry pointing past EOF must fail List and Extract.
	raw := testutil.BuildTestPAK([]struct {
		Name string
		Data []byte
	}{{Name: "a.bin", Data: []byte("abc")}})
	corrupt := append([]byte(nil), raw...)
	tableOff := binary.LittleEndian.Uint32(corrupt[4:8])
	binary.LittleEndian.PutUint32(corrupt[tableOff+60:tableOff+64], 99999)
	if _, err := f.List(bytes.NewReader(corrupt), int64(len(corrupt)), format.ExtractOptions{}); err == nil {
		t.Errorf("expected List error on out-of-bounds entry")
	}
	if err := f.Extract(bytes.NewReader(corrupt), int64(len(corrupt)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Errorf("expected Extract error on out-of-bounds entry")
	}
}

func TestSembiancePAK(t *testing.T) {
	dir := filepath.Join("..", "..", "corpus", "sembiance", "files", "quakePAK")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Skipf("corpus not present: %v", err)
	}
	f := &Format{}
	ok := 0
	for _, de := range entries {
		if de.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, de.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", de.Name(), err)
		}
		r := bytes.NewReader(data)
		if pr := f.Probe(r, int64(len(data))); pr.Confidence == format.ConfidenceNone {
			t.Errorf("%s: Probe=none", de.Name())
			continue
		}
		sink := testutil.NewMemorySink()
		if err := f.Extract(r, int64(len(data)), sink, format.ExtractOptions{}); err != nil {
			t.Errorf("%s: Extract: %v", de.Name(), err)
			continue
		}
		if len(sink.Files) == 0 {
			t.Errorf("%s: 0 files extracted", de.Name())
			continue
		}
		ok++
	}
	t.Logf("extracted %d/%d quakePAK samples", ok, len(entries))
}
