package eaarch_test

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/sourcekris/goExtract/formats/eaarch"
	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildSyntheticEA(name string, payload []byte) []byte {
	var buf bytes.Buffer
	var hdr [48]byte
	hdr[0] = 0x1A
	hdr[1] = 'E'
	hdr[2] = 'A'
	copy(hdr[3:15], name)
	hdr[20] = 0 // store
	binary.LittleEndian.PutUint32(hdr[21:25], uint32(len(payload)))
	binary.LittleEndian.PutUint32(hdr[25:29], uint32(len(payload)))
	hdr[29] = 48
	hdr[30] = 1
	buf.Write(hdr[:])
	buf.Write(payload)
	return buf.Bytes()
}

func TestSyntheticEA(t *testing.T) {
	want := []byte("Electronic Arts archive synthetic test payload!")
	raw := buildSyntheticEA("TEST.TXT", want)
	f := eaarch.New()
	res := f.Probe(bytes.NewReader(raw), int64(len(raw)))
	if res.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe confidence = %v, want exact", res.Confidence)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(raw), int64(len(raw)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if got, ok := sink.Files["TEST.TXT"]; !ok || !bytes.Equal(got, want) {
		t.Fatalf("unexpected output: %v", sink.Files)
	}
}

func TestSembianceEA(t *testing.T) {
	dir := filepath.Join("..", "..", "corpus", "sembiance", "files", "eaArchive")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Skipf("corpus not present: %v", err)
	}
	f := eaarch.New()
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
		if res := f.Probe(r, int64(len(data))); res.Confidence == format.ConfidenceNone {
			t.Errorf("%s: Probe=none", de.Name())
			continue
		}
		sink := testutil.NewMemorySink()
		if err := f.Extract(r, int64(len(data)), sink, format.ExtractOptions{}); err != nil {
			// art_1mu_c47446.pea is a known bad-sector copy of ART_1MU.PEA (511 corrupted bytes at offset 10752).
			if de.Name() == "art_1mu_c47446.pea" {
				t.Logf("%s: cleanly rejected corrupted copy (%v)", de.Name(), err)
				continue
			}
			t.Errorf("%s: Extract: %v", de.Name(), err)
			continue
		}
		if len(sink.Files) == 0 {
			t.Errorf("%s: 0 files extracted", de.Name())
			continue
		}
		ok++
	}
	t.Logf("extracted %d/%d eaArchive samples", ok, len(entries))
}
