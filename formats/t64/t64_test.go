package t64

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildTestT64(name string, loadAddr uint16, body []byte) []byte {
	hdr := make([]byte, headerSize)
	copy(hdr[0:32], "C64 tape image file")
	binary.LittleEndian.PutUint16(hdr[32:34], 0x0100)
	binary.LittleEndian.PutUint16(hdr[34:36], 1)
	binary.LittleEndian.PutUint16(hdr[36:38], 1)

	ent := make([]byte, dirEntrySize)
	ent[0] = 1    // normal tape file
	ent[1] = 0x82 // PRG
	binary.LittleEndian.PutUint16(ent[2:4], loadAddr)
	binary.LittleEndian.PutUint16(ent[4:6], loadAddr+uint16(len(body)))
	binary.LittleEndian.PutUint32(ent[8:12], uint32(headerSize+dirEntrySize))
	for i := 16; i < 32; i++ {
		ent[i] = ' '
	}
	copy(ent[16:32], name)

	var out []byte
	out = append(out, hdr...)
	out = append(out, ent...)
	out = append(out, body...)
	return out
}

func TestT64RoundTripAndSembiance(t *testing.T) {
	f := New()
	arc := buildTestT64("HELLO", 0x0801, []byte("WORLD"))
	if f.Probe(bytes.NewReader(arc), int64(len(arc))).Confidence != format.ConfidenceExact {
		t.Fatal("Probe rejected valid T64")
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(arc), int64(len(arc)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	want := []byte{0x01, 0x08, 'W', 'O', 'R', 'L', 'D'}
	if !bytes.Equal(sink.Files["HELLO.prg"], want) {
		t.Fatalf("got %x, want %x", sink.Files["HELLO.prg"], want)
	}

	// Must reject raw .tap files.
	tap := append([]byte("C64-TAPE-RAW\x01\x00\x00\x00"), make([]byte, 128)...)
	if f.Probe(bytes.NewReader(tap), int64(len(tap))).Confidence != format.ConfidenceNone {
		t.Fatal("Probe wrongly matched C64-TAPE-RAW")
	}

	dir := filepath.Join("..", "..", "corpus", "sembiance", "files", "commodoreTapeImage")
	if entries, err := os.ReadDir(dir); err == nil {
		for _, de := range entries {
			if de.IsDir() || !strings.HasSuffix(strings.ToLower(de.Name()), ".t64") {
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
