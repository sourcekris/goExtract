package gxlib

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

func buildTestGXLib(name string, payload []byte) []byte {
	hdr := make([]byte, headerSize)
	hdr[0], hdr[1] = 0x01, 0xCA
	copy(hdr[2:], "Copyright (c) Genus Microprogramming")
	binary.LittleEndian.PutUint16(hdr[52:54], 100)
	binary.LittleEndian.PutUint16(hdr[94:96], 1)

	ent := make([]byte, entrySize)
	ent[0] = 0 // store
	copy(ent[1:9], "TEST    ")
	copy(ent[9:13], ".PCX")
	if name != "" {
		for i := 1; i < 14; i++ {
			ent[i] = 0
		}
		copy(ent[1:9], name)
	}
	binary.LittleEndian.PutUint32(ent[14:18], uint32(headerSize+entrySize))
	binary.LittleEndian.PutUint32(ent[18:22], uint32(len(payload)))
	var out []byte
	out = append(out, hdr...)
	out = append(out, ent...)
	out = append(out, payload...)
	return out
}

func TestGXLibRoundTripAndSembiance(t *testing.T) {
	f := New()
	arc := buildTestGXLib("", []byte("GXLIB-PAYLOAD"))
	if f.Probe(bytes.NewReader(arc), int64(len(arc))).Confidence != format.ConfidenceExact {
		t.Fatal("Probe rejected valid GXLib")
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(arc), int64(len(arc)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if string(sink.Files["TEST.PCX"]) != "GXLIB-PAYLOAD" {
		t.Fatalf("got %q", sink.Files["TEST.PCX"])
	}

	dir := filepath.Join("..", "..", "corpus", "sembiance", "files", "gxlib")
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
