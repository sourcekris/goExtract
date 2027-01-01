package nsa

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

type msbWriter struct {
	out   []byte
	buf   uint32
	nbits int
}

func (w *msbWriter) writeBits(v, n int) {
	w.buf = (w.buf << uint(n)) | (uint32(v) & ((uint32(1) << uint(n)) - 1))
	w.nbits += n
	for w.nbits >= 8 {
		w.nbits -= 8
		w.out = append(w.out, byte(w.buf>>uint(w.nbits)))
	}
}

func (w *msbWriter) flush() []byte {
	if w.nbits > 0 {
		w.out = append(w.out, byte(w.buf<<uint(8-w.nbits)))
		w.nbits = 0
	}
	return w.out
}

func buildTestNSA() ([]byte, []byte, []byte) {
	rawPayload := []byte("RAW-NSA-STORE")

	// Method 2 (LZSS): encode "ABCDABCDABCD" with 2-byte dummy header (not 0xA1 0x53),
	// 4 literals 'A','B','C','D', then match at ring pos (256-17)=239 -> (239+17)&255=0, len=8 (rawLen=6).
	lzOrig := []byte("ABCDABCDABCD")
	var lw msbWriter
	lw.out = append(lw.out, 0x00, 0x00) // skipped 2-byte prefix
	for _, b := range []byte("ABCD") {
		lw.writeBits(1, 1)
		lw.writeBits(int(b), 8)
	}
	lw.writeBits(0, 1)
	lw.writeBits((0-17)&0xFF, 8) // rawOff so (rawOff+17)&255 == 0
	lw.writeBits(8-2, 4)         // len = 8 -> "ABCDABCD"
	lzComp := lw.flush()

	// Method 1 (SPB): 2x2 solid image (B=10, G=20, R=30).
	var sw msbWriter
	sw.out = append(sw.out, 0x00, 0x02, 0x00, 0x02) // 2x2
	for _, chVal := range []int{10, 20, 30} {
		sw.writeBits(chVal, 8) // first pixel
		sw.writeBits(0, 3)     // nbits=0 => repeat 4 times (fills remaining 3 pixels)
	}
	spbComp := sw.flush()
	spbBmpSize := 54 + (((2*3)+3)&^3)*2 // 54 + 8*2 = 70

	type spec struct {
		name string
		meth byte
		comp []byte
		orig int
	}
	items := []spec{
		{"raw.txt", methodNone, rawPayload, len(rawPayload)},
		{"sub\\lz.txt", methodLZSS, lzComp, len(lzOrig)},
		{"pic.bmp", methodSPB, spbComp, spbBmpSize},
	}

	var dir bytes.Buffer
	relOff := uint32(0)
	for _, it := range items {
		dir.WriteString(it.name)
		dir.WriteByte(0)
		dir.WriteByte(it.meth)
		_ = binary.Write(&dir, binary.BigEndian, relOff)
		_ = binary.Write(&dir, binary.BigEndian, uint32(len(it.comp)))
		_ = binary.Write(&dir, binary.BigEndian, uint32(it.orig))
		relOff += uint32(len(it.comp))
	}

	var arc bytes.Buffer
	_ = binary.Write(&arc, binary.BigEndian, uint16(len(items)))
	_ = binary.Write(&arc, binary.BigEndian, uint32(6+dir.Len()))
	arc.Write(dir.Bytes())
	for _, it := range items {
		arc.Write(it.comp)
	}
	return arc.Bytes(), rawPayload, lzOrig
}

func TestNSARoundTripAndSembiance(t *testing.T) {
	f := New()
	arc, rawWant, lzWant := buildTestNSA()
	if f.Probe(bytes.NewReader(arc), int64(len(arc))).Confidence != format.ConfidenceExact {
		t.Fatal("Probe rejected valid NSA")
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(bytes.NewReader(arc), int64(len(arc)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if !bytes.Equal(sink.Files["raw.txt"], rawWant) {
		t.Fatalf("raw mismatch: %q", sink.Files["raw.txt"])
	}
	if !bytes.Equal(sink.Files["sub/lz.txt"], lzWant) {
		t.Fatalf("lzss mismatch: %q vs %q", sink.Files["sub/lz.txt"], lzWant)
	}
	bmp := sink.Files["pic.bmp"]
	if len(bmp) != 70 || bmp[0] != 'B' || bmp[1] != 'M' {
		t.Fatalf("spb bmp invalid: len=%d", len(bmp))
	}
	// Check pixel (0,0) at row 1 (bottom-up BMP), bytes [54+8 .. 54+11] = (10,20,30)
	if bmp[54+8] != 10 || bmp[54+9] != 20 || bmp[54+10] != 30 {
		t.Fatalf("spb pixel mismatch: %v", bmp[54:70])
	}

	dir := filepath.Join("..", "..", "corpus", "sembiance", "files", "nsaArchive")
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
			err = f.Extract(bytes.NewReader(data), int64(len(data)), s, format.ExtractOptions{TestOnly: true})
			if de.Name() == "arc.nsa" {
				// Sembiance's arc.nsa is truncated at 599,857 bytes (directory expects 675,947).
				if err == nil {
					t.Fatalf("expected truncation error on arc.nsa")
				}
				continue
			}
			if err != nil {
				t.Fatalf("Extract(%s) failed: %v", de.Name(), err)
			}
			if len(s.Order) == 0 {
				t.Fatalf("Extract(%s) produced 0 files", de.Name())
			}
		}
	}
}
