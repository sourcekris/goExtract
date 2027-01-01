package lgcompress

import (
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/sourcekris/goExtract/pkg/format"
)

type memSink struct {
	files map[string][]byte
}

func (m *memSink) WriteEntry(e format.Entry, r io.Reader) error {
	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	if m.files == nil {
		m.files = make(map[string][]byte)
	}
	m.files[e.Name] = data
	return nil
}

// buildSyntheticLG constructs a minimal valid Logitech Compress stream encoding
// literal bytes using DCL binary-mode (0x00), 4 KiB dict (0x06), followed by EOS (519).
func buildSyntheticLG(payload []byte, missingChar byte) []byte {
	var bits []byte
	emit := func(val uint32, n int) {
		for i := 0; i < n; i++ {
			bits = append(bits, byte((val>>uint(i))&1))
		}
	}
	for _, b := range payload {
		emit(0, 1) // literal flag
		emit(uint32(b), 8)
	}
	// Match flag (1), length sym 15 (bits: 0000000 -> reversed: 7 zero bits? Wait: DCL len sym 15).
	// Length table from pkg/codec/dcl: sym 15 has length 7, code 0x00 (inverted -> 0x7f).
	emit(1, 1)      // match flag
	emit(0x00, 7)   // sym 15 (inverted canonical code 0b1111111 -> stream 0b0000000)
	emit(0xFF, 8)   // extra 8 bits = 255 -> 264 + 255 = 519 (EOS)
	for len(bits)%8 != 0 {
		bits = append(bits, 0)
	}
	dclStream := []byte{0x00, 0x06}
	for i := 0; i < len(bits); i += 8 {
		var b byte
		for j := 0; j < 8; j++ {
			b |= bits[i+j] << uint(j)
		}
		dclStream = append(dclStream, b)
	}

	var hdr [8]byte
	hdr[0] = 0xDA
	hdr[1] = 0xFA
	hdr[2] = missingChar
	hdr[3] = 0x09
	binary.LittleEndian.PutUint32(hdr[4:8], uint32(len(payload)))
	return append(hdr[:], dclStream...)
}

func TestSyntheticLGCompress(t *testing.T) {
	want := []byte("Hello Logitech Compress!")
	arch := buildSyntheticLG(want, 't')
	f := New()

	pr := f.Probe(bytes.NewReader(arch), int64(len(arch)))
	if pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe confidence = %v, want ConfidenceExact", pr.Confidence)
	}

	sink := &memSink{}
	if err := f.Extract(bytes.NewReader(arch), int64(len(arch)), sink, format.ExtractOptions{OriginalName: "README.tx_"}); err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	got, ok := sink.files["README.txt"]
	if !ok {
		t.Fatalf("expected README.txt, got keys %v", sink.files)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("payload mismatch: got %q, want %q", got, want)
	}
}

func TestSembianceLGCompress(t *testing.T) {
	dir := filepath.Join("..", "..", "corpus", "sembiance", "files", "logitechCompress")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Skipf("sembiance logitechCompress corpus not present: %v", err)
	}
	f := New()
	tested := 0
	for _, de := range entries {
		if de.IsDir() {
			continue
		}
		fp := filepath.Join(dir, de.Name())
		data, err := os.ReadFile(fp)
		if err != nil {
			t.Fatalf("read %s: %v", de.Name(), err)
		}
		pr := f.Probe(bytes.NewReader(data), int64(len(data)))
		if pr.Confidence != format.ConfidenceExact {
			t.Errorf("%s: Probe confidence = %v, want ConfidenceExact", de.Name(), pr.Confidence)
			continue
		}
		sink := &memSink{}
		if err := f.Extract(bytes.NewReader(data), int64(len(data)), sink, format.ExtractOptions{OriginalName: de.Name()}); err != nil {
			t.Errorf("%s: Extract failed: %v", de.Name(), err)
			continue
		}
		if len(sink.files) != 1 {
			t.Errorf("%s: expected 1 output file, got %d", de.Name(), len(sink.files))
		}
		tested++
	}
	if tested == 0 {
		t.Fatal("no logitechCompress samples tested")
	}
	t.Logf("extracted %d/%d logitechCompress samples", tested, len(entries))
}
